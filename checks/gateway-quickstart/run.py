"""Verify two Gateways on loopback without a shared certificate authority."""

import argparse
import base64
import hashlib
import json
import os
import re
import signal
import socket
import socketserver
import subprocess
import tempfile
import threading
import time
from contextlib import ExitStack
from pathlib import Path
from queue import Queue


HOST = "127.0.0.1"
LOOPBACK_SOURCE = "127.0.0.1/32"
GREETING = b"backend ready\n"
TRAILER = b"backend received EOF\n"
TLS_PROFILE = "blockpost-pq-tls13-v4"
PEER_DIRECTIONS = {"incoming": "outgoing", "outgoing": "incoming"}
BPI4_SPKIS = (
    (2614, bytes.fromhex("30820A32300B060960864801650304031303820A2100")),
    (120, bytes.fromhex("3076301006072A8648CE3D020106052B8104002203620004")),
)


def command(*args, env=None):
    result = subprocess.run(args, env=env, capture_output=True, text=True, timeout=30)
    assert result.returncode == 0, f"{args[:3]}: {result.stdout}{result.stderr}"
    return result.stdout.strip()


def reserve_ports(count):
    with ExitStack() as reservations:
        sockets = [reservations.enter_context(socket.socket()) for _ in range(count)]
        for reservation in sockets:
            reservation.bind((HOST, 0))
        return [reservation.getsockname()[1] for reservation in sockets]


def write_json(path, value):
    path.write_text(json.dumps(value), encoding="utf-8")
    path.chmod(0o600)


def create_carrier_certificate(args, certificate, private_key, host=HOST):
    command(args.openssl, "req", "-x509", "-newkey", "ML-DSA-87", "-noenc", "-days", "1",
            "-subj", f"/CN={host}", "-addext", f"subjectAltName=IP:{host}",
            "-addext", "basicConstraints=critical,CA:FALSE", "-addext", "extendedKeyUsage=serverAuth",
            "-addext", "keyUsage=critical,digitalSignature", "-keyout", private_key, "-out", certificate)
    private_key.chmod(0o400)


def parse_bpi4(encoded):
    identity = base64.b64decode(encoded, validate=True)
    assert base64.b64encode(identity).decode("ascii") == encoded, "Non-canonical Base64 identity"
    expected_length, prefix = BPI4_SPKIS[0]
    assert identity.startswith(b"BPI4") and len(identity) == 2742, "Invalid BPI4 header or length"
    length = int.from_bytes(identity[4:6], "big")
    key = identity[6:6 + length]
    assert length == expected_length and len(key) == length and key.startswith(prefix), \
        "Non-canonical ML-DSA-87 SPKI in BPI4"
    offset = 6 + length
    expected_length, prefix = BPI4_SPKIS[1]
    length = int.from_bytes(identity[offset:offset + 2], "big")
    offset += 2
    key2 = identity[offset:offset + length]
    assert length == expected_length and len(key2) == length and key2.startswith(prefix), "Non-canonical P-384 SPKI in BPI4"
    assert offset + length == len(identity), "Unexpected trailing bytes in BPI4"
    return identity, (key, key2)


class Backend(socketserver.ThreadingTCPServer):
    daemon_threads = True

    def __init__(self):
        super().__init__((HOST, 0), Echo)
        self.requests = 0
        self.close_write_first = False
        self.received_after_eof = Queue()
        self.worker = threading.Thread(target=self.serve_forever, daemon=True)

    def __enter__(self):
        self.worker.start()
        return self

    def __exit__(self, *exc):
        self.shutdown()
        self.worker.join(timeout=3)
        return super().__exit__(*exc)

    def finish_request(self, request, client_address):
        self.requests += 1
        super().finish_request(request, client_address)


class Echo(socketserver.BaseRequestHandler):
    def handle(self):
        self.request.settimeout(12)
        self.request.sendall(GREETING)
        if self.server.close_write_first:
            self.request.shutdown(socket.SHUT_WR)
            received = bytearray()
            while data := self.request.recv(16384):
                received.extend(data)
            self.server.received_after_eof.put(bytes(received))
            return
        while data := self.request.recv(16384):
            self.request.sendall(data)
        self.request.sendall(TRAILER)


class Gateway:
    def __init__(self, directory, args, backend, route, ports):
        directory.mkdir(mode=0o700)
        self.directory = directory
        self.launch = [args.dotnet, args.application]
        self.proxy, self.direct, self.wss = ports
        self.helper = args.helper
        self.openssl = args.openssl
        self.use_quic = args.quic
        self.use_wss = args.wss
        self.route = route
        self.authority = f"{route}.example:443"
        self.process = None
        self.log = directory / "serve.log"
        self.env = {name: value for name, value in os.environ.items()
                    if not name.startswith("BLOCKPOST_") and name not in {"SSL_CERT_FILE", "SSL_CERT_DIR"}}
        self.env.update({f"BLOCKPOST_{name}": str(directory / path) for name, path in {
            "EXCHANGE_CONFIG": "exchange.json", "VAULT_DB": "keys.sqlite", "VAULT_KEY_FILE": "vault.key",
            "DIRECT_CONFIG": "direct.json", "OUTBOUND_CONFIG": "outbound.json",
        }.items()})
        self.env["BLOCKPOST_VAULT_SCOPE"] = f"gateway-quickstart-{directory.name}"
        self.env["BLOCKPOST_QUIC_HELPER"] = str(self.helper)
        key = directory / "vault.key"
        key.write_bytes(os.urandom(32))
        key.chmod(0o400)
        write_json(directory / "trust.json", [])
        write_json(directory / "exchange.json", dict(
            socketPath=str(directory / "gateway.sock"), databaseFile=str(directory / "exchange.sqlite"),
            testHttpPort=None, allowedPeerIp=None,
            sqliteLibrary=str(args.sqlite), trustFile=str(directory / "trust.json"),
            upstreamTimeoutSeconds=8, maximumLifetimeSeconds=25, allowedClockSkewSeconds=40,
            maximumEnvelopeBytes=4096, maximumBodyBytes=1024, maximumConcurrentTunnels=8,
            maximumTunnelHandshakeBytes=4096, httpRoutes=[],
            tcpRoutes=[dict(name=route, upstreamHost=HOST, upstreamPort=backend.server_address[1])]))
        certificate = directory / "carrier.pem"
        private_key = directory / "carrier.key"
        create_carrier_certificate(args, certificate, private_key)
        self.tls = dict(certificateFile=str(certificate), privateKeyFile=str(private_key))
        self.configure_direct()
        self.identities = self.read_identities()
        self.identity_keys = {}
        self.fingerprints = {}
        for direction, encoded in self.identities.items():
            identity, self.identity_keys[direction] = parse_bpi4(encoded)
            self.fingerprints[direction] = "SHA384:" + hashlib.sha384(identity).hexdigest().upper()

    def configure_identity_policy(self, rotate_after_days, lifetime_days):
        path = self.directory / "exchange.json"
        config = json.loads(path.read_text(encoding="utf-8"))
        config["identityRotationAfterDays"] = rotate_after_days
        config["identityLifetimeDays"] = lifetime_days
        write_json(path, config)

    def configure(self, peer, *, peer_identity=None, unknown_route=False, wss_primary=None):
        entry = dict(authority=peer.authority, route=peer.route)
        if wss_primary is not None:
            entry["wss"] = f"wss://{HOST}:{wss_primary}/blockpost/v1/tunnel"
            entry["tcp"] = f"tls://{HOST}:{peer.direct}"
        elif self.use_wss:
            entry["wss"] = f"wss://{HOST}:{peer.wss}/blockpost/v1/tunnel"
        elif self.use_quic:
            entry["quic"] = f"quic://{HOST}:{peer.direct}"
        else:
            entry["tcp"] = f"tls://{HOST}:{peer.direct}"
        if peer_identity is not None:
            entry["peerIdentity"] = peer_identity
        else:
            entry["allowLearning"] = True
        routes = [entry]
        if unknown_route:
            routes.append(dict(entry, authority="unknown-remote.example:443", route="unknown-remote"))
        write_json(self.directory / "outbound.json", dict(listenPort=self.proxy, routes=routes))

    def configure_direct(self, *, also_tcp=False):
        config = dict(self.tls)
        if self.use_wss:
            config["wssAddress"] = f"{HOST}:{self.wss}"
            if also_tcp:
                config["tcpAddress"] = f"{HOST}:{self.direct}"
        elif self.use_quic:
            config["quicAddress"] = f"{HOST}:{self.direct}"
        else:
            config["tcpAddress"] = f"{HOST}:{self.direct}"
        write_json(self.directory / "direct.json", config)

    def call(self, *args):
        return command(*self.launch, *args, env=self.env)

    def read_identities(self):
        init = self.call("init").splitlines()
        assert len(init) == len(PEER_DIRECTIONS) and all("=" in line for line in init), init
        values = dict(line.split("=", 1) for line in init)
        names = {direction: f"BLOCKPOST_{direction.upper()}_PEER_IDENTITY" for direction in PEER_DIRECTIONS}
        assert values.keys() == set(names.values()), init
        return {direction: values[name] for direction, name in names.items()}

    def expect_command_failure(self, exit_status, *args):
        result = subprocess.run([*self.launch, *args], env=self.env, capture_output=True, text=True, timeout=30)
        assert result.returncode == exit_status, (args, result)

    def enable_learning(self, source=LOOPBACK_SOURCE):
        assert self.call("learning", "enable", "2m", "--from", source).startswith("BLOCKPOST_LEARNING_ACTIVE")

    def pending(self):
        return json.loads(self.call("learning", "pending"))

    def report(self):
        report = json.loads(self.call("learning", "fingerprints"))
        assert report["version"] == 4, report
        assert report["localIncomingFingerprint"] == self.fingerprints["incoming"], report
        assert report["localOutgoingFingerprint"] == self.fingerprints["outgoing"], report
        return report

    def check_journal_profile(self):
        profiles = set()
        for path in (self.directory / "journal").glob("connections-*.jsonl"):
            for line in path.read_bytes().split(b"\n")[:-1]:
                entry = json.loads(line)
                if entry["outcome"] == "Allowed":
                    profiles.add(entry["protectionProfile"])
        assert profiles == {TLS_PROFILE}, (self.directory.name, profiles)

    def start(self, *, check_forbidden=True):
        assert self.process is None
        with self.log.open("w", encoding="utf-8") as output:
            self.process = subprocess.Popen([*self.launch, "serve"], env=self.env,
                                            stdout=output, stderr=subprocess.STDOUT,
                                            start_new_session=os.name != "nt")
        deadline = time.monotonic() + 30
        while self.process.poll() is None and time.monotonic() < deadline:
            if "BLOCKPOST_GATEWAY_READY" in self.log.read_text(encoding="utf-8"):
                if self.use_wss and check_forbidden:
                    self.check_forbidden()
                return
            time.sleep(0.1)
        raise RuntimeError(f"Gateway {self.directory.name}: {self.log.read_text(encoding='utf-8')}")

    def check_forbidden(self):
        for path in ("/", "/blockpost/v1/tunnel"):
            request = f"GET {path} HTTP/1.1\r\nHost: {HOST}\r\nConnection: close\r\n\r\n".encode()
            result = subprocess.run([self.helper, "dial-wss", f"{HOST}:{self.wss}", HOST],
                                    input=request, capture_output=True, timeout=12)
            assert result.returncode == 0 and result.stdout[:1] == b"\x00", result
            response = result.stdout[1:]
            header, separator, body = response.partition(b"\r\n\r\n")
            assert separator and header.split(b"\r\n", 1)[0].split()[1] == b"403", response
            assert f"Content-Length: {len(body)}".encode("ascii") in header.split(b"\r\n"), response
            assert b"<h1>BlockPost</h1>" in body, response

    def check_classical_exchange_rejected(self):
        # Отрицательный клиент проверяет, что шлюз требует согласованную гибридную группу.
        result = subprocess.run([self.openssl, "s_client", "-connect", f"{HOST}:{self.wss}",
                                 "-tls1_3", "-groups", "X25519", "-alpn", "http/1.1", "-brief"],
                                input=b"", capture_output=True, timeout=10)
        # Шлюз может закрыть сокет после отказа TLS до того, как клиент прочтёт alert.
        diagnostic = result.stderr.lower()
        negotiated = (b"connection established", b"protocol version:", b"ciphersuite:")
        assert result.returncode != 0 and not any(marker in diagnostic for marker in negotiated), result
        assert b"alert number 40" in diagnostic or b"unexpected eof while reading" in diagnostic, result
        self.check_forbidden()

    def stop(self):
        service = self.process
        if service is None:
            return
        if service.poll() is None:
            if os.name == "nt":
                subprocess.run(["taskkill.exe", "/T", "/F", "/PID", str(service.pid)],
                               capture_output=True, timeout=8)
            else:
                service.terminate()
        try:
            service.wait(timeout=42)
        except subprocess.TimeoutExpired:
            if os.name != "nt":
                processes = subprocess.check_output(["ps", "-axww", "-o", "pid=,pgid=,stat=,comm="], text=True)
                for entry in processes.splitlines():
                    fields = entry.split()
                    if len(fields) >= 4 and fields[1] == str(service.pid):
                        print(f"Gateway process still running: {entry.strip()}", flush=True)
                # После принудительной остановки тестового дерева не остаётся процесс с занятым портом.
                os.killpg(service.pid, signal.SIGKILL)
            else:
                service.kill()
            service.wait(timeout=3)
            raise RuntimeError("The Gateway did not shut down after the stop request.")
        finally:
            self.process = None
        if os.name != "nt" and service.returncode != 0:
            raise RuntimeError(f"Gateway {self.directory.name} stopped with {service.returncode}: "
                               f"{self.log.read_text(encoding='utf-8')}")


def exact(stream, length):
    result = bytearray()
    while len(result) != length:
        part = stream.recv(length - len(result))
        assert part, "The connection closed before the message was complete"
        result.extend(part)
    return result


def connect(gateway, authority, expected, *, backend_first=None):
    with socket.create_connection((HOST, gateway.proxy), timeout=12) as stream:
        stream.sendall(f"CONNECT {authority} HTTP/1.1\r\nHost: {authority}\r\n\r\n".encode("ascii"))
        header = bytearray()
        while not header.endswith(b"\r\n\r\n"):
            assert len(header) < 4096
            header += exact(stream, 1)
        assert int(header.split()[1]) == expected, (authority, header, expected)
        if expected != 200:
            return
        assert exact(stream, len(GREETING)) == GREETING
        if backend_first is not None:
            assert stream.recv(1) == b""
            payload = os.urandom(113)
            stream.sendall(payload)
            stream.shutdown(socket.SHUT_WR)
            received = backend_first.received_after_eof.get(timeout=12)
            assert received == payload, (len(received), len(payload))
            return
        # Сервер отправляет данные и после закрытия отправки на стороне клиента.
        payload = os.urandom(48 * 1024)
        stream.sendall(payload)
        assert exact(stream, len(payload)) == payload
        stream.shutdown(socket.SHUT_WR)
        assert exact(stream, len(TRAILER)) == TRAILER
        assert stream.recv(1) == b""


def check_carrier_name_and_no_fallback(args, first, second, spare, backend):
    # Сначала проверяем, что TCP действительно доступен как резерв недоступного WSS.
    spare.stop()
    first.stop()
    second.stop()
    second.configure_direct(also_tcp=True)
    first.configure(second, peer_identity=second.identities["incoming"], wss_primary=spare.wss)
    second.start()
    first.start()
    connect(first, second.authority, 200)
    requests = backend.requests

    # Тот же WSS теперь отвечает, но сертификат выдан на другой IP-адрес.
    certificate = spare.directory / "wrong-san.pem"
    private_key = spare.directory / "wrong-san.key"
    create_carrier_certificate(args, certificate, private_key, "127.0.0.2")
    spare.tls = dict(certificateFile=str(certificate), privateKeyFile=str(private_key))
    spare.configure_direct()
    spare.start(check_forbidden=False)
    rejected = subprocess.run([spare.helper, "dial-wss", f"{HOST}:{spare.wss}", HOST], input=b"",
                              capture_output=True, timeout=12)
    assert rejected.returncode != 0 and rejected.stdout == b"\x02", rejected
    connect(first, second.authority, 502)
    assert backend.requests == requests, "TLS verification failure triggered TCP fallback"
    print("PASS A WSS certificate SAN mismatch stopped the connection without TCP fallback", flush=True)


def check_pending(gateway, partner, *directions):
    rows = gateway.pending()
    routes = {(direction, gateway.route if direction == "incoming" else partner.route) for direction in directions}
    assert len(rows) == len(routes) and {(row["direction"], row["route"]) for row in rows} == routes, rows
    assert all(row["isPending"] and row["fingerprint"] == partner.fingerprints[PEER_DIRECTIONS[row["direction"]]]
               for row in rows), rows


def run(args):
    version = command(args.openssl, "version")
    release = re.match(r"OpenSSL (\d+)\.(\d+)\.", version)
    if release is None or tuple(map(int, release.groups())) < (3, 5):
        raise RuntimeError(f"OpenSSL 3.5 or later is required for test certificates. Detected {version}")
    helper_version = command(args.helper, "--version")
    assert f"profile={TLS_PROFILE}" in helper_version.splitlines(), helper_version

    with ExitStack() as cleanup:
        root = Path(cleanup.enter_context(tempfile.TemporaryDirectory(prefix="bp-q-"))).resolve()
        first_backend, second_backend = (cleanup.enter_context(Backend()) for _ in range(2))
        ports = reserve_ports(9)
        first = Gateway(root / "a", args, first_backend, "route-a", ports[:3])
        second = Gateway(root / "b", args, second_backend, "route-b", ports[3:6])
        for gateway in (first, second):
            status = gateway.call("identity", "status")
            assert status.count("state=unrooted") == 2 and "rotateAfterDays=14 lifetimeDays=21" in status, status
        spare = Gateway(root / "c", args, second_backend, "route-b",
                        (ports[6], ports[7] if args.wss else second.direct, second.wss if args.wss else ports[8]))
        gateways = (first, second, spare)
        for gateway in gateways:
            cleanup.callback(gateway.stop)
        for index, algorithm in enumerate(("ML-DSA-87", "P-384")):
            keys = {gateway.identity_keys[direction][index]
                    for gateway in gateways for direction in PEER_DIRECTIONS}
            assert len(keys) == len(gateways) * len(PEER_DIRECTIONS), algorithm
        print("PASS Each direction uses independent ML-DSA-87 and P-384 keys", flush=True)
        first.configure(second, unknown_route=True)
        second.configure(first)
        spare.configure(second, peer_identity=second.identities["incoming"])
        first.start()
        second.start()
        if args.wss:
            first.check_classical_exchange_rejected()
            print("PASS WSS rejected a client without SecP384r1MLKEM1024", flush=True)

        legacy = subprocess.run([*first.launch, "learning", "introduce", str(root / "legacy.json")],
                                env=first.env, capture_output=True, timeout=10)
        assert legacy.returncode == 2, "The legacy enrollment endpoint is enabled"

        first.expect_command_failure(2, "learning", "enable", "2m")
        for duration, source in (("0m", LOOPBACK_SOURCE), ("61m", LOOPBACK_SOURCE), ("2m", "127.0.0.1/33")):
            first.expect_command_failure(1, "learning", "enable", duration, "--from", source)
        assert first.call("learning", "status") == "BLOCKPOST_LEARNING_DISABLED"
        connect(first, second.authority, 502)
        first.enable_learning()
        connect(first, second.authority, 502)
        second.enable_learning("127.0.0.2/32")
        connect(first, second.authority, 502)
        assert not first.pending() and not second.pending()
        assert second.call("learning", "disable") == "BLOCKPOST_LEARNING_DISABLED"
        second.enable_learning()
        connect(first, "unknown-local.example:443", 403)
        connect(first, "unknown-remote.example:443", 502)
        assert not first.report()["peers"] and not second.report()["peers"]
        assert (first_backend.requests, second_backend.requests) == (0, 0)
        print("PASS Enrollment rejected a closed window, invalid duration and CIDR, unapproved source, and unconfigured routes", flush=True)

        try:
            connect(first, second.authority, 403)
        except Exception:
            for path in sorted(root.glob("*/serve.log")):
                print(path.read_text(encoding="utf-8", errors="replace"), flush=True)
            for path in sorted(root.glob("*/journal/**/*.jsonl")):
                print(path.read_text(encoding="utf-8"), flush=True)
            raise
        check_pending(first, second, "outgoing")
        check_pending(second, first, "incoming")
        assert (first_backend.requests, second_backend.requests) == (0, 0)
        first.expect_command_failure(1, "learning", "approve", second.fingerprints["incoming"])
        second.expect_command_failure(1, "learning", "reject", first.fingerprints["outgoing"])
        for gateway, fingerprint in ((first, second.fingerprints["incoming"]),
                                     (second, first.fingerprints["outgoing"])):
            assert gateway.call("learning", "disable") == "BLOCKPOST_LEARNING_DISABLED"
            assert gateway.call("learning", "reject", fingerprint) == "BLOCKPOST_LEARNING_REJECTED 1"
            assert not gateway.pending() and not gateway.report()["peers"]
        print("PASS The first CONNECT returned 403 and added a candidate. The candidate was rejected after the window closed", flush=True)

        first.enable_learning()
        second.enable_learning()
        connect(first, second.authority, 403)
        connect(second, first.authority, 403)
        assert (first_backend.requests, second_backend.requests) == (0, 0)
        for gateway, partner in ((first, second), (second, first)):
            check_pending(gateway, partner, "incoming", "outgoing")
            assert gateway.call("learning", "disable") == "BLOCKPOST_LEARNING_DISABLED"
        connect(first, second.authority, 502)
        assert (first_backend.requests, second_backend.requests) == (0, 0)

        reports = first.report(), second.report()
        for report, peer in zip(reports, (second, first)):
            assert len(report["peers"]) == 2, report
            observed = {item["binding"]["direction"]: item["fingerprint"] for item in report["peers"]}
            assert observed == {direction: peer.fingerprints[other] for direction, other in PEER_DIRECTIONS.items()}, report
        for gateway, partner in ((first, reports[1]), (second, reports[0])):
            path = root / "fingerprints.json"
            write_json(path, partner)
            comparison = json.loads(gateway.call("learning", "compare", path))
            assert comparison["version"] == 4, comparison
            assert comparison["peerIncomingFingerprint"] == partner["localIncomingFingerprint"], comparison
            assert comparison["peerOutgoingFingerprint"] == partner["localOutgoingFingerprint"], comparison
            statuses = {entry["expected"]["binding"]["direction"]: entry["status"] for entry in comparison["peers"]}
            assert statuses == {"incoming": "matched", "outgoing": "matched"}, comparison
            write_json(path, dict(partner, localIncomingFingerprint=spare.fingerprints["incoming"]))
            conflict = json.loads(gateway.call("learning", "compare", path))
            statuses = {entry["expected"]["binding"]["direction"]: entry["status"] for entry in conflict["peers"]}
            assert statuses == {"incoming": "matched", "outgoing": "possible-conflict"}, conflict
        assert (first.report(), second.report()) == reports
        print("PASS Full SHA-384 fingerprints matched. A mismatch was detected and the stored fingerprint was preserved", flush=True)

        for fingerprint in second.fingerprints.values():
            assert first.call("learning", "approve", fingerprint) == "BLOCKPOST_LEARNING_APPROVED 1"
        connect(first, second.authority, 502)
        assert (first_backend.requests, second_backend.requests) == (0, 0)
        for fingerprint in first.fingerprints.values():
            assert second.call("learning", "approve", fingerprint) == "BLOCKPOST_LEARNING_APPROVED 1"
        assert not first.pending() and not second.pending()
        connect(first, second.authority, 200)
        connect(second, first.authority, 200)
        first.check_journal_profile()
        second.check_journal_profile()
        print("PASS CONNECT returned 200 after mutual approval. Data and EOF passed in both directions", flush=True)

        for gateway in (first, second):
            gateway.stop()
            gateway.start()
            assert gateway.call("learning", "status") == "BLOCKPOST_LEARNING_DISABLED"
        assert (first.report(), second.report()) == reports
        connect(first, second.authority, 200)
        connect(second, first.authority, 200)
        print("PASS Both routes worked with pinned keys after restart", flush=True)

        # Если сервер первым закрывает запись, клиент ещё может отправить данные.
        second_backend.close_write_first = True
        try:
            connect(first, second.authority, 200, backend_first=second_backend)
        finally:
            second_backend.close_write_first = False
        print("PASS Client data arrived after the server closed its write side first", flush=True)

        # Подменяем только адрес транспорта стенда. Прежняя привязка маршрута у клиента сохраняется.
        second.stop()
        spare.start()
        for gateway in (first, spare):
            gateway.enable_learning()
        requests = second_backend.requests
        connect(first, second.authority, 502)
        assert first.report() == reports[0] and second_backend.requests == requests
        spare.stop()
        second.start()
        second.enable_learning()

        # Другой ключ с того же loopback-адреса не заменит входящий pin даже при открытом окне.
        spare.direct = ports[7]
        spare.wss = ports[8]
        spare.configure_direct()
        spare.start()
        connect(spare, second.authority, 502)
        assert second.report() == reports[1] and second_backend.requests == requests
        print("PASS Both peers rejected a different key from the same address during enrollment", flush=True)

        if args.wss:
            check_carrier_name_and_no_fallback(args, first, second, spare, second_backend)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("application", type=lambda path: Path(path).resolve(strict=True))
    parser.add_argument("sqlite", type=lambda path: Path(path).resolve(strict=True))
    parser.add_argument("--dotnet", default="dotnet")
    parser.add_argument("--openssl", required=True,
                        help="OpenSSL 3.5+ executable for ML-DSA-87 test certificates")
    parser.add_argument("--helper", required=True, type=lambda path: Path(path).resolve(strict=True))
    transport = parser.add_mutually_exclusive_group()
    transport.add_argument("--wss", action="store_true")
    transport.add_argument("--quic", action="store_true")
    args = parser.parse_args()
    run(args)
