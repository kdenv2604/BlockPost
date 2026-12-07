"""Проверка быстрого старта публичного Gateway на loopback без общего УЦ."""

import argparse
import base64
import hashlib
import json
import os
import socket
import socketserver
import ssl
import subprocess
import tempfile
import threading
import time
from contextlib import ExitStack
from pathlib import Path


HOST = "127.0.0.1"
GREETING = b"backend ready\n"
TRAILER = b"backend received EOF\n"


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


class Backend(socketserver.ThreadingTCPServer):
    daemon_threads = True

    def __init__(self):
        super().__init__((HOST, 0), Echo)
        self.requests = 0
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
        while data := self.request.recv(16384):
            self.request.sendall(data)
        self.request.sendall(TRAILER)


class Gateway:
    def __init__(self, directory, args, backend, route, ports):
        directory.mkdir(mode=0o700)
        self.directory = directory
        self.launch = [args.dotnet, args.application]
        self.proxy, self.direct, self.wss = ports
        self.quic_helper = args.quic_helper
        self.nginx = args.nginx
        self.use_wss = args.wss
        self.route = route
        self.authority = f"{route}.example:443"
        self.process = None
        self.frontend = None
        self.log = directory / "serve.log"
        self.env = {name: value for name, value in os.environ.items()
                    if not name.startswith("BLOCKPOST_") and name not in {"SSL_CERT_FILE", "SSL_CERT_DIR"}}
        self.env.update({f"BLOCKPOST_{name}": str(directory / path) for name, path in {
            "EXCHANGE_CONFIG": "exchange.json", "VAULT_DB": "keys.sqlite", "VAULT_KEY_FILE": "vault.key",
            "DIRECT_CONFIG": "direct.json", "OUTBOUND_CONFIG": "outbound.json",
        }.items()})
        self.env["BLOCKPOST_VAULT_SCOPE"] = f"gateway-quickstart-{directory.name}"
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
        command(args.openssl, "req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1",
                "-nodes", "-days", "1", "-subj", f"/CN={HOST}", "-addext", f"subjectAltName=IP:{HOST}",
                "-addext", "basicConstraints=critical,CA:FALSE", "-addext", "extendedKeyUsage=serverAuth",
                "-addext", "keyUsage=critical,digitalSignature",
                "-keyout", private_key, "-out", certificate)
        private_key.chmod(0o400)
        self.tls = dict(certificateFile=str(certificate), privateKeyFile=str(private_key))
        self.configure_direct()
        if os.name == "nt":
            self.env["BLOCKPOST_WINDOWS_CONFIG"] = str(directory / "windows.json")
            write_json(directory / "windows.json", dict(wssAddress=f"{HOST}:{self.wss}", **self.tls))
        init = self.call("init").splitlines()
        assert len(init) == 1 and init[0].startswith("BLOCKPOST_SIGNING_SPKI="), init
        self.signing_spki = init[0].split("=", 1)[1]
        digest = hashlib.sha256(base64.b64decode(self.signing_spki, validate=True))
        self.fingerprint = "SHA256:" + digest.hexdigest().upper()

    def configure(self, peer, *, signing_spki=None, unknown_route=False):
        entry = dict(authority=peer.authority, route=peer.route)
        if self.use_wss:
            entry["wss"] = f"wss://{HOST}:{peer.wss}/blockpost/v1/tunnel"
        elif self.quic_helper:
            entry["quic"] = f"quic://{HOST}:{peer.direct}"
            self.env["BLOCKPOST_QUIC_HELPER"] = str(self.quic_helper)
        else:
            entry["tcp"] = f"tls://{HOST}:{peer.direct}"
        if signing_spki is not None:
            entry["signingSpki"] = signing_spki
        routes = [entry]
        if unknown_route:
            routes.append(dict(entry, authority="unknown-remote.example:443", route="unknown-remote"))
        write_json(self.directory / "outbound.json", dict(listenPort=self.proxy, routes=routes))

    def configure_direct(self):
        config = dict(self.tls)
        if self.quic_helper:
            config.update(quicAddress=f"{HOST}:{self.direct}", quicHelper=str(self.quic_helper))
        else:
            config["tcpAddress"] = f"{HOST}:{self.direct}"
        write_json(self.directory / "direct.json", config)

    def call(self, *args):
        return command(*self.launch, *args, env=self.env)

    def report(self):
        report = json.loads(self.call("learning", "fingerprints"))
        assert report["version"] == 1 and report["localFingerprint"] == self.fingerprint, report
        return report

    def start(self):
        assert self.process is None
        with self.log.open("w", encoding="utf-8") as output:
            self.process = subprocess.Popen([*self.launch, "serve"], env=self.env,
                                            stdout=output, stderr=subprocess.STDOUT)
        deadline = time.monotonic() + 30
        while self.process.poll() is None and time.monotonic() < deadline:
            if "BLOCKPOST_GATEWAY_READY" in self.log.read_text(encoding="utf-8"):
                if self.nginx:
                    self.start_frontend()
                if self.use_wss and os.name == "nt":
                    self.check_forbidden()
                return
            time.sleep(0.1)
        raise RuntimeError(f"Gateway {self.directory.name}: {self.log.read_text(encoding='utf-8')}")

    def check_forbidden(self):
        context = ssl.create_default_context(cafile=self.tls["certificateFile"])
        context.minimum_version = ssl.TLSVersion.TLSv1_3
        for path in ("/", "/blockpost/v1/tunnel"):
            with socket.create_connection((HOST, self.wss), timeout=5) as raw:
                with context.wrap_socket(raw, server_hostname=HOST) as wire:
                    wire.sendall(f"GET {path} HTTP/1.1\r\nHost: {HOST}\r\nConnection: close\r\n\r\n".encode())
                    response = b"".join(iter(lambda: wire.recv(8192), b""))
            assert response.split(b"\r\n", 1)[0].split()[1] == b"403"
            assert b"<h1>BlockPost</h1>" in response

    def start_frontend(self):
        config = self.directory / "nginx.conf"
        worker_setting = "user root;" if os.geteuid() == 0 else ""
        config.write_text(f"""
{worker_setting}
pid "{self.directory / 'nginx.pid'}";
error_log stderr warn;
events {{}}
http {{
    access_log off;
    client_body_temp_path "{self.directory / 'client-body'}";
    proxy_temp_path "{self.directory / 'proxy'}";
    fastcgi_temp_path "{self.directory / 'fastcgi'}";
    uwsgi_temp_path "{self.directory / 'uwsgi'}";
    scgi_temp_path "{self.directory / 'scgi'}";
    server {{
        listen {HOST}:{self.wss} ssl;
        ssl_certificate "{self.tls['certificateFile']}";
        ssl_certificate_key "{self.tls['privateKeyFile']}";
        ssl_protocols TLSv1.3;
        ssl_session_tickets off;
        location = /blockpost/v1/tunnel {{
            proxy_pass http://unix:{self.directory / 'gateway.sock'}:;
            proxy_http_version 1.1;
            proxy_set_header Upgrade $http_upgrade;
            proxy_set_header Connection upgrade;
            proxy_set_header X-Forwarded-For $remote_addr;
        }}
        location / {{ return 403; }}
    }}
}}
""", encoding="utf-8")
        with (self.directory / "nginx.log").open("w", encoding="utf-8") as output:
            self.frontend = subprocess.Popen([self.nginx, "-e", "stderr", "-p", self.directory, "-c", config,
                                              "-g", "daemon off;"],
                                             stdout=output, stderr=subprocess.STDOUT)
        deadline = time.monotonic() + 10
        while self.frontend.poll() is None and time.monotonic() < deadline:
            try:
                with socket.create_connection((HOST, self.wss), timeout=1):
                    return
            except OSError:
                time.sleep(0.1)
        raise RuntimeError((self.directory / "nginx.log").read_text(encoding="utf-8"))

    def stop(self):
        for component in ("frontend", "process"):
            service = getattr(self, component)
            if service is None:
                continue
            if service.poll() is None:
                if os.name == "nt":
                    # The .NET process starts a local Go helper. Windows does not
                    # signal the helper when the parent process is terminated.
                    subprocess.run(["taskkill.exe", "/T", "/F", "/PID", str(service.pid)],
                                   capture_output=True, timeout=8)
                else:
                    service.terminate()
            try:
                service.wait(timeout=8)
            except subprocess.TimeoutExpired:
                service.kill()
                service.wait(timeout=3)
            setattr(self, component, None)


def exact(stream, length):
    result = bytearray()
    while len(result) != length:
        part = stream.recv(length - len(result))
        assert part, "Соединение закрылось до конца сообщения"
        result.extend(part)
    return result


def connect(gateway, authority, expected):
    with socket.create_connection((HOST, gateway.proxy), timeout=12) as stream:
        stream.sendall(f"CONNECT {authority} HTTP/1.1\r\nHost: {authority}\r\n\r\n".encode("ascii"))
        header = bytearray()
        while not header.endswith(b"\r\n\r\n"):
            assert len(header) < 4096
            header += exact(stream, 1)
        assert int(header.split()[1]) == expected, (authority, header, expected)
        if expected != 200:
            return
        # Сервер отправляет данные до запроса и после закрытия отправки на стороне клиента.
        assert exact(stream, len(GREETING)) == GREETING
        payload = os.urandom(48 * 1024)
        stream.sendall(payload)
        assert exact(stream, len(payload)) == payload
        stream.shutdown(socket.SHUT_WR)
        assert exact(stream, len(TRAILER)) == TRAILER
        assert stream.recv(1) == b""


def run(args):
    with ExitStack() as cleanup:
        root = Path(cleanup.enter_context(tempfile.TemporaryDirectory(prefix="bp-q-"))).resolve()
        first_backend, second_backend = (cleanup.enter_context(Backend()) for _ in range(2))
        ports = reserve_ports(9)
        first = Gateway(root / "a", args, first_backend, "route-a", ports[:3])
        second = Gateway(root / "b", args, second_backend, "route-b", ports[3:6])
        spare = Gateway(root / "c", args, second_backend, "route-b",
                        (ports[6], ports[7] if args.wss else second.direct, second.wss if args.wss else ports[8]))
        for gateway in (first, second, spare):
            cleanup.callback(gateway.stop)
        first.configure(second, unknown_route=True)
        second.configure(first)
        spare.configure(second, signing_spki=second.signing_spki)
        first.start()
        second.start()

        legacy = subprocess.run([*first.launch, "learning", "introduce", str(root / "legacy.json")],
                                env=first.env, capture_output=True, timeout=10)
        assert legacy.returncode == 2, "Открыт старый вход знакомства"

        assert first.call("learning", "status") == "BLOCKPOST_LEARNING_DISABLED"
        connect(first, second.authority, 502)
        assert first.call("learning", "enable", "2m").startswith("BLOCKPOST_LEARNING_ACTIVE")
        connect(first, second.authority, 502)
        assert second.call("learning", "enable", "2m").startswith("BLOCKPOST_LEARNING_ACTIVE")
        connect(first, "unknown-local.example:443", 403)
        connect(first, "unknown-remote.example:443", 502)
        assert not first.report()["peers"] and not second.report()["peers"]
        assert (first_backend.requests, second_backend.requests) == (0, 0)
        print("PASS Окно обучения закрыто по умолчанию, незаданные маршруты запрещены", flush=True)

        try:
            connect(first, second.authority, 200)
        except Exception:
            for path in sorted(root.glob("*/serve.log")):
                print(path.read_text(encoding="utf-8", errors="replace"), flush=True)
            for path in sorted(root.glob("*/journal/**/*.jsonl")):
                print(path.read_text(encoding="utf-8"), flush=True)
            raise
        connect(second, first.authority, 200)
        reports = first.report(), second.report()
        for report, peer in zip(reports, (second, first)):
            assert len(report["peers"]) == 2, report
            assert {item["fingerprint"] for item in report["peers"]} == {peer.fingerprint}, report
            assert {item["binding"]["direction"] for item in report["peers"]} == {"incoming", "outgoing"}, report
        print("PASS Два существующих маршрута выучены без УЦ и RSA, данные и EOF прошли в обе стороны", flush=True)

        for gateway, partner in ((first, reports[1]), (second, reports[0])):
            path = root / "fingerprints.json"
            write_json(path, partner)
            comparison = json.loads(gateway.call("learning", "compare", path))
            assert [entry["status"] for entry in comparison["peers"]] == ["matched", "matched"], comparison
            write_json(path, dict(partner, localFingerprint=spare.fingerprint))
            conflict = json.loads(gateway.call("learning", "compare", path))
            assert [entry["status"] for entry in conflict["peers"]] == ["possible-conflict"] * 2, conflict
        assert (first.report(), second.report()) == reports
        print("PASS Полные отпечатки SHA-256 сверены, расхождение обнаружено без перезаписи", flush=True)

        for gateway in (first, second):
            assert gateway.call("learning", "disable") == "BLOCKPOST_LEARNING_DISABLED"
            gateway.stop()
            gateway.start()
            assert gateway.call("learning", "status") == "BLOCKPOST_LEARNING_DISABLED"
        assert (first.report(), second.report()) == reports
        connect(first, second.authority, 200)
        connect(second, first.authority, 200)
        print("PASS Оба маршрута работают с закреплёнными ключами после перезапуска", flush=True)

        # Подменяем только адрес транспорта стенда. Прежняя привязка маршрута у клиента сохраняется.
        second.stop()
        spare.start()
        for gateway in (first, spare):
            gateway.call("learning", "enable", "2m")
        requests = second_backend.requests
        connect(first, second.authority, 502)
        assert first.report() == reports[0] and second_backend.requests == requests
        spare.stop()
        second.start()
        second.call("learning", "enable", "2m")

        # Другой ключ с того же loopback-адреса не заменит входящий pin даже при открытом окне.
        spare.direct = ports[7]
        spare.wss = ports[8]
        spare.configure_direct()
        if os.name == "nt":
            spare.wss = reserve_ports(1)[0]
            write_json(spare.directory / "windows.json", dict(
                wssAddress=f"{HOST}:{spare.wss}", certificateFile=str(spare.directory / "carrier.pem"),
                privateKeyFile=str(spare.directory / "carrier.key")))
        spare.start()
        connect(spare, second.authority, 502)
        assert second.report() == reports[1] and second_backend.requests == requests
        print("PASS Замена ключа на том же адресе отклонена по обеим сторонам при открытом окне", flush=True)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("application", type=lambda path: Path(path).resolve(strict=True))
    parser.add_argument("sqlite", type=lambda path: Path(path).resolve(strict=True))
    parser.add_argument("--dotnet", default="dotnet")
    parser.add_argument("--openssl", default="openssl")
    parser.add_argument("--quic-helper", type=lambda path: Path(path).resolve(strict=True))
    parser.add_argument("--wss", action="store_true")
    parser.add_argument("--nginx", type=lambda path: Path(path).resolve(strict=True))
    args = parser.parse_args()
    if args.wss and os.name != "nt" and args.nginx is None:
        parser.error("--wss on Unix requires --nginx")
    run(args)
