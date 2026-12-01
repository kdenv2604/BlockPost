"""Exercise two Gateways from the extracted Linux ARM64 release on loopback."""

import argparse
import contextlib
import json
import os
import select
import signal
import socket
import socketserver
import ssl
import subprocess
import sys
import tempfile
import threading
import time
from pathlib import Path

parser = argparse.ArgumentParser(description=__doc__)
parser.add_argument("release_root", type=Path, help="exact extracted Gateway release directory")
parser.add_argument("sqlite_path", type=Path, help="native SQLite shared library")
parser.add_argument("dotnet_path", type=Path, help="native dotnet executable")
args = parser.parse_args()
if sys.platform != "linux":
    parser.error("the integration fixture requires Linux Unix sockets")

release = args.release_root.resolve(strict=True)
sqlite = str(args.sqlite_path.resolve(strict=True))
runtime = str(args.dotnet_path.resolve(strict=True))
packaged_helper = release / "app/quic/linux-arm64/BlockPost.Quic"
packaged_application = release / "app/BlockPost.Gateway.dll"
for path in (packaged_application, packaged_helper):
    if not path.is_file() or path.resolve(strict=True) != path:
        parser.error(f"expected an ordinary packaged file at {path}")
if not os.access(packaged_helper, os.X_OK) or not os.access(runtime, os.X_OK):
    parser.error("the packaged QUIC helper and native dotnet must be executable")
helper = str(packaged_helper)
application = str(packaged_application)
route_name = "fixture-echo"
loopback = "127.0.0.1"


class Counter:
    def __init__(self):
        self.lock = threading.Lock()
        self.value = 0

    def increment(self):
        with self.lock:
            self.value += 1


class Server(socketserver.ThreadingTCPServer):
    daemon_threads = True


@contextlib.contextmanager
def serve(handler):
    with Server((loopback, 0), handler) as server:
        worker = threading.Thread(target=server.serve_forever, daemon=True)
        worker.start()
        try:
            yield server.server_address[1]
        finally:
            server.shutdown()
            worker.join(timeout=3)


def bound_port(stack, kind):
    s = stack.enter_context(socket.socket(socket.AF_INET, kind))
    s.bind((loopback, 0))
    return s.getsockname()[1]


def open_port(kind):
    with contextlib.ExitStack() as stack:
        return bound_port(stack, kind)


def write_json(path, value, mode=0o600):
    path.write_text(json.dumps(value), encoding="utf-8")
    path.chmod(mode)


def make_tls():
    ca = root / "ca.pem"
    openssl("req", "-x509", "-newkey", "rsa:2048", "-nodes", "-sha256", "-days", "1",
            "-subj", "/CN=BlockPost test CA", "-addext", "basicConstraints=critical,CA:TRUE",
            "-keyout", root / "ca.key", "-out", ca)
    leaf = sign_cert(ca, "leaf", "127.0.0.1", "subjectAltName=IP:127.0.0.1\nextendedKeyUsage=serverAuth\n")
    learner = sign_cert(ca, "learner", "fixture-a", "extendedKeyUsage=clientAuth\n")
    return ca, leaf, learner


def sign_cert(ca, name, subject, extensions):
    cert, key, csr = root / f"{name}.pem", root / f"{name}.key", root / f"{name}.csr"
    ext = root / f"{name}-ext"
    openssl("req", "-new", "-newkey", "rsa:2048", "-nodes", "-sha256", "-subj", f"/CN={subject}",
            "-keyout", key, "-out", csr)
    ext.write_text(extensions, encoding="ascii")
    openssl("x509", "-req", "-in", csr, "-CA", ca, "-CAkey", root / "ca.key", "-CAcreateserial",
            "-days", "1", "-sha256", "-extfile", ext, "-out", cert)
    key.chmod(0o400)
    return cert


def openssl(*command):
    subprocess.run(["openssl", *map(str, command)], check=True, timeout=30,
                   stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)


class Gateway:
    def __init__(self, name, tcp_backend, ca):
        self.directory = root / name
        self.directory.mkdir(mode=0o700)
        self.socket = self.directory / "exchange.sock"
        self.config = self.directory / "exchange.json"
        self.trust = self.directory / "trust.json"
        self.outbound = self.directory / "outbound.json"
        self.direct = self.directory / "direct.json"
        self.learning = self.directory / "learning.sock"
        key = self.directory / "vault.key"
        key.write_bytes(os.urandom(32))
        key.chmod(0o400)
        write_json(self.trust, [])
        write_json(self.config, dict(socketPath=str(self.socket), testHttpPort=None, allowedPeerIp=None,
                                    databaseFile=str(self.directory / "exchange.sqlite"), sqliteLibrary=sqlite,
                                    trustFile=str(self.trust), maximumEnvelopeBytes=4096, maximumBodyBytes=1024,
                                    maximumLifetimeSeconds=30, allowedClockSkewSeconds=40, upstreamTimeoutSeconds=14,
                                    httpRoutes=[], tcpRoutes=[dict(name=route_name, upstreamHost=loopback, upstreamPort=tcp_backend)],
                                    maximumConcurrentTunnels=8, maximumTunnelHandshakeBytes=4096))
        # Ignore settings of any Gateway already installed on the runner.
        self.env = {name: value for name, value in os.environ.items() if not name.startswith("BLOCKPOST_")}
        self.env.update(BLOCKPOST_EXCHANGE_CONFIG=str(self.config), BLOCKPOST_VAULT_DB=str(self.directory / "keys.sqlite"),
                        BLOCKPOST_VAULT_KEY_FILE=str(key), BLOCKPOST_VAULT_SCOPE=f"arm64-fixture-{name}",
                        BLOCKPOST_LEARNING_SOCKET=str(self.learning), SSL_CERT_FILE=str(ca))
        initial = subprocess.run([runtime, application, "init"], check=True, env=self.env,
                                 stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, timeout=20)
        self.keys = dict(line.split("=", 1) for line in initial.stdout.splitlines())
        self.process = None

    def command(self, *args):
        result = subprocess.run([runtime, application, *args], env=self.env, stdout=subprocess.PIPE,
                                stderr=subprocess.PIPE, text=True, timeout=20)
        assert result.returncode == 0, f"{' '.join(args)} failed: {result.stderr.strip()}"
        return result.stdout.strip()

    def start(self):
        self.process = subprocess.Popen([runtime, application, "serve"], env=self.env, stdout=subprocess.PIPE,
                                        stderr=subprocess.PIPE, text=True, start_new_session=True)
        readable, _, _ = select.select([self.process.stdout], [], [], 40)
        if not readable or self.process.stdout.readline().strip() != "BLOCKPOST_GATEWAY_READY":
            print(f"START_DIAG process={self.process.poll()} selected={bool(readable)}", flush=True)
            self.stop()
            raise RuntimeError(f"Gateway {self.directory.name} did not become ready")

    def stop(self):
        process = self.process
        if process is None:
            return
        self.process = None
        if process.poll() is None:
            process.terminate()
        try:
            _, stderr = process.communicate(timeout=10)
        except subprocess.TimeoutExpired:
            try:
                # The native QUIC helper shares the fixture process group.
                os.killpg(process.pid, signal.SIGKILL)
            except ProcessLookupError:
                pass
            _, stderr = process.communicate(timeout=5)
        if stderr:
            print(f"Gateway {self.directory.name} stderr: {stderr.strip()}")


def relay_pair(src, dest):
    def pump(read, write):
        try:
            while data := read.recv(16384):
                write.sendall(data)
        except (OSError, ssl.SSLError):
            pass
        finally:
            with contextlib.suppress(OSError):
                write.shutdown(socket.SHUT_WR)

    reverse = threading.Thread(target=pump, args=(dest, src), daemon=True)
    reverse.start()
    pump(src, dest)
    reverse.join(timeout=4)


def read_exact(connection, length):
    result = b""
    while len(result) < length:
        part = connection.recv(length - len(result))
        assert part, "The tunnel closed before echoing all payload bytes"
        result += part
    return result


@contextlib.contextmanager
def open_connect(port, authority, expected, payload=b"", method="CONNECT"):
    with socket.create_connection((loopback, port), timeout=55) as client:
        client.sendall(f"{method} {authority} HTTP/1.1\r\nHost: {authority}\r\n\r\n".encode("ascii") + payload)
        response = b""
        while not response.endswith(b"\r\n\r\n"):
            part = client.recv(1)
            assert part and len(response) < 4096, "Missing CONNECT response"
            response += part
        status = int(response.split(b" ")[1])
        assert status == expected, f"Expected {expected}, got {status} for {authority}"
        if status == 200 and payload:
            assert read_exact(client, len(payload)) == payload, "Payload changed inside tunnel"
        yield client


def request(port, authority, expected, payload=b"", method="CONNECT"):
    with open_connect(port, authority, expected, payload, method):
        pass


def expect_live(connection):
    payload = b"other direction still live" + os.urandom(64)
    connection.sendall(payload)
    assert read_exact(connection, len(payload)) == payload


def expect_closed(connection):
    try:
        assert connection.recv(1) == b"", "Disabled direction still sent data"
    except ConnectionResetError:
        pass


echo_count, wss_count, sentinel_count, learning_count = Counter(), Counter(), Counter(), Counter()


class Echo(socketserver.BaseRequestHandler):
    def handle(self):
        echo_count.increment()
        with contextlib.suppress(OSError):
            while data := self.request.recv(16384):
                self.request.sendall(data)


class Sentinel(socketserver.BaseRequestHandler):
    def handle(self):
        sentinel_count.increment()


class Unresponsive(socketserver.BaseRequestHandler):
    def handle(self):
        time.sleep(20)


with contextlib.ExitStack() as stack:
    # Keep Kestrel's exchange, control and QUIC bridge sockets below the Unix path limit.
    root = Path(stack.enter_context(tempfile.TemporaryDirectory(prefix="bp-", dir="/tmp")))
    ca, leaf, learner = make_tls()
    backend = stack.enter_context(serve(Echo))
    sentinel = stack.enter_context(serve(Sentinel))
    a, b = Gateway("a", backend, ca), Gateway("b", backend, ca)
    stack.callback(a.stop)
    stack.callback(b.stop)
    direct_tcp = open_port(socket.SOCK_STREAM)
    direct_quic = open_port(socket.SOCK_DGRAM)
    outbound = open_port(socket.SOCK_STREAM)
    a_tcp = open_port(socket.SOCK_STREAM)
    b_outbound = open_port(socket.SOCK_STREAM)
    dead_udp = bound_port(stack, socket.SOCK_DGRAM)
    stalled_wss = stack.enter_context(serve(Unresponsive))

    write_json(a.trust, [dict(signingSpki=b.keys["BLOCKPOST_SIGNING_SPKI"], role="gateway", origins=[],
                              name="fixture-b", tcpRoutes=[route_name])])
    write_json(b.direct, dict(tcpAddress=f"{loopback}:{direct_tcp}", quicAddress=f"{loopback}:{direct_quic}",
                              certificateFile=str(leaf), privateKeyFile=str(root / "leaf.key"), quicHelper=helper))
    write_json(a.direct, dict(tcpAddress=f"{loopback}:{a_tcp}", quicAddress=None, certificateFile=str(leaf),
                              privateKeyFile=str(root / "leaf.key"), quicHelper=None))
    reverse_authority = "reverse.example.test:443"
    write_json(b.outbound, dict(listenPort=b_outbound, routes=[dict(
        authority=reverse_authority, route=route_name, tcp=f"tls://{loopback}:{a_tcp}",
        signingSpki=a.keys["BLOCKPOST_SIGNING_SPKI"], encryptionSpki=a.keys["BLOCKPOST_ENCRYPTION_SPKI"])]))
    b.env.update(BLOCKPOST_DIRECT_CONFIG=str(b.direct), BLOCKPOST_OUTBOUND_CONFIG=str(b.outbound))
    b.start()

    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.minimum_version = ssl.TLSVersion.TLSv1_3
    ctx.load_cert_chain(leaf, root / "leaf.key")

    class Wss(socketserver.BaseRequestHandler):
        def handle(self):
            wss_count.increment()
            with (ctx.wrap_socket(self.request, server_side=True) as tls,
                  socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as local):
                local.connect(str(b.socket))
                relay_pair(tls, local)

    wss_port = stack.enter_context(serve(Wss))

    learning_ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    learning_ctx.minimum_version = ssl.TLSVersion.TLSv1_3
    learning_ctx.load_cert_chain(leaf, root / "leaf.key")
    learning_ctx.load_verify_locations(cafile=ca)
    learning_ctx.verify_mode = ssl.CERT_REQUIRED

    class Learning(socketserver.BaseRequestHandler):
        def handle(self):
            learning_count.increment()
            with (learning_ctx.wrap_socket(self.request, server_side=True) as tls,
                  socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as local):
                local.connect(str(b.learning))
                relay_pair(tls, local)

    learning_port = stack.enter_context(serve(Learning))
    intro = a.directory / "intro.json"
    write_json(intro, dict(name="fixture-a", address="fixture-a.example.test",
                          peer=f"https://{loopback}:{learning_port}", certificateFile=str(learner),
                          privateKeyFile=str(root / "learner.key")))

    def config(authority, quic=None, wss=None, tcp=None, wrong=False):
        return dict(authority=authority, route=route_name, quic=f"quic://{loopback}:{quic}" if quic else None,
                    wss=f"wss://{loopback}:{wss}/blockpost/v1/tunnel" if wss else None,
                    tcp=f"tls://{loopback}:{tcp}" if tcp else None,
                    signingSpki=(a if wrong else b).keys["BLOCKPOST_SIGNING_SPKI"],
                    encryptionSpki=b.keys["BLOCKPOST_ENCRYPTION_SPKI"])

    learned_authority = "learn.example.test:443"
    write_json(a.outbound, dict(listenPort=outbound, routes=[
        dict(authority=learned_authority, route=route_name, tcp=f"tls://{loopback}:{direct_tcp}", introductionFile=str(intro)),
        config("quic.example.test:443", quic=direct_quic),
        config("wss.example.test:443", quic=dead_udp, wss=wss_port),
        config("tcp.example.test:443", quic=dead_udp, wss=stalled_wss, tcp=direct_tcp),
        config("wrong.example.test:443", quic=direct_quic, wss=wss_port, tcp=sentinel, wrong=True)
    ]))
    a.env.update(BLOCKPOST_OUTBOUND_CONFIG=str(a.outbound), BLOCKPOST_DIRECT_CONFIG=str(a.direct), BLOCKPOST_QUIC_HELPER=helper)
    a.start()

    request(outbound, "unknown.example.test:443", 403)
    request(outbound, "quic.example.test:443", 400, method="GET")
    assert echo_count.value == wss_count.value == sentinel_count.value == 0
    print("PASS known CONNECT allowlist rejects unknown authority and malformed requests before outbound traffic")

    payload = b"\x16\x03\x01" + os.urandom(1400)
    request(outbound, learned_authority, 502)
    assert learning_count.value == echo_count.value == 0
    assert not (a.directory / "outbound").exists()
    a.command("learning", "enable", "5m")
    b.command("learning", "enable", "5m")
    assert learning_count.value == 0
    try:
        request(outbound, learned_authority, 200, payload)
    except Exception:
        print(f"LEARNING_DIAGNOSTIC connections={learning_count.value} backend={echo_count.value} "
              f"saved={len(list((a.directory / 'outbound').glob('*.json')))}")
        for gateway in (a, b):
            print(f"LEARNING_DIAGNOSTIC {gateway.directory.name} {gateway.command('learning', 'status')}")
            for journal in (gateway.directory / "journal").glob("connections-*.jsonl"):
                for line in journal.read_text().splitlines():
                    log = json.loads(line)
                    print(f"LEARNING_DIAGNOSTIC journal {gateway.directory.name} "
                          f"{log.get('outcome')} {log.get('rejectionReason')} {log.get('protectionProfile')}")
        with contextlib.suppress(AssertionError):
            a.command("learning", "introduce", str(intro))
            print("LEARNING_DIAGNOSTIC direct introduction succeeded")
        raise
    known = list((a.directory / "outbound").glob("*.json"))
    assert len(known) == 1 and known[0].stat().st_mode & 0o777 == 0o600
    assert known[0].parent.stat().st_mode & 0o777 == 0o700
    learned = json.loads(known[0].read_text())
    assert learned["binding"]["authority"] == learned_authority
    assert learned["keys"] == dict(signingSpki=b.keys["BLOCKPOST_SIGNING_SPKI"],
                                   encryptionSpki=b.keys["BLOCKPOST_ENCRYPTION_SPKI"])
    opened_learning = learning_count.value
    assert opened_learning >= 1
    a.command("learning", "disable")
    b.command("learning", "disable")
    request(outbound, learned_authority, 200, payload)
    assert learning_count.value == opened_learning
    print("PASS first real CONNECT learned over same-CA mTLS only during both windows; persisted peer works after closure")

    prior_echo = echo_count.value
    request(outbound, "quic.example.test:443", 200, payload)
    assert echo_count.value == prior_echo + 1 and wss_count.value == 0
    print("PASS QUIC-only real tunnel carried coalesced CONNECT payload and bidirectional echo")

    request(outbound, "wss.example.test:443", 200, payload)
    assert echo_count.value == prior_echo + 2 and wss_count.value == 1
    print("PASS unreachable QUIC fell back to WSS over TLS and completed an authenticated tunnel")

    request(outbound, "tcp.example.test:443", 200, payload)
    assert echo_count.value == prior_echo + 3 and wss_count.value == 1
    print("PASS unreachable QUIC and timed-out WSS fell back to direct authenticated TLS/TCP")

    request(outbound, "wrong.example.test:443", 502)
    assert wss_count.value == 1 and sentinel_count.value == 0
    print("PASS incorrect peer SPKI rejected authenticated QUIC without trying WSS or TLS/TCP")

    def direction(*arguments):
        return json.loads(a.command("direction", *arguments))

    forward = "quic.example.test:443"
    assert direction("status") == dict(incoming=True, outgoing=True)
    with (open_connect(outbound, forward, 200, payload) as from_a,
          open_connect(b_outbound, reverse_authority, 200, payload) as to_a):
        assert direction("incoming", "off") == dict(incoming=False, outgoing=True)
        expect_closed(to_a)
        expect_live(from_a)
        request(b_outbound, reverse_authority, 502)
        request(outbound, forward, 200, payload)
        assert direction("incoming", "on") == dict(incoming=True, outgoing=True)
    print("PASS incoming off closed only A-bound live tunnels and rejected new incoming connections")

    with (open_connect(outbound, forward, 200, payload) as from_a,
          open_connect(b_outbound, reverse_authority, 200, payload) as to_a):
        assert direction("outgoing", "off") == dict(incoming=True, outgoing=False)
        expect_closed(from_a)
        expect_live(to_a)
        request(outbound, forward, 503)
        request(b_outbound, reverse_authority, 200, payload)
    print("PASS outgoing off closed only A-originating live tunnels and rejected new outgoing connections")

    a.stop()
    a.start()
    assert direction("status") == dict(incoming=True, outgoing=False)
    request(outbound, forward, 503)
    request(b_outbound, reverse_authority, 200, payload)
    assert direction("outgoing", "on") == dict(incoming=True, outgoing=True)
    request(outbound, learned_authority, 200, payload)
    assert learning_count.value == opened_learning
    print("PASS disabled direction survived restart; re-enabling restored CONNECT with persisted learned keys")
