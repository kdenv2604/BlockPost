import contextlib
import hashlib
import http.client
import io
import json
import os
import platform
import shutil
import socket
import socketserver
import ssl
import subprocess
import sys
import tempfile
import threading
import time
import urllib.request
import winreg
import zipfile
from pathlib import Path


HOST = "127.0.0.1"
SERVICE = "BlockPostGateway"
SERVICE_IDENTITY = rf"NT SERVICE\{SERVICE}"
SQLITE_HASH = {
    "AMD64": ("x64", "c2d09c8babb9399277055c057c97a53f1ffd7c5f11d0c1f2118ffdfa39f2daa4"),
    "ARM64": ("arm64", "58a563f64ba4c5df34c3ce667175678e2c1df503b264cd600200eb37aa334201"),
}


def command(*args, env=None, check=True):
    result = subprocess.run(list(map(str, args)), env=env, capture_output=True, text=True, timeout=40)
    if check and result.returncode:
        raise RuntimeError(f"{args[0]} {args[1]} exited {result.returncode}\n{result.stdout}{result.stderr}")
    return result


def write(path, data):
    path.write_text(json.dumps(data), encoding="utf-8")


def reserve(stack, kind):
    probe = socket.socket(socket.AF_INET, kind)
    stack.enter_context(probe)
    probe.bind((HOST, 0))
    return probe.getsockname()[1]


def port(kind=socket.SOCK_STREAM):
    with contextlib.ExitStack() as stack:
        return reserve(stack, kind)


def certificates(root):
    ca, ca_key = root / "ca.pem", root / "ca.key"
    command("openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", 1,
            "-subj", "/CN=BlockPost test CA", "-addext", "basicConstraints=critical,CA:TRUE",
            "-keyout", ca_key, "-out", ca)
    for name, extensions in (("server", "subjectAltName=IP:127.0.0.1\nextendedKeyUsage=serverAuth\n"),
                             ("client", "keyUsage=digitalSignature\nextendedKeyUsage=clientAuth\n")):
        csr, key, pem, ext = (root / f"{name}.{suffix}" for suffix in ("csr", "key", "pem", "txt"))
        command("openssl", "req", "-new", "-newkey", "rsa:2048", "-nodes", "-subj", f"/CN={name}",
                "-keyout", key, "-out", csr)
        ext.write_text(extensions, encoding="ascii")
        command("openssl", "x509", "-req", "-in", csr, "-CA", ca, "-CAkey", ca_key, "-CAcreateserial",
                "-days", 1, "-sha256", "-extfile", ext, "-out", pem)
    return ca


def sqlite_library(root):
    architecture, checksum = SQLITE_HASH[os.environ["PROCESSOR_ARCHITECTURE"].upper()]
    url = f"https://www.sqlite.org/2026/sqlite-dll-win-{architecture}-3540100.zip"
    with urllib.request.urlopen(url, timeout=30) as response:
        payload = response.read(4 * 1024 * 1024)
    assert hashlib.sha3_256(payload).hexdigest() == checksum, "SQLite archive verification failed"
    with zipfile.ZipFile(io.BytesIO(payload)) as archive:
        return Path(archive.extract("sqlite3.dll", root))


class Echo(socketserver.BaseRequestHandler):
    def handle(self):
        with self.request as stream:
            while payload := stream.recv(32768):
                stream.sendall(payload)


def connect(gateway, authority, expected=200):
    stream = socket.create_connection((HOST, gateway.proxy), timeout=30)
    try:
        stream.sendall(f"CONNECT {authority} HTTP/1.1\r\nHost: {authority}\r\n\r\n".encode("ascii"))
        header = bytearray()
        while not header.endswith(b"\r\n\r\n"):
            byte = stream.recv(1)
            assert byte and len(header) < 4096, f"incomplete reply for {authority}"
            header += byte
        assert int(header.split()[1]) == expected, f"{authority}: {header!r}, expected {expected}"
        return stream
    except BaseException:
        stream.close()
        raise


def echo(stream):
    payload = os.urandom(3200)
    stream.sendall(payload)
    received = bytearray()
    while len(received) < len(payload):
        chunk = stream.recv(len(payload) - len(received))
        assert chunk, "Echo tunnel closed"
        received += chunk
    assert received == payload, "Echo bytes changed"


def closed(stream):
    try:
        assert stream.recv(1) == b"", "Disabled tunnel remained open"
    except ConnectionResetError:
        pass


class Gateway:
    def __init__(self, root, name, application, dotnet, sqlite, backend):
        self.root = root / name
        self.root.mkdir()
        executable = application.with_suffix(".exe")
        self.launch = [executable] if executable.is_file() else [dotnet, application]
        self.wss, self.learning, self.tcp, self.proxy = (port() for _ in range(4))
        self.quic = port(socket.SOCK_DGRAM)
        self.address = "echo.test:443"
        self.certificate, self.private_key = str(root / "server.pem"), str(root / "server.key")
        self.trust = self.root / "trust.json"
        self.process = None
        self.log = None
        write(self.trust, [])
        self.env = {f"BLOCKPOST_{key}": str(self.root / value) for key, value in {
            "EXCHANGE_CONFIG": "exchange.json", "WINDOWS_CONFIG": "listeners.json", "DIRECT_CONFIG": "direct.json",
            "OUTBOUND_CONFIG": "outbound.json", "VAULT_KEY_FILE": "vault.key", "VAULT_DB": "keys.sqlite",
        }.items()}
        self.env["BLOCKPOST_VAULT_SCOPE"] = f"blockpost-windows-check-{name}"
        (self.root / "vault.key").write_bytes(os.urandom(32))
        write(self.root / "exchange.json", dict(socketPath=str(self.root / "gateway.sock"), testHttpPort=None, allowedPeerIp=None,
              databaseFile=str(self.root / "exchange.sqlite"),
              sqliteLibrary=str(sqlite), trustFile=str(self.trust), maximumEnvelopeBytes=4096, maximumBodyBytes=1024,
              upstreamTimeoutSeconds=8, maximumLifetimeSeconds=60, allowedClockSkewSeconds=40, httpRoutes=[],
              tcpRoutes=[dict(name="echo", upstreamHost=HOST, upstreamPort=backend)], maximumConcurrentTunnels=8, maximumTunnelHandshakeBytes=4096))
        write(self.root / "listeners.json", dict(wssAddress=f"{HOST}:{self.wss}", learningAddress=f"{HOST}:{self.learning}",
              certificateFile=self.certificate, privateKeyFile=self.private_key, learningCaFile=str(root / "ca.pem")))
        write(self.root / "direct.json", dict(tcpAddress=f"{HOST}:{self.tcp}", quicAddress=f"{HOST}:{self.quic}",
              certificateFile=self.certificate, privateKeyFile=self.private_key, quicHelper=str(root / "BlockPost.Quic.exe")))
        self.keys = dict(line.split("=", 1) for line in self.call("init").splitlines() if line.startswith("BLOCKPOST_"))

    def call(self, *args):
        return command(*self.launch, *args, env=os.environ | self.env).stdout.strip()

    def peer(self, destination, authority, quic=None, wss=None, tcp=None, intro=None):
        return dict(authority=authority, route="echo", quic=f"quic://{HOST}:{quic}" if quic else None,
                    wss=f"wss://{HOST}:{wss}/blockpost/v1/tunnel" if wss else None, tcp=f"tls://{HOST}:{tcp}" if tcp else None,
                    signingSpki=None if intro else destination.keys["BLOCKPOST_SIGNING_SPKI"],
                    encryptionSpki=None if intro else destination.keys["BLOCKPOST_ENCRYPTION_SPKI"], introductionFile=intro)

    def start_console(self):
        self.log = (self.root / "serve.log").open("w", encoding="utf-8")
        self.process = subprocess.Popen([*self.launch, "serve"], env=os.environ | self.env,
                                        stdout=self.log, stderr=subprocess.STDOUT)
        self.wait_ready()

    def stop_console(self):
        if self.process:
            if self.process.poll() is None:
                command("taskkill.exe", "/T", "/F", "/PID", self.process.pid, check=False)
            self.process.wait(timeout=10)
            self.log.close()
            print((self.root / "serve.log").read_text(encoding="utf-8"), end="")

    def wait_ready(self):
        deadline = time.monotonic() + 30
        while time.monotonic() < deadline:
            if self.process and self.process.poll() is not None:
                break
            ready = command(*self.launch, "direction", "status", env=os.environ | self.env, check=False)
            if ready.returncode == 0:
                try:
                    with socket.create_connection((HOST, self.proxy), timeout=1):
                        return
                except OSError:
                    pass
            time.sleep(0.25)
        raise RuntimeError(f"Gateway failed to become ready: {self.root.name}")


def main(app, helper, dotnet):
    print(f"Windows {platform.version()} {os.environ['PROCESSOR_ARCHITECTURE']}", flush=True)
    use_service = os.environ.get("GITHUB_ACTIONS") == "true"
    with tempfile.TemporaryDirectory(prefix="bp-", dir=os.environ.get("BLOCKPOST_CHECK_ROOT")) as temporary, contextlib.ExitStack() as cleanup:
        root = Path(temporary)
        shutil.copytree(app, root / "app")
        shutil.copyfile(helper, root / "BlockPost.Quic.exe")
        ca = certificates(root)
        thumbprint = hashlib.sha1(ssl.PEM_cert_to_DER_cert(ca.read_text())).hexdigest()
        command("certutil.exe", "-addstore", "Root", ca)
        cleanup.callback(command, "certutil.exe", "-delstore", "Root", thumbprint, check=False)
        sqlite = sqlite_library(root)
        backend = cleanup.enter_context(socketserver.ThreadingTCPServer((HOST, 0), Echo))
        backend.daemon_threads = True
        threading.Thread(target=backend.serve_forever, daemon=True).start()
        cleanup.callback(backend.shutdown)
        definition = (root, root / "app" / "BlockPost.Gateway.dll", dotnet, sqlite, backend.server_address[1])
        a = Gateway(definition[0], "a", *definition[1:])
        b = Gateway(definition[0], "b", *definition[1:])
        write(a.trust, [dict(signingSpki=b.keys["BLOCKPOST_SIGNING_SPKI"], role="gateway", name="fixture-b", origins=[], tcpRoutes=["echo"])])
        intro = a.root / "intro.json"
        write(intro, dict(name="fixture-a", address="fixture-a.test", peer=f"https://{HOST}:{b.learning}",
              certificateFile=str(root / "client.pem"), privateKeyFile=str(root / "client.key")))
        dead_quic = reserve(cleanup, socket.SOCK_DGRAM)
        dead_tcp = reserve(cleanup, socket.SOCK_STREAM)
        write(a.root / "outbound.json", dict(listenPort=a.proxy, routes=[
            a.peer(b, "learn.test:443", wss=b.wss, intro=str(intro)), a.peer(b, a.address, quic=b.quic),
            a.peer(b, "wss.test:443", quic=dead_quic, wss=b.wss),
            a.peer(b, "tcp.test:443", quic=dead_quic, wss=dead_tcp, tcp=b.tcp),
        ]))
        write(b.root / "outbound.json", dict(listenPort=b.proxy, routes=[b.peer(a, b.address, wss=a.wss)]))

        def service_stop():
            command("sc.exe", "stop", SERVICE, check=False)
            for _ in range(30):
                if "STOPPED" in command("sc.exe", "query", SERVICE, check=False).stdout:
                    return
                time.sleep(1)

        if use_service:
            assert os.environ["PROCESSOR_ARCHITECTURE"] == "ARM64" and sys.getwindowsversion().build >= 22000
            command("sc.exe", "create", SERVICE, "binPath=", subprocess.list2cmdline([*b.launch, "serve"]),
                    "obj=", SERVICE_IDENTITY, "start=", "demand")
            cleanup.callback(command, "sc.exe", "delete", SERVICE, check=False)
            cleanup.callback(service_stop)
            command("icacls.exe", root, "/grant:r", f"{SERVICE_IDENTITY}:(OI)(CI)RX")
            command("icacls.exe", b.root, "/grant:r", f"{SERVICE_IDENTITY}:(OI)(CI)M")
            with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, rf"SYSTEM\CurrentControlSet\Services\{SERVICE}", 0, winreg.KEY_SET_VALUE) as registry:
                winreg.SetValueEx(registry, "Environment", 0, winreg.REG_MULTI_SZ, [f"{key}={value}" for key, value in b.env.items()])
            command("sc.exe", "start", SERVICE)
            b.wait_ready()
            print("PASS Windows Service Manager start under virtual service identity; admin control pipe")
        else:
            cleanup.callback(b.stop_console)
            b.start_console()

        cleanup.callback(a.stop_console)
        a.start_console()
        web = http.client.HTTPSConnection(HOST, b.wss, context=ssl.create_default_context(cafile=str(ca)))
        try:
            web.request("GET", "/")
            assert web.getresponse().status == 403
        finally:
            web.close()
        with connect(a, "unknown.test:443", 403), connect(a, "learn.test:443", 502):
            pass
        a.call("learning", "enable", "3m")
        b.call("learning", "enable", "3m")
        with connect(a, "learn.test:443") as tunnel:
            echo(tunnel)
        a.call("learning", "disable")
        b.call("learning", "disable")
        print("PASS mTLS enrollment at first CONNECT and deny for unknown authority")
        for authority in (a.address, "wss.test:443", "tcp.test:443"):
            with connect(a, authority) as tunnel:
                echo(tunnel)
        print("PASS QUIC and fallback to WSS and TLS/TCP")
        with connect(a, a.address) as incoming, connect(b, b.address) as outgoing:
            echo(incoming)
            echo(outgoing)
            b.call("direction", "incoming", "off")
            closed(incoming)
            echo(outgoing)
            b.call("direction", "incoming", "on")
        with connect(a, a.address) as incoming, connect(b, b.address) as outgoing:
            b.call("direction", "outgoing", "off")
            closed(outgoing)
            echo(incoming)
        print("PASS each direction closes independently, other direction remains live")
        if use_service:
            service_stop()
            command("sc.exe", "start", SERVICE)
            b.wait_ready()
            assert json.loads(b.call("direction", "status")) == {"incoming": True, "outgoing": False}
            b.call("direction", "outgoing", "on")
            print("PASS service restart preserves persisted direction state")


if __name__ == "__main__":
    main(Path(sys.argv[1]).resolve(), Path(sys.argv[2]).resolve(), str(Path(sys.argv[3]).resolve()))
