"""Start one disposable BlockPost Gateway for the Compose quickstart."""

import json
import os
import signal
import subprocess
import sys
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from tempfile import TemporaryDirectory

STATE = Path("/state")
OWN_KEYS = Path("/keys/own/peer.json")
PEER_KEYS = Path("/keys/peer/peer.json")
GATEWAY = ["dotnet", "/app/BlockPost.Gateway.dll"]
HELPER = "/app/BlockPost.Quic"
SQLITE = "/usr/local/lib/blockpost-demo-sqlite.so"
ROUTE = "demo-service"


def write_json(path, value):
    temporary = path.with_suffix(".tmp")
    temporary.write_text(json.dumps(value), encoding="utf-8")
    temporary.replace(path)


def initialize_gateway():
    vault_key = STATE / "vault.key"
    if not vault_key.exists():
        vault_key.write_bytes(os.urandom(32))
    trust = STATE / "trust.json"
    if not trust.exists():
        write_json(trust, [])
    exchange = STATE / "exchange.json"
    sqlite_library = Path(SQLITE).resolve(strict=True)
    write_json(exchange, {
        "socketPath": str(STATE / "tunnel.sock"),
        "testHttpPort": None,
        "allowedPeerIp": None,
        "databaseFile": str(STATE / "exchange.sqlite"),
        "sqliteLibrary": str(sqlite_library),
        "trustFile": str(trust),
        "maximumEnvelopeBytes": 4096,
        "maximumBodyBytes": 1024,
        "maximumLifetimeSeconds": 30,
        "allowedClockSkewSeconds": 60,
        "upstreamTimeoutSeconds": 5,
        "httpRoutes": [],
        "tcpRoutes": [{"name": ROUTE, "upstreamHost": "127.0.0.1", "upstreamPort": 8080}],
        "maximumConcurrentTunnels": 8,
        "maximumTunnelHandshakeBytes": 4096,
    })
    os.environ.update(
        BLOCKPOST_EXCHANGE_CONFIG=str(exchange),
        BLOCKPOST_VAULT_DB=str(STATE / "keys.sqlite"),
        BLOCKPOST_VAULT_KEY_FILE=str(vault_key),
        BLOCKPOST_VAULT_SCOPE="blockpost-compose-demo",
        BLOCKPOST_QUIC_HELPER=HELPER,
    )
    output = subprocess.check_output([*GATEWAY, "init"], text=True, timeout=30)
    values = dict(line.split("=", 1) for line in output.splitlines())
    return {
        "incomingPeerIdentity": values["BLOCKPOST_INCOMING_PEER_IDENTITY"],
        "outgoingPeerIdentity": values["BLOCKPOST_OUTGOING_PEER_IDENTITY"],
    }


def wait_for_peer():
    deadline = time.monotonic() + 55
    while time.monotonic() < deadline:
        try:
            return json.loads(PEER_KEYS.read_text(encoding="utf-8"))
        except FileNotFoundError:
            time.sleep(0.25)
    raise SystemExit("The other demo gateway did not publish its public identity.")


def receiver_certificate():
    certificate = STATE / "receiver-pq.pem"
    private_key = STATE / "receiver-pq.key"
    if certificate.is_file() and private_key.is_file():
        return certificate, private_key

    # The demo sender trusts this leaf through the shared public-certificate volume.
    with TemporaryDirectory(dir=STATE) as folder:
        temporary = Path(folder)
        new_certificate = temporary / certificate.name
        new_private_key = temporary / private_key.name
        subprocess.run([
            "openssl", "req", "-x509", "-newkey", "ML-DSA-87", "-noenc", "-days", "1",
            "-subj", "/CN=gateway-b", "-addext", "subjectAltName=DNS:gateway-b",
            "-addext", "basicConstraints=critical,CA:FALSE", "-addext", "extendedKeyUsage=serverAuth",
            "-addext", "keyUsage=critical,digitalSignature",
            "-keyout", new_private_key, "-out", new_certificate,
        ], check=True, stdout=subprocess.DEVNULL, timeout=10)
        certificate.unlink(missing_ok=True)
        new_private_key.replace(private_key)
        new_certificate.replace(certificate)
    return certificate, private_key


class DemoService(BaseHTTPRequestHandler):
    def do_GET(self):
        if self.path != "/health":
            self.send_error(404)
            return
        body = b"BlockPost demo OK\n"
        self.send_response(200)
        self.send_header("Content-Type", "text/plain; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, _format, *_args):
        pass


def run_receiver(keys):
    certificate, private_key = receiver_certificate()
    write_json(OWN_KEYS, {
        "incomingPeerIdentity": keys["incomingPeerIdentity"],
        "tlsCertificate": certificate.read_text(encoding="ascii"),
    })
    peer = wait_for_peer()
    write_json(STATE / "trust.json", [{
        "peerIdentity": peer["outgoingPeerIdentity"], "role": "gateway", "origins": [],
        "name": "gateway-a", "tcpRoutes": [ROUTE],
    }])
    direct = STATE / "direct.json"
    write_json(direct, {
        "tcpAddress": "0.0.0.0:8443",
        "quicAddress": None,
        "certificateFile": str(certificate),
        "privateKeyFile": str(private_key),
        "quicHelper": None,
    })
    os.environ.update(BLOCKPOST_DIRECT_CONFIG=str(direct))

    with ThreadingHTTPServer(("127.0.0.1", 8080), DemoService) as service:
        worker = threading.Thread(target=service.serve_forever, daemon=True)
        worker.start()
        with subprocess.Popen([*GATEWAY, "serve"]) as gateway:
            signal.signal(signal.SIGTERM, lambda *_: gateway.terminate())
            try:
                return gateway.wait()
            finally:
                service.shutdown()


def run_sender(keys):
    write_json(OWN_KEYS, {"outgoingPeerIdentity": keys["outgoingPeerIdentity"]})
    peer = wait_for_peer()
    certificate = STATE / "peer-tls-pq.pem"
    certificate.write_text(peer["tlsCertificate"], encoding="ascii")
    outbound = STATE / "outbound.json"
    write_json(outbound, {"listenPort": 18448, "routes": [{
        "authority": "service.blockpost.test:8080", "route": ROUTE, "tcp": "tls://gateway-b:8443",
        "peerIdentity": peer["incomingPeerIdentity"],
    }]})
    os.environ.update(BLOCKPOST_OUTBOUND_CONFIG=str(outbound), BLOCKPOST_PQ_CA_FILE=str(certificate))
    os.execvp(GATEWAY[0], [*GATEWAY, "serve"])


if __name__ == "__main__":
    os.umask(0o077)
    role, = sys.argv[1:]
    keys = initialize_gateway()
    if role == "receiver":
        raise SystemExit(run_receiver(keys))
    if role == "sender":
        run_sender(keys)
    raise SystemExit(f"Unknown demo gateway role: {role}")
