"""Verify local CONNECT with and without proxy credentials."""

import argparse
import base64
import json
import os
import re
import socket
import subprocess
import tempfile
from contextlib import ExitStack
from pathlib import Path

from run import Backend, Gateway, GREETING, HOST, TRAILER, connect, exact, reserve_ports, write_json


def request(gateway, authority, expected, *auth_headers):
    line = f"CONNECT {authority} HTTP/1.1\r\nHost: {authority}\r\n".encode("ascii")
    with socket.create_connection((HOST, gateway.proxy), timeout=8) as stream:
        stream.sendall(line + b"".join(auth_headers) + b"\r\n")
        header = bytearray()
        while not header.endswith(b"\r\n\r\n"):
            assert len(header) < 4096
            header += exact(stream, 1)
        assert int(header.split()[1]) == expected, expected
        if expected == 407:
            assert b'\r\nProxy-Authenticate: Basic realm="BlockPost"\r\n' in header
        if expected == 200:
            assert exact(stream, len(GREETING)) == GREETING
            payload = os.urandom(2048)
            stream.sendall(payload)
            assert exact(stream, len(payload)) == payload
            stream.shutdown(socket.SHUT_WR)
            assert exact(stream, len(TRAILER)) == TRAILER and stream.recv(1) == b""


def assert_start_rejected(gateway):
    result = subprocess.run([*gateway.launch, "serve"], env=gateway.env, capture_output=True, timeout=8)
    error = re.search(rb"BLOCKPOST_GATEWAY_FAILED type=([\w]+)", result.stderr)
    failure_type = error.group(1) if error else None
    assert result.returncode == 1 and failure_type == b"InvalidDataException", (result.returncode, failure_type)


def basic(token):
    return base64.b64encode(b"blockpost:" + token)


def run(args):
    args.quic = args.wss = False
    with ExitStack() as cleanup:
        root = Path(cleanup.enter_context(tempfile.TemporaryDirectory(prefix="bp-pa-"))).resolve()
        first_backend, second_backend = (cleanup.enter_context(Backend()) for _ in range(2))
        ports = reserve_ports(6)
        first = Gateway(root / "a", args, first_backend, "route-a", ports[:3])
        second = Gateway(root / "b", args, second_backend, "route-b", ports[3:])
        for gateway, partner in ((first, second), (second, first)):
            cleanup.callback(gateway.stop)
            gateway.configure(partner, peer_identity=partner.identities["incoming"])
            write_json(gateway.directory / "trust.json", [dict(
                peerIdentity=partner.identities["outgoing"], role="gateway", origins=[], name=partner.route,
                tcpRoutes=[gateway.route]
            )])

        credentials = first.directory / "credentials"
        credentials.mkdir(mode=0o700)
        first.env["CREDENTIALS_DIRECTORY"] = str(credentials)
        config_path = first.directory / "outbound.json"
        config = json.loads(config_path.read_text(encoding="utf-8"))
        config["proxyTokenCredential"] = "proxy.token"
        write_json(config_path, config)
        assert_start_rejected(first)

        token = base64.urlsafe_b64encode(os.urandom(32)).rstrip(b"=")
        credential_file = credentials / config["proxyTokenCredential"]
        credential_file.write_bytes(token + b"=\n")
        credential_file.chmod(0o400)
        assert_start_rejected(first)
        credential_file.chmod(0o600)
        credential_file.write_bytes(token + b"\n")
        credential_file.chmod(0o400)
        print("PASS The proxy refused to start with a missing credential file or non-canonical Base64url", flush=True)

        first.start()
        second.start()
        request(first, second.authority, 407)
        wrong_token = (b"A" if token[:1] != b"A" else b"B") + token[1:]
        request(first, second.authority, 407, b"Proxy-Authorization: Basic " + basic(wrong_token) + b"\r\n")
        request(first, "unknown.example:443", 407)
        authorization = b"Proxy-Authorization: Basic " + basic(token) + b"\r\n"
        request(first, second.authority, 400, authorization, authorization.lower())
        assert second_backend.requests == 0
        print("PASS Missing or invalid tokens returned 407. A duplicate header returned 400. Neither reached the upstream", flush=True)

        request(first, second.authority, 200, authorization)
        connect(second, first.authority, 200)
        print("PASS A valid token returned 200 and passed data in both directions. CONNECT also worked without proxy authentication configured", flush=True)

        paths = [root / name / "serve.log" for name in ("a", "b")]
        paths.extend(root.glob("*/journal/*.jsonl"))
        for path in paths:
            contents = path.read_bytes()
            assert token not in contents and basic(token) not in contents, "The token appeared in the log"
        print("PASS The logs contained neither the token nor its Basic authentication form", flush=True)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("application", type=lambda path: Path(path).resolve(strict=True))
    parser.add_argument("sqlite", type=lambda path: Path(path).resolve(strict=True))
    parser.add_argument("--dotnet", default="dotnet")
    parser.add_argument("--openssl", required=True)
    parser.add_argument("--helper", required=True, type=lambda path: Path(path).resolve(strict=True))
    run(parser.parse_args())
