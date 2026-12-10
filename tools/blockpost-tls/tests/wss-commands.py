#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
import os
import queue
import socket
import subprocess
import sys
import tempfile
import threading
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

from local_unix import unix_listener

HOST = "127.0.0.1"
TIMEOUT = 12
PROTOCOL = b"Sec-WebSocket-Protocol: blockpost-inner-stream-v3"


def read_status(process):
    result = queue.Queue(maxsize=1)
    threading.Thread(target=lambda: result.put(process.stdout.read(1)), daemon=True).start()
    try:
        return result.get(timeout=TIMEOUT)
    except queue.Empty as error:
        raise AssertionError("WSS helper did not report status") from error


def stop(process):
    if process.poll() is None:
        process.kill()
    process.wait(timeout=TIMEOUT)
    for stream in (process.stdin, process.stdout, process.stderr):
        if stream is not None:
            stream.close()


def bridge_exchange(listener, expected_payload):
    with listener.accept()[0] as incoming:
        incoming.settimeout(TIMEOUT)
        with incoming.makefile("rb") as reader:
            request = bytearray()
            while not request.endswith(b"\r\n\r\n"):
                part = reader.read(1)
                if not part:
                    raise AssertionError("bridge request ended before HTTP header")
                request.extend(part)
            if b"Forwarded:" in request or b"192.0.2.77" in request:
                raise AssertionError("client forwarding claims reached the trusted bridge")
            if b"X-Forwarded-For: 127.0.0.1\r\n" not in request:
                raise AssertionError("X-Forwarded-For does not contain the kernel peer address")
            if PROTOCOL not in request:
                raise AssertionError("required WSS subprotocol was not forwarded")
            incoming.sendall(
                b"HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\n"
                b"Connection: Upgrade\r\n" + PROTOCOL + b"\r\n\r\nSERVER-PAYLOAD"
            )
            if reader.read(len(expected_payload)) != expected_payload:
                raise AssertionError("client data did not traverse the upgraded TLS stream")


def run(helper, fixture):
    with tempfile.TemporaryDirectory(prefix="bp-wss-") as temporary:
        directory = Path(temporary)
        certificate = directory / "cert.pem"
        key = directory / "key.pem"
        ca = directory / "ca.pem"
        bridge_path = str(directory / "bridge.sock")
        subprocess.run([fixture, "--carrier-fixture", certificate, key, ca], check=True, timeout=TIMEOUT)
        environment = os.environ.copy()
        environment["BLOCKPOST_PQ_CA_FILE"] = str(ca)

        with socket.socket() as reservation, unix_listener() as bridge:
            reservation.bind((HOST, 0))
            address = f"{HOST}:{reservation.getsockname()[1]}"
            reservation.close()
            bridge.bind(bridge_path)
            bridge.listen(4)
            bridge.settimeout(TIMEOUT)
            with key.open("rb") as key_input:
                server = subprocess.Popen(
                    [helper, "serve-wss", address, bridge_path, str(certificate)],
                    stdin=key_input, stdout=subprocess.PIPE, stderr=subprocess.PIPE, env=environment,
                )
            try:
                if read_status(server) != b"\0":
                    raise AssertionError("serve-wss did not reach ready")
                print("PASS WSS listener starts with private PEM on stdin", flush=True)

                payload = b"masked-client-frame\x00"
                request = (
                    b"GET /blockpost/v1/tunnel HTTP/1.1\r\nHost: gateway.example\r\n"
                    b"Upgrade: websocket\r\nConnection: Upgrade\r\n"
                    b"Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n"
                    b"Sec-WebSocket-Version: 13\r\n" + PROTOCOL + b"\r\n"
                    b"Forwarded: for=192.0.2.77\r\nX-Forwarded-For: 192.0.2.77\r\n\r\n"
                )
                with ThreadPoolExecutor(max_workers=1) as workers:
                    exchange = workers.submit(bridge_exchange, bridge, payload)
                    client = subprocess.Popen(
                        [helper, "dial-wss", address, "localhost"],
                        stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE, env=environment,
                    )
                    try:
                        if read_status(client) != b"\0":
                            raise AssertionError("dial-wss did not reach ready")
                        output, error = client.communicate(request + payload, timeout=TIMEOUT)
                        exchange.result(timeout=TIMEOUT)
                        if b"HTTP/1.1 101 Switching Protocols\r\n" not in output or PROTOCOL not in output:
                            raise AssertionError("WSS client did not receive the exact protocol acceptance")
                        if b"SERVER-PAYLOAD" not in output or error or client.returncode:
                            raise AssertionError("WSS response data or clean TLS shutdown differs")
                    finally:
                        stop(client)
                print("PASS WSS request, peer IP sanitization, exact protocol and duplex relay", flush=True)

                wrong = request.replace(PROTOCOL, b"Sec-WebSocket-Protocol: blockpost-inner-stream-v2")
                result = subprocess.run([helper, "dial-wss", address, "localhost"],
                    input=wrong, capture_output=True, env=environment, timeout=TIMEOUT)
                if result.returncode != 0 or result.stdout[:1] != b"\0":
                    raise AssertionError("invalid WSS request did not complete TLS before HTTP rejection")
                if b"HTTP/1.1 403 Forbidden\r\n" not in result.stdout or b"<h1>BlockPost</h1>" not in result.stdout:
                    raise AssertionError("invalid WSS request did not receive branded HTTP 403")
                bridge.settimeout(0.3)
                try:
                    unexpected, _ = bridge.accept()
                except socket.timeout:
                    pass
                else:
                    unexpected.close()
                    raise AssertionError("invalid WSS request was forwarded to the local bridge")
                print("PASS invalid WSS request gets branded 403 and never reaches the bridge", flush=True)
            finally:
                stop(server)


if __name__ == "__main__":
    run(*sys.argv[1:])
