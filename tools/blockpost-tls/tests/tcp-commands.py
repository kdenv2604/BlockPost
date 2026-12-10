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
TIMEOUT = 8
HEADER = b"BPI1\x04\x7f\x00\x00\x01" + bytes(12)


def read_status(process):
    results = queue.Queue(maxsize=1)
    threading.Thread(target=lambda: results.put(process.stdout.read(1)), daemon=True).start()
    try:
        return results.get(timeout=TIMEOUT)
    except queue.Empty as error:
        raise AssertionError("helper did not report status") from error


def close_process(process):
    if process.poll() is None:
        process.kill()
    process.wait(timeout=TIMEOUT)
    for stream in (process.stdin, process.stdout, process.stderr):
        if stream is not None:
            stream.close()


def expect_status(helper, dial_command, address, name, environment, expected):
    result = subprocess.run(
        [helper, dial_command, address, name], input=b"",
        capture_output=True, env=environment, timeout=TIMEOUT,
    )
    if result.stdout != bytes((expected,)) or result.returncode == 0:
        raise AssertionError(f"expected status {expected}, got {result.stdout.hex()} ({result.returncode})")


def respond(bridge, request, reply):
    with bridge.accept()[0] as incoming:
        incoming.settimeout(TIMEOUT)
        with incoming.makefile("rb") as reader:
            if reader.read(len(HEADER)) != HEADER:
                raise AssertionError("bridge source address differs")
            if reader.read(len(request)) != request or reader.read(1) != b"":
                raise AssertionError("request or authenticated half-close differs")
        incoming.sendall(reply)
        incoming.shutdown(socket.SHUT_WR)


def exchange(helper, dial_command, address, bridge, environment):
    request = bytes(range(256)) * 1024
    reply = b"response after TLS half-close\x00\r\n" * 8192
    with ThreadPoolExecutor(max_workers=1) as workers:
        response = workers.submit(respond, bridge, request, reply)
        process = subprocess.Popen(
            [helper, dial_command, address, "localhost"],
            stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE, env=environment,
        )
        try:
            status = read_status(process)
            if status != b"\0":
                _, error = process.communicate(timeout=TIMEOUT)
                raise AssertionError(f"{dial_command} did not reach ready: {status!r}, {error!r}")
            output, error = process.communicate(request, timeout=TIMEOUT)
            if output != reply or error or process.returncode:
                raise AssertionError(f"{dial_command} reply or exit status differs: {error!r}")
        finally:
            close_process(process)
        response.result(timeout=TIMEOUT)


def run(helper, fixture, transport="tcp"):
    if transport not in ("tcp", "quic"):
        raise ValueError(f"Unknown carrier {transport}")
    datagrams = transport == "quic"
    dial = "dial-inner" if datagrams else "dial-tcp"
    serve = "serve-inner" if datagrams else "serve-tcp"
    kind = socket.SOCK_DGRAM if datagrams else socket.SOCK_STREAM
    label = transport.upper()
    with tempfile.TemporaryDirectory(prefix=f"bp-{transport}-") as directory:
        directory = Path(directory)
        certificate = directory / "cert.pem"
        private_key = directory / "key.pem"
        ca = directory / "ca.pem"
        bridge_path = str(directory / "bridge.sock")
        subprocess.run(
            [fixture, "--carrier-fixture", certificate, private_key, ca],
            check=True, timeout=TIMEOUT,
        )
        environment = os.environ.copy()
        environment["BLOCKPOST_PQ_CA_FILE"] = str(ca)

        with socket.socket(type=kind) as reservation, unix_listener() as bridge:
            reservation.bind((HOST, 0))
            address = f"{HOST}:{reservation.getsockname()[1]}"
            if not datagrams:
                expect_status(helper, dial, address, "localhost", environment, 1)
                print("PASS refused TCP returns unavailable", flush=True)
            reservation.close()

            bridge.bind(bridge_path)
            bridge.listen(4)
            bridge.settimeout(TIMEOUT)
            command = [helper, serve, address, bridge_path, certificate]
            with private_key.open("rb") as key_input:
                server = subprocess.Popen(
                    command, stdin=key_input, stdout=subprocess.PIPE, stderr=subprocess.PIPE, env=environment,
                )
                try:
                    if read_status(server) != b"\0":
                        raise AssertionError(f"{serve} did not reach ready")
                    exchange(helper, dial, address, bridge, environment)
                    print(f"PASS {label} commands, BPI1 and reply after half-close", flush=True)
                    expect_status(helper, dial, address, "wrong.localhost", environment, 2)
                    bridge.settimeout(0.3)
                    try:
                        unauthenticated, _ = bridge.accept()
                    except socket.timeout:
                        pass
                    else:
                        unauthenticated.close()
                        raise AssertionError("invalid TLS peer reached the bridge")
                    print("PASS incorrect peer name returns hard rejection", flush=True)
                finally:
                    close_process(server)

        result = subprocess.run(
            command, input=private_key.read_bytes() + b"bad tail\n",
            capture_output=True, env=environment, timeout=TIMEOUT,
        )
        if result.stdout != b"\x02" or result.returncode == 0:
            raise AssertionError("trailing data after private PEM was not rejected")
        print("PASS stdin rejects trailing data after the PEM key", flush=True)

        with socket.socket(type=kind) as silent:
            silent.bind((HOST, 0))
            if not datagrams:
                silent.listen(1)
            expect_status(helper, dial, f"{HOST}:{silent.getsockname()[1]}", "localhost", environment, 1)
        print(f"PASS silent {label} handshake returns unavailable", flush=True)


if __name__ == "__main__":
    run(*sys.argv[1:])
