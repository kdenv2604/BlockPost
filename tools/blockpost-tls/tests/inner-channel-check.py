#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
import errno
import secrets
import socket
import subprocess
import sys
import tempfile
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

from local_unix import unix_listener

TIMEOUT = 8
CLOSE_NOTIFY = b"BLOCKPOST_TLS_CLOSE_NOTIFY\n"


def identity_frame():
    # RFC 9881: PKCS#8 ML-DSA-87, без parameters, 32-байтовый seed в [0].
    der = bytes.fromhex("3034020100300b060960864801650304031304228020") + secrets.token_bytes(32)
    return len(der).to_bytes(2, "big") + der


def forward_ciphertext(source, destination):
    while record := source.recv(16384):
        destination.sendall(record)
    try:
        destination.shutdown(socket.SHUT_WR)
    except OSError as error:
        # Darwin may report ENOTCONN when the authenticated peer has already
        # closed after sending its TLS close_notify; the relay thread can lose
        # the race to that orderly shutdown after all payload was forwarded.
        if error.errno != errno.ENOTCONN:
            raise


def close_child(child):
    if child.poll() is None:
        child.kill()
    child.wait(timeout=TIMEOUT)
    for pipe in (child.stdin, child.stdout, child.stderr):
        pipe.close()


def exchange(executable, path, listener):
    children = []
    with ThreadPoolExecutor(max_workers=4) as workers:
        try:
            for role in ("client", "server"):
                child = subprocess.Popen(
                    [executable, role, path], stdin=subprocess.PIPE,
                    stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                )
                children.append(child)
                child.stdin.write(identity_frame())
                child.stdin.flush()
            client, server = children
            with listener.accept()[0] as first, listener.accept()[0] as second:
                first.settimeout(TIMEOUT)
                second.settimeout(TIMEOUT)
                relay = [
                    workers.submit(forward_ciphertext, first, second),
                    workers.submit(forward_ciphertext, second, first),
                ]
                for child in children:
                    if workers.submit(child.stdout.read, 1).result(TIMEOUT) != b"\x00":
                        raise AssertionError("inner mTLS did not complete")

                request = b"request\x00\r\n" * 64
                reply = b"response after authenticated EOF\x00" * 64
                incoming = workers.submit(server.stdout.read)
                client.stdin.write(request)
                client.stdin.close()
                if incoming.result(TIMEOUT) != request:
                    raise AssertionError("inner request or stdout EOF differs")
                if workers.submit(server.stderr.read, len(CLOSE_NOTIFY)).result(TIMEOUT) != CLOSE_NOTIFY:
                    raise AssertionError("inner marker missing before reverse transmission")

                outgoing = workers.submit(client.stdout.read)
                server.stdin.write(reply)
                server.stdin.close()
                if outgoing.result(TIMEOUT) != reply:
                    raise AssertionError("inner response differs")
                if workers.submit(client.stderr.read, len(CLOSE_NOTIFY)).result(TIMEOUT) != CLOSE_NOTIFY:
                    raise AssertionError("inner marker missing at client")
                if any(child.wait(timeout=TIMEOUT) != 0 for child in children):
                    raise AssertionError("inner helper returned failure")
                for forwarded in relay:
                    forwarded.result(TIMEOUT)
        finally:
            for child in children:
                close_child(child)


def run(executable):
    with tempfile.TemporaryDirectory(prefix="bp-inner-") as directory, unix_listener() as listener:
        path = str(Path(directory) / "bridge.sock")
        listener.bind(path)
        listener.listen(2)
        listener.settimeout(TIMEOUT)
        malformed = subprocess.run(
            [executable, "server", path], input=b"\x00\x01\x00",
            capture_output=True, timeout=TIMEOUT,
        )
        if malformed.returncode == 0 or malformed.stdout != b"\x02":
            raise AssertionError("malformed identity reached inner TLS")
        print("PASS inner command rejects malformed stdin identity", flush=True)
        exchange(executable, path, listener)
        print("PASS inner mTLS over AF_UNIX and authenticated EOF in both roles", flush=True)


if __name__ == "__main__":
    run(sys.argv[1])
