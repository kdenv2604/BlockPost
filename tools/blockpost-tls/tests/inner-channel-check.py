#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
import errno
import secrets
import socket
import subprocess
import sys
import tempfile
import time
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


def framed_result(executable, command, payload=b""):
    result = subprocess.run([executable, command], input=payload, capture_output=True, timeout=TIMEOUT)
    if result.returncode or len(result.stdout) < 3 or result.stdout[0] != 0:
        raise AssertionError(f"{command} did not return a ready frame")
    length = int.from_bytes(result.stdout[1:3], "big")
    if length != len(result.stdout) - 3 or not length:
        raise AssertionError(f"{command} returned an invalid frame length")
    return result.stdout[3:]


def inner_command(executable, role, path, dual):
    return [executable, "auth-inner", role, path] if dual else [executable, role, path]


def exchange(executable, path, listener, dual, roots=None, serial=0):
    children = []
    public = []
    claims = []
    with ThreadPoolExecutor(max_workers=4) as workers:
        try:
            for index, role in enumerate(("client", "server")):
                identity = framed_result(executable, "identity-generate") if dual else identity_frame()
                proof = b""
                if dual:
                    advertised = framed_result(executable, "identity-public", identity)
                    if len(advertised) != 2742 or not advertised.startswith(b"BPI4"):
                        raise AssertionError("identity-public did not return BPI4")
                    public.append(advertised)
                    if roots is not None:
                        root = roots[index]
                        validity = serial.to_bytes(8, "big") + (int(time.time()) + 600).to_bytes(8, "big")
                        proof = framed_result(executable, "root-sign", len(root).to_bytes(2, "big") + root
                                              + len(advertised).to_bytes(2, "big") + advertised + validity)
                        if len(proof) != 32670 or proof[:4] != b"BPR1" or proof[68:72] != b"BPB1":
                            raise AssertionError("root-sign did not return a complete claim")
                        claims.append(proof[:68] + validity)
                    else:
                        claims.append(b"")
                child = subprocess.Popen(
                    inner_command(executable, role, path, dual), stdin=subprocess.PIPE,
                    stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                )
                children.append(child)
                child.stdin.write(identity + (len(proof).to_bytes(2, "big") + proof if dual else b""))
                child.stdin.flush()
            client, server = children
            with listener.accept()[0] as first, listener.accept()[0] as second:
                first.settimeout(TIMEOUT)
                second.settimeout(TIMEOUT)
                relay = [
                    workers.submit(forward_ciphertext, first, second),
                    workers.submit(forward_ciphertext, second, first),
                ]
                for index, child in enumerate(children):
                    if workers.submit(child.stdout.read, 1).result(TIMEOUT) != b"\x00":
                        raise AssertionError("inner mTLS did not complete")
                    if dual:
                        size = int.from_bytes(workers.submit(child.stdout.read, 2).result(TIMEOUT), "big")
                        if size != len(public[1 - index]):
                            raise AssertionError("unexpected peer identity length")
                        if workers.submit(child.stdout.read, size).result(TIMEOUT) != public[1 - index]:
                            raise AssertionError("verified peer identity differs from BPI4")
                        peer_claims = claims[1 - index]
                        if workers.submit(child.stdout.read, 2).result(TIMEOUT) != len(peer_claims).to_bytes(2, "big"):
                            raise AssertionError("helper returned unexpected root binding claims")
                        if peer_claims and workers.submit(child.stdout.read, len(peer_claims)).result(TIMEOUT) != peer_claims:
                            raise AssertionError("helper returned unexpected root or generation")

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
                return [(claim[:68], identity) for claim, identity in zip(claims, public)]
        finally:
            for child in children:
                close_child(child)


def run(executable, mode="fixture"):
    if mode not in ("fixture", "dual"):
        raise ValueError(f"Unknown identity test mode: {mode}")
    dual = mode == "dual"
    with tempfile.TemporaryDirectory(prefix="bp-inner-") as directory, unix_listener() as listener:
        path = str(Path(directory) / "bridge.sock")
        listener.bind(path)
        listener.listen(2)
        listener.settimeout(TIMEOUT)
        malformed = subprocess.run(
            inner_command(executable, "server", path, dual), input=b"\x00\x01\x00",
            capture_output=True, timeout=TIMEOUT,
        )
        if malformed.returncode == 0 or malformed.stdout != b"\x02":
            raise AssertionError("malformed identity reached inner TLS")
        print("PASS inner command rejects malformed stdin identity", flush=True)
        exchange(executable, path, listener, dual)
        print("PASS inner mTLS over AF_UNIX and authenticated EOF in both roles", flush=True)
        if dual:
            roots = [framed_result(executable, "root-generate") for _ in range(2)]
            old = exchange(executable, path, listener, dual, roots, serial=1)
            fresh = exchange(executable, path, listener, dual, roots, serial=2)
            if any(old_root != new_root or old_pair == new_pair
                   for (old_root, old_pair), (new_root, new_pair) in zip(old, fresh)):
                raise AssertionError("rotation did not preserve the root while replacing the working pair")
            print("PASS inner TLS verifies both working generations under the same SLH-DSA roots", flush=True)


if __name__ == "__main__":
    run(*sys.argv[1:])
