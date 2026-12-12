"""Verify key rotation and BPR1 revocation between two Gateways on loopback."""

import argparse
import base64
import hashlib
import json
import socket
import subprocess
import sys
import tempfile
from contextlib import ExitStack, contextmanager
from datetime import datetime, timedelta, timezone
from pathlib import Path

from run import Backend, Gateway, GREETING, HOST, PEER_DIRECTIONS, connect, exact, reserve_ports, write_json


def change_identity(gateway, operation, direction, generation, not_after):
    response = gateway.call("identity", operation, direction, "--not-after", not_after).splitlines()
    assert len(response) == 2 and response[0].startswith("BLOCKPOST_PEER_IDENTITY="), response
    assert response[1].startswith(f"BLOCKPOST_IDENTITY_GENERATION={generation} expires="), response
    identity = response[0].split("=", 1)[1]
    public = base64.b64decode(identity, validate=True)
    assert len(public) == 68 and public.startswith(b"BPR1"), response
    assert base64.b64encode(public).decode("ascii") == identity, response
    return identity, "SHA384:" + hashlib.sha384(public).hexdigest().upper()


def configure_pins(gateway, partner, partner_roots):
    gateway.configure(partner, peer_identity=partner_roots["incoming"][0])
    write_json(gateway.directory / "trust.json", [dict(
        peerIdentity=partner_roots["outgoing"][0], role="gateway", origins=[], name=partner.route,
        tcpRoutes=[gateway.route]
    )])


def init_roots(gateway, not_after):
    advertised = gateway.identities.copy()
    roots = {}
    for direction in PEER_DIRECTIONS:
        roots[direction] = change_identity(gateway, "init-root", direction, 1, not_after)
        advertised[direction] = roots[direction][0]
        assert gateway.read_identities() == advertised
    return roots


def assert_alive(stream):
    payload = b"rotation fixture"
    stream.sendall(payload)
    assert exact(stream, len(payload)) == payload


@contextmanager
def active_connection(gateway, authority):
    with socket.create_connection((HOST, gateway.proxy), timeout=8) as stream:
        stream.sendall(f"CONNECT {authority} HTTP/1.1\r\nHost: {authority}\r\n\r\n".encode("ascii"))
        assert exact(stream, len(b"HTTP/1.1 200 Connection Established\r\n\r\n")) == (
            b"HTTP/1.1 200 Connection Established\r\n\r\n"
        )
        assert exact(stream, len(GREETING)) == GREETING
        assert_alive(stream)
        yield stream


def assert_closed(stream):
    try:
        pending = stream.recv(1)
    except ConnectionResetError:
        return
    assert not pending, "The tunnel kept serving data after the block"


def assert_denied(gateway, partner, backend):
    requests = backend.requests
    connect(gateway, partner.authority, 502)
    assert backend.requests == requests, "The blocked key generation reached the upstream service"


def expect_command_failure(gateway, *args, error_type):
    result = subprocess.run([*gateway.launch, *args], env=gateway.env, capture_output=True, timeout=8)
    expected = f"BLOCKPOST_GATEWAY_FAILED type={error_type} ".encode("ascii")
    assert result.returncode == 1 and not result.stdout and result.stderr.startswith(expected), (
        args, result.returncode, result.stdout, result.stderr
    )


def run(args):
    with ExitStack() as cleanup:
        # На macOS вложенный путь control-сокета должен уместиться в sun_path.
        temp_parent = "/private/tmp" if sys.platform == "darwin" else None
        temp_dir = tempfile.TemporaryDirectory(prefix="bp-rotation-", dir=temp_parent)
        root = Path(cleanup.enter_context(temp_dir)).resolve()
        first_backend, second_backend = (cleanup.enter_context(Backend()) for _ in range(2))
        ports = reserve_ports(6)
        first = Gateway(root / "a", args, first_backend, "route-a", ports[:3])
        second = Gateway(root / "b", args, second_backend, "route-b", ports[3:])
        for gateway in (first, second):
            cleanup.callback(gateway.stop)
        first.configure_identity_policy(90, 120)
        second.configure_identity_policy(359, 366)
        invalid = json.loads((first.directory / "exchange.json").read_text(encoding="utf-8"))
        invalid["identityLifetimeDays"] = 367
        write_json(first.directory / "exchange.json", invalid)
        expect_command_failure(first, "identity", "status", error_type="InvalidDataException")
        first.configure_identity_policy(90, 120)

        now = datetime.now(timezone.utc)
        first_not_after = (now + timedelta(days=120)).strftime("%Y-%m-%dT%H:%M:%SZ")
        second_not_after = (now + timedelta(days=366)).strftime("%Y-%m-%dT%H:%M:%SZ")
        too_far_first = (now + timedelta(days=121)).strftime("%Y-%m-%dT%H:%M:%SZ")
        too_far_second = (now + timedelta(days=367)).strftime("%Y-%m-%dT%H:%M:%SZ")
        expect_command_failure(first, "identity", "init-root", "incoming", "--not-after", too_far_first,
                               error_type="ArgumentOutOfRangeException")
        expect_command_failure(second, "identity", "init-root", "incoming", "--not-after", too_far_second,
                               error_type="ArgumentOutOfRangeException")
        first_roots = init_roots(first, first_not_after)
        second_roots = init_roots(second, second_not_after)
        assert "state=current" in first.call("identity", "status", "incoming")
        assert "rotateAfterDays=90 lifetimeDays=120" in first.call("identity", "status", "incoming")
        assert "rotateAfterDays=359 lifetimeDays=366" in second.call("identity", "status", "incoming")
        assert len({fingerprint for roots in (first_roots, second_roots) for _, fingerprint in roots.values()}) == 4
        configure_pins(first, second, second_roots)
        configure_pins(second, first, first_roots)
        second_incoming_root, second_incoming_fingerprint = second_roots["incoming"]
        first.start()
        second.start()
        connect(first, second.authority, 200)
        connect(second, first.authority, 200)
        print("PASS Four independent BPR1 roots used generation 1 and passed data in both directions", flush=True)

        with active_connection(second, first.authority) as reverse:
            with active_connection(first, second.authority) as live:
                assert json.loads(first.call("peer", "min-serial", second_incoming_fingerprint, "2")) == {"closed": 1}
                assert_closed(live)
            assert_alive(reverse)
            assert_denied(first, second, second_backend)
            print("PASS Setting the minimum to 2 closed the generation 1 tunnel in one direction. The reverse route kept working", flush=True)

            assert change_identity(second, "rotate", "incoming", 2, second_not_after) == (
                second_incoming_root, second_incoming_fingerprint
            )
            assert second.read_identities() == {direction: pair[0] for direction, pair in second_roots.items()}
            connect(first, second.authority, 200)
            assert_alive(reverse)
        connect(second, first.authority, 200)
        print("PASS Incoming generation 2 was accepted under the existing BPR1 root. The reverse route stayed up", flush=True)

        with active_connection(second, first.authority) as reverse:
            with active_connection(first, second.authority) as live:
                assert json.loads(first.call("peer", "revoke", second_incoming_fingerprint)) == {"closed": 1}
                assert_closed(live)
            assert_alive(reverse)
        assert_denied(first, second, second_backend)
        connect(second, first.authority, 200)
        print("PASS Revoking the incoming BPR1 root closed generation 2 in the selected direction", flush=True)

        first.stop()
        first.start()
        assert_denied(first, second, second_backend)
        connect(second, first.authority, 200)
        print("PASS Revocation survived restart and the reverse route kept working", flush=True)

        assert change_identity(second, "rotate", "outgoing", 2, second_not_after) == second_roots["outgoing"]
        assert_denied(first, second, second_backend)
        connect(second, first.authority, 200)
        print("PASS The outgoing key rotated from generation 1 to 2. The incoming key stayed revoked", flush=True)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("application", type=lambda path: Path(path).resolve(strict=True))
    parser.add_argument("sqlite", type=lambda path: Path(path).resolve(strict=True))
    parser.add_argument("--dotnet", default="dotnet")
    parser.add_argument("--openssl", required=True)
    parser.add_argument("--helper", required=True, type=lambda path: Path(path).resolve(strict=True))
    transport = parser.add_mutually_exclusive_group()
    transport.add_argument("--wss", action="store_true")
    transport.add_argument("--quic", action="store_true")
    run(parser.parse_args())
