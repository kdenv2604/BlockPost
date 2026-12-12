"""Verify HTTP Exchange and Pull through BlockPost Gateway on loopback."""

import argparse
import http.client
import socket
import subprocess
import tempfile
import threading
import time
from collections import deque
from contextlib import ExitStack, contextmanager
from pathlib import Path
from queue import Empty, Queue
from types import SimpleNamespace

from run import HOST, Gateway, reserve_ports, write_json


@contextmanager
def exchange_fixture(args, root, port, proxy, authority):
    log = root / "exchange-fixture.log"
    with log.open("w", encoding="utf-8") as stderr:
        process = subprocess.Popen(
            [args.dotnet, args.fixture, root, args.sqlite, str(port), str(proxy), authority],
            stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=stderr,
            text=True, encoding="utf-8", bufsize=1,
        )
        lines = Queue()
        history = deque(maxlen=32)

        def collect_stdout():
            try:
                for line in process.stdout:
                    lines.put(line.strip())
            finally:
                lines.put(None)

        reader = threading.Thread(target=collect_stdout, daemon=True)
        reader.start()

        def wait_for(marker):
            deadline = time.monotonic() + 55
            while True:
                try:
                    line = lines.get(timeout=max(0, deadline - time.monotonic()))
                except Empty:
                    break
                if line is None:
                    break
                history.append(line)
                if line == marker:
                    return
            details = "\n".join(history)
            raise RuntimeError(f"Expected {marker}: {details}\n{log.read_text(encoding='utf-8')}")

        def check(action, marker):
            process.stdin.write(action + "\n")
            process.stdin.flush()
            wait_for(marker)

        try:
            wait_for("PQ_EXCHANGE_READY")
            yield check
            process.stdin.write("quit\n")
            process.stdin.flush()
            if process.wait(timeout=10) != 0:
                raise RuntimeError(f"The Exchange fixture exited with an error: {log.read_text(encoding='utf-8')}")
        finally:
            if process.poll() is None:
                process.kill()
                process.wait(timeout=5)
            process.stdin.close()
            reader.join(timeout=5)
            process.stdout.close()


def configure_sender(sender, receiver, authority, expected, reserve=None):
    routes = dict(authority=authority, route=receiver.route, peerIdentity=expected)
    if sender.use_quic:
        routes["quic"] = f"quic://{HOST}:{receiver.direct}"
    elif sender.use_wss:
        routes["wss"] = f"wss://{HOST}:{receiver.wss}/blockpost/v1/tunnel"
    else:
        routes["tcp"] = f"tls://{HOST}:{receiver.direct}"
    if reserve is not None:
        routes["tcp"] = f"tls://{HOST}:{reserve}"
    write_json(sender.directory / "outbound.json", dict(listenPort=sender.proxy, routes=[routes]))


def reject_reserve_connection(listener):
    listener.settimeout(0.25)
    try:
        connection, _ = listener.accept()
    except TimeoutError:
        return
    with connection:
        raise AssertionError("Key verification failure triggered a connection to the TCP fallback")


def check_plain_http(proxy, application_port):
    payload = b"BlockPost HTTP fixture\x00\xff\r\n"
    connection = http.client.HTTPConnection(HOST, proxy, timeout=12)
    try:
        connection.set_tunnel(HOST, application_port)
        connection.request("POST", "/plain", body=payload, headers={"Content-Type": "application/octet-stream"})
        with connection.getresponse() as response:
            assert response.status == 200 and response.read(len(payload) + 1) == payload
    finally:
        connection.close()


def run(args):
    with ExitStack() as cleanup:
        root = Path(cleanup.enter_context(tempfile.TemporaryDirectory(prefix="bp-ex-"))).resolve()
        ports = reserve_ports(11)
        application_port = ports[9]
        authority = f"{HOST}:{application_port}"
        application = SimpleNamespace(server_address=(HOST, application_port))
        sender = Gateway(root / "a", args, application, "sender", ports[:3])
        receiver = Gateway(root / "b", args, application, "exchange", ports[3:6])
        wrong_peer = Gateway(root / "c", args, application, "exchange", ports[6:9])
        check = cleanup.enter_context(exchange_fixture(args, root, application_port, sender.proxy, authority))
        for gateway in (sender, receiver, wrong_peer):
            cleanup.callback(gateway.stop)
        for gateway in (receiver, wrong_peer):
            gateway.configure(sender, peer_identity=sender.identities["incoming"])
            write_json(gateway.directory / "trust.json", [
                dict(peerIdentity=sender.identities["outgoing"], role="gateway", origins=[],
                     name="fixture", tcpRoutes=[gateway.route]),
            ])

        receiver.start()
        configure_sender(sender, receiver, authority, receiver.identities["incoming"])
        sender.start()
        check("positive", "PQ_EXCHANGE_POSITIVE_PASS")
        check_plain_http(sender.proxy, application_port)
        print("PASS HTTP Exchange, Pull, and plain HTTP kept their original bytes through the pinned route", flush=True)

        sender.stop()
        wrong_peer.start()
        # У второго шлюза действительный сертификат транспорта и тот же сервис, но другой ключ узла.
        # Для QUIC и WSS отдельный TCP-слушатель фиксирует сам факт обращения к резерву.
        with socket.socket() as reserve:
            reserve_port = None
            if args.quic or args.wss:
                reserve.bind((HOST, ports[10]))
                reserve.listen()
                reserve_port = reserve.getsockname()[1]
            configure_sender(sender, wrong_peer, authority, receiver.identities["incoming"], reserve_port)
            sender.start()
            check("negative", "PQ_EXCHANGE_NEGATIVE_PASS")
            sender.stop()
            if reserve_port is not None:
                reject_reserve_connection(reserve)
        print("PASS A different Gateway key blocked the route before HTTP reached the upstream", flush=True)

        # Адрес CONNECT совпадает с адресом живого приложения. Обращение напрямую
        # после отказа локального шлюза будет видно по счётчикам HTTP-сервиса.
        check("negative", "PQ_EXCHANGE_NEGATIVE_PASS")
        print("PASS Requests did not bypass the stopped local Gateway", flush=True)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("application", type=Path)
    parser.add_argument("sqlite", type=Path)
    parser.add_argument("--helper", required=True, type=Path)
    parser.add_argument("--fixture", required=True, type=Path)
    parser.add_argument("--dotnet", default="dotnet")
    parser.add_argument("--openssl", help="OpenSSL 3.5+ executable for independent ML-DSA-87 certificate generation")
    transport = parser.add_mutually_exclusive_group()
    transport.add_argument("--quic", action="store_true")
    transport.add_argument("--wss", action="store_true")
    args = parser.parse_args()
    for argument in ("application", "sqlite", "helper", "fixture"):
        setattr(args, argument, getattr(args, argument).resolve(strict=True))
    run(args)
