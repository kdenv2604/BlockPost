#!/usr/bin/env python3
# SPDX-License-Identifier: MIT

"""Drive the local stdio bridge with binary pipes in both directions."""

import queue
import subprocess
import sys
import threading


HEADER = b"\x00\x1a"
PAYLOAD = b"\x00\x1a\r\n\x7f"
RESPONSE = b"\x1a\r\n\x00OK"
MARKER = b"BLOCKPOST_TLS_CLOSE_NOTIFY\n"


def read_with_deadline(stream, length=None):
    results = queue.Queue(maxsize=1)

    def read():
        results.put(stream.read() if length is None else stream.read(length))

    threading.Thread(target=read, daemon=True).start()
    return results.get(timeout=8)


def check_receive_first(executable):
    with subprocess.Popen([executable, "receive-first"], stdin=subprocess.PIPE,
                          stdout=subprocess.PIPE, stderr=subprocess.PIPE) as child:
        try:
            child.stdin.write(HEADER)
            child.stdin.flush()
            assert read_with_deadline(child.stdout) == RESPONSE
            assert read_with_deadline(child.stderr, len(MARKER)) == MARKER
            assert child.poll() is None
            child.stdin.write(PAYLOAD)
            child.stdin.close()
            assert child.wait(timeout=8) == 0
            assert child.stderr.read() == b""
        finally:
            if child.poll() is None:
                child.kill()


def check_send_first(executable, mode, marker):
    result = subprocess.run([executable, mode], input=HEADER + PAYLOAD,
                            capture_output=True, timeout=8, check=True)
    assert result.stdout == RESPONSE
    assert result.stderr == marker


def check_abort(executable, mode):
    with subprocess.Popen([executable, mode], stdin=subprocess.PIPE,
                          stdout=subprocess.PIPE, stderr=subprocess.PIPE) as child:
        try:
            child.stdin.write(HEADER)
            child.stdin.flush()
            # Keep stdin open and leave stdout undrained until both workers stop.
            assert child.wait(timeout=8) == 0
            assert child.stderr.read() == b""
        finally:
            if child.poll() is None:
                child.kill()


def main(executable):
    check_receive_first(executable)
    print("PASS stdio authenticated output EOF while input is still open")
    check_send_first(executable, "send-first", MARKER)
    print("PASS stdio delayed binary reply after input EOF")
    check_send_first(executable, "carrier-eof", b"")
    print("PASS stdio ordinary carrier EOF without inner control marker")
    check_abort(executable, "abort")
    check_abort(executable, "abort-backpressure")
    print("PASS stdio abort with blocked input and with stdout backpressure")


if __name__ == "__main__":
    main(sys.argv[1])
