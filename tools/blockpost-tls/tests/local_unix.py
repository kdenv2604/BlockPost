#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
import os
import socket
import subprocess
import sys
import tempfile


if hasattr(socket, "AF_UNIX"):
    def unix_listener():
        return socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
else:
    import ctypes
    import select

    AF_UNIX = 1  # Winsock SDK afunix.h, отсутствует в некоторых сборках CPython.
    winsock = ctypes.WinDLL("Ws2_32")
    winsock.bind.argtypes = (ctypes.c_size_t, ctypes.c_void_p, ctypes.c_int)
    winsock.bind.restype = ctypes.c_int
    winsock.accept.argtypes = (ctypes.c_size_t, ctypes.c_void_p, ctypes.c_void_p)
    winsock.accept.restype = ctypes.c_size_t
    invalid_socket = ctypes.c_size_t(-1).value

    class UnixAddress(ctypes.Structure):
        _fields_ = [("family", ctypes.c_ushort), ("path", ctypes.c_char * 108)]

    class WindowsUnixListener(socket.socket):
        def bind(self, path):
            encoded = os.fsencode(path)
            if len(encoded) >= 108 or b"\0" in encoded:
                raise ValueError("invalid AF_UNIX path")
            address = UnixAddress(AF_UNIX, encoded)
            if winsock.bind(self.fileno(), ctypes.byref(address), ctypes.sizeof(address)) != 0:
                raise ctypes.WinError(winsock.WSAGetLastError())

        def accept(self):
            if not select.select([self], [], [], self.gettimeout())[0]:
                raise socket.timeout("local AF_UNIX accept timed out")
            handle = winsock.accept(self.fileno(), None, None)
            if handle == invalid_socket:
                raise ctypes.WinError(winsock.WSAGetLastError())
            return socket.socket(AF_UNIX, socket.SOCK_STREAM, fileno=handle), None

    def unix_listener():
        return WindowsUnixListener(AF_UNIX, socket.SOCK_STREAM)


if __name__ == "__main__":
    with tempfile.TemporaryDirectory(prefix="bp-net-") as directory:
        subprocess.run([sys.argv[1], directory], check=True, timeout=15)
