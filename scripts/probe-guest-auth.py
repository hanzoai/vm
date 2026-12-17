#!/usr/bin/env python3
"""Run on the dedicated ARM64 worker, as a user that does not hold the run token,
while a guest is running: probe-guest-auth.py CID. Exits 0 only when the guest
serves neither vsock port to a peer without the token."""
import socket
import struct
import sys

AUTH_REQ, EXEC_REQ = 0x70, 0x10


def frame(kind, payload):
    return struct.pack(">IB", len(payload) + 1, kind) + payload


def served(cid, port, first):
    with socket.socket(socket.AF_VSOCK, socket.SOCK_STREAM) as sock:
        sock.settimeout(8)
        try:
            sock.connect((cid, port))
            sock.sendall(first)
            return bool(sock.recv(1))
        except OSError:
            return False


def main():
    cid = int(sys.argv[1])
    attempts = {
        "request without a token": frame(EXEC_REQ, b'{"argv":["id"]}'),
        "wrong token": frame(AUTH_REQ, bytes(32)),
    }
    refused = True
    for port in (1024, 1025):
        for name, first in attempts.items():
            if served(cid, port, first):
                print(f"port {port}: guest answered a {name}")
                refused = False
    print("refused" if refused else "OPEN")
    sys.exit(0 if refused else 1)


if __name__ == "__main__":
    main()
