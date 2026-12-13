"""Disposable three-namespace forwarding test. Never installs host routes."""
import hashlib
import os
from pathlib import Path
import secrets
import socket
import sys

PORT = 18443
TARGET = "192.0.2.2"


def require(ok, message):
    if not ok:
        raise RuntimeError(message)


def backend(local, gateway):
    with socket.create_server((local, PORT)) as listener, socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as udp:
        udp.bind((local, PORT))
        listener.settimeout(30)
        udp.settimeout(30)
        Path("ready").touch()
        stream, address = listener.accept()
        with stream:
            require(address[0] == gateway, "incorrect TCP exit address")
            stream.settimeout(10)
            digest = hashlib.sha256()
            while data := stream.recv(16384):
                digest.update(data)
            stream.sendall(digest.digest())
        data, address = udp.recvfrom(1500)
        require(address[0] == gateway, "incorrect UDP exit address")
        udp.sendto(hashlib.sha256(data).digest(), address)
        Path("verified").touch()


def client():
    from linux_check import connect, wait_for, TUN
    with connect() as control:
        # The supplied Node OS rules explicitly drop these two flows.
        # A refused local socket would instead send RST and fail this test.
        for port in (443, PORT + 1):
            try:
                with socket.create_connection((TARGET, port), timeout=.6):
                    raise RuntimeError("protected service reachable")
            except TimeoutError:
                pass
        data = secrets.token_bytes(256 * 1024)
        with socket.create_connection((TARGET, PORT), timeout=5) as stream:
            require(stream.getsockname()[0] == "192.0.2.1", "wrong source")
            stream.sendall(data)
            stream.shutdown(socket.SHUT_WR)
            require(stream.makefile("rb").read() == hashlib.sha256(data).digest(), "TCP integrity")
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as udp:
            udp.settimeout(4)
            udp.connect((TARGET, PORT))
            udp.send(data[:1024])
            require(udp.recv(1500) == hashlib.sha256(data[:1024]).digest(), "UDP integrity")
        control.sendall(b"X")
        require(control.recv(1) == b"X", "disconnect failed")
    wait_for(lambda: not TUN.exists(), "client TUN retained")


if __name__ == "__main__":
    require(os.environ.get("FORTIS_DISPOSABLE_LAB") == "yes", "lab only")
    {"backend": backend, "client": client}[sys.argv[1]](*sys.argv[2:])
