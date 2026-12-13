"""Bridge encrypted emulator UDP through docker exec to one private gateway."""
import os
import select
import socket
import subprocess
import sys


def bridge(udp, reader, writer, local):
    last = None
    pending = bytearray()
    while True:
        ready, _, _ = select.select([reader, udp], [], [], 600)
        if not ready:
            raise TimeoutError("idle emulator relay")
        if udp in ready:
            packet, source = udp.recvfrom(65536)
            if 0 < len(packet) <= 1500:
                last = source
                writer.write(len(packet).to_bytes(2, "big") + packet)
                writer.flush()
        if reader in ready:
            chunk = os.read(reader.fileno(), 65536)
            if not chunk:
                return
            pending.extend(chunk)
            while len(pending) >= 2:
                size = int.from_bytes(pending[:2], "big")
                if not 0 < size <= 1500:
                    raise ValueError("bad relay length")
                if len(pending) < size + 2:
                    break
                if not local:
                    udp.send(pending[2:2 + size])
                elif last:
                    udp.sendto(pending[2:2 + size], last)
                del pending[:2 + size]


if __name__ == "__main__":
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
        if len(sys.argv) == 2:
            sock.connect((sys.argv[1], 41202))
            bridge(sock, sys.stdin.buffer, sys.stdout.buffer, False)
        else:
            sock.bind(("127.0.0.1", 41202))
            with subprocess.Popen(["docker", "exec", "-i", sys.argv[1], "python3", "-B",
                                   "/run/fw/relay.py", sys.argv[2]], stdin=subprocess.PIPE,
                                  stdout=subprocess.PIPE) as child:
                bridge(sock, child.stdout, child.stdin, True)
