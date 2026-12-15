"""Bridge encrypted emulator UDP through docker exec to one private gateway."""
import os
import select
import socket
import subprocess
import sys


def bridge(udp, reader, writer, local, alternate=None):
    # Two lanes keep the incumbent and candidate UDP source ports distinct
    # across the Docker pipe. Bit 15 is local framing only.
    sources = [None, None]
    recent = 1
    switch = os.environ.get("FW_SWITCH_FILE") if os.environ.get("FW_ROAM_TEST") == "dynamic" else None
    inputs = [reader, udp]
    if alternate is not None:
        inputs.append(alternate)
    pending = bytearray()
    while True:
        ready, _, _ = select.select(inputs, [], [], 600)
        if not ready:
            raise TimeoutError("idle emulator relay")
        for lane, endpoint in enumerate(inputs[1:]):
            if endpoint not in ready:
                continue
            packet, source = endpoint.recvfrom(65536)
            if 0 < len(packet) <= 1500:
                if local:
                    if switch:
                        if packet[0] == 22:
                            recent = int(os.path.exists(switch))
                        lane = recent
                    else:
                        lane = sources.index(source) if source in sources else 1 - recent
                    sources[lane] = source
                    recent = lane
                header = (lane << 15) | len(packet)
                writer.write(header.to_bytes(2, "big") + packet)
                writer.flush()
        if reader in ready:
            chunk = os.read(reader.fileno(), 65536)
            if not chunk:
                return
            pending.extend(chunk)
            while len(pending) >= 2:
                lane, size = divmod(int.from_bytes(pending[:2], "big"), 32768)
                if not 0 < size <= 1500:
                    raise ValueError("bad relay length")
                if len(pending) < size + 2:
                    break
                if not local:
                    if lane and alternate is None:
                        raise ValueError("absent relay lane")
                    inputs[1 + lane].send(pending[2:2 + size])
                elif sources[lane]:
                    udp.sendto(pending[2:2 + size], sources[lane])
                del pending[:2 + size]


if __name__ == "__main__":
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
        if len(sys.argv) == 2:
            sock.connect((sys.argv[1], 41202))
            with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as alternate:
                if os.path.exists("/run/fw/alternate-source"):
                    with open("/run/fw/alternate-source", encoding="ascii") as address:
                        alternate.bind((address.read(), 0))
                alternate.connect((sys.argv[1], 41202))
                bridge(sock, sys.stdin.buffer, sys.stdout.buffer, False, alternate)
        else:
            sock.bind(("127.0.0.1", 41202))
            with subprocess.Popen(["docker", "exec", "-i", sys.argv[1], "python3", "-B",
                                   "/run/fw/relay.py", sys.argv[2]], stdin=subprocess.PIPE,
                                  stdout=subprocess.PIPE) as child:
                bridge(sock, child.stdout, child.stdin, True)
