"""Check encrypted datagram framing without any external network access."""
from pathlib import Path
import select
import socket
import subprocess
import sys
import unittest

RELAY = Path(__file__).resolve().parents[1] / "tools/fortiswire/android_relay.py"


class RelayTest(unittest.TestCase):
    def test_packet_boundaries_and_rejection(self):
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as server:
            server.bind(("127.0.0.1", 0))
            server.settimeout(3)
            worker = """
import socket, sys
from android_relay import bridge
with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
    sock.connect(("127.0.0.1", int(sys.argv[1])))
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as second:
        second.connect(sock.getpeername())
        bridge(sock, sys.stdin.buffer, sys.stdout.buffer, False, second)
"""
            with subprocess.Popen([sys.executable, "-B", "-c", worker, str(server.getsockname()[1])],
                                  cwd=RELAY.parent,
                                  stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                                  stderr=subprocess.PIPE) as proc:
                try:
                    proc.stdin.write(b"\x00")
                    proc.stdin.flush()
                    proc.stdin.write(b"\x03abc\x00\x02de")
                    proc.stdin.flush()
                    packet, source = server.recvfrom(2048)
                    self.assertEqual(packet, b"abc")
                    self.assertEqual(server.recvfrom(2048), (b"de", source))
                    server.sendto(bytes(1501), source)
                    server.sendto(b"reply", source)
                    self.assertTrue(select.select([proc.stdout], [], [], 3)[0])
                    self.assertEqual(proc.stdout.read(7), b"\x00\x05reply")
                    proc.stdin.write(b"\x80\x03new")
                    proc.stdin.flush()
                    packet, other = server.recvfrom(2048)
                    self.assertEqual(packet, b"new")
                    self.assertNotEqual(other, source)
                    server.sendto(b"new", other)
                    self.assertTrue(select.select([proc.stdout], [], [], 3)[0])
                    self.assertEqual(proc.stdout.read(5), b"\x80\x03new")
                    proc.stdin.write(b"\xff\xff")
                    proc.stdin.flush()
                    self.assertNotEqual(proc.wait(timeout=3), 0)
                    self.assertIn(b"bad relay length", proc.stderr.read())
                finally:
                    if proc.poll() is None:
                        proc.kill()


if __name__ == "__main__":
    unittest.main()
