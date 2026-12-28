"""Two TUNs stand in for the last client and the uplink. No external NIC."""
import fcntl
import os
import select
import socket
import struct
import subprocess
import sys

from agent import datagram


def tunnel(name, cidr):
    fd = open("/dev/net/tun", "r+b", buffering=0)
    # IFF_TUN | IFF_NO_PI | IFF_TUN_EXCL, never attach to an existing device.
    fcntl.ioctl(fd, 0x400454ca, struct.pack("16sH22x", name.encode(), 0x9001))
    subprocess.run(["ip", "addr", "add", cidr, "dev", name], check=True)
    subprocess.run(["ip", "link", "set", name, "up"], check=True)
    return fd


def receive(fd, expected):
    # Ignore any IPv6 link initialization traffic in this IPv4 fixture.
    while select.select([fd], [], [], .4)[0]:
        frame = fd.read(2048)
        if frame[0] == 0x45:
            assert expected, "unexpected forwarded packet"
            return frame
    assert not expected, "no forwarded packet"


if os.environ.get("FORTIS_DISPOSABLE_LAB") != "yes" or any(
    name != "lo" and int(open(f"/sys/class/net/{name}/flags").read(), 16) & 1
    for _, name in socket.if_nameindex()
):
    sys.exit("isolated namespace required")
uplink = tunnel("eth0", "10.10.0.1/24")
client = tunnel("fwpoint255", "198.51.100.200/24")
subprocess.run(["ip", "route", "add", "default", "dev", "eth0"], check=True)
host = "198.51.100.128"
dns = "1.1.1.1"
client.write(datagram(False, 50001, b"test", client=host, remote=dns))
request = receive(uplink, True)
assert request[12:20] == socket.inet_aton("10.10.0.1") + socket.inet_aton(dns)
translated = int.from_bytes(request[20:22], "big")
uplink.write(datagram(True, translated, b"reply", client="10.10.0.1", remote=dns))
reply = receive(client, True)
assert reply[16:20] == socket.inet_aton(host) and reply[28:] == b"reply"
assert int.from_bytes(reply[22:24], "big") == 50001
for source, dest in [("198.51.100.127", dns), (host, "10.10.0.2"), (host, "8.8.8.8")]:
    packet = bytearray(datagram(False, 50002, b"test", client=source, remote=dest))
    if dest == "10.10.0.2":
        # An otherwise allowed non-DNS port isolates the private-range rule.
        packet[22:24] = struct.pack("!H", 443)
    client.write(packet)
    receive(uplink, False)
print("Channel 256 NAT, return, source, private destination and DNS checks passed", flush=True)
assert input() == "disabled"
client.write(datagram(False, 50001, b"test", client=host, remote=dns))
receive(uplink, False)
print("Established flow blocked after disable")
