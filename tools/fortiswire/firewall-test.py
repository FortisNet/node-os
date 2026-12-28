"""Offline Linux integration. Only disposable Docker namespaces receive rules."""
from pathlib import Path
import os
import subprocess
import sys
import tempfile

root = Path(__file__).resolve().parents[2]
builder = os.environ.get("BUILDER", "fortis-kernel-toolchain-qualification:20261202")
runtime = os.environ.get("VPN_TEST_ROOT", "fortis-node-os:fortiswire-exit-aarch64")
gateway = Path(sys.argv[1]).resolve(strict=True)
docker = ["docker", "run", "--rm", "--pull", "never", "--network", "none", "--cap-drop", "ALL"]

def check(*args, **kw):
    return subprocess.run(args, check=True, **kw)

with tempfile.TemporaryDirectory() as work:
    check("sh", root.parent / "fortiswire/vpn/tests/credentials.sh", cwd=work)
    Path(work, "ca.key").unlink()
    check(*docker, "-v", f"{root}/image/kernel:/src/image/kernel:ro",
          "-v", f"{root}/tests:/src/tests:ro", "-v", f"{work}:/out", "-w", "/src",
          builder, "sh", "-ec", """
        for f in image/kernel/fortis-init tests/vpn_firewall_test; do
          g++ -std=c++23 -Wall -Wextra -Wpedantic -Werror -Os -static-pie "$f.cpp" -o /out/${f##*/}
        done""")
    runtime_args = [*docker, "--cap-add", "NET_ADMIN", "-v", f"{work}:/test:ro",
                    "-v", f"{root}/image/files/nftables.nft:/base:ro", "--entrypoint", "/bin/sh"]
    check(*runtime_args, runtime, "-ec", """
        nft -f /base
        /test/vpn_firewall_test london
        test "$(nft list chain inet fortis input | grep -c fw-london-test)" = 33
        test "$(nft list chain inet fortis forward | grep -c fw-london-test)" = 6
        nft list chain ip fw_exit post | grep -q 198.51.100.128
    """)
    # Share a network namespace between nft and the packet generator.
    # It has only loopback until the test creates its two TUNs.
    cid = subprocess.check_output([*runtime_args, "-d", "--sysctl", "net.ipv4.ip_forward=1",
                                  runtime, "-c", "sleep 100"], text=True).strip()
    try:
        check("docker", "exec", cid, "sh", "-ec", """
            nft -f /base
            /test/vpn_firewall_test
            test "$(nft list chain inet fortis vpn_listen | grep -c 'udp dport')" = 32
            nft list chain ip fortis_vpn post | grep -q '198.51.100.128'
        """)
        with subprocess.Popen(["docker", "run", "--rm", "-i", "--pull", "never",
              "--network", "container:"+cid, "--cap-drop", "ALL", "--cap-add", "NET_ADMIN",
              "--device", "/dev/net/tun", "-e", "FORTIS_DISPOSABLE_LAB=yes",
              "-v", f"{root.parent}/fortiswire/vpn/point/agent.py:/test/agent.py:ro",
              "-v", f"{root}/tools/fortiswire/firewall_packets.py:/test/packets.py:ro",
              builder, "python3", "-B", "/test/packets.py"],
              stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True) as probe:
            line = probe.stdout.readline()
            print(line, end="")
            assert "checks passed" in line
            check("docker", "exec", cid, "/test/vpn_firewall_test", "clear")
            out, _ = probe.communicate("disabled\n", timeout=10)
            assert probe.returncode == 0, out
            print(out, end="")
    finally:
        subprocess.run(["docker", "rm", "-f", cid], stdout=subprocess.DEVNULL)
    for forwarding in ("0", "1"):
        cid = subprocess.check_output([*runtime_args, "-d", "--cap-add", "SETUID",
            "--cap-add", "SETGID", "--cap-add", "KILL", "--sysctl",
            "net.ipv4.ip_forward="+forwarding, "-v", f"{gateway}:/gateway:ro", runtime, "-ec", """
            state=/var/lib/fortis/fortiswire
            mkdir -p "$state" /etc/fortis/firewall.d /usr/libexec/fortis /var/log
            chmod 711 "$state"
            cp /test/server.pem /test/server.key /test/ca.pem "$state/"
            chmod 600 "$state/server.key"
            echo "exit 10.10.0.1 10.10.0.2" >"$state/gateway.conf"
            cp /gateway /usr/libexec/fortis/fortiswired
            printf '#!/bin/sh\\nset -e\\nip addr add 10.10.0.1/32 dev lo\\nnft -f /base\\ntouch /run/booted\\n' >/usr/libexec/fortis/vm-start.sh
            chmod +x /usr/libexec/fortis/vm-start.sh
            exec /test/fortis-init
            """], text=True).strip()
        try:
            check("docker", "exec", cid, "sh", "-ec", """
              for i in $(seq 1 25);do test ! -f /run/booted || break; sleep .2;done
              test -f /run/booted
              marker=/etc/fortis/fortiswire.enabled
              listener() { grep -qi ':A0F2 ' /proc/net/udp; }
              off() {
                if listener || nft list chain inet fortis vpn_listen | grep -q 41202 ||
                   nft list chain ip fortis_vpn post | grep -q masquerade; then exit 1; fi
                nft list chain inet fortis input | grep -q 'policy drop'
                nft list chain inet fortis web_admission | grep -q web_new
              }
              on() {
                for i in $(seq 1 60); do listener && break; sleep .2; done
                listener
                test "$(nft list chain inet fortis vpn_listen | grep -c 41202)" = 1
                nft list chain ip fortis_vpn post | grep -q masquerade
              }
              off
              touch "$marker"
              if test "$(cat /proc/sys/net/ipv4/ip_forward)" = 0; then
                # Docker mounts this sysctl read-only. Verify rollback.
                sleep 3
                off
                exit 0
              fi
              on
              nft list chain inet fortis vpn_egress | grep -q '80, 443'
              kill -KILL "$(pidof fortiswired | tr ' ' '\n' | sort -n | head -1)"
              sleep 2
              off
              on
              rm "$marker"
              sleep 3
              off
              echo 'eth0 internet' >/etc/fortis/fortiswire.firewall
              touch "$marker"
              on
              nft list chain inet fortis vpn_egress | grep -q 'udp dport != 53'
              rm "$marker"
              sleep 3
              off
              test "$(cat /proc/sys/net/ipv4/ip_forward)" = 1
              """)
            if forwarding == "0":
                assert "IPv4 forwarding" in subprocess.check_output(
                    ["docker", "logs", cid], stderr=subprocess.STDOUT, text=True)
        except Exception:
            subprocess.run(["docker", "logs", cid])
            subprocess.run(["docker", "exec", cid, "cat", "/var/log/fortiswire.log"])
            raise
        finally:
            subprocess.run(["docker", "rm", "-f", cid], stdout=subprocess.DEVNULL)
print("Firewall transactions, rollback, restart, profile switch and disable passed")
