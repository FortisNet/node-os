// SPDX-License-Identifier: Apache-2.0
#pragma once
#include <arpa/inet.h>
#include <fcntl.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <unistd.h>
#include <cerrno>
#include <csignal>
#include <cstdio>
#include <sstream>
#include <stdexcept>
#include <string>
#include <vector>

namespace vpn_firewall {
using std::string;
inline void Check(bool ok) {
  if (!ok) throw std::runtime_error("invalid VPN firewall profile");
}

// Only these chains belong to the gateway. A single nft transaction replaces
// their contents, without flushing host policy, counters or other workloads.
inline const string Clear =
    "flush chain inet fortis vpn_listen\n"
    "flush chain inet fortis vpn_forward\n"
    "flush chain inet fortis vpn_egress\n"
    "flush chain inet fortis vpn_divert\n"
    "flush chain inet fortis vpn_accelerator_in\n"
    "flush chain inet fortis vpn_accelerator_out\n"
    "flush set inet fortis vpn_accelerated\n"
    "flush chain ip fortis_vpn post\n";
inline const string Deny =
    "{ 0.0.0.0/8,10.0.0.0/8,100.64.0.0/10,127.0.0.0/8,169.254.0.0/16,"
    "172.16.0.0/12,192.0.0.0/24,192.0.2.0/24,192.88.99.0/24,192.168.0.0/16,"
    "198.18.0.0/15,198.51.100.0/24,203.0.113.0/24,224.0.0.0/3 }";

inline string Read(const char* name, const char* fallback = nullptr) {
  int fd = open(name, O_RDONLY | O_CLOEXEC | O_NOFOLLOW | O_NONBLOCK);
  if (fd < 0 && fallback && errno == ENOENT) return fallback;
  Check(fd >= 0);
  struct stat st{};
  char bytes[4097];
  bool safe = fstat(fd, &st) == 0 && S_ISREG(st.st_mode) && st.st_uid == 0 &&
              !(st.st_mode & 0022) && st.st_size > 0 && st.st_size <= 4096;
  auto n = safe ? read(fd, bytes, sizeof bytes) : -1;
  close(fd);
  Check(n > 0 && n == st.st_size);
  string result(bytes, n);
  Check(result.find('\0') == string::npos);
  return result;
}

inline void Address(const string& text) {
  in_addr a{};
  Check(inet_pton(AF_INET, text.c_str(), &a) == 1);
  const auto ip = ntohl(a.s_addr);
  Check(ip >> 24 && (ip >> 24) != 127 && (ip >> 24) < 224 &&
        (ip >> 8) != 0xc00002 && (ip >> 8) != 0xc63364);
}

inline string Sources(const string& list, const string& local) {
  std::istringstream parts(list);
  string ip, result;
  std::vector<string> seen;
  Check(!list.empty() && list.back() != ',');
  while (std::getline(parts, ip, ',')) {
    Address(ip);
    Check(ip != local && seen.size() < 4);
    for (const auto& prior : seen) Check(prior != ip);
    seen.push_back(ip);
    if (!result.empty()) result += ", ";
    result += ip;
  }
  return seen.size() == 1 ? result : "{ " + result + " }";
}

// The assignment the device sees stays on its original UDP listener. Each
// server-side adapter gets one exact address, including overflow adapters.
inline string Routes(unsigned count) {
  string result = "{ ";
  for (unsigned i = 0; i < count; ++i) {
    if (i) result += ", ";
    result += "\"fwpoint" + std::to_string(i) + "\" . ";
    result += i < 128 ? "192.0.2." + std::to_string(i ? i + 2 : 1)
                      : "198.51.100." + std::to_string(i - 127);
  }
  return result + " }";
}

// The TCP accelerator (fortiswired --accelerate) ends web connections from the
// tunnels on this host. These rules keep every limit the forward path has.
// The port, mark and user are fixed in its accelerator.hpp.
inline string Accelerator(const string& pairs, const string& uplink, const string& local) {
  const string add = "add rule inet fortis ";
  const string tunnel =
      "iifname . ip saddr " + pairs + " ip daddr != " + Deny + " ip daddr != " + local + " tcp dport { 80, 443 } ";
  const string fresh = tunnel + "tcp flags & (fin | syn | rst | ack) == syn ct state new ";
  const string mark = "meta mark set 0x46574143 ";
  // The process has no privileges, but its connections leave from the host
  // and skip the forward policy, so its own traffic is limited here.
  const string own = add + "vpn_accelerator_out meta skuid 65532 ";
  return
      // Connections it already holds.
      add + "vpn_divert " + tunnel + "socket transparent 1 " + mark + "accept\n" +
      // Over the limit a new connection is forwarded as usual.
      add + "vpn_divert " + fresh + "add @vpn_accelerated { ip saddr ct count over 128 } counter accept\n" +
      // Without a listener tproxy does not match, and forwarding applies too.
      add + "vpn_divert " + fresh + "tproxy ip to 127.0.0.1:19443 " + mark + "counter accept\n" + add +
      "vpn_accelerator_in " + tunnel + "meta mark 0x46574143 accept\n" + own + "oifname . ip daddr " + pairs +
      " tcp sport { 80, 443 } accept\n" + own + "oifname " + uplink + " ip daddr != " + Deny + " ip daddr != " + local +
      " tcp dport { 80, 443 } counter accept\n" + own + "counter drop\n";
}

enum class Layout { Native, LondonChroot };
inline string Render(const string& config, const string& profile, const string& channels,
                     Layout layout = Layout::Native, bool accelerate = false) {
  std::istringstream input(config), settings(profile);
  string mode, local, peer, nic, access, extra;
  Check(bool(input >> mode >> local) && config.size() <= 4096);
  if (mode == "private" || mode == "paid-private") return {};
  Check(mode == "exit" || mode == "paid-exit" || mode == "token-exit");
  Address(local);
  Check(bool(settings >> nic >> access) && !(settings >> extra) &&
        (access == "web" || access == "internet") && nic.size() <= 15 &&
        nic.find_first_not_of("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_.-") == string::npos &&
        !nic.starts_with("fwpoint") && !nic.starts_with("lo"));
  const auto uplink = "\"" + nic + "\"";
  // Older London hosts remove tagged rules by handle and own fw_exit.
  // Native VM images already have dedicated, initially empty chains.
  const bool legacy = layout == Layout::LondonChroot;
  const string end = legacy ? " comment \"fw-london-test\"\n" : "\n";
  const string listen = legacy ? "input " : "vpn_listen ";
  string rules = legacy
      ? "create table ip fw_exit\n"
        "add chain ip fw_exit post { type nat hook postrouting priority srcnat; policy accept; }\n"
        "insert rule inet fortis input iifname \"fwpoint*\" drop" + end
      : Clear;
  unsigned listeners = 0;
  while (input >> peer) {
    Check(++listeners <= 32);
    rules += "add rule inet fortis " + listen + "iifname " + uplink + " ip daddr " + local +
             " udp dport " + std::to_string(41201 + listeners);
    if (peer == "roam")
      rules += " ip saddr != " + Deny + " ct state new limit rate 40/second burst 16 packets";
    else
      rules += " ip saddr " + Sources(peer, local);
    rules += " counter accept" + end;
  }
  Check(listeners > 0);
  unsigned count = listeners;
  if (!channels.empty()) {
    Check(mode == "token-exit" && listeners == 32);
    Check(channels.size() <= 4);
    count = std::stoul(channels);
    Check(count >= 32 && count <= 256 && count % 16 == 0 && channels == std::to_string(count) + "\n");
  }
  // Use the provisioned ceiling. A lower admission limit leaves existing
  // sessions alive, so shrinking this set on a resize would break drains.
  const auto pairs = Routes(count);
  const string forward = legacy ? "add rule inet fortis forward " : "add rule inet fortis vpn_forward ";
  const string outbound = "oifname " + uplink + " iifname . ip saddr " + pairs;
  rules += forward + "iifname \"fwpoint*\" ip daddr " + Deny + " drop" + end;
  rules += forward + "iifname " + uplink + " oifname . ip daddr " + pairs +
           " ct state established counter accept" + end;
  if (!legacy) rules += forward + outbound + " jump vpn_egress\n";
  const string nat = legacy ? "fw_exit" : "fortis_vpn";
  rules += "add rule ip " + nat + " post " + outbound + " masquerade\n";
  const string exit = legacy ? forward + outbound + " " : "add rule inet fortis vpn_egress ";
  for (const auto* proto : {"udp", "tcp"})
    rules += exit + "ip daddr 1.1.1.1 " + proto + " dport 53 counter accept" + end;
  if (access == "internet") {
    rules += exit + "tcp dport != 53 counter accept" + end;
    rules += exit + "udp dport != 53 counter accept" + end;
  } else {
    rules += exit + "tcp dport { 80, 443 } counter accept" + end;
  }
  // Older London hosts have no chains for it.
  Check(!accelerate || !legacy);
  if (accelerate) rules += Accelerator(pairs, uplink, local);
  return rules;
}

inline bool Apply(const string& batch) {
  // Feed nft an anonymous file, never a shell command or writable pathname.
  int fd = memfd_create("fortis-vpn", MFD_CLOEXEC);
  if (fd < 0) return false;
  bool ready = write(fd, batch.data(), batch.size()) == ssize_t(batch.size()) && lseek(fd, 0, SEEK_SET) == 0;
  pid_t pid = ready ? fork() : -1;
  if (pid == 0) {
    if (dup2(fd, STDIN_FILENO) < 0 || fcntl(STDIN_FILENO, F_SETFD, 0) < 0) _exit(126);
    alarm(5);
    execl("/usr/sbin/nft", "nft", "-f", "-", nullptr);
    _exit(127);
  }
  close(fd);
  if (pid < 0) return false;
  int status{};
  while (waitpid(pid, &status, 0) < 0) if (errno != EINTR) return false;
  return WIFEXITED(status) && WEXITSTATUS(status) == 0;
}
}  // namespace vpn_firewall
