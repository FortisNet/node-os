#include "wireguard.h"
#include "wireguard_stats.h"

#include "native_control_support.h"
#include <arpa/inet.h>
#include <cstring>
#include <ctime>
#include <fstream>
#include <iostream>
#include <linux/capability.h>
#include <optional>
#include <set>
#include <sys/prctl.h>
#include <sys/socket.h>
#include <sys/syscall.h>
#include <sys/un.h>

namespace fortis::host::wireguard {
namespace {
namespace fs = std::filesystem;
using updates::AtomicFile;
using updates::Command;
using updates::Directory;
using updates::Integer;
using updates::NowMs;
using updates::Quote;
using updates::Read;
using updates::Require;
using updates::SteadyClock;

constexpr char kInterface[] = "fortis-wg0";
constexpr char kTable[] = "fortis_wireguard";
constexpr uid_t kNodeUser = 10001;
constexpr unsigned kMaxPeers = 128;
constexpr size_t kMaxRequest = 256;
constexpr size_t kMaxResponse = 96 * 1024;
// Consecutive failed readings of the kernel state, five seconds apart, before the helper rebuilds it.
constexpr unsigned kFailedSamples = 3;
constexpr std::string_view kSettingsPrefix = "FORTIS_NATIVE_WIREGUARD_";
constexpr std::array<std::string_view, 10> kSettings = {"ENDPOINT",      "ADDRESS",     "PORT",        "PEERS",
                                                        "LEASE_SECONDS", "UDP_PACKETS", "PEER_KBYTES", "TOTAL_KBYTES",
                                                        "NODE_MANAGED",  "FWMARK"};
constexpr std::array<std::string_view, 10> kShow = {
    "public-key", "listen-port",          "fwmark",    "peers", "endpoints", "allowed-ips", "latest-handshakes",
    "transfer",   "persistent-keepalive", "interfaces"};

class UnsupportedKernel : public std::runtime_error {
 public:
  UnsupportedKernel() : std::runtime_error("Linux WireGuard is unavailable in this kernel") {}
};

std::vector<std::string> Words(const std::string& text) {
  std::istringstream stream(text);
  std::vector<std::string> result;
  for (std::string word; stream >> word;) result.push_back(std::move(word));
  return result;
}

bool PublicKey(std::string_view value) {
  constexpr std::string_view alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
  return value.size() == 44 && value.back() == '=' &&
         value.substr(0, 43).find_first_not_of(alphabet) == std::string_view::npos &&
         alphabet.find(value[42]) % 4 == 0 && value.substr(0, 43).find_first_not_of('A') != std::string_view::npos;
}

bool Device(std::string_view value) {
  return value.size() == 26 &&
         value.find_first_not_of("0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz") ==
             std::string_view::npos;
}

struct Options {
  std::string endpoint;
  std::string prefix;
  unsigned port = 0;
  unsigned peer_limit = 0;
  unsigned lease_seconds = 0;
  unsigned udp_packets = 0;
  unsigned peer_kbytes = 0;
  unsigned total_kbytes = 0;
  unsigned https_port = 0;
  uint32_t fwmark = 0;
  bool delegated = false;
};

Options Configure(const std::map<std::string, std::string>& settings, unsigned https_port) {
  const auto value = [&](const char* key, const char* fallback) {
    const auto found = settings.find(std::string("FORTIS_NATIVE_WIREGUARD_") + key);
    return found == settings.end() ? std::string(fallback) : found->second;
  };
  const auto number = [&](const char* key, const char* fallback, unsigned maximum) {
    const auto parsed = static_cast<unsigned>(Integer(value(key, fallback), maximum));
    Require(parsed != 0, "WireGuard limits must be positive");
    return parsed;
  };
  auto address = value("ADDRESS", "10.247.172.1");
  in_addr parsed{};
  Require(inet_pton(AF_INET, address.c_str(), &parsed) == 1, "WireGuard address must be IPv4");
  const uint32_t ip = ntohl(parsed.s_addr);
  Require((ip & 255) == 1 && ((ip >> 24) == 10 || (ip >> 20) == 0xac1 || (ip >> 16) == 0xc0a8),
          "WireGuard address must be the first address in a private /24");
  auto endpoint = value("ENDPOINT", "");
  const auto colon = endpoint.rfind(':');
  Require(colon != std::string::npos && colon > 0 && colon <= 253 &&
              endpoint.substr(0, colon).find_first_not_of(
                  "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789.-") == std::string::npos &&
              Integer(std::string_view(endpoint).substr(colon + 1), 65535) != 0,
          "WireGuard requires an advertised hostname or IPv4 address and UDP port");
  Options options{.endpoint = std::move(endpoint),
                  .prefix = address.substr(0, address.rfind('.') + 1),
                  .port = number("PORT", "51820", 65535),
                  .peer_limit = number("PEERS", "32", kMaxPeers),
                  .lease_seconds = number("LEASE_SECONDS", "3600", 86400),
                  .udp_packets = number("UDP_PACKETS", "2000", 250000),
                  .peer_kbytes = number("PEER_KBYTES", "256", 100000),
                  .total_kbytes = number("TOTAL_KBYTES", "1024", 100000),
                  .https_port = https_port,
                  .fwmark = static_cast<uint32_t>(Integer(value("FWMARK", "0"), UINT32_MAX)),
                  .delegated = Integer(value("NODE_MANAGED", "0"), 1) != 0};
  return options;
}

void Tool(std::vector<std::string> command) {
  const std::string program = fs::path(command.front()).filename().string();
  if (Command(std::move(command), 3, kMaxResponse).exit != 0)
    throw std::runtime_error(program + " could not configure the WireGuard kernel interface or firewall");
}

std::string ReadTool(std::vector<std::string> command) {
  auto result = Command(std::move(command), 3, kMaxResponse);
  Require(result.exit == 0, "could not read WireGuard kernel state");
  return result.output;
}

std::optional<std::string> KeyMaterial(const fs::path& file) {
  struct stat info {};
  if (!file.is_absolute() || lstat(file.c_str(), &info) != 0 || !S_ISREG(info.st_mode) || info.st_uid != 0 ||
      (info.st_mode & 0777) != 0600 || info.st_size <= 0 || info.st_size > 64)
    return {};
  auto bytes = Read(file, 64);
  if (bytes.ends_with('\n')) bytes.pop_back();
  if (!PublicKey(bytes)) return {};
  return bytes + '\n';
}

bool NumericEndpoint(std::string_view endpoint) {
  auto separator = endpoint.rfind(':');
  if (separator == std::string_view::npos || separator == 0 || endpoint.size() > 64) return false;
  const auto port = endpoint.substr(separator + 1);
  unsigned parsed = 0;
  const auto number = std::from_chars(port.data(), port.data() + port.size(), parsed);
  if (number.ec != std::errc{} || number.ptr != port.data() + port.size() || !parsed || parsed > 65535) return false;
  const auto host = endpoint.substr(0, separator);
  in_addr ipv4{};
  if (!host.starts_with('[')) return inet_pton(AF_INET, std::string(host).c_str(), &ipv4) == 1;
  in6_addr ipv6{};
  return host.ends_with(']') && inet_pton(AF_INET6, std::string(host.substr(1, host.size() - 2)).c_str(), &ipv6) == 1;
}

bool OverlappingRoute(std::string_view route, uint32_t subnet) {
  const auto slash = route.find('/');
  const std::string address(route.substr(0, slash));
  in_addr parsed{};
  if (inet_pton(AF_INET, address.c_str(), &parsed) != 1) return false;
  const auto bits = slash == std::string_view::npos ? 32 : Integer(route.substr(slash + 1), 32);
  if (!bits) return false;  // The default route always covers the subnet.
  const auto shift = 32 - std::min<uint64_t>(bits, 24);
  return (ntohl(parsed.s_addr) >> shift) == (subnet >> shift);
}

sockaddr_un Address() {
  sockaddr_un address{};
  address.sun_family = AF_UNIX;
  static_assert(sizeof(kSocketPath) <= sizeof(address.sun_path));
  std::memcpy(address.sun_path, kSocketPath, sizeof(kSocketPath));
  return address;
}

void Timeout(int fd) {
  const timeval timeout{1, 0};
  Check(setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &timeout, sizeof(timeout)), "set WireGuard receive timeout");
  Check(setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &timeout, sizeof(timeout)), "set WireGuard send timeout");
}

// The time and reason of the last helper failure, or zero when there is none.
std::pair<uint64_t, std::string> ReadFailure(const fs::path& state) {
  try {
    const auto file = state / "last-failure";
    if (!fs::is_regular_file(file)) return {};
    const auto text = Read(file, 1024);
    const auto space = text.find(' ');
    if (space == std::string::npos) return {};
    auto reason = text.substr(space + 1);
    while (!reason.empty() && reason.back() == '\n') reason.pop_back();
    return {Integer(std::string_view(text).substr(0, space)), reason};
  } catch (const std::exception&) { return {}; }
}

class Kernel {
 public:
  Kernel(const fs::path& state, const Options& options, bool machine)
      : state_(state), options_(options), machine_(machine) {}
  Kernel(const Kernel&) = delete;
  Kernel& operator=(const Kernel&) = delete;
  ~Kernel() {
    if (!owns_interface_) return;
    // On a successful shutdown disable the link before taking away filtering.
    updates::interrupted = 0;
    try {
      Tool({"/sbin/ip", "link", "delete", kInterface});
      if (machine_) Nft("flush chain inet fortis wireguard_input\nflush chain inet fortis wireguard_output\n");
      (void)Command({"/usr/sbin/nft", "delete", "table", "inet", kTable}, 3);
    } catch (const std::exception&) { std::cerr << "WireGuard shutdown could not remove kernel state\n"; }
  }

  void Start() {
    const auto key = state_ / "server.key";
    if (!fs::exists(key)) AtomicFile(key, ReadTool({"/usr/bin/wg", "genkey"}) + "\n");
    struct stat mode {};
    Require(
        lstat(key.c_str(), &mode) == 0 && S_ISREG(mode.st_mode) && mode.st_uid == 0 && (mode.st_mode & 0777) == 0600,
        "WireGuard server key must belong to root with mode 0600");
    // Recover the fixed, exclusively owned interface after an interrupted
    // controller. Keep old filtering until after the link is down.
    if (Command({"/sbin/ip", "link", "show", "dev", kInterface}, 3).exit == 0)
      Tool({"/sbin/ip", "link", "delete", kInterface});
    in_addr subnet{};
    const std::string network = options_.prefix + "0";
    Require(inet_pton(AF_INET, network.c_str(), &subnet) == 1, "invalid WireGuard subnet");
    std::istringstream routes(ReadTool({"/sbin/ip", "-4", "route", "show"}));
    for (std::string line; std::getline(routes, line);) {
      const auto fields = Words(line);
      if (!fields.empty())
        Require(!OverlappingRoute(fields[0], ntohl(subnet.s_addr)), "WireGuard subnet overlaps an existing route");
    }
    const auto link = Command({"/sbin/ip", "link", "add", kInterface, "type", "wireguard"}, 3, 1024, {}, true);
    if (link.exit) {
      const auto failure = ClassifyLinkFailure(link.output);
      if (failure == LinkFailure::kUnsupported) throw UnsupportedKernel();
      Require(failure != LinkFailure::kPermission,
              "Linux refused to create the WireGuard interface; the host needs CAP_NET_ADMIN");
    }
    Require(link.exit == 0, "could not create WireGuard interface; check the network settings");
    owns_interface_ = true;
    Tool({"/sbin/ip", "-4", "addr", "add", options_.prefix + "1/24", "dev", kInterface});
    Tool({"/usr/bin/wg", "set", kInterface, "listen-port", std::to_string(options_.port), "fwmark",
          std::to_string(options_.fwmark), "private-key", key.string()});
    public_key_ = ReadTool({"/usr/bin/wg", "show", kInterface, "public-key"});
    Require(PublicKey(public_key_), "could not read WireGuard public key");
    SetupFirewall();
  }

  void Up() { Tool({"/sbin/ip", "link", "set", kInterface, "up"}); }

  bool Add(const std::string& key, unsigned address, uint64_t expiry) {
    if (expiry <= NowMs()) return false;
    const auto ip = options_.prefix + std::to_string(address);
    Tool({"/usr/bin/wg", "set", kInterface, "peer", key, "allowed-ips", ip + "/32"});
    if (expiry <= NowMs()) {
      Tool({"/usr/bin/wg", "set", kInterface, "peer", key, "remove"});
      return false;
    }
    const auto seconds = static_cast<time_t>(expiry / 1000);
    tm utc{};
    std::array<char, 32> timestamp{};
    Require(gmtime_r(&seconds, &utc) != nullptr &&
                std::strftime(timestamp.data(), timestamp.size(), "%Y-%m-%d %H:%M:%S", &utc) != 0,
            "could not format WireGuard expiry");
    const auto deadline = Quote(timestamp.data());
    const auto rate = std::to_string(options_.peer_kbytes);
    const auto counter = "drops_" + std::to_string(address);
    std::string rules = "add counter inet fortis_wireguard " + counter + "\n";
    for (const std::string_view direction : {"in", "out"}) {
      const auto chain = PeerChain(direction, address);
      const auto rule = "add rule inet fortis_wireguard " + chain;
      rules.append("add chain inet fortis_wireguard ").append(chain).append("\n");
      rules.append(rule).append(" meta time >= ").append(deadline).append(" drop\n");
      // The peer's own limit comes first. Only traffic within it may spend
      // the budget all peers share, so one peer over its limit cannot use up
      // the aggregate rate.
      rules.append(rule)
          .append(" limit rate over ")
          .append(rate)
          .append(" kbytes/second counter name ")
          .append(counter)
          .append(" counter name peer_dropped drop\n");
      rules.append(rule).append(" jump aggregate_").append(direction).append("\n");
      rules.append(rule).append(" accept\n");
      rules.append("add element inet fortis_wireguard peer_")
          .append(direction)
          .append(" { ")
          .append(ip)
          .append(" : jump ")
          .append(chain)
          .append(" }\n");
    }
    Nft(rules);
    return true;
  }

  void Remove(const std::string& key, unsigned address) {
    const auto ip = options_.prefix + std::to_string(address);
    std::string rules;
    for (const std::string_view direction : {"in", "out"}) {
      const auto chain = PeerChain(direction, address);
      rules += "delete element inet fortis_wireguard peer_" + std::string(direction) + " { " + ip + " }\n";
      rules += "flush chain inet fortis_wireguard " + chain + "\n";
      rules += "delete chain inet fortis_wireguard " + chain + "\n";
    }
    rules.append("delete counter inet fortis_wireguard drops_").append(std::to_string(address)).append("\n");
    Nft(rules);
    Tool({"/usr/bin/wg", "set", kInterface, "peer", key, "remove"});
  }

  // Forget a peer whose installation did not complete. The firewall part is
  // one transaction, so only the WireGuard entry can be left over.
  void Discard(const std::string& key) noexcept {
    try {
      (void)Command({"/usr/bin/wg", "set", kInterface, "peer", key, "remove"}, 3, kMaxResponse);
    } catch (const std::exception& error) {
      // Without a firewall entry the leftover peer can pass no traffic.
      std::cerr << "WireGuard peer entry was not removed: " << error.what() << '\n';
    }
  }

  const std::string& Key() const { return public_key_; }

  void Keepalive(const std::string& key, unsigned seconds) {
    Tool({"/usr/bin/wg", "set", kInterface, "peer", key, "persistent-keepalive", std::to_string(seconds)});
  }
  void PresharedKey(const std::string& key, const fs::path& file) {
    Tool({"/usr/bin/wg", "set", kInterface, "peer", key, "preshared-key", file.string()});
  }
  void Endpoint(const std::string& key, const std::string& endpoint) {
    Tool({"/usr/bin/wg", "set", kInterface, "peer", key, "endpoint", endpoint});
  }

 private:
  static std::string PeerChain(std::string_view direction, unsigned address) {
    return "lease_" + std::string(direction) + '_' + std::to_string(address);
  }

  void Nft(std::string_view rules) {
    const auto file = state_ / "nft-transaction";
    AtomicFile(file, rules, 0600, false);
    Tool({"/usr/sbin/nft", "-f", file.string()});
  }

  void SetupFirewall() {
    const auto total = std::to_string(options_.total_kbytes);
    const auto packets = std::to_string(options_.udp_packets);
    const auto https = std::to_string(options_.https_port);
    const auto address = options_.prefix + "1";
    std::string rules =
        // Start from an empty table whether or not one exists. `destroy table`
        // would say the same in one line but needs Linux 6.3.
        "add table inet fortis_wireguard\ndelete table inet fortis_wireguard\n"
        "table inet fortis_wireguard {\n"
        "  map peer_in { type ipv4_addr : verdict; size 128; }\n"
        "  map peer_out { type ipv4_addr : verdict; size 128; }\n"
        "  counter udp_dropped {}\n  counter peer_dropped {}\n  counter total_dropped {}\n"
        "  chain vpn_in {\n"
        "    type filter hook input priority -10; policy accept;\n"
        "    udp dport " +
        std::to_string(options_.port) + " limit rate over " + packets + "/second burst " +
        std::to_string(UdpBurst(options_.udp_packets)) +
        " packets counter name udp_dropped drop\n"
        "    iifname \"fortis-wg0\" ip daddr " +
        address + " tcp dport " + https +
        " ip saddr vmap @peer_in\n"
        "    iifname \"fortis-wg0\" drop\n"
        "  }\n  chain vpn_out {\n"
        "    type filter hook output priority -10; policy accept;\n"
        "    oifname \"fortis-wg0\" ip saddr " +
        address + " tcp sport " + https +
        " ip daddr vmap @peer_out\n"
        "    oifname \"fortis-wg0\" drop\n"
        "  }\n  chain vpn_forward {\n"
        "    type filter hook forward priority -10; policy accept;\n"
        "    iifname \"fortis-wg0\" drop\n    oifname \"fortis-wg0\" drop\n"
        "  }\n  chain aggregate_in {\n"
        "    limit rate over " +
        total +
        " kbytes/second counter name total_dropped drop\n"
        "  }\n  chain aggregate_out {\n"
        "    limit rate over " +
        total +
        " kbytes/second counter name total_dropped drop\n"
        "  }\n}\n";
    if (machine_) {
      rules +=
          "flush chain inet fortis wireguard_input\nflush chain inet fortis wireguard_output\n"
          "add rule inet fortis wireguard_input iifname \"fortis-wg0\" ip daddr " +
          address + " tcp dport " + https +
          " accept\n"
          "add rule inet fortis wireguard_input udp dport " +
          std::to_string(options_.port) +
          " accept\n"
          "add rule inet fortis wireguard_output ip saddr " +
          address + " tcp sport " + https + " accept\n";
    }
    Nft(rules);
  }

  const fs::path& state_;
  const Options& options_;
  bool machine_;
  bool owns_interface_ = false;
  std::string public_key_;
};

struct Lease {
  std::string key;
  uint64_t expiry = 0;
  unsigned address = 0;  // Zero denotes an approval that has not been claimed.
  unsigned keepalive = 0;
  std::string endpoint{};
  uint64_t handshake = 0;
  Traffic totals{};
  History history{};
};

using Counters = std::map<std::string, uint64_t>;

Counters ReadCounters() {
  const auto tokens = Words(ReadTool({"/usr/sbin/nft", "list", "counters", "table", "inet", kTable}));
  Counters result;
  for (size_t i = 0; i + 4 < tokens.size(); ++i)
    if (tokens[i] == "counter" && tokens[i + 2] == "{" && tokens[i + 3] == "packets")
      result.emplace(tokens[i + 1], Integer(tokens[i + 4], UINT64_MAX));
  return result;
}

template <typename Callback>
void EachPeerField(const char* field, Callback callback) {
  std::istringstream rows(ReadTool({"/usr/bin/wg", "show", kInterface, field}));
  for (std::string line; std::getline(rows, line);) {
    const auto words = Words(line);
    if (words.size() >= 2 && PublicKey(words.front())) callback(words);
  }
}

std::optional<unsigned> Number(std::string_view value, unsigned max) {
  unsigned result = 0;
  const auto parsed = std::from_chars(value.data(), value.data() + value.size(), result);
  if (parsed.ec != std::errc{} || parsed.ptr != value.data() + value.size() || result > max) return {};
  return result;
}

class Leases {
 public:
  Leases(const fs::path& state, const fs::path& published, const Options& options, Kernel& kernel)
      : file_(state / "peers"),
        published_(published / "wireguard.json"),
        history_file_(state / "history"),
        blocked_file_(state / "blocked"),
        options_(options),
        kernel_(kernel) {}

  void Restore() {
    if (fs::is_regular_file(history_file_)) history_.Restore(NowMs(), Read(history_file_, 256 * 1024));
    if (fs::is_regular_file(blocked_file_)) {
      for (const auto& id : Words(Read(blocked_file_, 32 * 1024)))
        if (Device(id) && blocked_.size() < 1024) blocked_.insert(id);
    }
    if (!fs::exists(file_)) return;
    // 128 leases with a keepalive and an IPv6 endpoint each need about 21 KB.
    std::istringstream stream(Read(file_, 64 * 1024));
    const auto now = NowMs();
    std::string rejected;
    for (std::string line; std::getline(stream, line);) {
      const auto fields = Words(line);
      if (fields.empty()) continue;
      // One record that cannot be used must not keep every other peer offline.
      Lease lease;
      try {
        Require((fields.size() >= 4 && fields.size() <= 6) && Device(fields[0]) && PublicKey(fields[1]),
                "invalid WireGuard lease file");
        lease.key = fields[1];
        lease.expiry = Integer(fields[2]);
        lease.address = static_cast<unsigned>(Integer(fields[3], kMaxPeers + 1));
        if (fields.size() >= 5) lease.keepalive = static_cast<unsigned>(Integer(fields[4], 65535));
        if (fields.size() == 6) lease.endpoint = fields[5];
        Require(lease.endpoint.empty() || NumericEndpoint(lease.endpoint), "invalid WireGuard peer endpoint");
        Require(lease.address != 1, "WireGuard lease uses the server address");
        // A block also ends the lease. This covers a helper that stopped
        // after saving the block and before removing the lease.
        if (lease.expiry <= now || blocked_.contains(fields[0])) {
          fs::remove(Secret(fields[0]));
          continue;
        }
        Require(peers_.size() < kMaxPeers && !peers_.contains(fields[0]) && !KeyUsed(lease.key) &&
                    (!lease.address || AddressFree(lease.address)),
                "conflicting WireGuard leases");
      } catch (const std::exception&) {
        if (updates::interrupted) throw;
        rejected.append(line).append("\n");
        continue;
      }
      const auto peer = peers_.emplace(fields[0], std::move(lease)).first;
      if (peer->second.address && Install(peer->first, peer->second) == Installed::kExpired) peers_.erase(peer);
    }
    if (!rejected.empty()) {
      AtomicFile(fs::path(file_.string() + ".rejected"), rejected);
      std::cerr << "WireGuard lease records that could not be used were moved to " << file_.string() << ".rejected\n";
    }
    Save();
  }

  void Expire() {
    const auto now = NowMs();
    if (std::none_of(peers_.begin(), peers_.end(), [&](const auto& row) { return row.second.expiry <= now; })) return;
    Sample(true);
    for (auto it = peers_.begin(); it != peers_.end();) {
      if (it->second.expiry > now) {
        ++it;
        continue;
      }
      if (it->second.address) kernel_.Remove(it->second.key, it->second.address);
      fs::remove(Secret(it->first));
      it = peers_.erase(it);
      history_.Record(now, Traffic{.expired = 1});
    }
    Save();
  }

  int PollTimeout() const {
    unsigned timeout = 1000;
    const auto now = NowMs();
    for (const auto& [device, lease] : peers_) {
      if (lease.expiry <= now) return 0;
      timeout = static_cast<unsigned>(std::min<uint64_t>(timeout, lease.expiry - now));
    }
    return static_cast<int>(timeout);
  }

  std::string Handle(uid_t uid, const std::vector<std::string>& words) {
    if (words.empty()) return "INVALID";
    const auto& op = words[0];
    if (uid == kNodeUser) {
      if (words.size() == 3 && op == "enroll" && Device(words[1]) && PublicKey(words[2]))
        return Enroll(words[1], words[2]);
      if (words.size() == 3 && op == "self" && Device(words[1])) return Detail(words[1], words[2], true);
      if (words.size() == 2 && op == "leave" && Device(words[1])) {
        if (!options_.delegated) return "DENIED";
        return Revoke(words[1]);
      }
      return "INVALID";
    }
    if (uid != 0) return "DENIED";
    if (words.size() == 1 && op == "status") return Status();
    if (words.size() == 1 && (op == "peers" || op == "peers-cached")) return List(op == "peers");
    if (words.size() == 1 && op == "reload") {
      updates::interrupted = 1;
      return "OK";
    }
    if (words.size() == 2 && (op == "block" || op == "unblock") && Device(words[1])) {
      if (op == "block") {
        if (blocked_.size() >= 1024 && !blocked_.contains(words[1])) return "FULL";
        blocked_.insert(words[1]);
      } else blocked_.erase(words[1]);
      std::string text;
      for (const auto& id : blocked_) text.append(id).append("\n");
      AtomicFile(blocked_file_, text);
      return op == "block" ? Revoke(words[1]) : "OK";
    }
    if (words.size() == 1 && op == "blocked") {
      std::string text = "[";
      for (const auto& id : blocked_) {
        if (text.size() > 1) text += ',';
        text += Quote(id);
      }
      return text + ']';
    }
    if (words.size() == 2 && op == "show" && std::find(kShow.begin(), kShow.end(), words[1]) != kShow.end()) {
      const auto raw = words[1] == "interfaces" ? ReadTool({"/usr/bin/wg", "show", "interfaces"})
                                                : ReadTool({"/usr/bin/wg", "show", kInterface, words[1]});
      return "{\"output\":" + Quote(raw) + "}";
    }
    if ((words.size() == 2 || words.size() == 3) && op == "peer" && Device(words[1]))
      return Detail(words[1], words.size() == 3 ? words[2] : "0", false);
    if (words.size() == 3 && op == "approve" && Device(words[1]) && PublicKey(words[2]))
      return Approve(words[1], words[2]);
    if (words.size() == 3 && op == "keepalive" && Device(words[1])) return SetKeepalive(words[1], words[2]);
    if (words.size() == 3 && op == "peer-endpoint" && Device(words[1]) && NumericEndpoint(words[2])) {
      const auto peer = peers_.find(words[1]);
      if (peer == peers_.end()) return "MISSING";
      peer->second.endpoint = words[2];
      Save();
      if (peer->second.address) kernel_.Endpoint(peer->second.key, words[2]);
      return "OK";
    }
    if (words.size() == 3 && op == "preshared-key" && Device(words[1])) return SetPresharedKey(words[1], words[2]);
    if (words.size() == 2 && op == "revoke" && Device(words[1])) return Revoke(words[1]);
    return "INVALID";
  }

  bool Sample(bool force = false) {
    const auto clock = SteadyClock::now();
    if (!force && clock < next_sample_) return sampled_;
    next_sample_ = clock + std::chrono::seconds(5);
    const auto now = NowMs();
    try {
      const auto counters = ReadCounters();
      std::map<std::string, Traffic> totals;
      std::map<std::string, uint64_t> handshakes;
      if (!peers_.empty()) {
        EachPeerField("transfer", [&](const auto& row) {
          if (row.size() == 3)
            totals.emplace(row[0], Traffic{.rx = Integer(row[1], UINT64_MAX), .tx = Integer(row[2], UINT64_MAX)});
        });
        EachPeerField("latest-handshakes", [&](const auto& row) { handshakes[row[0]] = Integer(row[1]); });
      }
      Traffic global{.udp = counters.at("udp_dropped"),
                     .peer = counters.at("peer_dropped"),
                     .total = counters.at("total_dropped")};
      Traffic delta = Delta(firewall_, global);
      unsigned configured = 0, recent = 0;
      for (auto& [device, lease] : peers_) {
        if (!lease.address) continue;
        ++configured;
        auto traffic = totals.at(lease.key);
        traffic.peer = counters.at("drops_" + std::to_string(lease.address));
        lease.handshake = handshakes.at(lease.key);
        if (lease.handshake && lease.handshake <= now / 1000 && now / 1000 - lease.handshake <= 180) ++recent;
        const auto peer_delta = Delta(lease.totals, traffic);
        lease.totals = traffic;
        lease.history.Record(now, peer_delta);
        delta.Add(Traffic{.rx = peer_delta.rx, .tx = peer_delta.tx});
        global.Add(Traffic{.rx = traffic.rx, .tx = traffic.tx});
      }
      firewall_ = global;
      history_.Record(now, delta, configured, recent, static_cast<unsigned>(peers_.size()), true);
      std::string report =
          "{\"enabled\":true,\"available\":true,\"kernelAvailable\":true,\"observedAtMs\":" + std::to_string(now) +
          ",\"bucketMs\":" + std::to_string(kBucketMs) + ",\"historyBuckets\":" + std::to_string(kHistoryBuckets) +
          ",\"configuredPeers\":" + std::to_string(configured) + ",\"recentPeers\":" + std::to_string(recent) +
          ",\"reservedSlots\":" + std::to_string(peers_.size()) +
          ",\"peerLimit\":" + std::to_string(options_.peer_limit) + ",\"rxBytes\":" + std::to_string(global.rx) +
          ",\"txBytes\":" + std::to_string(global.tx) + ",\"udpDrops\":" + std::to_string(global.udp) +
          ",\"peerDrops\":" + std::to_string(global.peer) + ",\"aggregateDrops\":" + std::to_string(global.total) +
          ",\"buckets\":" + history_.Json(now) + "}";
      observed_ = now;
      sampled_ = true;
      failed_samples_ = 0;
      // A full disk must not look like lost kernel state. The last report
      // carries its own timestamp and ages out in the UI.
      try {
        AtomicFile(published_, report, 0644, false);
        if (clock >= next_checkpoint_) {
          Checkpoint();
          next_checkpoint_ = clock + std::chrono::minutes(1);
        }
        unpublished_ = false;
      } catch (const std::exception& error) {
        if (!unpublished_) std::cerr << "WireGuard report was not written: " << error.what() << '\n';
        unpublished_ = true;  // Say it once, not every five seconds.
      }
    } catch (const std::exception&) {
      sampled_ = false;
      if (updates::interrupted) return false;
      // The counters, or a peer that has a lease, are missing from the
      // kernel: the firewall table was reloaded or a peer was removed by
      // hand. Stop so the supervisor starts a helper that rebuilds the
      // interface and the rules from the lease file.
      Require(++failed_samples_ < kFailedSamples, "WireGuard kernel state no longer matches the leases");
    }
    return sampled_;
  }

  void Checkpoint() const { AtomicFile(history_file_, history_.Save()); }

  // Why the previous helper stopped, for `fortis wireguard status`.
  void PreviousFailure(const fs::path& state) {
    const auto [at, reason] = ReadFailure(state);
    if (at) last_failure_ = "{\"atMs\":" + std::to_string(at) + ",\"reason\":" + Quote(reason) + "}";
  }

 private:
  fs::path Secret(const std::string& id) const { return file_.parent_path() / ("psk-" + id); }

  enum class Installed { kYes, kExpired, kFailed };

  // Put a claimed lease into the kernel and the firewall. When either
  // refuses, undo this one peer and turn the lease back into an unclaimed
  // approval with its deadline unchanged. The same key can claim it again,
  // and the other peers stay connected.
  Installed Install(const std::string& id, Lease& lease) {
    try {
      if (!kernel_.Add(lease.key, lease.address, lease.expiry)) return Installed::kExpired;
      ApplyPeerSettings(id, lease);
      return Installed::kYes;
    } catch (const std::exception& error) {
      if (updates::interrupted) throw;
      std::cerr << "WireGuard peer was not installed: " << error.what() << '\n';
      try {
        kernel_.Remove(lease.key, lease.address);
      } catch (const std::exception&) { kernel_.Discard(lease.key); }
      lease.address = 0;
      return Installed::kFailed;
    }
  }

  void ApplyPeerSettings(const std::string& id, const Lease& lease) {
    if (lease.keepalive) kernel_.Keepalive(lease.key, lease.keepalive);
    if (!lease.endpoint.empty()) kernel_.Endpoint(lease.key, lease.endpoint);
    const auto secret = Secret(id);
    if (fs::is_regular_file(secret)) kernel_.PresharedKey(lease.key, secret);
  }

  std::string SetPresharedKey(const std::string& id, const std::string& input) {
    const auto peer = peers_.find(id);
    if (peer == peers_.end()) return "MISSING";
    const auto target = Secret(id);
    if (input == "off") fs::remove(target);
    else {
      const auto data = KeyMaterial(input);
      if (!data) return "INVALID";
      AtomicFile(target, *data);
    }
    if (peer->second.address) kernel_.PresharedKey(peer->second.key, input == "off" ? fs::path("/dev/null") : target);
    return "OK";
  }

  void Save() const {
    std::string bytes;
    for (const auto& [id, lease] : peers_)
      bytes += id + ' ' + lease.key + ' ' + std::to_string(lease.expiry) + ' ' + std::to_string(lease.address) + ' ' +
               std::to_string(lease.keepalive) + (lease.endpoint.empty() ? "" : " " + lease.endpoint) + '\n';
    AtomicFile(file_, bytes);
  }

  bool KeyUsed(std::string_view key) const {
    return std::any_of(peers_.begin(), peers_.end(), [&](const auto& peer) { return peer.second.key == key; });
  }

  bool AddressFree(unsigned address) const {
    return std::none_of(peers_.begin(), peers_.end(), [&](const auto& peer) { return peer.second.address == address; });
  }

  std::string Approve(const std::string& id, const std::string& key) {
    if (blocked_.contains(id)) return "DENIED";
    const auto found = peers_.find(id);
    if (found != peers_.end()) return found->second.key == key ? "OK" : "CONFLICT";
    if (KeyUsed(key) || key == kernel_.Key()) return "CONFLICT";
    if (peers_.size() >= options_.peer_limit) return "FULL";
    const auto now = NowMs();
    const auto expiry = (now / 1000 + options_.lease_seconds) * 1000;
    fs::remove(Secret(id));
    peers_.emplace(id, Lease{key, expiry});
    Save();
    history_.Record(now, Traffic{.approved = 1});
    return "OK";
  }

  std::string Enroll(const std::string& id, const std::string& key) {
    if (blocked_.contains(id)) {
      history_.Record(NowMs(), Traffic{.refused = 1});
      return "DENIED";
    }
    if (options_.delegated && !peers_.contains(id)) {
      const auto approved = Approve(id, key);
      if (approved != "OK") {
        history_.Record(NowMs(), Traffic{.refused = 1});
        return approved;
      }
    }
    const auto found = peers_.find(id);
    const auto now = NowMs();
    if (found == peers_.end() || found->second.key != key || found->second.expiry <= now) {
      history_.Record(now, Traffic{.refused = 1});
      return "DENIED";
    }
    auto& lease = found->second;
    if (!lease.address) {
      for (unsigned address = 2; address <= kMaxPeers + 1; ++address) {
        if (!AddressFree(address)) continue;
        lease.address = address;
        break;
      }
      Require(lease.address != 0, "WireGuard address pool exhausted");
      Save();
      const auto installed = Install(id, lease);
      if (installed == Installed::kExpired) {
        peers_.erase(found);
        Save();
        return "DENIED";
      }
      if (installed == Installed::kFailed) {
        Save();
        return "UNAVAILABLE";
      }
    }
    return "{\"serverPublicKey\":" + Quote(kernel_.Key()) + ",\"endpoint\":" + Quote(options_.endpoint) +
           ",\"address\":" + Quote(options_.prefix + std::to_string(lease.address) + "/32") + ",\"allowedIps\":[" +
           Quote(options_.prefix + "1/32") + "],\"expiresAtMs\":" + std::to_string(lease.expiry) + "}";
  }

  std::string Revoke(const std::string& id) {
    const auto found = peers_.find(id);
    if (found == peers_.end()) return "OK";
    Sample(true);
    const auto address = found->second.address;
    const auto key = found->second.key;
    peers_.erase(found);
    Save();
    if (address) kernel_.Remove(key, address);
    fs::remove(Secret(id));
    history_.Record(NowMs(), Traffic{.revoked = 1});
    return "OK";
  }

  std::string SetKeepalive(const std::string& id, std::string_view value) {
    const auto seconds = Number(value, 65535);
    if (!seconds) return "INVALID";
    const auto peer = peers_.find(id);
    if (peer == peers_.end()) return "MISSING";
    peer->second.keepalive = *seconds;
    Save();
    if (peer->second.address) kernel_.Keepalive(peer->second.key, *seconds);
    return "OK";
  }

  std::string Status() const {
    const auto configured =
        std::count_if(peers_.begin(), peers_.end(), [](const auto& row) { return row.second.address; });
    return "{\"enabled\":true,\"kernelAvailable\":true,\"interface\":\"fortis-wg0\",\"publicKey\":" +
           Quote(kernel_.Key()) + ",\"endpoint\":" + Quote(options_.endpoint) +
           ",\"listenPort\":" + std::to_string(options_.port) + ",\"address\":" + Quote(options_.prefix + "1/24") +
           ",\"fwmark\":" + std::to_string(options_.fwmark) + ",\"httpsPort\":" + std::to_string(options_.https_port) +
           ",\"leaseSeconds\":" + std::to_string(options_.lease_seconds) +
           ",\"configuredPeers\":" + std::to_string(configured) +
           ",\"reservedSlots\":" + std::to_string(peers_.size()) +
           ",\"peerLimit\":" + std::to_string(options_.peer_limit) +
           ",\"udpPacketsPerSecond\":" + std::to_string(options_.udp_packets) +
           ",\"peerKbytesPerSecond\":" + std::to_string(options_.peer_kbytes) +
           ",\"totalKbytesPerSecond\":" + std::to_string(options_.total_kbytes) + ",\"lastFailure\":" + last_failure_ +
           ",\"nodeManaged\":" + (options_.delegated ? "true}" : "false}");
  }

  std::string PeerFields(std::string_view id, const Lease& lease) const {
    return "\"deviceId\":" + Quote(id) + ",\"publicKey\":" + Quote(lease.key) +
           ",\"address\":" + (lease.address ? Quote(options_.prefix + std::to_string(lease.address)) : "null") +
           ",\"expiresAtMs\":" + std::to_string(lease.expiry) +
           ",\"lastHandshake\":" + std::to_string(lease.handshake) + ",\"rxBytes\":" + std::to_string(lease.totals.rx) +
           ",\"txBytes\":" + std::to_string(lease.totals.tx) + ",\"peerDrops\":" + std::to_string(lease.totals.peer) +
           ",\"keepaliveSeconds\":" + std::to_string(lease.keepalive);
  }

  std::string List(bool force) {
    Sample(force);
    std::string result = "[";
    for (const auto& [id, lease] : peers_) {
      if (result.size() > 1) result += ',';
      result.append("{").append(PeerFields(id, lease)).append("}");
    }
    return result + ']';
  }

  std::string Detail(const std::string& id, std::string_view page_value, bool self) {
    const auto page = Number(page_value, kHistoryBuckets / kPeerPageSize - 1);
    if (!page) return "INVALID";
    const auto peer = peers_.find(id);
    if (peer == peers_.end() || (self && !peer->second.address)) return "MISSING";
    if (!Sample()) return "UNAVAILABLE";
    const auto& lease = peer->second;
    std::string report = "{" + PeerFields(id, lease);
    report += fs::is_regular_file(Secret(id)) ? ",\"hasPresharedKey\":true" : ",\"hasPresharedKey\":false";
    if (!self && lease.address) {
      std::string endpoint;
      EachPeerField("endpoints", [&](const auto& row) {
        if (row[0] == lease.key) endpoint = row[1];
      });
      report += ",\"remoteEndpoint\":" + Quote(endpoint);
      report += ",\"configuredEndpoint\":" + Quote(lease.endpoint);
    }
    return report + ",\"allowedIps\":[" +
           (lease.address ? Quote(options_.prefix + std::to_string(self ? 1 : lease.address) + "/32") : "") +
           "],\"observedAtMs\":" + std::to_string(observed_) + ",\"bucketMs\":" + std::to_string(kBucketMs) +
           ",\"historyBuckets\":" + std::to_string(kHistoryBuckets) + ",\"page\":" + std::to_string(*page) +
           ",\"pageSize\":" + std::to_string(kPeerPageSize) +
           ",\"buckets\":" + lease.history.Json(NowMs(), *page * kPeerPageSize, kPeerPageSize) + "}";
  }

  fs::path file_, published_, history_file_, blocked_file_;
  const Options& options_;
  Kernel& kernel_;
  std::map<std::string, Lease> peers_;
  std::set<std::string> blocked_;
  History history_;
  Traffic firewall_{};
  SteadyClock::time_point next_sample_{};
  SteadyClock::time_point next_checkpoint_{};
  bool sampled_ = false;
  bool unpublished_ = false;
  unsigned failed_samples_ = 0;
  uint64_t observed_ = 0;
  std::string last_failure_ = "null";
};

// From here on the helper only changes the interface, the firewall and files
// that root owns, so CAP_NET_ADMIN is the one capability it and the tools it
// runs still need. Root's other powers (reading any file, loading modules,
// tracing processes, mounting) are given up for good.
void DropPrivileges() {
  Check(prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0), "forbid new WireGuard helper privileges");
  // The bounding set is what a tool started as root gets back when it is
  // executed. Shrinking it needs CAP_SETPCAP, which a container may lack.
  bool bounded = true;
  for (int capability = 0; capability < 64; ++capability)
    if (capability != CAP_NET_ADMIN && prctl(PR_CAPBSET_READ, capability, 0, 0, 0) == 1 &&
        prctl(PR_CAPBSET_DROP, capability, 0, 0, 0) != 0)
      bounded = false;
  if (!bounded) std::cerr << "WireGuard helper could not shrink its capability bounding set\n";
  __user_cap_header_struct header{_LINUX_CAPABILITY_VERSION_3, 0};
  __user_cap_data_struct data[2]{};
  data[0].effective = data[0].permitted = 1u << CAP_NET_ADMIN;
  Check(static_cast<int>(syscall(SYS_capset, &header, data)), "reduce WireGuard helper capabilities");
}

// Keep the reason a helper stopped where the administrator can read it. The
// messages are fixed texts of this program and contain no key or token.
void RecordFailure(const fs::path& state, std::string_view reason) noexcept {
  try {
    AtomicFile(state / "last-failure", std::to_string(NowMs()) + ' ' + std::string(reason.substr(0, 512)) + '\n');
  } catch (const std::exception& error) {
    // The caller rethrows the failure itself, which reaches the log.
    std::cerr << "WireGuard failure was not recorded: " << error.what() << '\n';
  }
}

void Reply(int client, std::string_view message) { (void)send(client, message.data(), message.size(), MSG_NOSIGNAL); }

}  // namespace

void PrepareSocketDirectory() {
  Directory(kSocketDirectory, 0755);
  struct stat directory {};
  Check(lstat(kSocketDirectory, &directory), "inspect WireGuard socket directory");
  Require(S_ISDIR(directory.st_mode) && directory.st_uid == 0 && (directory.st_mode & 0022) == 0,
          "WireGuard socket directory must belong to root");
}

void Service::Stop() {
  if (pid_ <= 0) return;
  (void)kill(pid_, SIGTERM);
  while (waitpid(pid_, nullptr, 0) < 0 && errno == EINTR) {}
  pid_ = 0;
}

Service::~Service() { Stop(); }

void Service::Tick(bool enabled, const std::string& executable, const fs::path& config, std::string profile) {
  if (profile_ != profile) {
    Stop();
    retry_ = {};
    profile_ = std::move(profile);
  }
  if (!enabled) return Stop();
  if (pid_ > 0) {
    const auto exited = waitpid(pid_, nullptr, WNOHANG);
    if (!exited || (exited < 0 && errno == EINTR)) return;
    pid_ = 0;
    retry_ = SteadyClock::now() + std::chrono::seconds(5);
  }
  if (SteadyClock::now() < retry_) return;
  const auto parent = getpid();
  pid_ = fork();
  if (pid_ < 0) {
    std::cerr << "could not start WireGuard service\n";
    retry_ = SteadyClock::now() + std::chrono::seconds(5);
  }
  if (pid_ == 0) {
    (void)signal(SIGTERM, SIG_DFL);
    // The helper reads its settings from the configuration file. It gets a
    // fixed environment and none of the supervisor's variables.
    static char path[] = "PATH=/usr/sbin:/usr/bin:/sbin:/bin";
    static char zone[] = "TZ=UTC0";
    char* const environment[] = {path, zone, nullptr};
    if (prctl(PR_SET_PDEATHSIG, SIGTERM, 0, 0, 0) == 0 && getppid() == parent)
      execle(executable.c_str(), executable.c_str(), config.c_str(), "wireguard-service", static_cast<char*>(nullptr),
             environment);
    _exit(1);
  }
}

int Serve(const fs::path& state, const fs::path& published, const std::map<std::string, std::string>& settings,
          unsigned https_port, bool machine) {
  Require(geteuid() == 0, "WireGuard service requires a host administrator");
  // nft translates the formatted lease deadlines to real-time timestamps.
  Check(setenv("TZ", "UTC0", 1), "set UTC for WireGuard lease rules");
  Directory(state, 0700);
  PrepareSocketDirectory();
  const FileDescriptor lock(
      Check(open((state / "control.lock").c_str(), O_WRONLY | O_CREAT | O_NOFOLLOW | O_CLOEXEC, 0600),
            "open WireGuard control lock"));
  Check(flock(lock.get(), LOCK_EX | LOCK_NB), "WireGuard service already running");
  try {
    const auto options = Configure(settings, https_port);
    Kernel kernel(state, options, machine);
    kernel.Start();
    Leases leases(state, published, options, kernel);
    leases.PreviousFailure(state);
    leases.Restore();
    kernel.Up();
    AtomicFile(state / "kernel-available", "true");
    const FileDescriptor listener(
        Check(socket(AF_UNIX, SOCK_SEQPACKET | SOCK_NONBLOCK | SOCK_CLOEXEC, 0), "create WireGuard control socket"));
    const auto address = Address();
    if (unlink(kSocketPath) != 0 && errno != ENOENT) Check(-1, "remove stale WireGuard socket");
    Check(bind(listener.get(), reinterpret_cast<const sockaddr*>(&address), sizeof(address)),
          "bind WireGuard control socket");
    Check(chown(kSocketPath, 0, kNodeUser), "set WireGuard socket group");
    Check(chmod(kSocketPath, 0660), "set WireGuard socket permissions");
    Check(listen(listener.get(), 8), "listen on WireGuard socket");
    // Setup needed root's ownership change on the socket. Requests are
    // handled with less.
    DropPrivileges();
    while (!updates::interrupted) {
      leases.Expire();
      leases.Sample();
      pollfd waiting{listener.get(), POLLIN, 0};
      const int ready = poll(&waiting, 1, leases.PollTimeout());
      if (ready < 0 && errno != EINTR) Check(-1, "poll WireGuard control socket");
      if (ready <= 0) continue;
      const FileDescriptor client(accept4(listener.get(), nullptr, nullptr, SOCK_CLOEXEC));
      if (client.get() < 0) continue;
      ucred credential{};
      socklen_t size = sizeof(credential);
      if (getsockopt(client.get(), SOL_SOCKET, SO_PEERCRED, &credential, &size) != 0 || size != sizeof(credential) ||
          (credential.uid != 0 && credential.uid != kNodeUser)) {
        Reply(client.get(), "DENIED");
        continue;
      }
      Timeout(client.get());
      std::array<char, kMaxRequest> buffer{};
      const ssize_t n = recv(client.get(), buffer.data(), buffer.size(), MSG_TRUNC);
      if (n <= 0 || static_cast<size_t>(n) > buffer.size()) continue;
      try {
        leases.Expire();
        Reply(client.get(), leases.Handle(credential.uid, Words(std::string(buffer.data(), static_cast<size_t>(n)))));
      } catch (...) {
        Reply(client.get(), "UNAVAILABLE");
        throw;  // Tear down the interface and reconcile from the durable lease file.
      }
    }
    (void)unlink(kSocketPath);
    leases.Checkpoint();
    // An orderly stop is the operator's doing. Earlier failures are history.
    fs::remove(state / "last-failure");
    return 0;
  } catch (const UnsupportedKernel& error) {
    RecordFailure(state, error.what());
    AtomicFile(state / "kernel-available", "false");
    AtomicFile(published / "wireguard.json",
               "{\"enabled\":true,\"available\":false,\"kernelAvailable\":false,\"observedAtMs\":" +
                   std::to_string(NowMs()) + ",\"bucketMs\":300000,\"historyBuckets\":864,\"buckets\":[]}",
               0644, false);
    throw;
  } catch (const std::exception& error) {
    if (!updates::interrupted) RecordFailure(state, error.what());
    throw;
  }
}

std::string LastFailure(const fs::path& state) {
  const auto [at, reason] = ReadFailure(state);
  return at ? reason : std::string();
}

void PublishDashboard(const fs::path& state, const fs::path& published, bool enabled) {
  const auto page = published / "wireguard.html";
  static const auto markup = RenderWireGuardPage();
  if (!fs::is_regular_file(page) || Read(page, 64 * 1024) != markup) AtomicFile(page, markup, 0644, false);
  const auto report = published / "wireguard.json";
  if (fs::is_regular_file(report)) {
    std::ifstream source(report, std::ios::binary);
    std::array<char, 32> prefix{};
    source.read(prefix.data(), prefix.size());
    const std::string_view previous(prefix.data(), static_cast<size_t>(source.gcount()));
    if (previous.starts_with(enabled ? "{\"enabled\":true" : "{\"enabled\":false")) return;
  }
  const auto availability = state / "kernel-available";
  auto kernel = fs::is_regular_file(availability) ? Read(availability, 8) : "null";
  if (kernel != "true" && kernel != "false") kernel = "null";
  AtomicFile(report,
             std::string("{\"enabled\":") + (enabled ? "true" : "false") +
                 ",\"available\":false,\"kernelAvailable\":" + kernel + ",\"observedAtMs\":" + std::to_string(NowMs()) +
                 ",\"bucketMs\":300000,\"historyBuckets\":864,\"buckets\":[]}",
             0644, false);
}

std::string Request(const std::string& request) {
  const FileDescriptor socket_fd(Check(socket(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0), "create WireGuard client"));
  Timeout(socket_fd.get());
  const auto address = Address();
  Check(connect(socket_fd.get(), reinterpret_cast<const sockaddr*>(&address), sizeof(address)),
        "connect to WireGuard service");
  Require(send(socket_fd.get(), request.data(), request.size(), MSG_NOSIGNAL) == static_cast<ssize_t>(request.size()),
          "send WireGuard operator request");
  std::array<char, kMaxResponse> output{};
  const ssize_t count = recv(socket_fd.get(), output.data(), output.size(), MSG_TRUNC);
  Require(count > 0 && static_cast<size_t>(count) <= output.size(), "could not read WireGuard service response");
  return std::string(output.data(), static_cast<size_t>(count));
}

int Operator(int argc, char** argv) {
  Require(geteuid() == 0, "WireGuard operator commands require a host administrator");
  const std::string_view action = argc > 0 ? argv[0] : "";
  Require(((action == "status" || action == "peers" || action == "reload" || action == "blocked") && argc == 1) ||
              (action == "show" && argc == 2 &&
               std::find(kShow.begin(), kShow.end(), std::string_view(argv[1])) != kShow.end()) ||
              (action == "approve" && argc == 3 && Device(argv[1]) && PublicKey(argv[2])) ||
              (action == "keepalive" && argc == 3 && Device(argv[1]) && Number(argv[2], 65535)) ||
              (action == "peer-endpoint" && argc == 3 && Device(argv[1]) && NumericEndpoint(argv[2])) ||
              (action == "preshared-key" && argc == 3 && Device(argv[1])) ||
              (action == "peer" && (argc == 2 || argc == 3) && Device(argv[1])) ||
              ((action == "revoke" || action == "block" || action == "unblock") && argc == 2 && Device(argv[1])),
          "usage: fortis wireguard status|peers|peer DEVICE [PAGE]|approve DEVICE PUBLIC_KEY|revoke DEVICE|"
          "keepalive DEVICE SECONDS|peer-endpoint DEVICE IP:PORT|preshared-key DEVICE FILE|off|"
          "show FIELD|blocked|block DEVICE|unblock DEVICE|reload");
  std::string request(action);
  for (int i = 1; i < argc; ++i) request += std::string(" ") + argv[i];
  const auto response = Request(request);
  std::cout << response << '\n';
  return response == "OK" || response.starts_with('{') || response.starts_with('[') ? 0 : 1;
}

std::string Profile(const std::map<std::string, std::string>& settings) {
  std::string result;
  for (const auto& [name, value] : settings)
    if (name.starts_with(kSettingsPrefix)) result.append(name).append("=").append(value).append("\n");
  return result;
}

void SetOptions(const fs::path& config, int argc, char** argv, unsigned https_port) {
  const FileDescriptor lock(
      Check(open((config.string() + ".wireguard.lock").c_str(), O_CREAT | O_RDWR | O_NOFOLLOW | O_CLOEXEC, 0600),
            "open WireGuard configuration lock"));
  Check(flock(lock.get(), LOCK_EX), "lock WireGuard configuration");
  const auto prior = Read(config, 16384);
  auto settings = updates::KeyValues(prior, true);
  std::string key = "FORTIS_NATIVE_WIREGUARD";
  std::string value;
  if (argc == 1 && (std::string_view(argv[0]) == "on" || std::string_view(argv[0]) == "off"))
    value = std::string_view(argv[0]) == "on" ? "1" : "0";
  else {
    Require(argc == 3 && std::string_view(argv[0]) == "set" &&
                std::find(kSettings.begin(), kSettings.end(), std::string_view(argv[1])) != kSettings.end(),
            "usage: fortis wireguard on|off|set ENDPOINT|ADDRESS|PORT|PEERS|LEASE_SECONDS|UDP_PACKETS|PEER_KBYTES|"
            "TOTAL_KBYTES|NODE_MANAGED|FWMARK VALUE");
    key = std::string(kSettingsPrefix) + argv[1];
    value = argv[2];
  }
  settings[key] = value;
  // Permit configuring an off host before the operator supplies its endpoint.
  if (settings["FORTIS_NATIVE_WIREGUARD"] != "1" && !settings.contains("FORTIS_NATIVE_WIREGUARD_ENDPOINT"))
    settings["FORTIS_NATIVE_WIREGUARD_ENDPOINT"] = "localhost:51820";
  if (key != "FORTIS_NATIVE_WIREGUARD" || value == "1") (void)Configure(settings, https_port);
  std::istringstream original(prior);
  std::string replaced;
  for (std::string line; std::getline(original, line);)
    if (!line.starts_with(key + "=")) replaced.append(line).append("\n");
  replaced.append(key).append("=").append(value).append("\n");
  Require(replaced.size() <= 16384, "orchestrator configuration too large");
  AtomicFile(config, replaced);
}

void ReplaceServerKey(const fs::path& state, const char* source) {
  Directory(state, 0700);
  const auto data =
      source ? KeyMaterial(source) : std::optional<std::string>(ReadTool({"/usr/bin/wg", "genkey"}) + "\n");
  Require(data.has_value(), "expected an absolute root-owned mode-0600 file with a WireGuard key");
  AtomicFile(state / "server.key", *data);
}

}  // namespace fortis::host::wireguard
