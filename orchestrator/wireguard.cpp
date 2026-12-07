#include "wireguard.h"
#include "wireguard_leases.h"
#include "wireguard_stats.h"

#include "native_control_support.h"
#include <arpa/inet.h>
#include <cstring>
#include <ctime>
#include <fstream>
#include <iostream>
#include <linux/capability.h>
#include <net/if.h>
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
constexpr size_t kMaxRequest = 256;
constexpr std::string_view kSettingsPrefix = "FORTIS_NATIVE_WIREGUARD_";
constexpr uint32_t kExitPacketMark = 0x40000000;
constexpr std::string_view kReservedExitNetworks =
    "0.0.0.0/8 10.0.0.0/8 100.64.0.0/10 127.0.0.0/8 169.254.0.0/16 172.16.0.0/12 "
    "192.0.0.0/24 192.0.2.0/24 192.88.99.0/24 192.168.0.0/16 198.18.0.0/15 "
    "198.51.100.0/24 203.0.113.0/24 224.0.0.0/3";
constexpr std::array<std::string_view, 18> kSettings = {"EXIT_IPV4",
                                                        "EXIT_UPLINK",
                                                        "EXIT_DNS",
                                                        "EXIT_BLOCKED_CIDRS",
                                                        "SUBNET_BITS",
                                                        "UDP_SOURCE_PACKETS",
                                                        "ENROLL_COOLDOWN",
                                                        "PUBLIC_MIN_PEERS",
                                                        "ENDPOINT",
                                                        "ADDRESS",
                                                        "PORT",
                                                        "PEERS",
                                                        "LEASE_SECONDS",
                                                        "UDP_PACKETS",
                                                        "PEER_KBYTES",
                                                        "TOTAL_KBYTES",
                                                        "NODE_MANAGED",
                                                        "FWMARK"};
class UnsupportedKernel : public std::runtime_error {
 public:
  UnsupportedKernel() : std::runtime_error("Linux WireGuard is unavailable in this kernel") {}
};

uint32_t Ipv4(const std::string& value) {
  in_addr address{};
  Require(value.find('\0') == std::string::npos && inet_pton(AF_INET, value.c_str(), &address) == 1,
          "WireGuard exit requires IPv4 addresses");
  return ntohl(address.s_addr);
}

std::pair<uint32_t, uint32_t> ExitNetwork(const std::string& value) {
  const auto slash = value.find('/');
  Require(slash != std::string::npos, "WireGuard exit exclusions require IPv4 CIDRs");
  const auto prefix = Integer(value.substr(slash + 1), 32);
  Require(prefix > 0, "WireGuard exit exclusions cannot cover the whole Internet");
  const auto mask = UINT32_MAX << (32 - prefix);
  const auto address = Ipv4(value.substr(0, slash));
  Require((address & mask) == address, "WireGuard exit exclusion has host bits set");
  return {address, mask};
}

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
  // A /24 holds 253 leases. A host with more needs a wider subnet, down to /16.
  const auto subnet_bits = static_cast<unsigned>(Integer(value("SUBNET_BITS", "24"), 24));
  Require(subnet_bits >= 16, "WireGuard subnet must be between /16 and /24");
  const uint32_t host_mask = (uint32_t{1} << (32 - subnet_bits)) - 1;
  Require((ip & host_mask) == 1 && ((ip >> 24) == 10 || (ip >> 20) == 0xac1 || (ip >> 16) == 0xc0a8),
          "WireGuard address must be the first address in a private subnet of the configured size");
  auto endpoint = value("ENDPOINT", "");
  const auto colon = endpoint.rfind(':');
  Require(colon != std::string::npos && colon > 0 && colon <= 253 &&
              endpoint.substr(0, colon).find_first_not_of(
                  "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789.-") == std::string::npos &&
              Integer(std::string_view(endpoint).substr(colon + 1), 65535) != 0,
          "WireGuard requires an advertised hostname or IPv4 address and UDP port");
  Options options{.endpoint = std::move(endpoint),
                  .gateway = ip,
                  .subnet_bits = subnet_bits,
                  .port = number("PORT", "51820", 65535),
                  .peer_limit = number("PEERS", "32", kMaxPeers),
                  .lease_seconds = number("LEASE_SECONDS", "3600", 86400),
                  .udp_packets = number("UDP_PACKETS", "2000", 250000),
                  .udp_source_packets = number("UDP_SOURCE_PACKETS", "1000", 250000),
                  .peer_kbytes = number("PEER_KBYTES", "256", 100000),
                  .total_kbytes = number("TOTAL_KBYTES", "1024", 100000),
                  .https_port = https_port,
                  .enroll_cooldown_seconds = static_cast<unsigned>(Integer(value("ENROLL_COOLDOWN", "60"), 86400)),
                  .public_min_peers = number("PUBLIC_MIN_PEERS", "3", kMaxPeers),
                  .fwmark = static_cast<uint32_t>(Integer(value("FWMARK", "0"), UINT32_MAX)),
                  .delegated = Integer(value("NODE_MANAGED", "0"), 1) != 0,
                  .exit_ipv4 = Integer(value("EXIT_IPV4", "0"), 1) != 0,
                  .exit_uplink = value("EXIT_UPLINK", ""),
                  .exit_dns = Words(value("EXIT_DNS", "")),
                  .exit_blocked = Words(value("EXIT_BLOCKED_CIDRS", ""))};
  Require(options.exit_dns.size() <= 2 && options.exit_blocked.size() <= 32, "too many WireGuard exit settings");
  for (const auto& cidr : options.exit_blocked) (void)ExitNetwork(cidr);
  if (!options.exit_uplink.empty())
    Require(options.exit_uplink.size() < IFNAMSIZ &&
                options.exit_uplink.find_first_not_of(
                    "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_.-") == std::string::npos &&
                options.exit_uplink != "lo" && options.exit_uplink != kInterface,
            "invalid WireGuard exit uplink");
  if (options.exit_ipv4) {
    Require(!options.exit_uplink.empty() && !options.exit_dns.empty(), "WireGuard exit needs an uplink and IPv4 DNS");
    Require((options.fwmark & kExitPacketMark) == 0, "WireGuard FWMARK uses the reserved exit bit");
  }
  auto blocked = Words(std::string(kReservedExitNetworks));
  blocked.insert(blocked.end(), options.exit_blocked.begin(), options.exit_blocked.end());
  for (const auto& dns : options.exit_dns) {
    const auto ip = Ipv4(dns);
    for (const auto& cidr : blocked) {
      const auto [address, mask] = ExitNetwork(cidr);
      Require((ip & mask) != address, "WireGuard exit DNS must be a permitted public IPv4 address");
    }
  }
  Require(options.peer_limit + 1 <= options.LastAddress(),
          "WireGuard subnet is too small for the peer limit; widen it with SUBNET_BITS or lower PEERS");
  return options;
}

// Removing an interface takes the kernel a few milliseconds per peer, so
// several seconds with a thousand of them. Cutting that short would leave
// the helper's start and stop racing a removal that is still going on.
constexpr unsigned kLinkDeleteSeconds = 120;

void Tool(std::vector<std::string> command, unsigned seconds = 3) {
  const std::string program = fs::path(command.front()).filename().string();
  if (Command(std::move(command), seconds, kMaxResponse).exit != 0)
    throw std::runtime_error(program + " could not configure the WireGuard kernel interface or firewall");
}

std::string ReadTool(std::vector<std::string> command, size_t limit = kMaxResponse, unsigned seconds = 3) {
  auto result = Command(std::move(command), seconds, limit);
  Require(result.exit == 0, "could not read WireGuard kernel state");
  return result.output;
}

// The first line of a small kernel file, or all of it up to `limit` bytes.
// Files under /proc report no size, so they are read as a stream.
std::string Slurp(const char* path, size_t limit, bool first_line = false) {
  std::ifstream in(path, std::ios::binary);
  std::string text;
  if (first_line) std::getline(in, text);
  else {
    text.resize(limit);
    in.read(text.data(), static_cast<std::streamsize>(limit));
    text.resize(static_cast<size_t>(in.gcount()));
  }
  return text;
}

bool OverlappingRoute(std::string_view route, uint32_t subnet, unsigned subnet_bits) {
  const auto slash = route.find('/');
  const std::string address(route.substr(0, slash));
  in_addr parsed{};
  if (inet_pton(AF_INET, address.c_str(), &parsed) != 1) return false;
  const auto bits = slash == std::string_view::npos ? 32 : Integer(route.substr(slash + 1), 32);
  if (!bits) return false;  // The default route always covers the subnet.
  const auto shift = 32 - std::min<uint64_t>(bits, subnet_bits);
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

template <typename Callback>
void EachPeerField(const char* field, Callback callback) {
  std::istringstream rows(ReadTool({"/usr/bin/wg", "show", kInterface, field}, 4 * 1024 * 1024));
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

class Kernel final : public KernelPort {
 public:
  Kernel(const fs::path& state, const Options& options, bool machine)
      : state_(state), options_(options), machine_(machine) {}
  Kernel(const Kernel&) = delete;
  Kernel& operator=(const Kernel&) = delete;
  ~Kernel() override {
    if (!owns_interface_) return;
    // On a successful shutdown disable the link before taking away filtering.
    updates::interrupted = 0;
    try {
      Tool({"/sbin/ip", "link", "delete", kInterface}, kLinkDeleteSeconds);
      if (machine_)
        Nft("flush chain inet fortis wireguard_input\nflush chain inet fortis wireguard_output\n"
            "flush chain inet fortis wireguard_forward\n");
      (void)Command({"/usr/sbin/nft", "delete", "table", "inet", kTable}, 30);
    } catch (const std::exception&) { std::cerr << "WireGuard shutdown could not remove kernel state\n"; }
  }

  void Start() {
    if (options_.exit_ipv4) {
      Require(machine_, "WireGuard IPv4 exit requires the native host firewall");
      Require(HasExitUplink(), "WireGuard exit uplink does not exist or is loopback");
      Require(Slurp("/proc/sys/net/ipv4/ip_forward", 8, true) == "1", "enable IPv4 forwarding on the host");
      for (const auto& resolver : options_.exit_dns) {
        const auto route = Words(ReadTool({"/sbin/ip", "-4", "route", "get", resolver}));
        const auto device = std::find(route.begin(), route.end(), "dev");
        Require(device != route.end() && std::next(device) != route.end() && *std::next(device) == options_.exit_uplink,
                "WireGuard exit DNS must be routed through the configured uplink");
      }
    }
    exit_connections_.clear();
    next_exit_check_ = {};
    const auto key = state_ / "server.key";
    if (!fs::exists(key)) AtomicFile(key, ReadTool({"/usr/bin/wg", "genkey"}) + "\n");
    struct stat mode {};
    Require(
        lstat(key.c_str(), &mode) == 0 && S_ISREG(mode.st_mode) && mode.st_uid == 0 && (mode.st_mode & 0777) == 0600,
        "WireGuard server key must belong to root with mode 0600");
    // Recover the fixed, exclusively owned interface after an interrupted
    // controller. Keep old filtering until after the link is down.
    if (Command({"/sbin/ip", "link", "show", "dev", kInterface}, 3).exit == 0)
      Tool({"/sbin/ip", "link", "delete", kInterface}, kLinkDeleteSeconds);
    in_addr subnet{};
    const std::string network = options_.Address(0);
    Require(inet_pton(AF_INET, network.c_str(), &subnet) == 1, "invalid WireGuard subnet");
    std::istringstream routes(ReadTool({"/sbin/ip", "-4", "route", "show"}));
    for (std::string line; std::getline(routes, line);) {
      const auto fields = Words(line);
      if (!fields.empty())
        Require(!OverlappingRoute(fields[0], ntohl(subnet.s_addr), options_.subnet_bits),
                "WireGuard subnet overlaps an existing route");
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
    Tool({"/sbin/ip", "-4", "addr", "add", options_.Address(1) + "/" + std::to_string(options_.subnet_bits), "dev",
          kInterface});
    Tool({"/usr/bin/wg", "set", kInterface, "listen-port", std::to_string(options_.port), "fwmark",
          std::to_string(options_.fwmark), "private-key", key.string()});
    public_key_ = ReadTool({"/usr/bin/wg", "show", kInterface, "public-key"});
    Require(PublicKey(public_key_), "could not read WireGuard public key");
    SetupFirewall();
    CheckExit();
  }

  void Up() { Tool({"/sbin/ip", "link", "set", kInterface, "up"}); }

  bool Add(const std::string& key, unsigned address, uint64_t expiry) override {
    if (expiry <= NowMs()) return false;
    const auto ip = options_.Address(address);
    // The peer entry comes first and the firewall entries second. The
    // firewall part is one transaction, so after a failure at either step
    // only the peer entry can be left, and it is removed before the caller
    // hears of the failure.
    try {
      Tool({"/usr/bin/wg", "set", kInterface, "peer", key, "allowed-ips", ip + "/32"});
      if (expiry <= NowMs()) {
        Tool({"/usr/bin/wg", "set", kInterface, "peer", key, "remove"});
        return false;
      }
      Nft(LeaseRules(ip, address, expiry));
    } catch (const std::exception&) {
      if (!Discard(key)) {
        Close();
        throw UncertainKernelState("a WireGuard peer entry could not be removed after a failed installation");
      }
      throw;
    }
    return true;
  }

  void Remove(const std::string& key, unsigned address) override {
    const auto ip = options_.Address(address);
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
    exit_connections_.erase(address);
  }

  const std::string& Key() const override { return public_key_; }
  bool ExitReady() const override { return exit_ready_; }

  void CheckExit() {
    if (!options_.exit_ipv4) return;
    const auto now = SteadyClock::now();
    if (now < next_exit_check_) return;
    next_exit_check_ = now + std::chrono::seconds(1);
    exit_ready_ = false;
    try {
      Require(Slurp("/proc/sys/net/ipv4/ip_forward", 8, true) == "1" && HasExitUplink(),
              "WireGuard exit forwarding or uplink is unavailable");
      for (const auto& [table, chain] :
           {std::pair{"fortis", "wireguard_forward_reset"}, std::pair{"fortis", "wireguard_forward"},
            std::pair{kTable, "vpn_forward"}, std::pair{kTable, "exit_nat"}}) {
        const auto rules = ReadTool({"/usr/sbin/nft", "list", "chain", "inet", table, chain});
        Require(rules.find("fortis-exit") != std::string::npos, "WireGuard exit firewall rules are missing");
      }
      const auto native_forward = ReadTool({"/usr/sbin/nft", "list", "chain", "inet", "fortis", "forward"});
      Require(native_forward.find("policy drop") != std::string::npos &&
                  native_forward.find("iifname \"fortis-wg0\" jump wireguard_forward") != std::string::npos &&
                  native_forward.find("oifname \"fortis-wg0\" jump wireguard_forward") != std::string::npos,
              "WireGuard exit requires the native default-drop forward hook");
      exit_ready_ = true;
    } catch (const std::exception&) {
      Close();
      throw;
    }
  }

  void Keepalive(const std::string& key, unsigned seconds) override {
    Tool({"/usr/bin/wg", "set", kInterface, "peer", key, "persistent-keepalive", std::to_string(seconds)});
  }
  void PresharedKey(const std::string& key, const fs::path& file) override {
    Tool({"/usr/bin/wg", "set", kInterface, "peer", key, "preshared-key", file.string()});
  }
  void Endpoint(const std::string& key, const std::string& endpoint) override {
    Tool({"/usr/bin/wg", "set", kInterface, "peer", key, "endpoint", endpoint});
  }

  bool AddAll(const std::vector<BatchPeer>& peers) override {
    const auto file = state_ / "wg-batch";
    try {
      std::string config, rules;
      for (const auto& peer : peers) {
        const auto ip = options_.Address(peer.address);
        config.append("[Peer]\nPublicKey = ").append(peer.key).append("\nAllowedIPs = ").append(ip).append("/32\n");
        if (peer.keepalive) config.append("PersistentKeepalive = ").append(std::to_string(peer.keepalive)).append("\n");
        if (!peer.endpoint.empty()) config.append("Endpoint = ").append(peer.endpoint).append("\n");
        if (!peer.preshared_key.empty()) config.append("PresharedKey = ").append(Read(peer.preshared_key, 64));
        if (config.back() != '\n') config += '\n';
        rules += LeaseRules(ip, peer.address, peer.expiry);
      }
      // The file can hold preshared keys. It exists only for this one call.
      AtomicFile(file, config, 0600, false);
      const auto added = Command({"/usr/bin/wg", "addconf", kInterface, file.string()}, 30, kMaxResponse).exit;
      fs::remove(file);
      Require(added == 0, "wg refused the saved peers");
      Nft(rules, 30);
      return true;
    } catch (const std::exception& error) {
      fs::remove(file);
      if (updates::interrupted) throw;
      std::cerr << "WireGuard peers were not installed together: " << error.what() << '\n';
      // Start over with an empty interface and table, so nothing of the batch is left.
      Tool({"/sbin/ip", "link", "delete", kInterface}, kLinkDeleteSeconds);
      owns_interface_ = false;
      Start();
      return false;
    }
  }

  void Extend(const std::string&, unsigned address, uint64_t expiry) override {
    Nft(LeaseRules(options_.Address(address), address, expiry, false));
  }

  void Relimit(const std::vector<BatchPeer>& peers) override {
    std::string rules =
        "flush chain inet fortis_wireguard vpn_in\n" + Lines("add rule inet fortis_wireguard vpn_in ", InputRules());
    for (const char* chain : {"aggregate_in", "aggregate_out"})
      rules.append("flush chain inet fortis_wireguard ")
          .append(chain)
          .append("\nadd rule inet fortis_wireguard ")
          .append(chain)
          .append(" ")
          .append(AggregateRule())
          .append("\n");
    for (const auto& peer : peers)
      rules += LeaseRules(options_.Address(peer.address), peer.address, peer.expiry, false);
    // One transaction: the kernel switches from the old rules to the new
    // ones at once, and a refusal leaves the old ones in force.
    Nft(rules, 30);
  }

  std::string PolicyText() override {
    // A thousand leases print about a megabyte of chains.
    return ReadTool({"/usr/sbin/nft", "list", "table", "inet", kTable}, 16 * 1024 * 1024, 10);
  }
  std::string CountersText() override {
    return ReadTool({"/usr/sbin/nft", "list", "counters", "table", "inet", kTable}, 4 * 1024 * 1024);
  }
  std::string MapsText() override {
    return ReadTool({"/usr/sbin/nft", "list", "maps", "table", "inet", kTable}, 4 * 1024 * 1024);
  }
  HostReading ReadHost() override {
    HostReading reading;
    try {
      ParseProcStat(Slurp("/proc/stat", 512, true), &reading);
      ParseSnmpUdp(Slurp("/proc/net/snmp", 16 * 1024), &reading);
      ParseSoftnet(Slurp("/proc/net/softnet_stat", 64 * 1024), &reading);
      const auto counter = [](const char* name) {
        const auto text = Slurp((std::string("/sys/class/net/fortis-wg0/statistics/") + name).c_str(), 32);
        uint64_t value = 0;
        (void)std::from_chars(text.data(), text.data() + text.size(), value);
        return value;
      };
      reading.rx_packets = counter("rx_packets");
      reading.tx_packets = counter("tx_packets");
      reading.rx_dropped = counter("rx_dropped");
      reading.tx_dropped = counter("tx_dropped");
      reading.rx_errors = counter("rx_errors");
      reading.tx_errors = counter("tx_errors");
    } catch (const std::exception& error) {
      std::cerr << "WireGuard host counters were not read: " << error.what() << '\n';
    }
    return reading;
  }
  std::string InputChainText() override {
    auto result = Command({"/usr/sbin/nft", "list", "chain", "inet", kTable, "vpn_in"}, 3, kMaxResponse);
    return result.exit == 0 ? result.output : std::string();
  }
  std::map<std::string, PeerReading> ReadPeers() override {
    std::map<std::string, PeerReading> peers;
    EachPeerField("transfer", [&](const auto& row) {
      if (row.size() == 3) {
        peers[row[0]].rx = Integer(row[1], UINT64_MAX);
        peers[row[0]].tx = Integer(row[2], UINT64_MAX);
      }
    });
    EachPeerField("latest-handshakes", [&](const auto& row) { peers[row[0]].handshake = Integer(row[1]); });
    return peers;
  }
  std::string ObservedEndpoint(const std::string& key) override {
    std::string endpoint;
    EachPeerField("endpoints", [&](const auto& row) {
      if (row[0] == key) endpoint = row[1];
    });
    return endpoint;
  }
  std::string Show(const std::string& field) override {
    return field == "interfaces" ? ReadTool({"/usr/bin/wg", "show", "interfaces"})
                                 : ReadTool({"/usr/bin/wg", "show", kInterface, field});
  }
  void Close() noexcept override {
    try {
      (void)Command({"/sbin/ip", "link", "set", kInterface, "down"}, 3);
    } catch (const std::exception& error) {
      std::cerr << "WireGuard interface was not taken down: " << error.what() << '\n';
    }
  }

  // The per-sender sets have no expiring entries. Empty them now and then so
  // that senders seen once do not fill them.
  void Housekeeping() {
    const auto now = SteadyClock::now();
    if (now < next_flush_) return;
    next_flush_ = now + std::chrono::minutes(1);
    try {
      (void)Command(
          {"/usr/sbin/nft", "flush set inet fortis_wireguard udp_ipv4; flush set inet fortis_wireguard udp_ipv6"}, 3);
    } catch (const std::exception& error) {
      std::cerr << "WireGuard sender sets were not emptied: " << error.what() << '\n';
    }
  }

 private:
  bool HasExitUplink() const {
    const auto type = "/sys/class/net/" + options_.exit_uplink + "/type";
    const auto hardware = Slurp(type.c_str(), 8, true);
    return if_nametoindex(options_.exit_uplink.c_str()) != 0 && !hardware.empty() && hardware != "772";
  }

  static std::string PeerChain(std::string_view direction, unsigned address) {
    return "lease_" + std::string(direction) + '_' + std::to_string(address);
  }

  // True when the peer entry is known to be gone.
  bool Discard(const std::string& key) noexcept {
    try {
      return Command({"/usr/bin/wg", "set", kInterface, "peer", key, "remove"}, 3, kMaxResponse).exit == 0;
    } catch (const std::exception& error) {
      std::cerr << "WireGuard peer entry was not removed: " << error.what() << '\n';
      return false;
    }
  }

  // The rules of one lease. For a new lease they create its counter, chains
  // and map entries. For an installed one (`fresh` false) they empty its
  // chains and fill them again, which is how a deadline or a rate changes
  // without the peer leaving the maps.
  std::string ExitPair(bool incoming) const {
    const auto uplink = Quote(options_.exit_uplink);
    return incoming ? "iifname \"fortis-wg0\" oifname " + uplink : "iifname " + uplink + " oifname \"fortis-wg0\"";
  }

  // Connection tracking can outlive a lease and its address can be reused.
  // Never reuse the connection mark, even across a helper restart.
  uint32_t NewConnectionMark() {
    if (next_connmark_ == connmark_end_) {
      const auto file = state_ / "next-exit-connection";
      const auto first = fs::exists(file) ? Integer(Read(file, 32), UINT32_MAX) : 1;
      Require(first && first <= UINT32_MAX - 4096, "WireGuard exit connection marks exhausted");
      next_connmark_ = static_cast<uint32_t>(first);
      connmark_end_ = next_connmark_ + 4096;
      AtomicFile(file, std::to_string(connmark_end_));
    }
    return next_connmark_++;
  }

  std::string LeaseRules(const std::string& ip, unsigned address, uint64_t expiry, bool fresh = true) {
    if (options_.exit_ipv4 && fresh) exit_connections_[address] = NewConnectionMark();
    const auto seconds = static_cast<time_t>(expiry / 1000);
    tm utc{};
    std::array<char, 32> timestamp{};
    Require(gmtime_r(&seconds, &utc) != nullptr &&
                std::strftime(timestamp.data(), timestamp.size(), "%Y-%m-%d %H:%M:%S", &utc) != 0,
            "could not format WireGuard expiry");
    const auto deadline = Quote(timestamp.data());
    const auto rate = std::to_string(options_.peer_kbytes);
    const auto counter = "drops_" + std::to_string(address);
    std::string rules = fresh ? "add counter inet fortis_wireguard " + counter + "\n" : std::string();
    for (const std::string_view direction : {"in", "out"}) {
      const auto chain = PeerChain(direction, address);
      const auto rule = "add rule inet fortis_wireguard " + chain;
      rules.append(fresh ? "add chain inet fortis_wireguard " : "flush chain inet fortis_wireguard ")
          .append(chain)
          .append("\n");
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
      if (options_.exit_ipv4) {
        const bool incoming = direction == "in";
        const auto pair = ExitPair(incoming);
        const auto connection = std::to_string(exit_connections_.at(address));
        if (incoming)
          rules.append(rule)
              .append(" ")
              .append(pair)
              .append(" ct state new ct direction original ct mark 0 ct mark set ")
              .append(connection)
              .append("\n");
        rules.append(rule)
            .append(" ")
            .append(pair)
            .append(" ct mark ")
            .append(connection)
            .append(" meta mark set meta mark | ")
            .append(std::to_string(kExitPacketMark))
            .append(" accept\n");
        rules.append(rule).append(" ").append(pair).append(" drop\n");
      }
      rules.append(rule).append(" accept\n");
      if (!fresh) continue;
      rules.append("add element inet fortis_wireguard peer_")
          .append(direction)
          .append(" { ")
          .append(ip)
          .append(" : jump ")
          .append(chain)
          .append(" }\n");
    }
    return rules;
  }

  void Nft(std::string_view rules, unsigned seconds = 3) {
    const auto file = state_ / "nft-transaction";
    AtomicFile(file, rules, 0600, false);
    Require(Command({"/usr/sbin/nft", "-f", file.string()}, seconds, kMaxResponse).exit == 0,
            "nft could not configure the WireGuard firewall");
  }

  // The rules of the input chain, in order. The per-sender limits come
  // first, then the limit all senders share, then the lease lookup and the
  // drop of everything else from the tunnel.
  std::vector<std::string> InputRules() const {
    const auto port = std::to_string(options_.port);
    const auto source = std::to_string(options_.udp_source_packets);
    const auto source_burst = std::to_string(UdpBurst(options_.udp_source_packets));
    return {"udp dport " + port + " update @udp_ipv4 { ip saddr limit rate over " + source + "/second burst " +
                source_burst + " packets } counter name udp_dropped drop",
            "udp dport " + port + " update @udp_ipv6 { ip6 saddr limit rate over " + source + "/second burst " +
                source_burst + " packets } counter name udp_dropped drop",
            "udp dport " + port + " limit rate over " + std::to_string(options_.udp_packets) + "/second burst " +
                std::to_string(UdpBurst(options_.udp_packets)) + " packets counter name udp_dropped drop",
            "iifname \"fortis-wg0\" ip daddr " + options_.Address(1) + " tcp dport " +
                std::to_string(options_.https_port) + " ip saddr vmap @peer_in",
            "iifname \"fortis-wg0\" drop"};
  }
  std::string AggregateRule() const {
    return "limit rate over " + std::to_string(options_.total_kbytes) +
           " kbytes/second counter name total_dropped drop";
  }
  static std::string Lines(std::string_view prefix, const std::vector<std::string>& rules) {
    std::string text;
    for (const auto& rule : rules) text.append(prefix).append(rule).append("\n");
    return text;
  }

  void SetupFirewall() {
    const auto https = std::to_string(options_.https_port);
    const auto address = options_.Address(1);
    std::vector<std::string> forward;
    std::string exit_table;
    if (options_.exit_ipv4) {
      const auto outbound = ExitPair(true);
      const auto inbound = ExitPair(false);
      forward = {outbound +
                     " ip daddr != @exit_blocked ct state { new, established, related }"
                     " ip saddr vmap @peer_in comment \"fortis-exit\"",
                 inbound + " ct state { established, related } ip daddr vmap @peer_out"};
      exit_table = "  set exit_blocked { type ipv4_addr; flags interval; auto-merge; elements = { ";
      auto networks = Words(std::string(kReservedExitNetworks));
      networks.insert(networks.end(), options_.exit_blocked.begin(), options_.exit_blocked.end());
      for (const auto& cidr : networks) exit_table += cidr + ", ";
      exit_table.resize(exit_table.size() - 2);
      exit_table += " } }\n  chain exit_nat {\n    type nat hook postrouting priority srcnat; policy accept;\n    " +
                    outbound + " ip saddr " + options_.Address(0) + "/" + std::to_string(options_.subnet_bits) +
                    " masquerade comment \"fortis-exit\"\n  }\n";
    }
    std::string rules =
        // Start from an empty table whether or not one exists. `destroy table`
        // would say the same in one line but needs Linux 6.3.
        "add table inet fortis_wireguard\ndelete table inet fortis_wireguard\n"
        "table inet fortis_wireguard {\n"
        "  map peer_in { type ipv4_addr : verdict; size 4096; }\n"
        "  map peer_out { type ipv4_addr : verdict; size 4096; }\n"
        // One entry per sending address, so a single sender cannot use up
        // the budget of the listener. The entries never expire by themselves:
        // the helper empties the sets once a minute. A full set stops
        // matching, and the shared limit below still applies.
        "  set udp_ipv4 { type ipv4_addr; flags dynamic; size 4096; }\n"
        "  set udp_ipv6 { type ipv6_addr; flags dynamic; size 4096; }\n"
        "  counter udp_dropped {}\n  counter peer_dropped {}\n  counter total_dropped {}\n"
        "  chain vpn_in {\n"
        "    type filter hook input priority -10; policy accept;\n" +
        Lines("    ", InputRules()) +
        "  }\n  chain vpn_out {\n"
        "    type filter hook output priority -10; policy accept;\n"
        "    oifname \"fortis-wg0\" ip saddr " +
        address + " tcp sport " + https +
        " ip daddr vmap @peer_out\n"
        "    oifname \"fortis-wg0\" drop\n"
        "  }\n  chain vpn_forward {\n"
        "    type filter hook forward priority -10; policy accept;\n" +
        Lines("    ", forward) +
        "    iifname \"fortis-wg0\" drop\n    oifname \"fortis-wg0\" drop\n"
        "  }\n" +
        exit_table + "  chain aggregate_in {\n    " + AggregateRule() + "\n  }\n  chain aggregate_out {\n    " +
        AggregateRule() + "\n" + "  }\n}\n";
    if (machine_) {
      rules +=
          "flush chain inet fortis wireguard_input\nflush chain inet fortis wireguard_output\n"
          "add chain inet fortis wireguard_forward\n"
          "flush chain inet fortis wireguard_forward\n"
          "add rule inet fortis wireguard_input iifname \"fortis-wg0\" ip daddr " +
          address + " tcp dport " + https +
          " accept\n"
          "add rule inet fortis wireguard_input udp dport " +
          std::to_string(options_.port) +
          " accept\n"
          "add rule inet fortis wireguard_output ip saddr " +
          address + " tcp sport " + https + " accept\n";
      if (options_.exit_ipv4) {
        const auto prefix = "add rule inet fortis wireguard_forward meta nfproto ipv4 meta mark & " +
                            std::to_string(kExitPacketMark) + " != 0 ";
        rules += prefix + ExitPair(true) + " accept comment \"fortis-exit\"\n";
        rules += prefix + ExitPair(false) + " ct state { established, related } accept\n";
      }
    }
    Nft(rules);
  }

  const fs::path& state_;
  const Options& options_;
  bool machine_;
  bool owns_interface_ = false;
  bool exit_ready_ = false;
  uint32_t next_connmark_ = 0, connmark_end_ = 0;
  std::map<unsigned, uint32_t> exit_connections_;
  std::string public_key_;
  SteadyClock::time_point next_flush_{};
  SteadyClock::time_point next_exit_check_{};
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
    // A running helper is asked to take the new settings in place. It
    // agrees when none of them needs a new interface or new firewall rules,
    // and then every peer keeps its session.
    bool applied = false;
    if (enabled && pid_ > 0) {
      try {
        applied = Request("reconfigure") == "OK";
      } catch (const std::exception&) { applied = false; }
    }
    if (!applied) {
      Stop();
      retry_ = {};
    }
    profile_ = std::move(profile);
  }
  if (!enabled) return Stop();
  if (pid_ > 0) {
    int status = 0;
    const auto exited = waitpid(pid_, &status, WNOHANG);
    if (!exited || (exited < 0 && errno == EINTR)) return;
    pid_ = 0;
    // A helper that stopped on request (`fortis wireguard reload`) starts
    // again at once. One that failed waits, so a fault that repeats does not
    // spin.
    const bool clean = exited > 0 && WIFEXITED(status) && WEXITSTATUS(status) == 0;
    retry_ = SteadyClock::now() + std::chrono::seconds(clean ? 0 : 5);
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

int Serve(const fs::path& state, const fs::path& published, const fs::path& config, unsigned https_port, bool machine) {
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
    const auto read_options = [&] { return Configure(updates::KeyValues(Read(config, 16384), true), https_port); };
    auto options = read_options();
    Kernel kernel(state, options, machine);
    kernel.Start();
    Leases leases(state, published, options, kernel);
    const auto [failed_at, failed_reason] = ReadFailure(state);
    leases.PreviousFailure(failed_at, failed_reason);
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
      // The guard runs on every pass, at least once a second. It is the
      // only thing that notices a removed firewall table in a container,
      // where no other table filters the interface.
      leases.Guard();
      kernel.CheckExit();
      leases.Expire();
      leases.Sample();
      kernel.Housekeeping();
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
        const auto words = Words(std::string(buffer.data(), static_cast<size_t>(n)));
        if (credential.uid == 0 && words == std::vector<std::string>{"reconfigure"}) {
          // The supervisor saw new settings. Those that need no new interface
          // or firewall rules take effect here, and the peers stay connected.
          bool applied = false;
          try {
            const auto change = ApplySoftOptions(read_options(), &options);
            // New rate limits are written into the rules that hold them.
            if (change == Applied::kLimits) kernel.Relimit(leases.ClaimedPeers());
            applied = change != Applied::kRestart;
          } catch (const std::exception& error) {
            // The settings may be half applied. A restart applies all of them.
            std::cerr << "WireGuard settings were not applied in place: " << error.what() << '\n';
          }
          Reply(client.get(), applied ? "OK" : "RESTART");
          continue;
        }
        Reply(client.get(), leases.Handle(credential.uid, words));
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
              (action == "peers" && argc == 2 && Number(argv[1], kMaxPeers / kPeersPerPage)) ||
              (action == "show" && argc == 2 &&
               std::find(kShow.begin(), kShow.end(), std::string_view(argv[1])) != kShow.end()) ||
              (action == "approve" && argc == 3 && Device(argv[1]) && PublicKey(argv[2])) ||
              (action == "keepalive" && argc == 3 && Device(argv[1]) && Number(argv[2], 65535)) ||
              (action == "peer-endpoint" && argc == 3 && Device(argv[1]) && NumericEndpoint(argv[2])) ||
              (action == "preshared-key" && argc == 3 && Device(argv[1])) ||
              (action == "peer" && (argc == 2 || argc == 3) && Device(argv[1])) ||
              ((action == "revoke" || action == "block" || action == "unblock" || action == "renew") && argc == 2 &&
               Device(argv[1])),
          "usage: fortis wireguard status|peers [PAGE]|peer DEVICE [PAGE]|approve DEVICE PUBLIC_KEY|revoke DEVICE|"
          "renew DEVICE|"
          "keepalive DEVICE SECONDS|peer-endpoint DEVICE IP:PORT|preshared-key DEVICE FILE|off|"
          "show FIELD|blocked|block DEVICE|unblock DEVICE|reload");
  std::string request(action);
  for (int i = 1; i < argc; ++i) request += std::string(" ") + argv[i];
  const auto response = Request(request);
  std::cout << response << '\n';
  return response == "OK" || response.starts_with('{') || response.starts_with('[') ? 0 : 1;
}

int OfflineOperator(const fs::path& state, int argc, char** argv) {
  Require(geteuid() == 0, "WireGuard operator commands require a host administrator");
  std::vector<std::string> words(argv, argv + argc);
  Directory(state, 0700);
  // The helper holds this lock for its whole life. Without it nothing else
  // reads or writes the lease files.
  const FileDescriptor lock(
      Check(open((state / "control.lock").c_str(), O_WRONLY | O_CREAT | O_NOFOLLOW | O_CLOEXEC, 0600),
            "open WireGuard control lock"));
  Require(flock(lock.get(), LOCK_EX | LOCK_NB) == 0, "the WireGuard helper is still running; try again in a moment");
  const auto response = OfflineEdit(state, words, NowMs());
  Require(response != "INVALID",
          "while WireGuard is off: fortis wireguard peers|blocked|revoke DEVICE|block DEVICE|"
          "unblock DEVICE");
  std::cout << response << '\n';
  return response == "OK" || response.starts_with('[') ? 0 : 1;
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
            "usage: fortis wireguard on|off|set ENDPOINT|ADDRESS|PORT|PEERS|LEASE_SECONDS|UDP_PACKETS|"
            "UDP_SOURCE_PACKETS|PEER_KBYTES|TOTAL_KBYTES|NODE_MANAGED|ENROLL_COOLDOWN|PUBLIC_MIN_PEERS|FWMARK|"
            "EXIT_IPV4|EXIT_UPLINK|EXIT_DNS|EXIT_BLOCKED_CIDRS VALUE");
    key = std::string(kSettingsPrefix) + argv[1];
    value = argv[2];
    Require(value.find_first_of("\r\n") == std::string::npos, "WireGuard settings must be on one line");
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
