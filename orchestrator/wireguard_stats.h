#pragma once

#include <cstdint>
#include <deque>
#include <map>
#include <set>
#include <string>
#include <string_view>

namespace fortis::host::wireguard {

inline constexpr uint64_t kBucketMs = 300000;
inline constexpr unsigned kHistoryBuckets = 864, kPeerPageSize = 24;

struct Traffic {
  uint64_t rx = 0, tx = 0, udp = 0, peer = 0, total = 0;
  uint64_t approved = 0, refused = 0, expired = 0, revoked = 0;
  void Add(const Traffic& other);
};

// For cumulative kernel counters only. A reset establishes a new baseline.
Traffic Delta(const Traffic& previous, const Traffic& current);

class History {
 public:
  void Record(uint64_t now, const Traffic& delta, unsigned configured = 0, unsigned recent = 0, unsigned reserved = 0,
              bool sampled = false);
  // Buckets sampled with fewer than `min_peers` configured peers, and at
  // least one, are written without traffic and handshake figures.
  std::string Json(uint64_t now, unsigned offset = 0, unsigned limit = kHistoryBuckets, unsigned min_peers = 1) const;
  std::string Save() const;
  void Restore(uint64_t now, const std::string& data);

 private:
  struct Bucket {
    uint64_t start = 0;
    Traffic traffic;
    unsigned configured = 0, recent = 0, reserved = 0;
    bool sampled = false;
  };
  std::deque<Bucket> buckets_;
};

std::string RenderWireGuardPage();

// Decisions of the helper that need no Linux networking, kept here so the
// unit test covers them.

// Burst of the shared limit on encrypted UDP packets. Half a second of the
// configured rate, and at least 64 packets.
unsigned UdpBurst(unsigned packets_per_second);

// Why `ip link add ... type wireguard` failed, read from what the tool printed.
enum class LinkFailure { kUnsupported, kPermission, kOther };
LinkFailure ClassifyLinkFailure(std::string_view output);

// Packet counts of the named counters in `nft list table` output.
std::map<std::string, uint64_t> ParseCounters(std::string_view table);

// True when `nft list chain` of the input chain still sends tunnel packets
// through the lease map and drops every other packet from the tunnel.
bool InputGuardIntact(std::string_view chain);

// The lease entries and lease chains found in nft output, read once so that
// a thousand leases are checked with a thousand lookups and not a thousand
// scans of the text. `entries` holds "IP>CHAIN" for every `IP : jump CHAIN`
// map element. `chains` holds every chain that has a deadline rule, a drop
// and an accept.
struct PolicyIndex {
  std::set<std::string> entries, chains;
};
PolicyIndex IndexPolicy(std::string_view text);
// The lease has its map entries in both directions and, with `chains`, its
// chains with the deadline rule.
bool LeaseIndexed(const PolicyIndex& index, std::string_view ip, unsigned address, bool chains);

// What the tunnel costs the host, from counters the kernel keeps anyway.
// Reading them adds nothing to the path a packet takes.
struct HostReading {
  uint64_t cpu_total = 0, cpu_system = 0, cpu_softirq = 0;  // clock ticks since boot, all processors
  uint64_t udp_in_errors = 0, udp_rcvbuf_errors = 0;        // datagrams the host could not take in
  uint64_t softnet_dropped = 0, softnet_squeezed = 0;       // packets dropped, and polls cut short, before any protocol
  uint64_t rx_packets = 0, tx_packets = 0, rx_dropped = 0, tx_dropped = 0, rx_errors = 0,
           tx_errors = 0;  // the tunnel interface
};
void ParseProcStat(std::string_view text, HostReading* reading);
void ParseSnmpUdp(std::string_view text, HostReading* reading);
void ParseSoftnet(std::string_view text, HostReading* reading);
std::string HostJson(const HostReading& reading);

// True when `nft list table` output still holds, for the lease at `ip`, the
// map entry and the chain with its deadline rule in both directions.
bool LeasePolicyIntact(std::string_view table, std::string_view ip, unsigned address);

}  // namespace fortis::host::wireguard
