#pragma once

#include <cstdint>
#include <deque>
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
  std::string Json(uint64_t now, unsigned offset = 0, unsigned limit = kHistoryBuckets) const;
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

}  // namespace fortis::host::wireguard
