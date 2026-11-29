#pragma once

#include <cstdint>
#include <deque>
#include <map>
#include <filesystem>
#include <optional>
#include <string>
#include <string_view>

namespace fortis::host::updates {

struct FirewallSnapshot {
  std::string json;
  std::string html;
};

// Keeper-owned and single-threaded. Raw peers live only in this bounded
// memory window. The public projection uses an independent random key per
// interval and contains no HTTP metadata or raw addresses.
class FirewallAudit {
 public:
  // Reset the per-process watermark before draining a new node's socket.
  void NewSender();
  void Drain(int descriptor, uint64_t now);
  std::optional<FirewallSnapshot> Snapshot(uint64_t now);
  std::string PrivateReport(std::string_view address, uint64_t before, uint64_t now);

 private:
  struct Request {
    uint64_t observed_ms, sequence;
    std::string address, method, route;
    unsigned status;
  };
  struct SenderCounters {
    uint64_t drops = 0, early429 = 0, early503 = 0;
  };
  void AdvanceWindow(uint64_t now);
  void Prune(uint64_t now);
  bool AcceptSenderCounters(std::string_view drops, std::string_view early429, std::string_view early503);
  void Record(std::string_view message, uint64_t now);
  std::deque<Request> requests_;
  uint64_t sequence_ = 0, evicted_ = 0, rejected_ = 0, next_publish_ = 0;
  uint64_t window_epoch_ = UINT64_MAX, observed_ = 0, refused_ = 0, untracked_ = 0;
  std::map<std::string, uint64_t, std::less<>> sources_;
  SenderCounters sender_watermark_, sender_totals_;
  bool sender_reported_ = false;
  uint64_t sender_observed_ms_ = 0;
  uint64_t key_epoch_ = UINT64_MAX;
  unsigned char key_[32]{};
};

void WriteFirewallSnapshot(const std::filesystem::path& directory, uint64_t now, std::string_view json,
                           std::string_view html);

// Sample only the host-owned counters. The snapshot excludes rule bodies and
// source addresses and never requires Docker containers to manage host rules.
void PublishKernelFirewall(const std::filesystem::path& directory, bool host_firewall, uint64_t now);

inline constexpr size_t kFirewallReplyLimit = 96 * 1024;

}  // namespace fortis::host::updates
