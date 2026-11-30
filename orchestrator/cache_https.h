#pragma once

#include "maintenance_cache.h"
#include "native_control_support.h"
#include <atomic>

namespace fortis::host::updates {

inline constexpr size_t kCacheSeedLimit = 2 * MaintenanceCache::kMaxBodyBytes + 384;
// These counters are shared between the keeper and one short-lived responder.
// Use lock-free atomics in the shared mapping, never a process-private lock.
struct CacheTelemetry {
  std::atomic<uint64_t> hits{0}, misses{0}, bypasses{0}, response_expirations{0}, responder_bytes{0}, connections{0},
      peak_connections{0}, tls_timeouts{0}, header_timeouts{0}, write_timeouts{0};
  void Record(MaintenanceCache::Outcome outcome) {
    using Outcome = MaintenanceCache::Outcome;
    auto& counter = outcome == Outcome::kHit ? hits : outcome == Outcome::kMiss ? misses : bypasses;
    counter.fetch_add(1, std::memory_order_relaxed);
  }
  void Connections(uint64_t active) {
    connections.store(active, std::memory_order_relaxed);
    if (active > peak_connections.load(std::memory_order_relaxed))
      peak_connections.store(active, std::memory_order_relaxed);
  }
};
static_assert(std::atomic<uint64_t>::is_always_lock_free);
std::string EncodeCacheSeed(const MaintenanceCache::Snapshot& snapshot);
std::optional<MaintenanceCache::Snapshot> DecodeCacheSeed(std::string_view seed);
int RunCacheHttps(const fs::path& certificates, std::string_view authority);

}  // namespace fortis::host::updates
