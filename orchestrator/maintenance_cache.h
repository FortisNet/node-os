#pragma once

#include <chrono>
#include <cstddef>
#include <cstdint>
#include <optional>
#include <string>
#include <string_view>

namespace fortis::host {

// One public representation for the active HTTPS authority. All ages use
// the same steady clock in the controller, keeper and maintenance listener.
class MaintenanceCache final {
 public:
  using Clock = std::chrono::steady_clock;
  static constexpr bool kDefaultEnabled = true;
  static constexpr unsigned kLifetimeSeconds = 3;
  static constexpr std::size_t kMaxCacheBytes = 100'000'000;
  static constexpr std::size_t kMaxBodyBytes = 64 * 1024;
  static constexpr unsigned kMaxConnections = 10240;
  static constexpr unsigned kDefaultConnections = kMaxConnections;
  static constexpr uint64_t kResponderBaseBytes = 32ULL * 1024 * 1024;
  static constexpr uint64_t kResponderSlotBytes = 128 * 1024;
  static constexpr uint64_t ResponderMemoryLimit(unsigned connections) {
    return connections ? kResponderBaseBytes + static_cast<uint64_t>(connections) * kResponderSlotBytes : 0;
  }
  struct Capacity {
    uint64_t available_bytes = 0;
    unsigned connections = 0;
    constexpr uint64_t budget_bytes() const { return ResponderMemoryLimit(connections); }
  };
  static constexpr Capacity CapacityFor(unsigned configured, uint64_t available) {
    const uint64_t half = available / 2;
    if (half <= kResponderBaseBytes) return {available, 0};
    const auto affordable = (half - kResponderBaseBytes) / kResponderSlotBytes;
    return {available, affordable < configured ? static_cast<unsigned>(affordable) : configured};
  }
  static constexpr std::string_view kPublicRoute = "/node-features.json";
  static_assert(kMaxBodyBytes < kMaxCacheBytes);

  struct Response {
    unsigned status;
    std::string_view content_type, cache_control, body;
    std::chrono::milliseconds age{};
    bool has_set_cookie = false, has_vary = false, encoded = false;
  };
  struct Hit {
    std::string_view body;
    std::chrono::milliseconds age;
  };
  enum class Outcome { kHit, kMiss, kBypass };
  struct Snapshot {
    std::string authority, body;
    Clock::time_point stored, expires;
  };

  static std::optional<Snapshot> Capture(const Response& response, std::string_view authority,
                                         Clock::time_point started);
  static bool SamePublicRequest(std::string_view headers, std::string_view authority);
  static std::optional<Hit> Find(const std::optional<Snapshot>& snapshot, std::string_view headers,
                                 std::string_view authority, Clock::time_point now);
  static Outcome Lookup(const Snapshot* snapshot, std::string_view headers, std::string_view authority,
                        Clock::time_point now);
  static bool Expired(const Snapshot& snapshot, Clock::time_point now) { return now >= snapshot.expires; }
  static bool Expire(std::optional<Snapshot>& snapshot, Clock::time_point now);
};

}  // namespace fortis::host
