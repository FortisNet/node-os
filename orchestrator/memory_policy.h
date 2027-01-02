#pragma once
#include <algorithm>
#include <charconv>
#include <cstdint>
#include <stdexcept>
#include <string>
#include <string_view>
#include <sstream>

namespace fortis::memory {
using Size = std::uint64_t;
constexpr Size MiB = 1024 * 1024;
constexpr int automatic = -1, enabled = -2;
struct Settings {
  int disk = automatic, compressed = automatic;
  unsigned cpuMilli = 0;  // Zero means measure the actual quota.
  std::string encode() const {
    return "v1 " + std::to_string(disk) + " " + std::to_string(compressed) + " " + std::to_string(cpuMilli) + "\n";
  }
  static Settings parse(const std::string& text) {
    std::istringstream in(text);
    Settings s;
    std::string version;
    if (!(in >> version >> s.disk >> s.compressed >> s.cpuMilli) || s.encode() != text || !valid(s.disk) ||
        !valid(s.compressed) || s.cpuMilli > 1024000)
      throw std::runtime_error("Invalid memory policy");
    return s;
  }
  static bool valid(int n) { return n == automatic || n == enabled || n == 0 || (n >= 16 && n <= 16384); }
};
inline unsigned number(std::string_view s, unsigned max) {
  unsigned n{};
  auto result = std::from_chars(s.begin(), s.end(), n);
  if (result.ec != std::errc{} || result.ptr != s.end() || !n || n > max)
    throw std::invalid_argument("Invalid size or CPU quota");
  return n;
}
inline int sizeMiB(std::string_view s) {
  unsigned scale = 1;
  if (s.ends_with("G")) {
    scale = 1024;
    s.remove_suffix(1);
  } else if (s.ends_with("M")) s.remove_suffix(1);
  const int n = static_cast<int>(number(s, 16384 / scale) * scale);
  if (!Settings::valid(n)) throw std::invalid_argument("Minimum size is 16 MiB");
  return n;
}
struct Resources {
  Size ramMiB, availableKiB, diskBytes;
  unsigned cpuMilli;
  bool underFourGiB;
};
struct Plan {
  Size disk, compressed;
};
inline Plan plan(Settings s, Resources r) {
  const Size free = r.diskBytes;
  Size disk = free > 20480 * MiB ? 4096 : free > 10240 * MiB ? 2048 : free > 5120 * MiB ? 1024 : 0;
  if (s.disk == automatic && !r.underFourGiB) disk = 0;
  if (s.disk == enabled && !disk) disk = 1024;
  if (s.disk >= 0) disk = s.disk;
  if (disk && (disk + 2048) * MiB > free) throw std::runtime_error("Swap must leave at least 2 GiB free");
  // Round DOWN, including for exact multiples of four. Never count swap as RAM.
  Size z = r.ramMiB ? std::min<Size>(2048, (r.ramMiB - 1) / 4) : 0;
  if (z < 16 || (s.compressed == automatic && (s.cpuMilli ? s.cpuMilli : r.cpuMilli) < 2000)) z = 0;
  if (s.compressed >= 0) z = s.compressed;
  if (z > r.ramMiB / 2) throw std::runtime_error("Manual ZRAM size exceeds half of physical RAM");
  return {disk, z};
}
enum class Level { normal, moderate, high, critical };
inline const char* label(Level l) {
  constexpr const char* names[] = {"normal", "moderate", "high", "critical"};
  return names[static_cast<int>(l)];
}
struct Pressure {
  Level level = Level::normal;
  unsigned cool = 0, busy = 0;
  // A sample is five seconds. Escalate immediately, recover one step
  // every minute. Slow exchange with disk is different from ZRAM traffic.
  Level update(unsigned availablePercent, double psi, Size diskKiB, bool oom) {
    busy = diskKiB >= 1024 ? std::min(3U, busy + 1) : 0;
    const Level target = oom || availablePercent < 5 || psi >= 20               ? Level::critical
                         : availablePercent < 10 || psi >= 5 || busy == 3       ? Level::high
                         : availablePercent < 20 || psi >= 1 || diskKiB >= 1024 ? Level::moderate
                                                                                : Level::normal;
    if (target >= level) {
      level = target;
      cool = 0;
    } else if (++cool >= 12) {
      level = static_cast<Level>(static_cast<int>(level) - 1);
      cool = 0;
    }
    return level;
  }
};
}  // namespace fortis::memory
