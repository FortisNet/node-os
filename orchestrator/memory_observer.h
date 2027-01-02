#pragma once
#include "memory_manager.h"
#include <chrono>
#include <deque>

namespace fortis::memory {
// Shares the host recorder's cadence. Swap I/O is sampled at the encrypted
// device, because /proc/vmstat counts ZRAM in the same totals as real disk.
class Observer {
  using Clock = std::chrono::steady_clock;
  Pressure pressure;
  Size reads = 0, writes = 0, kills = 0;
  Clock::time_point previous{}, next{};
  std::deque<std::string> rows;

 public:
  void sample() {
    const Snapshot m;
    const auto now = Clock::now();
    const bool sampled = previous != Clock::time_point{};
    const bool valid = previous != Clock::time_point{} && now - previous <= std::chrono::seconds(20) &&
                       m.readKiB >= reads && m.writtenKiB >= writes;
    const auto elapsed =
        std::max<Size>(1, std::chrono::duration_cast<std::chrono::milliseconds>(now - previous).count());
    auto rate = [&](Size n, Size prior) { return valid ? (n - prior) * 1000 / elapsed : 0; };
    const auto readRate = rate(m.readKiB, reads), writeRate = rate(m.writtenKiB, writes);
    const auto level =
        pressure.update(m.available * 100 / m.ram, m.psi, (readRate + writeRate) * 5, sampled && m.oom > kills);
    kills = m.oom;
    reads = m.readKiB;
    writes = m.writtenKiB;
    previous = now;
    const auto stamp = std::chrono::duration_cast<std::chrono::seconds>(now.time_since_epoch()).count();
    atomic("/run/fortis-memory/level", std::string(label(level)) + " " + std::to_string(stamp) + "\n");
    if (now < next) return;
    next = now + std::chrono::seconds(59);
    std::ostringstream row;
    row << std::time(nullptr) << ',' << m.available << ',' << m.swaps.zram.usedKiB << ',' << m.stored / 1024 << ','
        << m.allocated / 1024 << ',' << m.swaps.disk.usedKiB << ',';
    if (valid) row << readRate << ',' << writeRate;
    else row << ',';
    row << ',';
    if (m.psi >= 0) row << m.psi;
    row << ',' << m.oom << ',' << label(level) << '\n';
    rows.push_back(row.str());
    if (rows.size() > 120) rows.pop_front();
    std::string text;
    for (const auto& r : rows) text += r;
    atomic("/run/fortis-memory/history", text);
  }
};
inline std::string dashboard() {
  Snapshot m;
  std::ostringstream out;
  out << description(m) << " | RAM saved " << (m.stored > m.allocated ? (m.stored - m.allocated) / MiB : 0) << " MiB";
  if (m.allocated) out << " | Compression " << (m.stored * 100 / m.allocated) / 100.0 << "x";
  if (m.psi >= 0) out << " | PSI " << m.psi << "%";
  out << " | OOM kills " << m.oom;
  if (fs::exists("/run/fortis-memory/level")) {
    const auto value = field("/run/fortis-memory/level");
    out << " | Pressure " << value.substr(0, value.find(' '));
  }
  return out.str();
}
}  // namespace fortis::memory
