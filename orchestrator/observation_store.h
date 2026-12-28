#pragma once
#include "native_control_support.h"
#include "observations.h"

namespace fortis::observations {
using host::updates::AtomicFile;
using host::updates::Read;
struct Tier {
  Number seconds, pages;
  Bucket current;
  // One page spans 120 intervals. The extra page avoids overwriting
  // yesterday's tail when a new page contains only one sample.
  void commit(const fs::path& directory, const Bucket& bucket) const {
    const auto generation = bucket.start / (seconds * 120);
    auto file = directory / ("metrics-" + std::to_string(seconds) + "-" + std::to_string(generation % pages) + ".json");
    const auto prefix = std::string("{\"version\":1,\"step\":") + std::to_string(seconds) +
                        ",\"generation\":" + std::to_string(generation) + ",\"points\":[";
    std::string page = prefix;
    if (fs::exists(file)) {
      auto old = Read(file, 128 * 1024);
      if (old.starts_with(prefix) && old.ends_with("]]}")) {
        auto last = old.rfind('[');
        Number stamp = 0;
        if (std::from_chars(old.data() + last + 1, old.data() + old.size(), stamp).ec == std::errc{}) {
          if (stamp >= bucket.start) return;
          page = old.substr(0, old.size() - 2) + ",";
        }
      }
    }
    AtomicFile(file, page + bucket.encode() + "]}", 0644, false);
  }
  void push(const fs::path& directory, Number now, const Row& row) {
    auto start = now - now % seconds;
    if (start != current.start) {
      auto previous = current;
      current = {start, {}, {}};
      if (previous.start > 0 && start > previous.start) commit(directory, previous);
    }
    current.add(row);
  }
};
class Recorder {
  Snapshot last_;
  std::array<Tier, 5> tiers_{{{5, 13, {}}, {60, 25, {}}, {300, 217, {}}, {3600, 147, {}}, {86400, 366, {}}}};
  Number last_probe_ = 0;
  Bucket completed_;
  WorkerBaseline previous_worker_;

 public:
  void sample(const fs::path& directory, const fs::path& proc, const fs::path& run, const fs::path& state, bool enabled,
              Number now, Number ms) {
    if (last_.ms && ms >= last_.ms && ms - last_.ms < 4500) return;
    auto next = read(proc, ms);
    auto row = measure(last_, next);
    last_ = std::move(next);
    std::string health;
    if (enabled) {
      try {
        health = Read(run / "fortiswire-health.json", 512);
      } catch (const std::exception&) { /* optional */
      }
    }
    std::ifstream policy;
    if (enabled) policy.open(state / "capacity.v1");
    gateway(row, enabled, now, health, policy);
    // The monitor may send the same receipt on consecutive ticks.
    // Count a probe burst only once, even if the tunnel gauge stays fresh.
    auto stamp = number(health, "checkedAt", now);
    if (stamp <= last_probe_) {
      row[Rtt] = -1;
      row[Lost] = -1;
    } else last_probe_ = stamp;
    if (row[Lost] >= 0) {
      row[ProbeBursts] = 1;
      row[ProbeMisses] = row[Lost];
    }
    row[Samples] = 1;
    if (enabled) {
      try {
        std::istringstream classes(Read(state / "session-counts.v1", 256));
        sessions(row, now, classes, &previous_worker_);
      } catch (const std::exception&) { /* no coordinated pool */
      }
    }
    if (tiers_[2].current.start != now - now % 300) completed_ = tiers_[2].current;
    for (auto& tier : tiers_) tier.push(directory, now, row);
    // Advertise the previous closed bucket. The directory may sample at
    // any second in this bucket without getting partial counter totals.
    const auto& five = completed_;
    if (five.start != now - now % 300 - 300 || five.get(Samples) < 1) return;
    // A short, numeric, additive registration field. No device, address,
    // account or packet data crosses from procfs to the directory.
    std::string brief = std::to_string(now) + " " + std::to_string(five.start);
    for (auto field :
         {Memory,      Steal,       StealPeak,   RxKbps,     TxKbps,  RxPps,     TxPps,     RxDrops,  TxDrops,
          Retransmits, UdpErrors,   Limit,       TunnelPeak, Paid,    Free,      Dedicated, Unknown,  Pending,
          Samples,     ProbeBursts, ProbeMisses, Rtt,        CpuPeak, RcvBuffer, SndBuffer, RxErrors, TxErrors})
      brief += " " + std::to_string(five.get(field));
    AtomicFile(run / "fortis-observation", brief + "\n", 0644, false);
  }
};
}  // namespace fortis::observations
