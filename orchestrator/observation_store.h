#pragma once
#include "native_control_support.h"
#include "observation_health.h"
#include "transport_observation.h"
#include <deque>
#include <iomanip>
#include <utility>
#include <sys/timex.h>
#include <ctime>

namespace fortis::observations {
using host::updates::AtomicFile;
using host::updates::Read;
struct Tier {
  Number seconds, pages;
  Bucket current;
  // The minute tier uses 60 rows to bound write amplification. Others use 120. The extra page avoids overwriting
  // yesterday's tail when a new page contains only one sample.
  Number commit(const fs::path& directory, const Bucket& bucket, Number now = 0, bool expiry = true) const {
    const auto generation = bucket.start / (seconds * (seconds == 60 ? 60 : 120));
    auto file = directory / ("metrics-" + std::to_string(seconds) + "-" + std::to_string(generation % pages) + ".json");
    const auto prefix = std::string("{\"version\":1,\"step\":") + std::to_string(seconds) +
                        ",\"generation\":" + std::to_string(generation) + ",\"points\":[";
    std::string page = prefix;
    if (fs::exists(file)) {
      auto old = Read(file, retention::page_bytes(seconds));
      // A torn tail must not cause an append to replace valid earlier rows.
      if (old.starts_with(prefix)) {
        const auto last = old.rfind('[');
        const auto comma = old.find(',', last);
        if (!old.ends_with("]]}") || comma == std::string::npos ||
            !retention::decimal(std::string_view(old).substr(last + 1, comma - last - 1))) {
          if (!expiry || !now) throw std::runtime_error("damaged protected page");
          retention::trim(file, seconds, now);
          old = fs::exists(file) ? Read(file, retention::page_bytes(seconds)) : std::string{};
        }
      }
      if (!expiry && seconds >= 300 && !old.starts_with(prefix)) throw std::runtime_error("protected history slot");
      // A backwards clock can revisit the same slot in an older generation.
      // Check the timestamp even when the requested generation differs.
      if (old.ends_with("]]}") && old.contains('[')) {
        auto last = old.rfind('[');
        Number stamp = 0;
        if (std::from_chars(old.data() + last + 1, old.data() + old.size(), stamp).ec == std::errc{}) {
          if (stamp >= bucket.start) return 0;
          if (old.starts_with(prefix)) page = old.substr(0, old.size() - 2) + ",";
        }
      }
    } else {
      retention::requireSpace(directory, seconds, pages, now, expiry);
    }
    const bool created = page == prefix;
    page += bucket.encode() + "]}";
    if (page.size() > retention::page_bytes(seconds)) throw std::runtime_error("oversized metric page");
    AtomicFile(file, page, 0644, created && seconds != 5);
    return Number(page.size());
  }
  Bucket advance(Number now, const Row& row) {
    Bucket closed{};
    auto start = now - now % seconds;
    if (start != current.start) {
      auto previous = current;
      current = {start, {}, {}};
      if (previous.start > 0 && start > previous.start) closed = previous;
    }
    current.add(row);
    return closed;
  }
  void push(const fs::path& directory, Number now, const Row& row) {
    auto closed = advance(now, row);
    if (closed.start) commit(directory, closed);
  }
};
class Recorder {
  Snapshot last_;
  RecordingClock clock_;
  RecorderHealth stats_;
  UncertainHistory uncertain_;
  bool restored_{}, expiryBefore_{};
  Number restoredThrough_{};
  Snapshot baseline_;

  std::array<Bucket, 5> pending_{};
  Number published_{-60000};
  bool suspended_{};
  std::array<Tier, 5> tiers_{{{5, 13, {}}, {60, 49, {}}, {300, 217, {}}, {3600, 147, {}}, {86400, 32, {}}}};
  Number previous_tick_ = 0;
  Number last_probe_ = 0;
  Bucket completed_;
  WorkerBaseline previous_worker_;
  TransportObservation transport_;
  Number errors_{}, last_checkpoint_{}, last_rtt_{-1}, last_incident_{}, capture_until_{}, previous_ready_{-1};
  std::deque<std::pair<Number, std::string>> recent_;
  std::string capture_;

  static std::string ReadUptime(const fs::path& proc) {
    std::ifstream stream(proc / "uptime");
    std::string text;
    if (!std::getline(stream, text)) throw std::runtime_error("uptime unavailable");
    return text;
  }
  template <typename F>
  void attempt(F job) {
    try {
      job();
    } catch (const std::exception&) {
      ++errors_;
      ++stats_.failures;
    }
  }
  // The checkpoint is private. A boot identity ties counter baselines to
  // one kernel instance. Never use a baseline from another boot.
  static void writeBucket(std::ostream& out, const Bucket& b) {
    out << b.start;
    if (b.start)
      for (size_t j = 0; j < Count; ++j) out << ' ' << b.sum[j] << ' ' << b.samples[j];
    out << '\n';
  }
  static bool readBucket(std::istream& in, Bucket& b) {
    if (!(in >> b.start) || b.start < 0) return false;
    if (!b.start) return true;
    for (size_t j = 0; j < Count; ++j)
      if (!(in >> b.sum[j] >> b.samples[j]) || b.sum[j] < 0 || b.sum[j] > 20000000000000000LL || b.samples[j] < 0 ||
          b.samples[j] > 20000)
        return false;
    return true;
  }
  void save(const fs::path& path, Number now) {
    std::ostringstream out;
    out << Count << ' ' << now << ' ' << last_probe_ << ' ' << last_incident_ << '\n';
    for (size_t i = 1; i < tiers_.size(); ++i) writeBucket(out, tiers_[i].current);
    out << "v3 " << std::quoted(last_.boot) << ' ' << last_.ms << ' ' << clock_.anchorTime() << ' '
        << clock_.anchorTick() << ' ' << clock_.protectedUntil() << ' ' << stats_.failures << ' ' << stats_.retried
        << ' ' << stats_.dropped << ' ' << clock_.corrections << '\n';
    bool durable = false;
    for (size_t i = 1; i < pending_.size(); ++i) {
      writeBucket(out, pending_[i]);
      durable = durable || pending_[i].start != 0;
    }
    writeBucket(out, completed_);
    if (!last_.boot.empty() && last_.counters.size() <= 512) {
      std::ostringstream base;
      const auto& worker = previous_worker_;
      base << worker.worker << ' ' << worker.stamp << ' ' << worker.failed << ' ' << worker.valid;
      for (auto value : worker.totals) base << ' ' << value;
      for (auto value : worker.outcomes) base << ' ' << value;
      base << '\n';
      base << std::quoted(last_.links) << ' ' << last_.counters.size() << '\n';
      for (const auto& [key, value] : last_.counters) base << std::quoted(key) << ' ' << value << '\n';
      if (base.view().size() + out.view().size() <= 65536) out << base.view();
    }
    if (out.view().size() > 65536) throw std::runtime_error("oversized observation checkpoint");
    AtomicFile(path, out.str(), 0600, durable);
    last_checkpoint_ = now;
  }
  void restore(const fs::path& path, const fs::path& proc, Number ms) {
    if (!fs::is_regular_file(fs::symlink_status(path))) return;
    std::istringstream in(Read(path, 65536));
    auto next = tiers_;
    Number count{}, stamp{}, probe{}, incident{};
    if (!(in >> count >> stamp >> probe >> incident) || count != Count || stamp <= 0 || probe > stamp ||
        incident > stamp)
      return;
    for (size_t i = 1; i < next.size(); ++i) {
      auto& b = next[i].current;
      if (!readBucket(in, b) || b.start != stamp - stamp % next[i].seconds) return;
    }
    tiers_ = next;
    last_checkpoint_ = restoredThrough_ = stamp;
    last_probe_ = probe;
    last_incident_ = incident;
    std::string version, boot, current;
    Number elapsed{}, utc{}, tick{}, protect{};
    if (!(in >> version) || version != "v3" || !(in >> std::quoted(boot) >> elapsed >> utc >> tick >> protect)) return;
    if (!(in >> stats_.failures >> stats_.retried >> stats_.dropped >> clock_.corrections)) return;
    for (size_t i = 1; i < pending_.size(); ++i) {
      Bucket b{};
      if (!readBucket(in, b) || b.start % tiers_[i].seconds || b.start >= stamp) return;
      pending_[i] = b;
    }
    Bucket completed{};
    if (readBucket(in, completed) && completed.start < stamp && completed.start % 300 == 0) completed_ = completed;
    std::ifstream(proc / "sys/kernel/random/boot_id") >> current;
    if (boot.empty() || boot != current || elapsed < 0 || elapsed > ms || utc <= 0 || tick < 0 || tick > elapsed)
      return;
    clock_.seed(utc, tick, protect);
    WorkerBaseline worker{};
    if (!(in >> worker.worker >> worker.stamp >> worker.failed >> worker.valid) || worker.worker < 0 ||
        worker.stamp < 0 || worker.stamp > stamp || worker.failed < -1)
      return;
    for (auto& value : worker.totals)
      if (!(in >> value) || value < 0) return;
    for (auto& value : worker.outcomes)
      if (!(in >> value) || value < 0) return;
    previous_worker_ = worker;
    Snapshot previous{};
    size_t keys{};
    if (!(in >> std::quoted(previous.links) >> keys) || keys > 512) return;
    previous.ms = elapsed;
    previous.boot = boot;
    for (size_t i = 0; i < keys; ++i) {
      std::string key;
      Number value{};
      if (!(in >> std::quoted(key) >> value) || value < 0) return;
      previous.counters.emplace(key, value);
    }
    baseline_ = std::move(previous);
  }

  // Cap both burst frequency and disk use. One incident per hour at most.
  void incidents(const fs::path& root, Number now, const Bucket& closed, const Row& row) {
    if (!closed.start) return;
    auto point = closed.encode() + "\n";
    recent_.emplace_back(closed.start, point);
    while (!recent_.empty() && (recent_.front().first < now - 600 || recent_.size() > 120)) recent_.pop_front();
    const bool alert = row[Oom] > 0 || row[Lost] == 3 || row[Cpu] >= 95 || row[Steal] >= 15 ||
                       (row[Ready] == 0 && previous_ready_ == 1) ||
                       (row[TrackingMax] > 0 && row[Tracking] >= .95 * row[TrackingMax]);
    previous_ready_ = row[Ready];
    if (capture_until_ && now < last_incident_) {
      // A wall-clock correction must not grow the capture without bound.
      capture_until_ = 0;
      capture_.clear();
    }
    if (!capture_until_ && alert && now - last_incident_ >= 3600) {
      last_incident_ = now;
      capture_until_ = now + 300;
      for (const auto& item : recent_) capture_ += item.second;
    } else if (capture_until_ && capture_.size() + point.size() <= retention::incident_bytes) {
      capture_ += point;
    }
    if (capture_until_ && (now >= capture_until_ || now == last_incident_)) {
      auto folder = root / "incidents";
      fs::create_directories(folder);
      const auto file = folder / ("event-" + std::to_string(last_incident_) + ".jsonl");
      retention::pruneIncidents(folder, now);
      if (now >= capture_until_) {
        capture_until_ = 0;
        auto data = std::move(capture_);
        capture_.clear();
        AtomicFile(file, data, 0600, false);
      } else {
        // Include the triggering sample immediately. The final copy uses
        // its closed form from the ring, avoiding a duplicate event.
        Bucket trigger{now, {}, {}};
        trigger.add(row);
        AtomicFile(file, capture_ + trigger.encode() + "\n", 0600, false);
        retention::pruneIncidents(folder, now);
      }
    }
  }

 public:
  void sample(const fs::path& directory, const fs::path& proc, const fs::path& run, const fs::path& state, bool enabled,
              Number now, Number ms, bool synchronized = true) {
    const auto begin = std::clock();
    const bool first = !last_.ms;
    const auto root = run == "/run" ? directory.parent_path() : directory;
    const auto checkpoint = root / "observation-open.v2";
    const auto runtime = run == "/run" ? run / "fortis-observations" : directory;
    auto report = [&](bool trusted) {
      Number count = 0;
      for (const auto& b : pending_)
        if (b.start) ++count;
      attempt([&] { stats_.publish(directory, root, runtime, now, ms, clock_.corrections, trusted, count); });
      published_ = ms;
    };
    if (!restored_) {
      restore(checkpoint, proc, ms);
      restored_ = true;
    }
    struct timex tx {};
    if (proc == "/proc") {
      const auto status = adjtimex(&tx);
      synchronized = status >= 0 && status != TIME_ERROR && !(tx.status & STA_UNSYNC);
    }
    if (!clock_.accept(now, ms, synchronized, restoredThrough_) || now + 300 < restoredThrough_) {
      stats_.expiryPaused = true;
      stats_.holdover = false;
      attempt([&] {
        uncertain_.record(runtime, proc, ms);
        ++stats_.isolated;
      });
      if (!suspended_ || ms - published_ >= 60000) report(false);
      suspended_ = true;
      return;
    }
    // A restart on the checkpoint tick, or a small correction, must not
    // reset any open bucket or count the same five-second sample twice.
    if (now / 5 <= std::max(restoredThrough_, previous_tick_) / 5) return;
    const bool expiry = clock_.expiring;
    const bool sweepAfterHold = expiry && !expiryBefore_;
    expiryBefore_ = expiry;
    stats_.expiryPaused = !expiry;
    stats_.holdover = !synchronized;
    const bool resumed = std::exchange(suspended_, false);
    if (first) stats_.started = ms;
    if (resumed || now < previous_tick_) {
      last_probe_ = last_incident_ = capture_until_ = 0;
      last_rtt_ = previous_ready_ = -1;
      recent_.clear();
      capture_.clear();
      if (now < previous_tick_) last_checkpoint_ = 0;
    }
    if (first) {
      for (auto& folder : {directory, root, root / "incidents", run, run / "fortis-observations"})
        attempt([&] { retention::cleanTemps(folder); });
    }
    // A restart or a large clock change can skip any number of ring slots.
    // Otherwise only the page at the moving cutoff can have expired rows.
    const bool sweep = first || resumed || sweepAfterHold || now < previous_tick_ || now - previous_tick_ > 300 ||
                       now / 86400 != previous_tick_ / 86400;
    if (expiry && sweep) attempt([&] { retention::cleanLegacy(directory, run == "/run"); });
    if (expiry)
      for (const auto& tier : tiers_) {
        if (!sweep && (tier.seconds < 300 || now / tier.seconds == previous_tick_ / tier.seconds)) continue;
        const auto& storage = tier.seconds == 5 && run == "/run" ? run / "fortis-observations" : directory;
        const auto cutoff = now - retention::horizon;
        const auto oldest = std::max<Number>(0, cutoff - tier.seconds) / (120 * tier.seconds) % tier.pages;
        for (Number slot = 0; slot < tier.pages; ++slot) {
          if (!sweep && slot != oldest) continue;
          attempt([&] {
            auto file = storage / ("metrics-" + std::to_string(tier.seconds) + "-" + std::to_string(slot) + ".json");
            if (retention::trim(file, tier.seconds, now)) ++stats_.recovered;
          });
        }
      }
    if (expiry && (sweep || now / 3600 != previous_tick_ / 3600))
      attempt([&] { retention::pruneIncidents(root / "incidents", now); });
    previous_tick_ = now;
    auto next = read(proc, ms);
    auto row = measure(first ? baseline_ : last_, next);
    row[Restarts] = first ? 1 : 0;
    if (first && last_checkpoint_) row[MissingSeconds] = std::max<Number>(0, now - last_checkpoint_ - 5);
    if (row[MissingSeconds] > 0) stats_.missed += row[MissingSeconds] / 5;
    ++stats_.ticks;
    last_ = std::move(next);
    if (proc == "/proc") {
      std::error_code ec;
      auto disk = fs::space(directory, ec);
      if (!ec) row[DiskFreeMiB] = Number(disk.available / 1048576);
      if (synchronized) row[ClockOffset] = std::abs(tx.offset) / ((tx.status & STA_NANO) ? 1000 : 1);
    }
    std::string health;
    if (enabled) {
      try {
        health = Read(run / "fortiswire-health.json", 512);
      } catch (const std::exception&) { /* optional */
      }
    }
    // A local, owner-only input to the shadow capacity observer. Never
    // distribute the boot ID in the signed or dashboard measurements.
    if (enabled && proc == "/proc" && !health.empty() && !last_.boot.empty() && !last_.raw.empty())
      attempt([&] {
        const auto uptime = ReadUptime(proc);
        while (!health.empty() && (health.back() == '\n' || health.back() == '\r')) health.pop_back();
        if (last_.raw.size() + uptime.size() + last_.boot.size() + health.size() > 60000)
          throw std::runtime_error("oversized shadow snapshot");
        AtomicFile(run / "fortis-channel-host.v1",
                   last_.boot + "\n" + std::to_string(now) + "\n" + uptime + "\n" + health + "\n" + last_.raw, 0600,
                   false);
      });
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
        std::istringstream classes(Read(state / "session-counts.v1", 640));
        sessions(row, now, classes, &previous_worker_);
      } catch (const std::exception&) { /* no coordinated pool */
      }
    }
    if (!enabled) {
      transport_.reset();
    } else {
      // Separate from the signed host schema and the history retention budget.
      // A legacy gateway may have no transport file at all.
      try {
        if (auto sample = transport_.sample(now, Read(state / "transport-counts.v1", 768))) {
          attempt([&] {
            const auto folder = run / "fortis-transport";
            fs::create_directories(folder);
            const auto file = folder / TransportObservation::filename(transport_.stamp());
            AtomicFile(file, *sample, 0600, false);
          });
        }
      } catch (const std::exception&) { /* optional diagnostics unavailable */
      }
    }
    row[MinLimit] = row[Limit];
    if (row[Ready] >= 0) {
      row[ReadySeconds] = 5 * row[Ready];
      row[KnownSeconds] = 5;
    }
    if (row[Drain] >= 0) row[DrainSeconds] = 5 * row[Drain];
    if (row[Rtt] >= 0) {
      constexpr std::array<Number, 5> edges{10, 25, 50, 100, 250};
      std::fill(row.begin() + Rtt10, row.begin() + RttSlow + 1, 0);
      row[Rtt10 + (std::lower_bound(edges.begin(), edges.end(), row[Rtt]) - edges.begin())] = 1;
      if (last_rtt_ >= 0) row[Jitter] = std::abs(row[Rtt] - last_rtt_);
      last_rtt_ = row[Rtt];
    }
    row[SampleCost] = Number(1e6 * (std::clock() - begin) / CLOCKS_PER_SEC);
    row[WriteErrors] = std::exchange(errors_, 0);
    std::array<Bucket, 5> closed{};
    for (size_t i = 0; i < tiers_.size(); ++i) closed[i] = tiers_[i].advance(now, row);
    if (closed[2].start) completed_ = closed[2];
    // No failed sink can suppress a different tier or signed summary.
    for (size_t i = 0; i < tiers_.size(); ++i) {
      auto& pending = pending_[i];
      auto flush = [&](bool retry) {
        if (!pending.start) return;
        if (pending.start < now - retention::horizon || pending.start > now) {
          ++stats_.dropped;
          pending = {};
          return;
        }
        attempt([&] {
          auto bytes = tiers_[i].commit(i == 0 ? runtime : directory, pending, now, expiry);
          if (i != 0) stats_.written += bytes;
          if (i == 2 && bytes) {
            stats_.newest = pending.start;
            if (!stats_.oldest) stats_.oldest = pending.start;
          }
          if (retry) ++stats_.retried;
          pending = {};
        });
      };
      flush(true);
      if (!closed[i].start) continue;
      if (pending.start) ++stats_.dropped;
      pending = closed[i];
      flush(false);
    }
    if (expiry) attempt([&] { incidents(root, now, closed[0], row); });
    // Persist the last sample before a minute boundary as well as its close.
    if (first || resumed || now - last_checkpoint_ >= 60 || closed[1].start || now % 60 >= 55)
      attempt([&] { save(checkpoint, now); });
    if (sweep || (closed[2].start && stats_.oldest && stats_.oldest < now - retention::horizon))
      attempt([&] { stats_.historyRange(directory, sweep); });
    if (first || resumed || sweepAfterHold || ms - published_ >= 60000) report(synchronized);
    // Advertise the previous closed bucket. The directory may sample at
    // any second in this bucket without getting partial counter totals.
    const auto& five = completed_;
    if (five.start != now - now % 300 - 300 || five.get(Samples) < 1) return;
    // A short, numeric, additive registration field. No device, address,
    // account or packet data crosses from procfs to the directory.
    std::string brief = std::to_string(now) + " " + std::to_string(five.start);
    for (auto field : signed_fields) brief += " " + std::to_string(five.get(field));
    attempt([&] { AtomicFile(run / "fortis-observation", brief + "\n", 0644, false); });
  }
};
}  // namespace fortis::observations
