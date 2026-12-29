#pragma once
#include "observation_retention.h"

namespace fortis::observations {
// Keep a trusted UTC-to-elapsed mapping. Repeating an incorrect wall
// time for hours must never turn it into evidence that history is old.
class RecordingClock {
  Number utc_{}, elapsed_{}, resume_{}, protect_{}, last_wall_{}, last_elapsed_{};
  bool initialized_{}, displaced_{};

 public:
  Number corrections{};
  bool expiring{};
  void seed(Number utc, Number elapsed, Number protect) {
    utc_ = utc;
    elapsed_ = elapsed;
    protect_ = protect;
  }
  Number protectedUntil() const { return protect_; }
  Number anchorTime() const { return utc_; }
  Number anchorTick() const { return elapsed_; }
  bool accept(Number now, Number ms, bool synced, Number checkpoint = 0) {
    expiring = false;
    if (now <= 0 || ms < 0) return false;
    const bool step =
        initialized_ && (ms < last_elapsed_ || std::abs(now - last_wall_ - (ms - last_elapsed_) / 1000) > 300);
    const bool cold = !initialized_ && !utc_ && checkpoint > 0 && std::abs(now - checkpoint) > 300;
    if (step || cold) {
      ++corrections;
      protect_ = ms + 86400000;
      if (step) resume_ = ms + 600000;
      // Across a reboot elapsed time is incomparable. A long outage and
      // a bad RTC look identical until there is independent confirmation.
      if (cold && (now < checkpoint || now - checkpoint > 86400)) resume_ = ms + 86400000;
    }
    initialized_ = true;
    last_wall_ = now;
    last_elapsed_ = ms;
    if (utc_ && (ms < elapsed_ || std::abs(now - utc_ - (ms - elapsed_) / 1000) > 300)) {
      if (!displaced_ && !step) ++corrections;
      displaced_ = true;
      protect_ = ms + 86400000;
      return false;
    }
    displaced_ = false;
    if (ms < resume_ || (!utc_ && !synced)) return false;
    if (synced) {
      utc_ = now;
      elapsed_ = ms;
      expiring = ms >= protect_;
    }
    return true;
  }
};

// An uncertain clock never writes a normal slot, edits a checkpoint,
// starts an incident or signs a summary. Separate files use elapsed time.
class UncertainHistory {
  Snapshot previous_;
  Bucket interval_;

 public:
  void record(const fs::path& runtime, const fs::path& proc, Number ms) {
    auto next = read(proc, ms);
    auto row = measure(previous_, next);
    previous_ = std::move(next);
    row[Samples] = 1;
    const auto tick = ms / 300000;
    if (interval_.start != tick * 300) interval_ = {tick * 300, {}, {}};
    interval_.add(row);
    const auto bytes = interval_.encode();
    if (bytes.size() > 2048) throw std::runtime_error("oversized uncertain interval");
    host::updates::AtomicFile(runtime / ("uncertain-" + std::to_string(tick % 288) + ".json"), bytes, 0600, false);
  }
};

// Operator data stays off the registration wire. Inspect file sizes once a
// minute. The five-minute endpoints are refreshed on a sweep and on commit.
struct RecorderHealth {
  Number failures{}, retried{}, recovered{}, missed{}, dropped{}, oldest{}, newest{}, written{}, started{}, ticks{};
  bool holdover{}, expiryPaused{};
  Number isolated{};
  void historyRange(const fs::path& directory, bool sweep) {
    oldest = 0;
    if (sweep) newest = 0;
    for (const auto& e : fs::directory_iterator(directory)) {
      if (!retention::owned(e.path().filename().string(), "metrics-300-", ".json", 217) ||
          !fs::is_regular_file(e.symlink_status()))
        continue;
      // The first and last rows are bounded. Read only the header
      // here, except on startup when the high watermark is unknown.
      std::string data;
      if (sweep) data = host::updates::Read(e.path(), retention::page_bytes(300));
      else {
        std::ifstream input(e.path());
        data.resize(128);
        input.read(data.data(), 128);
        data.resize(size_t(input.gcount()));
      }
      auto firstRow = data.find("[["), lastRow = data.rfind('[');
      if (firstRow == std::string::npos) continue;
      auto stamp = [&](size_t offset) {
        return retention::decimal(std::string_view(data).substr(offset, data.find(',', offset) - offset)).value_or(0);
      };
      const auto head = stamp(firstRow + 2);
      if (!oldest || head < oldest) oldest = head;
      if (sweep) newest = std::max(newest, stamp(lastRow + 1));
    }
  }
  void publish(const fs::path& directory, const fs::path& root, const fs::path& runtime, Number now, Number ms,
               Number corrections, bool trusted, Number pending) const {
    Number bytes = 0, pages = 0;
    auto scan = [&](const fs::path& folder, bool events) {
      if (!fs::is_directory(folder)) return;
      for (const auto& e : fs::directory_iterator(folder)) {
        const auto name = e.path().filename().string();
        if (!fs::is_regular_file(e.symlink_status())) continue;
        if (!events && retention::owned(name, "uncertain-", ".json", 288)) bytes += Number(e.file_size());
        if (events ? retention::owned(name, "event-", ".jsonl", INT64_MAX)
                   : (name.starts_with("metrics-") && name.ends_with(".json"))) {
          bytes += Number(e.file_size());
          if (!events) ++pages;
        }
      }
    };
    scan(directory, false);
    if (runtime != directory) scan(runtime, false);
    scan(root / "incidents", true);
    if (fs::is_regular_file(root / "observation-open.v2")) bytes += Number(fs::file_size(root / "observation-open.v2"));
    std::ostringstream out;
    out << R"({"version":1,"time":)" << now << R"(,"trusted":)" << trusted << R"(,"corrections":)" << corrections
        << R"(,"holdover":)" << holdover << R"(,"expiryPaused":)" << expiryPaused << R"(,"isolated":)" << isolated
        << R"(,"bytes":)" << bytes << R"(,"budget":50000000,"pages":)" << pages << R"(,"oldest":)" << oldest
        << R"(,"newest":)" << newest << R"(,"recovered":)" << recovered << R"(,"errors":)" << failures
        << R"(,"retried":)" << retried << R"(,"pending":)" << pending << R"(,"discarded":)" << dropped
        << R"(,"missing":)" << missed << R"(,"samples":)" << ticks << R"(,"dailyPageBytes":)"
        << (ms - started >= 60000 ? Number(double(written) * 86400000 / (ms - started)) : -1) << '}';
    host::updates::AtomicFile(runtime / "recorder-health.json", out.str(), 0644, false);
  }
};
}  // namespace fortis::observations
