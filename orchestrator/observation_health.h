#pragma once
#include "observation_retention.h"

namespace fortis::observations {
// Wall time labels buckets. Only elapsed time may end a quarantine.
// A second jump (including a correction) restarts the stability interval.
class RecordingClock {
  Number utc_{}, elapsed_{}, resume_{};

 public:
  Number corrections{};
  bool accept(Number now, Number ms, bool synced, Number checkpoint = 0) {
    if (now <= 0 || ms < 0) return false;
    if ((utc_ && (ms < elapsed_ || std::abs(now - utc_ - (ms - elapsed_) / 1000) > 300)) ||
        (!utc_ && checkpoint > 0 && std::abs(now - checkpoint) > 300)) {
      ++corrections;
      resume_ = ms + 600000;
    }
    utc_ = now;
    elapsed_ = ms;
    return synced && ms >= resume_;
  }
};

// Operator data stays off the registration wire. Inspect file sizes once a
// minute. The five-minute endpoints are refreshed on a sweep and on commit.
struct RecorderHealth {
  Number failures{}, retried{}, recovered{}, missed{}, dropped{}, oldest{}, newest{}, written{}, started{}, ticks{};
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
        << R"(,"bytes":)" << bytes << R"(,"budget":50000000,"pages":)" << pages << R"(,"oldest":)" << oldest
        << R"(,"newest":)" << newest << R"(,"recovered":)" << recovered << R"(,"errors":)" << failures
        << R"(,"retried":)" << retried << R"(,"pending":)" << pending << R"(,"discarded":)" << dropped
        << R"(,"missing":)" << missed << R"(,"samples":)" << ticks << R"(,"dailyPageBytes":)"
        << (ms - started >= 60000 ? Number(double(written) * 86400000 / (ms - started)) : -1) << '}';
    host::updates::AtomicFile(runtime / "recorder-health.json", out.str(), 0644, false);
  }
};
}  // namespace fortis::observations
