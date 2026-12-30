#pragma once
#include <algorithm>
#include <array>
#include <optional>
#include <sstream>
#include <string>

namespace fortis::observations {
// A private, fixed-size summary of one sampled interval. Never put per-session
// diagnostics or these high-resolution counters in the public directory.
class TransportObservation {
  using N = long long;
  using Counters = std::array<N, 25>;
  struct Snapshot {
    N stamp{}, worker{}, remaining{};
    Counters counters{};
  };
  std::optional<Snapshot> base_;
  static constexpr std::array<N, 7> upper{10, 50, 100, 250, 500, 1000, -2};
  static N quantile(const Counters& sums, N count, N percent) {
    if (!count) return -1;
    N rank = (count * percent + 99) / 100;
    for (size_t i = 0; i < upper.size(); ++i)
      if ((rank -= sums[17 + i]) <= 0) return upper[i];
    return -1;
  }

 public:
  static std::string filename(N stamp) { return "transport-" + std::to_string((stamp / 60) % 60) + ".txt"; }
  // Read only recorder output. Checking the embedded time also excludes
  // stale rows after the ring wraps, even when a gateway goes offline.
  template <class Reader>
  static std::string report(N now, bool history, Reader read) {
    std::string output;
    for (N offset = history ? 59 : 2; offset >= 0; --offset) {
      const auto minute = now / 60 - offset;
      auto line = read(filename(minute * 60));
      N stamp{};
      if (!line.starts_with("utc=") || !(std::istringstream(line.substr(4)) >> stamp) || stamp / 60 != minute ||
          stamp > now || now - stamp > (history ? 3600 : 90))
        continue;
      if (history) output += line;
      else output = line;
    }
    return output.empty() ? "No fresh transport samples available.\n" : output;
  }
  N stamp() const { return base_ ? base_->stamp : 0; }
  void reset() { base_.reset(); }
  // Unknown is different from zero. A repeated sample cannot add events.
  // A restart, gap, clock reversal or any counter rollback starts a new baseline.
  std::optional<std::string> sample(N now, const std::string& text) {
    std::istringstream in(text);
    Snapshot next{};
    if (!(in >> next.stamp >> next.worker >> next.remaining) || next.worker <= 0 || next.stamp <= 0 ||
        next.stamp > now || next.stamp <= now - 15 || next.remaining < -1 || next.remaining > 1048576)
      return {};
    for (auto& v : next.counters)
      if (!(in >> v) || v < 0 || v > 1000000000000000000LL) return {};
    if (!(in >> std::ws).eof()) return {};
    if (!base_ || next.worker != base_->worker || next.stamp < base_->stamp || next.stamp - base_->stamp > 75) {
      base_ = next;
      return {};
    }
    const auto seconds = next.stamp - base_->stamp;
    Counters delta{};
    for (size_t i = 0; i < delta.size(); ++i) {
      delta[i] = next.counters[i] - base_->counters[i];
      if (delta[i] < 0 || delta[i] > 10000000000000LL) {
        base_ = next;
        return {};
      }
    }
    if (seconds < 60) return {};
    base_ = next;
    N replacements = 0;
    for (size_t i = 17; i < 24; ++i) replacements += delta[i];
    std::ostringstream out;
    out << "utc=" << next.stamp << " seconds=" << seconds << " min_tx_remaining=" << next.remaining
        << " tx_records_s=" << delta[0] / seconds << " rx_records_s=" << delta[1] / seconds << " tx_drops=" << delta[2]
        << " rx_rejects=" << delta[3] << " tx_bytes=" << delta[4] << " rx_bytes=" << delta[5]
        << " candidate_cpu_us=" << delta[14] << " candidates=" << delta[15] << " handshake_failures=" << delta[16]
        << " replacements=" << replacements << " replacement_total_ms=" << delta[24];
    for (N p : {50, 95, 99}) out << " p" << p << "_upper_ms=" << quantile(delta, replacements, p);
    // The current kernel ABI returns a generic rejection. It cannot reliably
    // distinguish an old record from a duplicate or malformed input.
    const bool offloaded = next.counters[13] > 0;
    out << " kernel_seen=" << offloaded << " duplicate=" << (offloaded ? -1 : delta[6])
        << " too_old=" << (offloaded ? -1 : delta[7]) << " reorder_bins=";
    for (size_t i = 8; i < 13; ++i) out << (i == 8 ? "" : ",") << (offloaded ? -1 : delta[i]);
    out << " replacement_bins=";
    for (size_t i = 17; i < 24; ++i) out << (i == 17 ? "" : ",") << delta[i];
    return out.str() + "\n";
  }
};
}  // namespace fortis::observations
