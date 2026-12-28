#pragma once
#include "native_control_support.h"
#include "observations.h"

namespace fortis::observations::retention {
// Keep the existing generation moduli so an upgrade can read the old ring.
// A time window limits the number of populated slots inside that ring.
constexpr Number horizon = 30 * 86400;
constexpr size_t incident_count = 32, incident_bytes = 384 * 1024;
constexpr size_t page_bytes(Number step) { return (step == 60 ? 128 : 256) * 1024; }
// Include both endpoints, one atomic replacement, checkpoint and run files.
// Reserve 15 additional long-term pages during an expiry hold, plus a
// one-day volatile ring indexed only by elapsed minutes.
constexpr Number allowance(Number step) { return step == 300 ? 12 : step == 3600 ? 2 : step == 86400 ? 1 : 0; }
constexpr size_t budget = 15 * page_bytes(300) + 289 * 2048 + (13 + 73 + 7 + 2) * page_bytes(300) +
                          49 * page_bytes(60) + (incident_count + 1) * incident_bytes + 256 * 1024;
static_assert(budget <= 50000000);

inline std::optional<Number> decimal(std::string_view text) {
  Number value{};
  auto end = text.data() + text.size();
  auto parsed = std::from_chars(text.data(), end, value);
  if (parsed.ec != std::errc{} || parsed.ptr != end || value < 0) return {};
  return value;
}

inline bool owned(std::string_view name, std::string_view prefix, std::string_view suffix, Number limit) {
  if (!name.starts_with(prefix) || !name.ends_with(suffix) || name.size() <= prefix.size() + suffix.size())
    return false;
  auto id = decimal(name.substr(prefix.size(), name.size() - prefix.size() - suffix.size()));
  return id && *id < limit;
}
// Called only after time validation. A transient unlink failure can leave
// an expired slot outside the normal moving cutoff. Retry once on pressure.
inline bool trim(const fs::path& file, Number step, Number now);
inline void requireSpace(const fs::path& directory, Number step, Number slots, Number now = 0, bool expiry = true) {
  if (step < 300) return;
  const auto prefix = "metrics-" + std::to_string(step) + "-";
  const auto limit = (expiry ? 0 : allowance(step)) + 1 + (horizon + 120 * step - 1) / (120 * step);
  Number present = 0;
  for (const auto& entry : fs::directory_iterator(directory)) {
    if (owned(entry.path().filename().string(), prefix, ".json", slots) &&
        fs::is_regular_file(entry.symlink_status()) && ++present >= limit) {
      if (!now || !expiry) throw std::runtime_error("observation ring full");
      for (Number slot = 0; slot < slots; ++slot)
        trim(directory / (prefix + std::to_string(slot) + ".json"), step, now);
      return requireSpace(directory, step, slots);
    }
  }
}

// Only remove interrupted atomic replacements with an exact owned basename and decimal PID.
inline void cleanTemps(const fs::path& dir) {
  if (!fs::is_directory(dir)) return;
  for (const auto& e : fs::directory_iterator(dir)) {
    const auto name = e.path().filename().string();
    auto split = name.rfind(".tmp-");
    if (split == std::string::npos || !decimal(std::string_view(name).substr(split + 5))) continue;
    auto base = std::string_view(name).substr(0, split);
    if ((owned(base, "uncertain-", ".json", 288) || base == "recorder-health.json" || base == "observation-open.v2" ||
         base == "fortis-observation" || base == "fortis-channel-host.v1" ||
         owned(base, "event-", ".jsonl", INT64_MAX) || owned(base, "metrics-5-", ".json", 13) ||
         owned(base, "metrics-60-", ".json", 49) || owned(base, "metrics-300-", ".json", 217) ||
         owned(base, "metrics-3600-", ".json", 147) || owned(base, "metrics-86400-", ".json", 32)) &&
        fs::is_regular_file(e.symlink_status()))
      fs::remove(e.path());
  }
}

// Rows are flat integer/null arrays produced by Bucket::encode. Rebuild
// just the oldest boundary page, never the whole history on every tick.
inline bool trim(const fs::path& file, Number step, Number now) {
  if (!fs::is_regular_file(fs::symlink_status(file))) return false;
  // Only discard demonstrably invalid files. An I/O error is retried.
  if (fs::file_size(file) > page_bytes(step)) return fs::remove(file);
  auto page = host::updates::Read(file, page_bytes(step));
  const auto prefix = std::string("{\"version\":1,\"step\":") + std::to_string(step) + ",\"generation\":";
  auto start = page.find(",\"points\":[");
  if (!page.starts_with(prefix) || start == std::string::npos) return fs::remove(file);
  auto generation = decimal(std::string_view(page).substr(prefix.size(), start - prefix.size()));
  start += sizeof(",\"points\":[") - 1;
  std::string repaired = page.substr(0, start);
  bool damaged = false;
  Number last = -1;
  // Find each row independently so damage to one delimiter cannot hide
  // every following observation. Unknown is encoded as the literal null.
  for (auto pos = page.find('[', start); pos != std::string::npos; pos = page.find('[', pos + 1)) {
    const auto end = page.find(']', pos);
    const auto comma = page.find(',', pos);
    if (end == std::string::npos || comma >= end) {
      damaged = true;
      continue;
    }
    const std::string_view view(page);
    auto stamp = decimal(view.substr(pos + 1, comma - pos - 1));
    if (!stamp || *stamp <= last || *stamp % step || !generation ||
        *stamp / (step * (step == 60 ? 60 : 120)) != *generation || *stamp > now + 300) {
      damaged = true;
      continue;
    }
    if (*stamp < now - horizon) continue;
    size_t fields = 0;
    bool valid = true;
    for (auto at = comma + 1; at <= end;) {
      const auto stop = std::min(end, page.find(',', at));
      const auto token = view.substr(at, stop - at);
      if (token != "null" && (!decimal(token) || (token.size() > 1 && token.front() == '0'))) {
        valid = false;
        break;
      }
      ++fields;
      at = stop + 1;
    }
    if (!valid || (fields != Count && fields != 51 && fields != 58)) {
      damaged = true;
      continue;
    }
    last = *stamp;
    if (repaired.size() > start) repaired += ',';
    repaired.append(page, pos, end - pos + 1);
  }
  if (repaired.size() == start) fs::remove(file);
  else {
    repaired += "]}";
    if (page != repaired) host::updates::AtomicFile(file, repaired, 0644, damaged);
  }
  return damaged;
}

inline void cleanLegacy(const fs::path& directory, bool separateRun) {
  for (const auto& e : fs::directory_iterator(directory)) {
    const auto name = e.path().filename().string();
    if (((separateRun && owned(name, "metrics-5-", ".json", 13)) ||
         (owned(name, "metrics-86400-", ".json", 366) && !owned(name, "metrics-86400-", ".json", 32))) &&
        fs::is_regular_file(e.symlink_status()))
      fs::remove(e.path());
  }
}

inline void pruneIncidents(const fs::path& folder, Number now) {
  if (!fs::is_directory(folder)) return;
  std::vector<std::pair<Number, fs::path>> events;
  for (const auto& entry : fs::directory_iterator(folder)) {
    auto name = entry.path().filename().string();
    if (!owned(name, "event-", ".jsonl", INT64_MAX) || !fs::is_regular_file(entry.symlink_status())) continue;
    auto stamp = *decimal(std::string_view(name).substr(6, name.size() - 12));
    // Old versions used hour modulo 64. Recover the age from the file.
    if (stamp < 64)
      stamp = std::chrono::duration_cast<std::chrono::seconds>(
                  fs::file_time_type::clock::to_sys(entry.last_write_time()).time_since_epoch())
                  .count();
    if (stamp < now - horizon || stamp > now + 300) fs::remove(entry.path());
    else events.emplace_back(stamp, entry.path());
  }
  std::sort(events.begin(), events.end());
  for (size_t i = incident_count; i < events.size(); ++i) fs::remove(events[i - incident_count].second);
}
}  // namespace fortis::observations::retention
