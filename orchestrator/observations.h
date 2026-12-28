#pragma once
#include <algorithm>
#include <array>
#include <charconv>
#include <chrono>
#include <filesystem>
#include <fstream>
#include <map>
#include <optional>
#include <sstream>
#include <string>
#include <vector>

namespace fortis::observations {
using Number = long long;
using Values = std::map<std::string, Number>;
namespace fs = std::filesystem;
// The field order is a versioned contract with the Node dashboard. Never
// reorder fields. A negative value is missing, not a measured zero.
enum Field : size_t {
  Cpu,
  Steal,
  Wait,
  Memory,
  AvailableMiB,
  SwapMiB,
  RxKbps,
  TxKbps,
  RxPps,
  TxPps,
  RxErrors,
  TxErrors,
  RxDrops,
  TxDrops,
  Retransmits,
  FailedOpens,
  Resets,
  ListenDrops,
  ListenOverflows,
  UdpIn,
  UdpOut,
  UdpErrors,
  NoPorts,
  RcvBuffer,
  SndBuffer,
  Checksum,
  Oom,
  Vpn,
  Tunnels,
  Rtt,
  Lost,
  Limit,
  Drain,
  CpuPeak,
  StealPeak,
  TunnelPeak,
  TcpIn,
  TcpOut,
  Established,
  ContextSwitches,
  Processes,
  RamMiB,
  Ready,
  Paid,
  Free,
  Dedicated,
  Unknown,
  Pending,
  ProbeBursts,
  ProbeMisses,
  Samples,
  BusyCore,
  WorkerCpu,
  Opened,
  Replaced,
  Retired,
  AdapterFailures,
  IoFailures,
  Count
};
using Row = std::array<Number, Count>;
struct Snapshot {
  Number ms{};
  Values counters;
  std::string links;
};
inline Number value(const Values& values, const std::string& name) {
  auto it = values.find(name);
  return it == values.end() ? -1 : it->second;
}
// Linux prints the protocol column names immediately above the counters.
// Look up names because different kernels expose different columns.
inline void protocols(std::istream& in, Values& out) {
  std::string header, data;
  while (std::getline(in, header) && std::getline(in, data)) {
    std::istringstream h(header), d(data);
    std::string prefix, other, field;
    if (!(h >> prefix) || !(d >> other) || prefix != other) continue;
    Number n = 0;
    while (h >> field && d >> n) out[prefix + field] = n;
  }
}
inline Snapshot read(const fs::path& proc, Number ms) {
  Snapshot s{ms, {}, {}};
  auto& m = s.counters;
  std::string line, key;
  std::ifstream stat(proc / "stat");
  while (std::getline(stat, line)) {
    std::istringstream in(line);
    in >> key;
    Number n = 0;
    if (key == "cpu") {
      for (const auto* field : {"user", "nice", "system", "idle", "wait", "irq", "soft", "steal"})
        if (in >> n) m[field] = n;
    } else if (key.starts_with("cpu") && key.size() > 3) {
      std::array<Number, 8> parts{};
      bool valid = true;
      for (auto& part : parts)
        if (!(in >> part) || part < 0 || part > INT64_MAX / 8) valid = false;
      if (valid) {
        m[key + ".busy"] = parts[0] + parts[1] + parts[2] + parts[5] + parts[6];
        m[key + ".total"] = m[key + ".busy"] + parts[3] + parts[4] + parts[7];
      }
    } else if ((key == "ctxt" || key == "procs_running") && in >> n) m[key] = n;
  }
  for (const auto* f : {"meminfo", "vmstat"}) {
    std::ifstream file(proc / f);
    while (std::getline(file, line)) {
      std::istringstream in(line);
      Number n = 0;
      if (in >> key >> n) m[key] = n;
    }
  }
  for (const auto* f : {"net/snmp", "net/netstat"}) {
    std::ifstream file(proc / f);
    protocols(file, m);
  }
  // Sum physical NICs only. Including fwpoint*, veth and bridges would
  // count forwarded bytes a second time. Reset rates on an interface change.
  std::ifstream net(proc / "net/dev");
  while (std::getline(net, line)) {
    auto colon = line.find(':');
    if (colon == std::string::npos) continue;
    auto name = line.substr(0, colon);
    name.erase(0, name.find_first_not_of(" \t"));
    if (!name.starts_with("eth") && !name.starts_with("en") && !name.starts_with("bond")) continue;
    std::array<Number, 16> a{};
    std::istringstream in(line.substr(colon + 1));
    bool ok = true;
    for (auto& n : a)
      if (!(in >> n) || n < 0 || n > INT64_MAX / 1024) ok = false;
    if (!ok) continue;
    s.links += name + ",";
    for (size_t i = 0; i < a.size(); ++i) m["net" + std::to_string(i)] += a[i];
  }
  return s;
}
inline Number delta(const Snapshot& a, const Snapshot& b, const std::string& name) {
  auto old = value(a.counters, name), now = value(b.counters, name);
  if (old < 0 || now < old || b.ms <= a.ms || b.ms - a.ms > 20000) return -1;
  return now - old;
}
inline Number percent(Number n, Number total) {
  return n < 0 || total <= 0 || n > total
             ? -1
             : static_cast<Number>(100.0 * static_cast<double>(n) / static_cast<double>(total) + 0.5);
}
inline Row measure(const Snapshot& a, const Snapshot& b) {
  Row r{};
  r.fill(-1);
  const auto& m = b.counters;
  Number ticks = 0;
  for (const auto* key : {"user", "nice", "system", "idle", "wait", "irq", "soft", "steal"}) {
    auto d = delta(a, b, key);
    if (d < 0 || d > INT64_MAX / 8) {
      ticks = 0;
      break;
    }
    ticks += d;
  }
  if (ticks) {
    r[Wait] = percent(delta(a, b, "wait"), ticks);
    r[Steal] = percent(delta(a, b, "steal"), ticks);
    r[Cpu] = percent(ticks - delta(a, b, "idle") - delta(a, b, "wait") - delta(a, b, "steal"), ticks);
  }
  for (const auto& [key, _] : m)
    if (key.starts_with("cpu") && key.ends_with(".busy"))
      r[BusyCore] =
          std::max(r[BusyCore], percent(delta(a, b, key), delta(a, b, key.substr(0, key.size() - 5) + ".total")));
  auto total = value(m, "MemTotal:"), available = value(m, "MemAvailable:");
  if (total > 0 && available >= 0 && available <= total) {
    r[Memory] = percent(total - available, total);
    r[AvailableMiB] = available / 1024;
    r[RamMiB] = total / 1024;
  }
  auto swap = value(m, "SwapTotal:"), unused = value(m, "SwapFree:");
  if (unused >= 0 && swap >= unused) r[SwapMiB] = (swap - unused) / 1024;
  if (!b.links.empty() && a.links == b.links) {
    for (size_t i = 0; i < 8; ++i) {
      auto d = delta(a, b, "net" + std::to_string(std::array{0, 8, 1, 9, 2, 10, 3, 11}[i]));
      if (d >= 0)
        r[RxKbps + i] = i < 4 ? static_cast<Number>(static_cast<double>(d) * (i < 2 ? 8.0 : 1000.0) /
                                                    static_cast<double>(b.ms - a.ms))
                              : d;
    }
  }
  for (auto [field, name] :
       std::initializer_list<std::pair<Field, const char*>>{{Retransmits, "Tcp:RetransSegs"},
                                                            {FailedOpens, "Tcp:AttemptFails"},
                                                            {Resets, "Tcp:EstabResets"},
                                                            {ListenDrops, "TcpExt:ListenDrops"},
                                                            {ListenOverflows, "TcpExt:ListenOverflows"},
                                                            {UdpIn, "Udp:InDatagrams"},
                                                            {UdpOut, "Udp:OutDatagrams"},
                                                            {UdpErrors, "Udp:InErrors"},
                                                            {NoPorts, "Udp:NoPorts"},
                                                            {RcvBuffer, "Udp:RcvbufErrors"},
                                                            {SndBuffer, "Udp:SndbufErrors"},
                                                            {Checksum, "Udp:InCsumErrors"},
                                                            {Oom, "oom_kill"},
                                                            {TcpIn, "Tcp:InSegs"},
                                                            {TcpOut, "Tcp:OutSegs"},
                                                            {ContextSwitches, "ctxt"}})
    r[field] = delta(a, b, name);
  r[Established] = value(m, "Tcp:CurrEstab");
  r[Processes] = value(m, "procs_running");
  r[CpuPeak] = r[Cpu];
  r[StealPeak] = r[Steal];
  return r;
}
inline Number number(const std::string& json, const std::string& field, Number max) {
  auto key = "\"" + field + "\":";
  auto at = json.find(key);
  if (at == std::string::npos) return -1;
  Number n = 0;
  auto end = json.data() + json.size();
  auto parsed = std::from_chars(json.data() + at + key.size(), end, n);
  if (parsed.ec != std::errc{} || parsed.ptr == end || (*parsed.ptr != ',' && *parsed.ptr != '}') || n < 0 || n > max)
    return -1;
  return n;
}
inline void gateway(Row& r, bool enabled, Number now, const std::string& health, std::istream& policy) {
  r[Vpn] = enabled ? 1 : 0;
  if (!enabled) return;
  Number limit = 0, drain = 0, rev = 0;
  if (policy >> limit >> drain >> rev && limit > 0 && limit <= 8192 && (drain == 0 || drain == 1) && rev > 0) {
    r[Limit] = limit;
    r[Drain] = drain;
  }
  auto at = number(health, "checkedAt", now);
  if (at <= now - 20 || at < 0) return;
  r[Ready] = 1;
  for (auto key : {"gateway", "forwarding", "dns", "exit"})
    if (health.find(std::string("\"") + key + "\":true") == std::string::npos) r[Ready] = 0;
  r[Tunnels] = number(health, "connectedClients", 8192);
  r[TunnelPeak] = r[Tunnels];
  r[Lost] = number(health, "probeLost", 3);
  if (r[Lost] >= 0 && r[Lost] < 3) r[Rtt] = number(health, "probeRttMs", 500);
}
// The gateway publishes this root-owned file only for coordinated pools.
// Do not infer a billing class from spare slots or reservation counts.
struct WorkerBaseline {
  Number worker{}, stamp{};
  std::array<Number, 5> totals{};
};
inline void sessions(Row& row, Number now, std::istream& in, WorkerBaseline* previous = nullptr) {
  Number stamp = 0;
  std::array<Number, 5> counts{};
  if (!(in >> stamp) || stamp > now || stamp <= now - 15) return;
  for (auto& v : counts)
    if (!(in >> v) || v < 0 || v > 255) return;
  if (counts[0] + counts[1] + counts[2] + counts[3] > 255) return;
  std::copy(counts.begin(), counts.end(), row.begin() + Paid);
  WorkerBaseline next{};
  next.stamp = stamp;
  Number cpu = -1;
  if (!previous || !(in >> next.worker >> cpu) || next.worker <= 0 || cpu < -1 || cpu > 100) return;
  for (auto& n : next.totals)
    if (!(in >> n) || n < 0) return;
  row[WorkerCpu] = cpu;
  // Read a repeated gauge freely, but never add the same events twice.
  if (previous->worker == next.worker && stamp > previous->stamp && stamp - previous->stamp <= 20)
    for (size_t i = 0; i < next.totals.size(); ++i)
      if (next.totals[i] >= previous->totals[i]) row[Opened + i] = next.totals[i] - previous->totals[i];
  *previous = next;
}
inline bool event(size_t i) {
  return i >= Opened || i == ProbeBursts || i == ProbeMisses || i == Samples || (i >= RxErrors && i <= Oom) ||
         i == TcpIn || i == TcpOut || i == ContextSwitches;
}
struct Bucket {
  Number start{};
  Row sum{}, samples{};
  void add(const Row& row) {
    for (size_t i = 0; i < Count; ++i) {
      auto v = row[i];
      if (v < 0 || v > 1000000000000LL) continue;
      if (i >= CpuPeak && i <= TunnelPeak) sum[i] = std::max(sum[i], v);
      else if (i == Limit || i == Drain || i == Vpn || i == Ready) sum[i] = v;
      else sum[i] += v;
      ++samples[i];
    }
  }
  Number get(size_t i) const {
    auto n = samples[i];
    if (!n) return -1;
    if (event(i) || i == Limit || i == Drain || i == Vpn || i == Ready || (i >= CpuPeak && i <= TunnelPeak))
      return sum[i];
    return (sum[i] + n / 2) / n;
  }
  std::string encode() const {
    std::string text = "[" + std::to_string(start);
    for (size_t i = 0; i < Count; ++i) text += "," + (samples[i] ? std::to_string(get(i)) : std::string("null"));
    return text + "]";
  }
};
}  // namespace fortis::observations
