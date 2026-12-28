#pragma once
#include <algorithm>
#include "observation_fields.h"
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
using Row = std::array<Number, Count>;
struct Snapshot {
  Number ms{};
  Values counters;
  std::string links;
  std::string boot{}, tunnels{}, raw{};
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
// Linux PSI emits two decimal places. Parse directly into basis points
// so both libc++ and libstdc++ preserve fractional pressure identically.
inline Number pressureBasis(std::string_view text) {
  auto dot = text.find('.');
  if (dot == std::string_view::npos || dot == 0 || dot > 3 || text.size() != dot + 3) return -1;
  Number value = 0;
  for (size_t i = 0; i < text.size(); ++i) {
    if (i == dot) continue;
    if (text[i] < '0' || text[i] > '9') return -1;
    value = value * 10 + (text[i] - '0');
  }
  return value <= 10000 ? value : -1;
}
inline Snapshot read(const fs::path& proc, Number ms) {
  Snapshot s{ms, {}, {}};
  auto& m = s.counters;
  std::ifstream(proc / "sys/kernel/random/boot_id") >> s.boot;
  for (auto k : {"cpu", "memory", "io"}) {
    std::ifstream pressure(proc / "pressure" / k);
    std::string prefix, avg;
    if (pressure >> prefix >> avg && prefix == "some" && avg.starts_with("avg10=")) {
      auto basis = pressureBasis(std::string_view(avg).substr(6));
      if (basis >= 0) m[std::string("psi.") + k] = basis;
    }
  }
  for (auto k : {"nf_conntrack_count", "nf_conntrack_max"}) {
    Number v{};
    if (std::ifstream(proc / "sys/net/netfilter" / k) >> v) m[k] = v;
  }
  Number x{}, y{}, z{};
  if (std::ifstream(proc / "sys/fs/file-nr") >> x >> y >> z) {
    m["files"] = x - y;
    m["files.max"] = z;
  }
  double uptime{};
  if (std::ifstream(proc / "uptime") >> uptime && uptime >= 0 && uptime < 1e11) m["uptime"] = Number(uptime);
  std::ifstream soft(proc / "net/softnet_stat");
  for (std::string l; std::getline(soft, l);) {
    std::istringstream fields(l);
    if (fields >> std::hex >> x >> y >> z) {
      m["backlog"] += y;
      m["squeeze"] += z;
    }
  }
  std::ifstream sockets(proc / "net/sockstat");
  for (std::string l; std::getline(sockets, l);) {
    std::istringstream fields(l);
    std::string k;
    while (fields >> k)
      if (k == "mem" && fields >> x) m["pages"] += x;
  }
  std::ifstream disks(proc / "diskstats");
  for (std::string l; std::getline(disks, l);) {
    std::istringstream fields(l);
    std::string name;
    if (!(fields >> x >> y >> name) || !(name.starts_with("vd") || name.starts_with("sd") || name.starts_with("nvme")))
      continue;
    if (name.starts_with("nvme") ? name.contains('p') : std::isdigit(static_cast<unsigned char>(name.back()))) continue;
    std::array<Number, 8> stats{};
    bool ok = true;
    for (auto& v : stats)
      if (!(fields >> v)) ok = false;
    if (ok) {
      m["readMs"] += stats[3];
      m["writeMs"] += stats[7];
    }
  }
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
      s.raw += line + "\n";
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
      if (in >> key >> n) {
        m[key] = n;
        if (key == "MemTotal:" || key == "MemAvailable:") s.raw += line + "\n";
      }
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
    // Select hardware leaves, so VLANs, bridges and bond masters do
    // not count the same packet a second time. Keep all physical uplinks.
    if (name == "fwpoint31") continue;
    const bool tunnel = name.starts_with("fwpoint");
    auto sys = proc == "/proc" ? fs::path("/sys/class/net") : proc / "sys/class/net";
    if (!tunnel && (fs::exists(sys) ? !fs::exists(sys / name / "device")
                                    : (name.contains('.') || (!name.starts_with("eth") && !name.starts_with("en")))))
      continue;
    std::array<Number, 16> a{};
    std::istringstream in(line.substr(colon + 1));
    bool ok = true;
    for (auto& n : a)
      if (!(in >> n) || n < 0 || n > INT64_MAX / 1024) ok = false;
    if (!ok) continue;
    if (tunnel) {
      s.tunnels += name + ",";
      for (auto i : {0, 8, 1, 9}) m["vpn" + std::to_string(i)] += a[i];
      continue;
    }
    s.raw += line + "\n";
    s.links += name + ",";
    for (size_t i = 0; i < a.size(); ++i) m["net" + std::to_string(i)] += a[i];
  }
  return s;
}
inline Number delta(const Snapshot& a, const Snapshot& b, const std::string& name) {
  auto old = value(a.counters, name), now = value(b.counters, name);
  if (old < 0 || now < old || b.ms <= a.ms || a.boot != b.boot) return -1;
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
  const bool gap = b.ms - a.ms > 20000;
  if (ticks && !gap) {
    auto basis = [&](Number v) { return Number(10000.0 * v / ticks + .5); };
    r[CpuBasis] = basis(ticks - delta(a, b, "idle") - delta(a, b, "wait") - delta(a, b, "steal"));
    r[StealBasis] = basis(delta(a, b, "steal"));
    r[SoftIrqBasis] = basis(delta(a, b, "soft"));
    r[Wait] = percent(delta(a, b, "wait"), ticks);
    r[Steal] = percent(delta(a, b, "steal"), ticks);
    r[Cpu] = percent(ticks - delta(a, b, "idle") - delta(a, b, "wait") - delta(a, b, "steal"), ticks);
  }
  for (const auto& [key, _] : m)
    if (!gap && key.starts_with("cpu") && key.ends_with(".busy"))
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
      if (d >= 0 && (i >= 4 || !gap))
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
  for (auto [i, k] : std::initializer_list<std::pair<Field, const char*>>{{CpuPressure, "psi.cpu"},
                                                                          {MemoryPressure, "psi.memory"},
                                                                          {IoPressure, "psi.io"},
                                                                          {Tracking, "nf_conntrack_count"},
                                                                          {TrackingMax, "nf_conntrack_max"},
                                                                          {FileHandles, "files"},
                                                                          {FileMax, "files.max"},
                                                                          {SocketPages, "pages"},
                                                                          {Uptime, "uptime"}})
    r[i] = value(m, k);
  r[TcpTimeouts] = delta(a, b, "TcpExt:TCPTimeouts");
  r[BacklogDrops] = delta(a, b, "backlog");
  r[BacklogSqueeze] = delta(a, b, "squeeze");
  r[DiskReadMs] = delta(a, b, "readMs");
  r[DiskWriteMs] = delta(a, b, "writeMs");
  if (a.tunnels == b.tunnels && !b.tunnels.empty())
    for (size_t i = 0; i < 4; ++i) r[VpnRxBytes + i] = delta(a, b, "vpn" + std::to_string(std::array{0, 8, 1, 9}[i]));
  if (a.ms) {
    r[CounterResets] = a.boot != b.boot || a.links != b.links;
    for (auto k : {"Tcp:RetransSegs", "Udp:InErrors", "net0", "net8", "net2", "net3"})
      if (value(m, k) >= 0 && value(a.counters, k) > value(m, k)) r[CounterResets] = 1;
    r[MissingSeconds] = std::max<Number>(0, (b.ms - a.ms + 500) / 1000 - 5);
  }
  for (size_t i = 0; i < 4; ++i) r[RxPeak + i] = r[RxKbps + i];
  r[CorePeak] = r[BusyCore];
  r[MemoryPeak] = r[Memory];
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
  Number failed{-1};
  std::array<Number, 11> outcomes{};
  bool valid{};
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
  row[WorkerAge] = now - stamp;
  Number memory{}, failed{}, duration{};
  if (in >> memory >> failed >> duration && memory >= 0 && failed >= 0) {
    row[WorkerMemory] = memory;
    row[HandshakeMs] = duration;
    if (previous->worker == next.worker && stamp > previous->stamp && previous->failed >= 0 &&
        failed >= previous->failed)
      row[HandshakeFailures] = failed - previous->failed;
    next.failed = failed;
    Number lag{};
    if (in >> lag) {
      row[PublisherAge] = lag;
      next.valid = true;
      for (auto& n : next.outcomes)
        if (!(in >> n) || n < 0) next.valid = false;
      if (next.valid && previous->valid && previous->worker == next.worker && stamp > previous->stamp)
        for (size_t i = 0; i < next.outcomes.size(); ++i)
          if (next.outcomes[i] >= previous->outcomes[i])
            row[RejectedInbound + i] = next.outcomes[i] - previous->outcomes[i];
    }
  }
  // Read a repeated gauge freely, but never add the same events twice.
  if (previous->worker == next.worker && stamp > previous->stamp)
    for (size_t i = 0; i < next.totals.size(); ++i)
      if (next.totals[i] >= previous->totals[i]) row[Opened + i] = next.totals[i] - previous->totals[i];
  *previous = next;
}
inline bool event(size_t i) {
  return i >= RejectedInbound || (i >= Opened && i <= IoFailures) || (i >= TcpTimeouts && i <= VpnTxPackets) ||
         (i >= ReadySeconds && i <= RttSlow) || i == DiskReadMs || i == DiskWriteMs || i == HandshakeFailures ||
         i == ProbeBursts || i == ProbeMisses || i == Samples || (i >= RxErrors && i <= Oom) || i == TcpIn ||
         i == TcpOut || i == ContextSwitches;
}
inline bool peak(size_t i) { return (i >= CpuPeak && i <= TunnelPeak) || (i >= RxPeak && i <= MemoryPeak); }
struct Bucket {
  Number start{};
  Row sum{}, samples{};
  void add(const Row& row) {
    for (size_t i = 0; i < Count; ++i) {
      auto v = row[i];
      if (v < 0 || v > 1000000000000LL) continue;
      if (i == MinLimit) sum[i] = samples[i] ? std::min(sum[i], v) : v;
      else if (peak(i)) sum[i] = std::max(sum[i], v);
      else if (i == Limit || i == Drain || i == Vpn || i == Ready) sum[i] = v;
      else sum[i] += v;
      ++samples[i];
    }
  }
  Number get(size_t i) const {
    auto n = samples[i];
    if (!n) return -1;
    if (event(i) || i == Limit || i == Drain || i == Vpn || i == Ready || peak(i) || i == MinLimit) return sum[i];
    return (sum[i] + n / 2) / n;
  }
  std::string encode() const {
    std::string text = "[" + std::to_string(start);
    for (size_t i = 0; i < Count; ++i) text += "," + (samples[i] ? std::to_string(get(i)) : std::string("null"));
    return text + "]";
  }
};
}  // namespace fortis::observations
