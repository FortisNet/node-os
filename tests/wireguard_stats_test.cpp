#include "wireguard_stats.h"

#include <algorithm>
#include <cassert>
#include <exception>
#include <string>

namespace {
void Run() {
  using namespace fortis::host::wireguard;
  History history;
  constexpr uint64_t first = 100000 * kBucketMs;
  for (unsigned i = 0; i <= kHistoryBuckets; ++i) {
    const auto time = first + i * kBucketMs;
    history.Record(time + 5, Traffic{.rx = 3}, 1, 1, 2, true);
    history.Record(time + 15, Traffic{.rx = 2, .refused = 1});
  }
  const auto now = first + kHistoryBuckets * kBucketMs;
  const auto checkpoint = history.Save();
  assert(std::count(checkpoint.begin(), checkpoint.end(), '\n') == kHistoryBuckets);
  const auto current = history.Json(now, 0, 1);
  assert(current.find("\"startMs\":" + std::to_string(now)) != std::string::npos);
  assert(current.find("\"rxBytes\":5") != std::string::npos);
  assert(current.find("\"refused\":1") != std::string::npos);
  assert(current.find("\"configuredPeers\":1") != std::string::npos);
  const auto oldest = history.Json(now, kHistoryBuckets - 1, 1);
  assert(oldest.find("\"startMs\":" + std::to_string(first + kBucketMs)) != std::string::npos);
  assert(history.Json(now, kHistoryBuckets, 1) == "[]");
  assert(history.Json(now + kHistoryBuckets * kBucketMs) == "[]");

  History restored;
  restored.Restore(now, checkpoint);
  assert(restored.Json(now) == history.Json(now));
  assert(Delta(Traffic{.rx = 50, .tx = 25}, Traffic{.rx = 2, .tx = 30}).rx == 0);
  assert(Delta(Traffic{.rx = 50, .tx = 25}, Traffic{.rx = 2, .tx = 30}).tx == 5);

  // The default rate leaves room for the acknowledgements of a fast download.
  assert(UdpBurst(2000) == 1000);
  assert(UdpBurst(120) == 64);
  assert(UdpBurst(1) == 64);

  // BusyBox on musl, iproute2, and glibc word a missing link type differently.
  assert(ClassifyLinkFailure("ip: RTNETLINK answers: Not supported") == LinkFailure::kUnsupported);
  assert(ClassifyLinkFailure("Error: Unknown device type.") == LinkFailure::kUnsupported);
  assert(ClassifyLinkFailure("RTNETLINK answers: Operation not supported") == LinkFailure::kUnsupported);
  assert(ClassifyLinkFailure("ip: RTNETLINK answers: Operation not permitted") == LinkFailure::kPermission);
  assert(ClassifyLinkFailure("ip: RTNETLINK answers: File exists") == LinkFailure::kOther);
  assert(ClassifyLinkFailure("") == LinkFailure::kOther);

  // What `nft list table` prints, cut down to two leases.
  const std::string table =
      "table inet fortis_wireguard {\n\tcounter udp_dropped {\n\t\tpackets 12 bytes 600\n\t}\n"
      "\tcounter drops_22 {\n\t\tpackets 3 bytes 90\n\t}\n"
      "\tmap peer_in {\n\t\ttype ipv4_addr : verdict\n\t\tsize 128\n"
      "\t\telements = { 10.0.0.22 : jump lease_in_22 }\n\t}\n"
      "\tmap peer_out {\n\t\telements = { 10.0.0.22 : jump lease_out_22 }\n\t}\n"
      "\tchain lease_in_22 {\n\t\tmeta time >= \"2030-01-01 00:00:00\" drop\n"
      "\t\tlimit rate over 256 kbytes/second counter name \"drops_22\" counter name \"peer_dropped\" drop\n"
      "\t\tjump aggregate_in\n\t\taccept\n\t}\n"
      "\tchain lease_out_22 {\n\t\tmeta time >= \"2030-01-01 00:00:00\" drop\n\t\taccept\n\t}\n"
      "\tchain lease_in_3 {\n\t\taccept\n\t}\n}\n";
  const auto counters = ParseCounters(table);
  assert(counters.size() == 2 && counters.at("udp_dropped") == 12 && counters.at("drops_22") == 3);
  assert(LeasePolicyIntact(table, "10.0.0.22", 22));
  // 10.0.0.2 is not installed, although its text is part of 10.0.0.22's.
  assert(!LeasePolicyIntact(table, "10.0.0.2", 2));
  // A chain that lost its deadline rule does not count, with or without a map entry.
  assert(!LeasePolicyIntact(table, "10.0.0.3", 3));
  assert(!LeasePolicyIntact("", "10.0.0.22", 22));

  // Read once, looked up per lease.
  const auto index = IndexPolicy(table);
  assert(index.entries.size() == 2 && index.chains.size() == 2);  // lease_in_3 has no deadline rule
  assert(LeaseIndexed(index, "10.0.0.22", 22, true) && !LeaseIndexed(index, "10.0.0.2", 2, false));
  // Several elements on one line, as nft prints a larger map.
  const auto many = IndexPolicy(
      "elements = { 10.0.0.2 : jump lease_in_2, 10.0.0.3 : jump lease_in_3,\n"
      "\t10.0.0.2 : jump lease_out_2, 10.0.0.3 : jump lease_out_3 }");
  assert(LeaseIndexed(many, "10.0.0.2", 2, false) && LeaseIndexed(many, "10.0.0.3", 3, false));
  assert(!LeaseIndexed(many, "10.0.0.3", 3, true) && !LeaseIndexed(many, "10.0.0.4", 4, false));

  // Host counters as Linux prints them.
  HostReading host;
  ParseProcStat("cpu  100 5 40 800 3 2 50 0 0 0\ncpu0 1 1 1 1 1 1 1 1 0 0\n", &host);
  assert(host.cpu_total == 1000 && host.cpu_system == 40 && host.cpu_softirq == 50);
  ParseSnmpUdp(
      "Tcp: RtoAlgorithm RtoMin\nTcp: 1 200\n"
      "Udp: InDatagrams NoPorts InErrors OutDatagrams RcvbufErrors SndbufErrors\nUdp: 900 4 7 800 6 0\n",
      &host);
  assert(host.udp_in_errors == 7 && host.udp_rcvbuf_errors == 6);
  ParseSoftnet("0000ff00 00000002 0000000a 00000000\n00000100 00000001 00000001 00000000\n", &host);
  assert(host.softnet_dropped == 3 && host.softnet_squeezed == 11);
  ParseProcStat("garbage", &host);  // An unreadable file leaves the last reading.
  assert(host.cpu_total == 1000);
  assert(HostJson(host).find("\"cpuSoftirqTicks\":50,\"udpInErrors\":7,\"udpReceiveBufferErrors\":6") !=
         std::string::npos);

  const std::string chain =
      "table inet fortis_wireguard {\n\tchain vpn_in {\n\t\ttype filter hook input priority filter - 10; policy "
      "accept;\n"
      "\t\tudp dport 51820 limit rate over 2000/second burst 1000 packets counter name \"udp_dropped\" drop\n"
      "\t\tiifname \"fortis-wg0\" ip daddr 10.0.0.1 tcp dport 443 ip saddr vmap @peer_in\n"
      "\t\tiifname \"fortis-wg0\" drop\n\t}\n}\n";
  assert(InputGuardIntact(chain));
  assert(!InputGuardIntact(""));
  assert(
      !InputGuardIntact("table inet fortis_wireguard {\n\tchain vpn_in {\n\t\ttype filter hook input priority "
                        "filter - 10; policy accept;\n\t}\n}\n"));  // flushed
  auto without_drop = chain;
  without_drop.erase(without_drop.rfind("\t\tiifname"));
  assert(!InputGuardIntact(without_drop));

  // Fewer peers than the public minimum: no byte counts and no handshake count.
  History few;
  few.Record(first + 5, Traffic{.rx = 9, .tx = 8, .udp = 4, .approved = 1}, 1, 1, 1, true);
  const auto open_report = few.Json(first, 0, 1, 1), guarded = few.Json(first, 0, 1, 3);
  assert(open_report.find("\"rxBytes\":9") != std::string::npos);
  assert(guarded.find("rxBytes") == std::string::npos && guarded.find("txBytes") == std::string::npos);
  assert(guarded.find("recentPeers") == std::string::npos);
  assert(guarded.find("\"trafficWithheld\":true") != std::string::npos);
  assert(guarded.find("\"udpDrops\":4") != std::string::npos && guarded.find("\"approved\":1") != std::string::npos);
}
}  // namespace

int main() {
  try {
    Run();
  } catch (const std::exception&) { return 1; }
}
