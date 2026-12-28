#include "observation_store.h"
#include <cassert>
#include <iostream>
using namespace fortis::observations;

static void counters() {
  Values m;
  std::istringstream input("Udp: NoPorts InErrors\nUdp: 10 2\nTcp: InSegs\nUdp: 1\n");
  protocols(input, m);
  assert(value(m, "Udp:NoPorts") == 10 && value(m, "Udp:InErrors") == 2 && value(m, "Tcp:InSegs") == -1);
  Snapshot a{1000,
             {{"user", 10},
              {"nice", 0},
              {"system", 0},
              {"idle", 20},
              {"irq", 0},
              {"soft", 0},
              {"wait", 0},
              {"steal", 0},
              {"net0", 100},
              {"Tcp:RetransSegs", 3}},
             "eth0"};
  auto b = a;
  b.ms = 6000;
  auto& c = b.counters;
  c["idle"] += 60;
  c["user"] += 25;
  c["wait"] += 5;
  c["steal"] += 10;
  c["net0"] += 5000000;
  c["Tcp:RetransSegs"] = 2;
  c["MemTotal:"] = 4096;
  c["MemAvailable:"] = 1024;
  auto row = measure(a, b);
  assert(row[Cpu] == 25 && row[Steal] == 10 && row[Wait] == 5 && row[Memory] == 75 && row[RxKbps] == 8000);
  assert(row[Retransmits] == -1 && row[UdpErrors] == -1);
  b.links = "eth1";
  assert(measure(a, b)[RxKbps] == -1);
  b.ms += 21000;
  assert(measure(a, b)[Cpu] == -1);
  Bucket bucket{};
  row[UdpErrors] = 3;
  bucket.add(row);
  row[Cpu] = row[CpuPeak] = 55;
  row[UdpErrors] = 1;
  bucket.add(row);
  assert(bucket.get(Cpu) == 40 && bucket.get(CpuPeak) == 55 && bucket.get(UdpErrors) == 4 && bucket.get(NoPorts) == -1);
}
static void vpn() {
  auto r = measure({}, {});
  auto health =
      R"({"checkedAt":999,"gateway":true,"forwarding":true,"dns":true,"exit":true,"connectedClients":0,"probeLost":3,"probeRttMs":500})";
  std::istringstream policy("48 1 7");
  gateway(r, false, 1000, health, policy);
  assert(r[Vpn] == 0 && r[Tunnels] < 0);
  gateway(r, true, 1019, health, policy);
  assert(r[Tunnels] < 0 && r[Drain] == 1 && r[Limit] == 48);
  gateway(r, true, 1018, health, policy);
  assert(r[Tunnels] == 0 && r[Lost] == 3 && r[Rtt] < 0 && r[Ready] == 1);
  for (auto text : {"985 1 2 3 4 5", "999 1 2 -1 4 5", "999 255 1 0 0 0", "999 1"}) {
    std::istringstream bad(text);
    sessions(r, 1000, bad);
    assert(r[Paid] < 0);
  }
  WorkerBaseline baseline{};
  for (auto line : {"990 1 2 0 0 0 42 5 8 3 5 0 1", "995 1 2 0 0 0 42 40 10 3 7 1 1"}) {
    std::istringstream stream(line);
    sessions(r, 1000, stream, &baseline);
  }
  assert(r[WorkerCpu] == 40 && r[Opened] == 2 && r[Retired] == 2 && r[AdapterFailures] == 1 && r[IoFailures] == 0);
  for (auto line : {"995 1 2 0 0 0 42 40 10 3 7 1 1", "999 1 2 0 0 0 43 5 100 3 7 1 1"}) {
    auto fresh = measure({}, {});
    std::istringstream stream(line);
    sessions(fresh, 1000, stream, &baseline);
    assert(fresh[Opened] < 0);
  }
  std::istringstream tiers("999 1 2 3 4 5");
  sessions(r, 1000, tiers);
  assert(r[Paid] == 1 && r[Free] == 2 && r[Unknown] == 4);
}
static void history() {
  char dir[] = "/tmp/observations-XXXXXX";
  assert(mkdtemp(dir));
  const fs::path d(dir);
  Recorder recorder;
  std::ofstream(d / "meminfo") << "MemTotal: 2048 kB\nMemAvailable: 1024 kB\n";
  for (int i = 0; i <= 61; ++i) recorder.sample(d, d, d, d, false, 600 + i * 5, 5000 + i * 5000);
  auto brief = Read(d / "fortis-observation");
  assert(brief.starts_with("905 600 50 "));
  auto page = Read(d / "metrics-300-0.json");
  assert(page.contains("[[600,null,null,null,50,1,"));
  Tier ring{5, 2, {}};
  Row row{};
  row.fill(1);
  for (int k = 0; k <= 242; ++k) ring.push(d, 1200 + 5 * k, row);
  auto latest = Read(d / "metrics-5-0.json");
  assert(latest.contains("\"generation\":4") && !latest.contains("[1200,"));
  for (auto step : {5, 60, 300, 3600, 86400}) {
    Tier tier{step, 2, {}};
    for (auto n : {240, 241, 480, 481}) tier.push(d, step * n, row);
    const auto file = d / ("metrics-" + std::to_string(step) + "-0.json");
    auto page = Read(file);
    assert(page.contains("\"generation\":4"));
    assert(page.contains("[[" + std::to_string(480 * step) + ","));
    tier.commit(d, tier.current);
    auto closed = Read(file);
    tier.commit(d, tier.current);
    assert(Read(file) == closed);
  }
  std::ofstream(d / "stat") << "cpu0 4 0 0 0 0 0 0 0\n";
  auto start = fortis::observations::read(d, 1000);
  std::ofstream(d / "stat") << "cpu0 12 0 0 2 0 0 0 0\n";
  assert(measure(start, fortis::observations::read(d, 6000))[BusyCore] == 80);
  fs::remove_all(d);
}
int main(int argc, char** argv) {
  counters();
  vpn();
  history();
  // Replay a directory of sanitized procfs samples without writing to a live host.
  if (argc == 2) {
    const fs::path root(argv[1]);
    std::ifstream ticks(root / "ticks");
    Number now = 0, ms = 0;
    Recorder recorder;
    while (ticks >> now >> ms) {
      auto d = root / std::to_string(now);
      recorder.sample(root, d, d, d, true, now, ms);
    }
    assert(now > 0);
  }
  std::cout << "Host observations passed\n";
}
