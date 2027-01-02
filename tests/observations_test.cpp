#include "observation_store.h"
#include <cassert>
#include "memory_policy_test.h"
#include <iostream>
using namespace fortis::observations;

static void counters() {
  assert(pressureBasis("0.40") == 40 && pressureBasis("100.00") == 10000);
  for (auto bad : {"", "0", "3.0", "1.2a", "3.02x", "100.01", "-0.01"}) assert(pressureBasis(bad) == -1);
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
  // Extension covers an admission ending and a burst of packet refusals.
  WorkerBaseline worker{};
  for (auto line : {"990 1 0 0 0 0 13 5 1 0 0 0 0 120 0 60 2 5 3 1 0 0 0 1 0 0 0 0",
                    "995 0 0 0 0 0 13 7 2 0 2 0 0 140 2 55 3 8 3 1 1 1 0 2 0 0 0 0"}) {
    std::istringstream stream(line);
    sessions(r, 1000, stream, &worker);
  }
  assert(r[RejectedInbound] == 3 && r[Revoked] == 1 && r[PeerClose] == 1 && r[HandshakeFailures] == 2 &&
         r[Hello100] == 1 && r[PublisherAge] == 3);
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
    int width = step == 60 ? 60 : 120;
    for (auto n : {2 * width, 2 * width + 1, 4 * width, 4 * width + 1}) tier.push(d, step * n, row);
    const auto file = d / ("metrics-" + std::to_string(step) + "-0.json");
    auto page = Read(file);
    assert(page.contains("\"generation\":4"));
    assert(page.contains("[[" + std::to_string(4 * width * step) + ","));
    tier.commit(d, tier.current);
    auto closed = Read(file);
    tier.commit(d, tier.current);
    assert(Read(file) == closed);
    auto earlier = tier.current;
    earlier.start -= 2 * width * step;
    tier.commit(d, earlier);
    assert(Read(file) == closed);
  }
  std::ofstream(d / "stat") << "cpu0 4 0 0 0 0 0 0 0\n";
  auto start = fortis::observations::read(d, 1000);
  std::ofstream(d / "stat") << "cpu0 12 0 0 2 0 0 0 0\n";
  assert(measure(start, fortis::observations::read(d, 6000))[BusyCore] == 80);
  fs::remove_all(d);
}
static void hardening() {
  char pattern[] = "/tmp/obs-faults-XXXXXX";
  assert(mkdtemp(pattern));
  fs::path d(pattern);
  Snapshot before{5000, {{"net3", 5}, {"Tcp:RetransSegs", 10}, {"net0", 0}}, "eth0"};
  Snapshot after{30000, {{"net3", 5005}, {"Tcp:RetransSegs", 310}, {"net0", 100000}}, "eth0"};
  const auto gap = measure(before, after);
  assert(gap[RxDrops] == 5000 && gap[Retransmits] == 300 && gap[RxKbps] < 0 && gap[MissingSeconds] == 20);
  after.boot = "changed";
  assert(measure(before, after)[RxDrops] < 0);
  fs::create_directories(d / "net");
  fs::create_directories(d / "pressure");
  std::ofstream(d / "pressure/cpu") << "some avg10=0.40 avg60=0.42 total=310\n";
  std::ofstream(d / "stat") << "cpu 0 0 0 0 0 0 0 0\n";
  auto base = fortis::observations::read(d, 1000);
  std::ofstream(d / "stat") << "cpu 0 0 0 996 0 0 0 4\n";
  std::ofstream nic(d / "net/dev");
  for (auto name : {"eth0", "eth1", "bond0", "bond0.8", "eth0.8"})
    nic << name << ": 125000 10 0 0 0 0 0 0 10 10 0 0 0 0 0 0\n";
  nic.close();
  auto sample = fortis::observations::read(d, 6000);
  assert(sample.counters.at("net0") == 250000);
  auto fine = measure(base, sample);
  assert(fine[StealBasis] == 40 && fine[CpuPressure] == 40);
  for (int n = 0; n < 13; ++n) fs::create_directory(d / ("metrics-5-" + std::to_string(n) + ".json"));
  std::ofstream(d / "capacity.v1") << "32 1 1";
  Recorder recorder;
  for (int i = 0; i <= 1440; ++i) {
    const auto now = 86400 + i * 5;
    if (i == 59) std::ofstream(d / "capacity.v1") << "64 0 2";
    std::ofstream(d / "fortiswire-health.json")
        << "{\"checkedAt\":" << now << ",\"gateway\":" << (i >= 57 ? "true" : "false")
        << ",\"dns\":true,\"forwarding\":true,\"exit\":true}";
    recorder.sample(d, d, d, d, true, now, now * 1000);
    if (i == 60) {
      std::istringstream text(Read(d / "fortis-observation"));
      Number tick;
      text >> tick;
      std::array<Number, 50> brief{};
      for (auto& v : brief) text >> v;
      assert(text);
      assert(brief[30] == 15 && brief[31] == 300 && brief[32] == 295 && brief[33] == 32 && brief[48] > 0);
    }
    if (i == 720) recorder = Recorder{};
  }
  const auto page = Read(d / "metrics-300-2.json");
  assert(std::count(page.begin(), page.end(), '[') == 25);
  assert(Read(d / "observation-open.v2").size() > 500);
  assert(Read(d / "metrics-3600-0.json").contains("[90000,"));
  // One pre-trigger file can be reopened without waiting for post-roll.
  std::ofstream(d / "fortiswire-health.json") << R"({"checkedAt":93605,"probeLost":3})";
  recorder.sample(d, d, d, d, true, 93605, 93605000);
  auto incident = d / "incidents" / ("event-" + std::to_string(93605) + ".jsonl");
  assert(fs::exists(incident));
  const auto pre = fs::file_size(incident);
  assert(pre > 0);
  recorder.sample(d, d, d, d, true, 93610, 93610000);
  recorder.sample(d, d, d, d, true, 93905, 93905000);
  assert(fs::file_size(incident) > pre);
  // An open day survives the checkpoint and the restart.
  recorder.sample(d, d, d, d, true, 172800, 172800000);
  auto daily = Read(d / "metrics-86400-0.json");
  assert(daily.contains(",1444,"));
  fs::remove_all(d);
}
// Offline steady-state write and CPU budget. Simulated time never changes
// the host clock. Count logical bytes passed to persistent atomic writers.
static void budget() {
  char pattern[] = "/tmp/obs-cost-XXXXXX";
  assert(mkdtemp(pattern));
  fs::path d(pattern);
  auto proc = d / "proc";
  fs::create_directories(proc);
  // Exercise a complete day of original reads against one fixed fixture.
  std::ofstream(proc / "meminfo") << "MemTotal: 400000 kB\nMemAvailable: 100000 kB\n";
  std::ofstream(proc / "stat") << "cpu 20 0 4 10 0 0 0 0\n";
  Recorder r;
  Number bytes = 0;
  const auto start = std::clock();
  for (int i = 0; i <= 17280; ++i) {
    Number now = 86400 + i * 5;
    r.sample(d, proc, d, d, false, now, now * 1000 + 1);
    if (i % 12 == 0 || i % 12 == 11) bytes += fs::file_size(d / "observation-open.v2");
    for (auto [step, pages] : std::array<std::pair<int, int>, 4>{{{60, 49}, {300, 217}, {3600, 147}, {86400, 32}}})
      if (i && now % step == 0) {
        auto slot = ((now - step) / step / (step == 60 ? 60 : 120)) % pages;
        bytes += fs::file_size(d / ("metrics-" + std::to_string(step) + "-" + std::to_string(slot) + ".json"));
      }
  }
  const auto cpu = 1000.0 * (std::clock() - start) / CLOCKS_PER_SEC;
  std::cout << "Synthetic day: " << bytes << " logical persistent bytes, " << cpu << " CPU ms\n";
  fs::remove_all(d);
}
static void storageLimits() {
  char pattern[] = "/tmp/obs-retention-XXXXXX";
  assert(mkdtemp(pattern));
  const fs::path d(pattern);
  const Number day = 86400, now = 20000 * day;
  Tier tier{300, 217, {}};
  Bucket row{};
  row.samples.fill(1);
  row.sum.fill(1000000000000LL);
  // One expired and one retained row in the same generation. Exercise
  // restart with both a legacy page and an interrupted replacement.
  row.start = now - retention::horizon;
  tier.commit(d, row);
  row.start += 300;
  tier.commit(d, row);
  const auto path = d / ("metrics-300-" + std::to_string(row.start / 36000 % 217) + ".json");
  std::ofstream(d / "metrics-300-1.json.tmp-123") << "incomplete";
  std::ofstream(d / "metrics-300-1.json.tmp-not-a-pid") << "keep";
  std::ofstream(d / "unrelated.tmp-123") << "keep";
  Recorder recorder;
  recorder.sample(d, d, d, d, false, now + 300, 1000);
  auto page = Read(path);
  assert(!page.contains("[" + std::to_string(row.start - 300) + ","));
  assert(page.contains("[" + std::to_string(row.start) + ","));
  assert(!fs::exists(d / "metrics-300-1.json.tmp-123"));
  assert(fs::exists(d / "metrics-300-1.json.tmp-not-a-pid") && fs::exists(d / "unrelated.tmp-123"));
  recorder.sample(d, d, d, d, false, now + 600, 301000);
  assert(!fs::exists(path));
  const auto folder = d / "incidents";
  fs::create_directories(folder);
  std::ofstream(folder / "event-notes.jsonl") << "keep";
  for (int i = 0; i < 80; ++i) {
    auto stamp = now + i * 3600;
    std::ofstream(folder / ("event-" + std::to_string(stamp) + ".jsonl")) << i;
    retention::pruneIncidents(folder, stamp);
  }
  assert(std::distance(fs::directory_iterator(folder), fs::directory_iterator{}) == 33);
  for (int i = 0; i < 80; ++i)
    assert(fs::exists(folder / ("event-" + std::to_string(now + i * 3600) + ".jsonl")) == (i >= 48));
  recorder.sample(d, d, d, d, false, now + 40 * day, 400000);
  assert(fs::exists(folder / ("event-" + std::to_string(now + 79 * 3600) + ".jsonl")));
  recorder = Recorder{};
  recorder.sample(d, d, d, d, false, now + 35 * day, 1000, false);
  assert(std::distance(fs::directory_iterator(folder), fs::directory_iterator{}) == 33);
  recorder.sample(d, d, d, d, false, now + 35 * day + 605, 606000);
  assert(std::distance(fs::directory_iterator(folder), fs::directory_iterator{}) == 33);
  recorder.sample(d, d, d, d, false, now + 36 * day + 605, 87006000);
  assert(fs::exists(folder / "event-notes.jsonl"));
  assert(std::distance(fs::directory_iterator(folder), fs::directory_iterator{}) == 1);
  // A backwards wall clock cannot allocate a third daily page, even
  // though the legacy filename modulus permits 32 slots.
  std::ofstream(d / "metrics-86400-2.json") << "old";
  std::ofstream(d / "metrics-86400-3.json") << "new";
  bool full = false;
  try {
    retention::requireSpace(d, 86400, 32);
  } catch (const std::runtime_error&) { full = true; }
  assert(full);
  // A failed prior sweep left a full ring. Retry before rejecting the write.
  retention::requireSpace(d, 86400, 32, now);
  assert(!fs::exists(d / "metrics-86400-2.json"));
  assert(!fs::exists(d / "metrics-86400-3.json"));
  // A full generation of wide cumulative counters still fits the reader.
  Tier wide{300, 217, {}};
  for (Number n = 0; n < 120; n++) {
    row.start = (500 * 120 + n) * 300;
    row.samples.fill(17280);
    row.sum.fill(17280000000000000LL);
    wide.commit(d, row);
  }
  auto largest = Read(d / "metrics-300-66.json", retention::page_bytes(300));
  assert(std::count(largest.begin(), largest.end(), '[') == 121);
  fs::remove_all(d);
}

static void interruptedPage(const fs::path& path) {
  std::ofstream empty(path);
  empty.close();
  assert(empty && fs::file_size(path) == 0);
}

// Accelerated history, one five-minute close per tick. Use the real page
// writer and expiry logic for over two complete 30-day windows.
static void rollover() {
  char pattern[] = "/tmp/obs-wrap-XXXXXX";
  assert(mkdtemp(pattern));
  const fs::path d(pattern);
  const Number start = 20000 * 86400;
  Recorder recorder;
  for (Number tick = 0; tick <= 366 * 288; ++tick) {
    if (tick == 288 || tick == 31 * 288) {
      auto slot = ((start + tick * 300) / 36000 + 100) % 217;
      interruptedPage(d / ("metrics-300-" + std::to_string(slot) + ".json"));
    }
    if (tick == 32 * 288) recorder = Recorder{};
    recorder.sample(d, d, d, d, false, start + tick * 300, 1 + tick * 300000);
  }
  size_t bytes = 0, rows = 0, pages = 0;
  for (const auto& entry : fs::directory_iterator(d)) {
    if (!entry.is_regular_file()) continue;
    bytes += entry.file_size();
    if (!entry.path().filename().string().starts_with("metrics-300-")) continue;
    ++pages;
    auto data = Read(entry.path(), 262144);
    rows += std::count(data.begin(), data.end(), '[') - 1;
  }
  assert(pages <= 73 && rows == 8640);
  assert(bytes <= retention::budget);
  // Exercise the longest file modulus twice without simulating every tick.
  const auto daily = d / "days";
  fs::create_directory(daily);
  Tier tier{86400, 32, {}};
  for (Number day = 1; day <= 7681; ++day) {
    Bucket b{};
    b.start = day * 86400;
    const auto now = b.start + 86400;
    for (const auto& e : fs::directory_iterator(daily)) retention::trim(e.path(), 86400, now);
    tier.commit(daily, b, now);
  }
  size_t days = 0;
  for (const auto& e : fs::directory_iterator(daily)) {
    const auto data = Read(e.path());
    days += std::count(data.begin(), data.end(), '[') - 1;
  }
  assert(days == 30);
  std::cout << "366 days including restart: " << rows << " five-minute rows in " << pages << " pages, " << bytes
            << " logical bytes, cap " << retention::budget << " bytes\n";
  fs::remove_all(d);
}
static void resilience() {
  char pattern[] = "/tmp/obs-resilience-XXXXXX";
  assert(mkdtemp(pattern));
  const fs::path d(pattern);
  const Number day = 86400, midnight = day * 20000;
  Recorder r;
  auto tick = [&](Number t, Number elapsed, bool synced = true) {
    r.sample(d, d, d, d, false, midnight + t, 1000000 + elapsed * 1000, synced);
  };
  tick(-10, -10);
  tick(-5, -5);
  const auto before = Read(d / "observation-open.v2");
  tick(40 * day, 0);
  tick(40 * day + 5, 5);
  assert(Read(d / "observation-open.v2") == before);
  assert(Read(d / "recorder-health.json").contains("\"trusted\":0"));
  r = Recorder{};
  tick(40 * day, 10);
  tick(40 * day + 605, 615, false);
  assert(Read(d / "observation-open.v2") == before);
  // Simulate a service restart just before midnight and three failed sinks.
  r = Recorder{};
  std::vector<fs::path> paths;
  for (Number step : {300, 3600, 86400}) {
    auto slot = ((midnight - 1) / step / 120) % (step == 300 ? 217 : step == 3600 ? 147 : 32);
    paths.push_back(d / ("metrics-" + std::to_string(step) + "-" + std::to_string(slot) + ".json"));
    fs::create_directory(paths.back());
  }
  tick(0, 620);
  for (const auto& path : paths) fs::remove(path);
  r = Recorder{};  // The pending rows must survive a process exit.
  tick(5, 625);
  for (const auto& path : paths) assert(Read(path).contains(",2,"));
  tick(60, 680);
  assert(Read(d / "recorder-health.json").contains("\"retried\":3"));
  std::ofstream(d / "metrics-86400-34.json") << "legacy";
  interruptedPage(d / "metrics-300-1.json");
  Tier tier{300, 217, {}};
  Bucket future{};
  future.start = midnight + 90 * day;
  tier.commit(d, future);
  auto futureFile = d / ("metrics-300-" + std::to_string(future.start / 36000 % 217) + ".json");
  fs::create_directory(d / "incidents");
  for (int i = 0; i < 32; ++i)
    std::ofstream(d / "incidents" / ("event-" + std::to_string(future.start + i) + ".jsonl")) << "x";
  r = Recorder{};
  tick(65, 685);
  assert(!fs::exists(d / "metrics-86400-34.json") && !fs::exists(d / "metrics-300-1.json"));
  assert(!fs::exists(futureFile) && fs::is_empty(d / "incidents"));
  RecordingClock clock;
  assert(clock.accept(1000, 0, true));
  assert(!clock.accept(1000 + day, 5000, true));
  assert(!clock.accept(1010, 10000, true));
  assert(!clock.accept(1605, 605000, true));
  assert(clock.accept(1610, 610000, true));
  fs::remove_all(d);
}

static void continuity() {
  char pattern[] = "/tmp/obs-continuity-XXXXXX";
  assert(mkdtemp(pattern));
  const fs::path root(pattern);
  constexpr Number day = 86400, base = 20000 * day;
  for (int direction : {-1, 1}) {
    const auto d = root / std::to_string(direction);
    fs::create_directories(d / "sys/kernel/random");
    std::ofstream(d / "sys/kernel/random/boot_id") << "same-boot";
    Recorder r;
    for (Number i = -29; i <= 0; ++i) r.sample(d, d, d, d, false, base + i * day, (i + 30) * day * 1000);
    auto checkpoint = Read(d / "observation-open.v2");
    auto file = d / ("metrics-86400-" + std::to_string((base / day - 1) / 120 % 32) + ".json");
    auto history = Read(file);
    assert(std::count(history.begin(), history.end(), '[') == 30);
    for (Number i = 300; i <= 7 * day; i += 300) {
      if (i == day) r = Recorder{};
      r.sample(d, d, d, d, false, base + direction * 40 * day + i, (30 * day + i) * 1000);
      if (i == 900 || i % day == 0) {
        assert(Read(file) == history && Read(d / "observation-open.v2") == checkpoint);
        assert(Read(d / "recorder-health.json").contains("\"trusted\":0"));
      }
    }
    size_t files = 0;
    for (const auto& e : fs::directory_iterator(d))
      if (e.path().filename().string().starts_with("uncertain-")) ++files;
    assert(files == 288);
    // Repair only the bad timestamp and one malformed value.
    auto damaged = history;
    damaged[damaged.find("[[") + 2] = 'x';
    auto second = damaged.find("],[") + 3;
    damaged[damaged.find(',', second) + 1] = '?';
    AtomicFile(file, damaged, 0644, false);
    assert(retention::trim(file, day, base));
    auto repaired = Read(file);
    assert(std::count(repaired.begin(), repaired.end(), '[') == 28);
  }
  auto d = root / "steady";
  fs::create_directories(d / "sys/kernel/random");
  std::ofstream(d / "sys/kernel/random/boot_id") << "steady";
  Recorder steady;
  for (Number i = 0; i <= 43200; i += 5) {
    if (i == 21600) steady = Recorder{};
    steady.sample(d, d, d, d, false, base + i, i * 1000 + 1000, i == 0);
  }
  assert(Read(d / "fortis-observation")
             .starts_with(std::to_string(base + 43200) + " " + std::to_string(base + 42900) + " "));
  assert(Read(d / "recorder-health.json").contains("\"holdover\":1"));
  size_t points = 0;
  for (const auto& e : fs::directory_iterator(d))
    if (e.path().filename().string().starts_with("metrics-300-")) {
      auto data = Read(e.path(), 262144);
      points += std::count(data.begin(), data.end(), '[') - 1;
    }
  assert(points == 144);
  for (int skew : {0, -3}) {
    const auto restart = root / ("restart" + std::to_string(skew));
    fs::create_directory(restart);
    Recorder r;
    for (Number i = 0; i < 600; i += 5) r.sample(restart, restart, restart, restart, false, base + i, i * 1000 + 1);
    auto before = Read(restart / "observation-open.v2");
    r = Recorder{};
    r.sample(restart, restart, restart, restart, false, base + 595 + skew, 600001);
    assert(Read(restart / "observation-open.v2") == before);
    r.sample(restart, restart, restart, restart, false, base + 600, 605001);
    r.sample(restart, restart, restart, restart, false, base + day, day * 1000 + 5001);
    auto file = restart / ("metrics-86400-" + std::to_string(base / day / 120 % 32) + ".json");
    assert(Read(file).contains(",121,"));
  }
  // Damage a different row on every tier, including the last timestamp.
  for (Number step : {5, 60, 300, 3600, 86400}) {
    const auto path = root / ("damage" + std::to_string(step));
    fs::create_directory(path);
    Tier t{step, 2, {}};
    const Number start = step * 120;
    for (Number i = 0; i < 12; i++) t.commit(path, Bucket{start + step * i, {}, {}});
    const auto file =
        path / ("metrics-" + std::to_string(step) + "-" + std::to_string((step == 60 ? 2 : 1) % 2) + ".json");
    auto bytes = Read(file);
    bytes[bytes.rfind('[') + 1] = 'x';
    AtomicFile(file, bytes, 0644, false);
    t.commit(path, Bucket{start + 12 * step, {}, {}}, start + 13 * step);
    bytes = Read(file);
    assert(std::count(bytes.begin(), bytes.end(), '[') == 13);
  }
  RecordingClock changes;
  assert(changes.accept(base, 0, true));
  for (Number n = 1; n <= 40; ++n) assert(!changes.accept(base + n * 5 + (n % 2 ? day : -day), n * 5000, true));
  assert(!changes.accept(base + 205, 205000, true));
  assert(changes.accept(base + 805, 805000, true) && !changes.expiring);
  assert(changes.accept(base + day + 805, (day + 805) * 1000, true) && changes.expiring);
  // Exercising the full protected-page allowance must never erase a slot.
  const auto pressure = root / "pressure";
  fs::create_directory(pressure);
  for (int i = 0; i < 85; ++i) interruptedPage(pressure / ("metrics-300-" + std::to_string(i) + ".json"));
  bool capped = false;
  try {
    retention::requireSpace(pressure, 300, 217, base, false);
  } catch (const std::runtime_error&) { capped = true; }
  assert(capped && std::distance(fs::directory_iterator(pressure), fs::directory_iterator{}) == 85);
  retention::requireSpace(pressure, 300, 217, base, true);
  assert(fs::is_empty(pressure));
  fs::remove_all(root);
}

static void transport() {
  TransportObservation t;
  auto fixture = [](int stamp, int worker, int n, int kernel = 0) {
    std::ostringstream row;
    row << stamp << ' ' << worker << " 1234";
    for (int i = 0; i < 25; ++i)
      row << ' ' << (i == 13 ? kernel : i == 17 ? 95 * n : i == 23 ? 5 * n : i >= 18 ? 0 : n);
    return row.str();
  };
  assert(!t.sample(100, fixture(100, 42, 0)));
  assert(!t.sample(100, fixture(100, 42, 0)));
  assert(!t.sample(160, fixture(160, 42, 1) + " invalid"));
  assert(!t.sample(160, fixture(145, 42, 1)));
  assert(!t.sample(160, fixture(161, 42, 1)));
  auto result = t.sample(160, fixture(160, 42, 1)).value();
  assert(result.contains("replacements=100 ") && result.contains("p95_upper_ms=10") &&
         result.contains("p99_upper_ms=-2") && result.contains("duplicate=1"));
  assert(!t.sample(220, fixture(220, 42, 0)));
  assert(!t.sample(280, fixture(280, 43, 1)));
  assert(!t.sample(400, fixture(400, 43, 2)));
  auto offload = t.sample(460, fixture(460, 43, 2, 1)).value();
  assert(offload.contains("duplicate=-1") && offload.contains("p50_upper_ms=-1"));
  t.reset();
  assert(!t.sample(520, fixture(520, 43, 3)));
  // Full recorder integration, including file rotation and access mode.
  char path[] = "/tmp/transport-XXXXXX";
  assert(mkdtemp(path));
  const fs::path root(path);
  Recorder recorder;
  std::ofstream(root / "meminfo") << "MemTotal: 2048 kB\nMemAvailable: 1024 kB\n";
  for (int i = 0; i <= 24; ++i) {
    const int tick = 600 + i * 5;
    std::ofstream(root / "transport-counts.v1") << fixture(tick, 42, i);
    recorder.sample(root, root, root, root, true, tick, 5000 + i * 5000);
  }
  const auto folder = root / "fortis-transport";
  const auto file = folder / "transport-11.txt";
  assert(Read(file).contains("utc=660 seconds=60 min_tx_remaining=1234"));
  assert((fs::status(file).permissions() & (fs::perms::group_all | fs::perms::others_all)) == fs::perms::none);
  assert(Read(folder / "transport-12.txt").contains("replacements=1200 "));
  assert(TransportObservation::filename(600) == TransportObservation::filename(4200));
  fs::remove_all(root);
  auto read = [](const std::string& name) -> std::string {
    if (name == "transport-10.txt") return "utc=600 sample\n";
    if (name == "transport-11.txt") return "utc=660 next\n";
    return {};
  };
  assert(t.report(690, false, read) == "utc=660 next\n");
  assert(t.report(690, true, read) == "utc=600 sample\nutc=660 next\n");
  assert(t.report(4290, true, read).starts_with("No fresh"));
}
int main(int argc, char** argv) try {
  memoryPolicyTests();
  transport();
  if (argc == 2 && std::string_view(argv[1]) == "--rollover") {
    rollover();
    return 0;
  }
  storageLimits();
  resilience();
  if (argc == 2 && std::string_view(argv[1]) == "--budget") {
    budget();
    return 0;
  }

  continuity();
  hardening();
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
} catch (const std::exception& error) {
  std::cerr << error.what() << '\n';
  return 1;
} catch (...) { return 1; }
