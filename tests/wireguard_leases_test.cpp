// The lease rules of the WireGuard helper against a stand-in kernel: who gets
// a slot, what a retry returns, how a refusal by the kernel is undone, and
// when the helper must stop because it can no longer vouch for the firewall.
#include "wireguard_leases.h"

#include "native_control_support.h"
#include <cstdlib>
#include <fstream>
#include <iostream>
#include <unistd.h>

namespace {
using namespace fortis::host::wireguard;
namespace fs = std::filesystem;

#define CHECK(condition)                                                              \
  do {                                                                                \
    if (!(condition)) {                                                               \
      std::cerr << __FILE__ << ':' << __LINE__ << ": failed: " << #condition << '\n'; \
      std::exit(1);                                                                   \
    }                                                                                 \
  } while (false)

std::string Id(char last) { return std::string(25, 'D') + last; }
// 43 base64 characters and the padding. The last one must be valid for 32 bytes.
std::string K(char fill) { return std::string(42, fill) + "A="; }
bool Has(const std::string& text, const std::string& part) { return text.find(part) != std::string::npos; }

struct FakeKernel final : KernelPort {
  std::string server = K('S');
  const Options* options = nullptr;       // For the addresses in the firewall text.
  std::map<std::string, unsigned> peers;  // WireGuard entries: key -> address
  std::set<unsigned> rules;               // addresses with firewall entries
  std::map<std::string, PeerReading> readings;
  bool fail_add = false, uncertain_add = false, fail_settings = false, fail_remove = false;
  bool guard_missing = false, policy_unreadable = false, closed = false;
  bool exit_ready = false;
  unsigned lose_policy = 0;  // address whose firewall entries vanished
  uint64_t udp_drops = 0;

  const std::string& Key() const override { return server; }
  bool ExitReady() const override { return exit_ready; }
  bool Add(const std::string& key, unsigned address, uint64_t) override {
    if (uncertain_add) throw UncertainKernelState("peer entry may be left");
    if (fail_add) throw std::runtime_error("kernel refused the peer");
    peers[key] = address;
    rules.insert(address);
    return true;
  }
  void Remove(const std::string& key, unsigned address) override {
    if (fail_remove) throw std::runtime_error("firewall refused the removal");
    rules.erase(address);
    peers.erase(key);
  }
  void Keepalive(const std::string&, unsigned) override {
    if (fail_settings) throw std::runtime_error("kernel refused the setting");
  }
  void PresharedKey(const std::string&, const fs::path&) override {}
  void Endpoint(const std::string&, const std::string&) override {}
  bool fail_batch = false;
  unsigned batches = 0;
  bool AddAll(const std::vector<BatchPeer>& batch) override {
    ++batches;
    if (fail_batch) return false;  // The real kernel starts over with an empty interface.
    for (const auto& peer : batch) {
      peers[peer.key] = peer.address;
      rules.insert(peer.address);
    }
    return true;
  }
  bool fail_extend = false;
  unsigned extended = 0, relimited = 0;
  uint64_t extended_to = 0;
  void Extend(const std::string& key, unsigned address, uint64_t expiry) override {
    if (fail_extend) throw std::runtime_error("firewall refused the new deadline");
    CHECK(peers.at(key) == address);  // Only an installed peer is extended, and it is not reinstalled.
    ++extended;
    extended_to = expiry;
  }
  void Relimit(const std::vector<BatchPeer>& batch) override { relimited += static_cast<unsigned>(batch.size()) + 1; }
  std::string CountersText() override { return PolicyText(); }
  std::string MapsText() override { return PolicyText(); }
  HostReading ReadHost() override { return {.cpu_total = 1000, .cpu_softirq = 50, .rx_packets = 7}; }
  std::string PolicyText() override {
    if (policy_unreadable) throw std::runtime_error("nft did not answer");
    std::string text = "table inet fortis_wireguard {\n\tcounter udp_dropped {\n\t\tpackets " +
                       std::to_string(udp_drops) +
                       " bytes 0\n\t}\n\tcounter peer_dropped {\n\t\tpackets 0 bytes 0\n\t}\n"
                       "\tcounter total_dropped {\n\t\tpackets 0 bytes 0\n\t}\n";
    for (const auto address : rules) {
      const auto n = std::to_string(address);
      text += "\tcounter drops_" + n + " {\n\t\tpackets 0 bytes 0\n\t}\n";
      if (address == lose_policy) continue;
      for (const std::string direction : {"in", "out"}) {
        std::string chain = "lease_";
        chain.append(direction).append("_").append(n);
        text.append("\tmap peer_").append(direction).append(" {\n\t\telements = { ").append(options->Address(address));
        text.append(" : jump ").append(chain).append(" }\n\t}\n\tchain ").append(chain);
        text.append(
            " {\n\t\tmeta time >= \"2030-01-01 00:00:00\" drop\n\t\tlimit rate over 256 kbytes/second "
            "counter name \"drops_");
        text.append(n).append("\" counter name \"peer_dropped\" drop\n\t\tjump aggregate_").append(direction);
        text.append("\n\t\taccept\n\t}\n");
      }
    }
    return text + "}\n";
  }
  std::string InputChainText() override {
    if (guard_missing) return "";
    return "table inet fortis_wireguard {\n\tchain vpn_in {\n\t\ttype filter hook input priority filter - 10; "
           "policy accept;\n\t\tiifname \"fortis-wg0\" ip daddr 10.9.8.1 tcp dport 443 ip saddr vmap @peer_in\n"
           "\t\tiifname \"fortis-wg0\" drop\n\t}\n}\n";
  }
  std::map<std::string, PeerReading> ReadPeers() override {
    std::map<std::string, PeerReading> result;
    for (const auto& [key, address] : peers) result[key] = readings[key];
    return result;
  }
  std::string ObservedEndpoint(const std::string&) override { return "203.0.113.9:4000"; }
  std::string Show(const std::string& field) override { return "shown " + field; }
  void Close() noexcept override { closed = true; }
};

// One helper with its own state folder and clocks that only the test moves.
struct Fixture {
  fs::path root;
  Options options{.endpoint = "node.test:51820",
                  .gateway = (10u << 24) | (9u << 16) | (8u << 8) | 1,
                  .port = 51820,
                  .peer_limit = 2,
                  .lease_seconds = 100,
                  .udp_packets = 2000,
                  .udp_source_packets = 1000,
                  .peer_kbytes = 256,
                  .total_kbytes = 1024,
                  .https_port = 443};
  FakeKernel kernel;
  uint64_t wall = 1'800'000'000'000;
  SteadyTime steady = SteadyTime{} + std::chrono::hours(1000);
  std::unique_ptr<Leases> leases;

  Fixture() {
    kernel.options = &options;
    std::string pattern = (fs::temp_directory_path() / "fortis-wg-leases-XXXXXX").string();
    CHECK(mkdtemp(pattern.data()) != nullptr);
    root = pattern;
    fs::create_directories(root / "state");
    fs::create_directories(root / "public");
    Open();
  }
  ~Fixture() { fs::remove_all(root); }
  // A new helper over the same files, as after a restart.
  void Open() {
    leases = std::make_unique<Leases>(root / "state", root / "public", options, kernel,
                                      Clock{[this] { return wall; }, [this] { return steady; }});
    leases->Restore();
  }
  void Advance(unsigned seconds) {
    wall += seconds * 1000ULL;
    steady += std::chrono::seconds(seconds);
  }
  std::string Node(const std::string& request) { return leases->Handle(kNodeUser, Words(request)); }
  std::string Root(const std::string& request) { return leases->Handle(0, Words(request)); }
  std::string File(const std::string& name) const {
    std::ifstream in(root / name);
    return std::string(std::istreambuf_iterator<char>(in), {});
  }
};

void OperatorApprovalAndRetry() {
  Fixture f;
  const auto a = Id('a'), b = Id('b'), c = Id('c');
  CHECK(f.Node("enroll " + a + " " + K('k')) == "DENIED");  // Nothing approved yet.
  CHECK(f.Root("approve " + a + " " + K('k')) == "OK");
  CHECK(f.Node("enroll " + a + " " + K('x')) == "DENIED");  // Another key than the approved one.
  CHECK(f.Node("enroll " + b + " " + K('k')) == "DENIED");  // Another device with the approved key.
  CHECK(f.Root("approve " + b + " " + K('k')) == "CONFLICT");
  CHECK(f.Root("approve " + b + " " + f.kernel.server) == "CONFLICT");
  const auto lease = f.Node("enroll " + a + " " + K('k'));
  CHECK(Has(lease, "\"address\":\"10.9.8.2/32\"") && Has(lease, "\"allowedIps\":[\"10.9.8.1/32\"]"));
  CHECK(Has(lease, "\"expiresAtMs\":" + std::to_string(f.wall + 100'000)));
  CHECK(f.kernel.peers.at(K('k')) == 2 && f.kernel.rules.contains(2));
  // A retry returns the same lease. Time has passed and the deadline has not moved.
  f.Advance(30);
  CHECK(f.Node("enroll " + a + " " + K('k')) == lease);
  // A pending approval holds a slot, so the second approval fills the host.
  CHECK(f.Root("approve " + b + " " + K('m')) == "OK");
  CHECK(f.Root("approve " + c + " " + K('n')) == "FULL");
  CHECK(Has(f.Root("status"), "\"configuredPeers\":1,\"reservedSlots\":2,\"peerLimit\":2"));
  // The worker cannot remove a lease the operator manages, and has no root commands.
  CHECK(f.Node("leave " + a) == "DENIED");
  CHECK(f.Node("approve " + c + " " + K('n')) == "INVALID");
  CHECK(f.Node("revoke " + a) == "INVALID");
  CHECK(f.leases->Handle(1234, Words("status")) == "DENIED");
  CHECK(f.Root("show private-key") == "INVALID");
  CHECK(f.Root("show listen-port") == "{\"output\":\"shown listen-port\"}");
  CHECK(f.Root("revoke " + a) == "OK");
  CHECK(f.kernel.peers.empty() && f.kernel.rules.empty());
  CHECK(f.Node("enroll " + a + " " + K('k')) == "DENIED");
}

void OwnStatisticsOnly() {
  Fixture f;
  const auto a = Id('a'), b = Id('b');
  CHECK(f.Root("approve " + a + " " + K('k')) == "OK" && f.Root("approve " + b + " " + K('m')) == "OK");
  CHECK(f.Node("enroll " + a + " " + K('k')).starts_with('{'));
  CHECK(f.Node("self " + b + " 0") == "MISSING");  // Approved, not claimed.
  CHECK(f.Node("self " + Id('z') + " 0") == "MISSING");
  CHECK(f.Node("self " + a + " 36") == "INVALID");
  f.kernel.readings[K('k')] = {.rx = 500, .tx = 900, .handshake = f.wall / 1000};
  f.Advance(6);
  const auto own = f.Node("self " + a + " 0");
  CHECK(Has(own, "\"deviceId\":\"" + a + "\"") && Has(own, "\"rxBytes\":500") && !Has(own, b));
  CHECK(!Has(own, "remoteEndpoint") && Has(own, "\"allowedIps\":[\"10.9.8.1/32\"]"));
  CHECK(Has(f.Root("peer " + a), "\"remoteEndpoint\":\"203.0.113.9:4000\""));
}

void DelegatedEnrollmentBlockAndCooldown() {
  Fixture f;
  f.options.delegated = true;
  f.options.enroll_cooldown_seconds = 60;
  const auto a = Id('a'), b = Id('b');
  const auto first = f.Node("enroll " + a + " " + K('k'));
  CHECK(first.starts_with('{'));
  CHECK(f.Node("enroll " + b + " " + K('k')) == "CONFLICT");
  CHECK(f.Node("enroll " + a + " " + K('x')) == "DENIED");  // A new key needs removal first.
  f.Advance(10);
  CHECK(f.Node("enroll " + a + " " + K('k')) == first);  // The retry is not a fresh lease.
  CHECK(f.Node("leave " + a) == "OK" && f.Node("leave " + a) == "OK");
  // Leaving and enrolling again would give a new deadline each time.
  CHECK(f.Node("enroll " + a + " " + K('k')) == "COOLDOWN 51");
  CHECK(f.kernel.peers.empty());
  f.Advance(51);
  const auto second = f.Node("enroll " + a + " " + K('x'));
  CHECK(second.starts_with('{') && Has(second, "\"expiresAtMs\":" + std::to_string(f.wall + 100'000)));
  // A block ends the lease and refuses the device until it is lifted.
  CHECK(f.Root("block " + a) == "OK");
  CHECK(f.kernel.peers.empty() && f.Root("blocked") == "[\"" + a + "\"]");
  f.Advance(120);
  CHECK(f.Node("enroll " + a + " " + K('x')) == "DENIED");
  CHECK(f.Root("approve " + a + " " + K('x')) == "DENIED");
  CHECK(f.Root("unblock " + a) == "OK");
  CHECK(f.Node("enroll " + a + " " + K('x')).starts_with('{'));
  // The node revoked the device: its lease ends in either mode.
  f.options.delegated = false;
  CHECK(f.Node("forget " + a) == "OK" && f.kernel.peers.empty());
}

void ExpiryOnBothClocks() {
  Fixture f;
  const auto a = Id('a'), b = Id('b');
  CHECK(f.Root("approve " + a + " " + K('k')) == "OK" && f.Node("enroll " + a + " " + K('k')).starts_with('{'));
  f.Advance(99);
  f.leases->Expire();
  CHECK(f.kernel.peers.size() == 1);
  CHECK(f.leases->PollTimeout() <= 1000 && f.leases->PollTimeout() > 0);
  f.Advance(1);
  CHECK(f.leases->PollTimeout() == 0);
  f.leases->Expire();
  CHECK(f.kernel.peers.empty() && f.kernel.rules.empty());
  CHECK(f.Node("enroll " + a + " " + K('k')) == "DENIED");
  // The wall clock is set back an hour. The lease still ends after its 100 seconds.
  CHECK(f.Root("approve " + b + " " + K('m')) == "OK" && f.Node("enroll " + b + " " + K('m')).starts_with('{'));
  f.wall -= 3'600'000;
  f.steady += std::chrono::seconds(100);
  f.leases->Expire();
  CHECK(f.kernel.peers.empty());
  CHECK(f.Node("enroll " + b + " " + K('m')) == "DENIED");
}

void RefusedPeerIsUndoneAlone() {
  Fixture f;
  const auto a = Id('a'), b = Id('b');
  CHECK(f.Root("approve " + a + " " + K('k')) == "OK" && f.Root("approve " + b + " " + K('m')) == "OK");
  const auto healthy = f.Node("enroll " + a + " " + K('k'));
  CHECK(healthy.starts_with('{'));
  // The kernel refuses the second peer and leaves nothing of it.
  f.kernel.fail_add = true;
  CHECK(f.Node("enroll " + b + " " + K('m')) == "UNAVAILABLE");
  CHECK(f.kernel.peers.size() == 1 && f.kernel.peers.contains(K('k')) && !f.kernel.closed);
  CHECK(Has(f.File("state/peers"), b + " " + K('m') + " " + std::to_string(f.wall + 100'000) + " 0 "));
  CHECK(f.Node("enroll " + a + " " + K('k')) == healthy);
  // The approval is still there with its deadline, so a later retry succeeds.
  f.kernel.fail_add = false;
  f.Advance(20);
  CHECK(Has(f.Node("enroll " + b + " " + K('m')), "\"expiresAtMs\":" + std::to_string(f.wall - 20'000 + 100'000)));
  CHECK(f.Root("revoke " + b) == "OK");

  // The peer and its firewall entries go in, then a setting is refused. The
  // removal works, so this is an ordinary failure of one peer.
  CHECK(f.Root("approve " + b + " " + K('m')) == "OK" && f.Root("keepalive " + b + " 15") == "OK");
  f.kernel.fail_settings = true;
  CHECK(f.Node("enroll " + b + " " + K('m')) == "UNAVAILABLE");
  CHECK(f.kernel.peers.size() == 1 && f.kernel.rules == std::set<unsigned>{2} && !f.kernel.closed);

  // Now the removal fails too. The peer may still pass traffic, so the helper
  // closes the interface and stops. The lease stays saved as claimed.
  f.kernel.fail_remove = true;
  bool stopped = false;
  try {
    f.Node("enroll " + b + " " + K('m'));
  } catch (const UncertainKernelState&) { stopped = true; }
  CHECK(stopped && f.kernel.closed);
  CHECK(Has(f.File("state/peers"), b + " " + K('m') + " " + std::to_string(f.wall + 100'000) + " 3 15"));
}

void UnconfirmedCleanupStopsTheHelper() {
  Fixture f;
  CHECK(f.Root("approve " + Id('a') + " " + K('k')) == "OK");
  f.kernel.uncertain_add = true;
  bool stopped = false;
  try {
    f.Node("enroll " + Id('a') + " " + K('k'));
  } catch (const UncertainKernelState&) { stopped = true; }
  CHECK(stopped);
}

void RestoreKeepsWhatItCanUse() {
  Fixture f;
  const auto later = std::to_string(f.wall + 50'000);
  std::ofstream(f.root / "state/blocked") << Id('x') << '\n';
  std::ofstream(f.root / "state/peers") << Id('a') << ' ' << K('k') << ' ' << later << " 2 0\n"
                                        << "not a lease\n"
                                        << Id('x') << ' ' << K('m') << ' ' << later << " 3 0\n"       // blocked device
                                        << Id('e') << ' ' << K('n') << ' ' << f.wall - 1 << " 4 0\n"  // expired
                                        << Id('d') << ' ' << K('k') << ' ' << later << " 5 0\n"  // key already in use
                                        << Id('s') << ' ' << K('p') << ' ' << later << " 1 0\n"  // the server's address
                                        << Id('p') << ' ' << K('q') << ' ' << later
                                        << " 0 25 [2001:db8::7]:51820\n";  // pending, with settings
  f.options.peer_limit = 1;  // The ceiling was lowered below what is saved.
  f.Open();
  CHECK(f.kernel.peers == (std::map<std::string, unsigned>{{K('k'), 2}}));
  const auto rejected = f.File("state/peers.rejected");
  CHECK(Has(rejected, "not a lease\n") && Has(rejected, Id('d')) && Has(rejected, Id('s')) && !Has(rejected, Id('x')));
  const auto saved = f.File("state/peers");
  CHECK(Has(saved, Id('a')) && Has(saved, Id('p') + " " + K('q') + " " + later + " 0 25 [2001:db8::7]:51820"));
  CHECK(!Has(saved, Id('x')) && !Has(saved, Id('e')) && !Has(saved, Id('d')));
  // Existing leases stay above the ceiling. New approvals are refused.
  CHECK(Has(f.Root("status"), "\"reservedSlots\":2,\"peerLimit\":1"));
  CHECK(f.Root("approve " + Id('n') + " " + K('z')) == "FULL");
  // A saved lease the kernel refuses at start waits as an approval.
  f.kernel.peers.clear();
  f.kernel.rules.clear();
  f.kernel.fail_batch = f.kernel.fail_add = true;
  f.Open();
  CHECK(f.kernel.peers.empty() && Has(f.File("state/peers"), Id('a') + " " + K('k') + " " + later + " 0 0"));
}

void GuardAndSamplingFailClosed() {
  {
    Fixture f;
    f.leases->Guard();  // Intact: nothing happens.
    f.kernel.guard_missing = true;
    bool stopped = false;
    try {
      f.leases->Guard();
    } catch (const UncertainKernelState&) { stopped = true; }
    CHECK(stopped && f.kernel.closed);
  }
  {
    Fixture f;
    CHECK(f.Root("approve " + Id('a') + " " + K('k')) == "OK");
    CHECK(f.Node("enroll " + Id('a') + " " + K('k')).starts_with('{'));
    CHECK(f.leases->Sample(true));
    f.kernel.lose_policy = 2;  // The peer exists and its deadline rule does not.
    bool stopped = false;
    try {
      f.leases->Sample(true);
    } catch (const UncertainKernelState&) { stopped = true; }
    CHECK(stopped && f.kernel.closed);
  }
  {
    Fixture f;
    f.kernel.policy_unreadable = true;  // A tool that does not answer may recover.
    CHECK(!f.leases->Sample(true) && !f.leases->Sample(true));
    f.kernel.policy_unreadable = false;
    CHECK(f.leases->Sample(true));
    f.kernel.policy_unreadable = true;
    CHECK(!f.leases->Sample(true) && !f.leases->Sample(true));
    bool stopped = false;
    try {
      f.leases->Sample(true);
    } catch (const std::runtime_error& error) { stopped = Has(error.what(), "no longer matches"); }
    CHECK(stopped && !f.kernel.closed);
  }
}

void PublicReportAndHistory() {
  Fixture f;
  f.options.public_min_peers = 2;
  CHECK(f.Root("approve " + Id('a') + " " + K('k')) == "OK");
  CHECK(f.Node("enroll " + Id('a') + " " + K('k')).starts_with('{'));
  f.kernel.readings[K('k')] = {.rx = 1000, .tx = 4000, .handshake = f.wall / 1000};
  f.kernel.udp_drops = 7;
  CHECK(f.leases->Sample(true));
  auto report = f.File("public/wireguard.json");
  // One peer: its traffic would be that device's activity, so it is left out.
  CHECK(report.starts_with("{\"enabled\":true,\"available\":true,\"kernelAvailable\":true"));
  CHECK(Has(report, "\"trafficWithheld\":true") && !Has(report, "rxBytes") && !Has(report, "recentPeers"));
  CHECK(Has(report, "\"udpDrops\":7") && Has(report, "\"configuredPeers\":1") && Has(report, "\"approved\":1"));
  CHECK(Has(report, "\"host\":{\"cpuTicks\":1000,") && Has(report, "\"rxPackets\":7"));
  CHECK(!Has(report, Id('a')) && !Has(report, K('k')) && !Has(report, "10.9.8.2"));
  CHECK(Has(f.File("public/wireguard-history.json"), "\"buckets\":[]"));
  // The administrator's view of the peer is complete.
  CHECK(Has(f.Root("peers"), "\"rxBytes\":1000,\"txBytes\":4000"));

  f.options.public_min_peers = 1;
  f.kernel.readings[K('k')] = {.rx = 1500, .tx = 4100, .handshake = f.wall / 1000};
  CHECK(f.leases->Sample(true));
  report = f.File("public/wireguard.json");
  CHECK(Has(report, "\"recentPeers\":1,\"rxBytes\":1500,\"txBytes\":4100"));
  // The current bucket holds what was seen in it: 1000 and then 500 more.
  CHECK(
      Has(report, "\"buckets\":[{\"startMs\":" + std::to_string(f.wall / kBucketMs * kBucketMs) + ",\"rxBytes\":1500"));
  // The peer is recreated and its kernel counters start over. Nothing is subtracted.
  f.kernel.readings[K('k')] = {.rx = 40, .tx = 10, .handshake = f.wall / 1000};
  CHECK(f.leases->Sample(true));
  CHECK(Has(f.File("public/wireguard.json"),
            "\"buckets\":[{\"startMs\":" + std::to_string(f.wall / kBucketMs * kBucketMs) + ",\"rxBytes\":1500"));
  // When the bucket closes it moves to the history file, which is written then and not before.
  const auto closed = f.wall / kBucketMs * kBucketMs;
  const auto written = fs::last_write_time(f.root / "public/wireguard-history.json");
  CHECK(f.leases->Sample(true));
  CHECK(fs::last_write_time(f.root / "public/wireguard-history.json") == written);
  f.Advance(300);
  f.Root("revoke " + Id('a'));
  CHECK(f.leases->Sample(true));
  CHECK(Has(f.File("public/wireguard-history.json"), "\"startMs\":" + std::to_string(closed) + ",\"rxBytes\":1500"));
  CHECK(!Has(f.File("public/wireguard.json"), "\"startMs\":" + std::to_string(closed)));
}

void LeasesWhileTheServiceIsOff() {
  Fixture f;
  const auto state = f.root / "state";
  const auto later = std::to_string(f.wall + 50'000);
  std::ofstream(state / "peers") << Id('a') << ' ' << K('k') << ' ' << later << " 2 0\n"
                                 << "kept as it is\n"
                                 << Id('b') << ' ' << K('m') << ' ' << later << " 0 0\n";
  std::ofstream(state / ("psk-" + Id('a'))) << "secret\n";
  CHECK(Has(OfflineEdit(state, {"peers"}, f.wall),
            "\"deviceId\":\"" + Id('a') + "\",\"publicKey\":\"" + K('k') + "\",\"claimed\":true"));
  CHECK(OfflineEdit(state, {"revoke", Id('a')}, f.wall) == "OK");
  CHECK(!fs::exists(state / ("psk-" + Id('a'))));
  auto saved = f.File("state/peers");
  CHECK(!Has(saved, Id('a')) && Has(saved, Id('b')) && Has(saved, "kept as it is\n"));
  CHECK(OfflineEdit(state, {"block", Id('b')}, f.wall) == "OK");
  CHECK(OfflineEdit(state, {"blocked"}, f.wall) == "[\"" + Id('b') + "\"]");
  CHECK(!Has(f.File("state/peers"), Id('b')));
  CHECK(OfflineEdit(state, {"unblock", Id('b')}, f.wall) == "OK" && OfflineEdit(state, {"blocked"}, f.wall) == "[]");
  CHECK(OfflineEdit(state, {"approve", Id('b'), K('m')}, f.wall) == "INVALID");
  CHECK(OfflineEdit(state, {"revoke", "short"}, f.wall) == "INVALID");
  // The next helper sees the result.
  f.Open();
  CHECK(f.kernel.peers.empty() && Has(f.File("state/peers.rejected"), "kept as it is"));
}

std::string ManyId(unsigned n) {
  auto digits = std::to_string(10000 + n);
  return std::string(21, 'D') + digits;
}
std::string ManyKey(unsigned n) { return std::string(37, 'k') + std::to_string(10000 + n) + "A="; }

void AThousandLeases() {
  Fixture f;
  f.options.delegated = true;
  f.options.subnet_bits = 20;  // 10.9.8.1/20 does not exist as a network; use the first address of one.
  f.options.gateway = (10u << 24) | (9u << 16) | 1;
  f.options.peer_limit = 1000;
  CHECK(f.options.LastAddress() == 4094 && f.options.Address(1) == "10.9.0.1" && f.options.Address(2) == "10.9.0.2");
  CHECK(f.options.Address(256) == "10.9.1.0" && f.options.Address(1001) == "10.9.3.233");
  std::string last;
  for (unsigned n = 0; n < 1000; ++n) last = f.Node("enroll " + ManyId(n) + " " + ManyKey(n));
  // Every lease has its own address, past the first 253, and the host is then full.
  CHECK(Has(last, "\"address\":\"10.9.3.233/32\"") && f.kernel.peers.size() == 1000 && f.kernel.rules.size() == 1000);
  CHECK(f.Node("enroll " + ManyId(1000) + " " + ManyKey(1000)) == "FULL");
  CHECK(Has(f.Root("status"), "\"configuredPeers\":1000,\"reservedSlots\":1000,\"peerLimit\":1000"));
  CHECK(Has(f.Root("status"), "\"address\":\"10.9.0.1/20\""));
  // A freed address is the next one given out.
  CHECK(f.Node("leave " + ManyId(400)) == "OK");
  CHECK(Has(f.Node("enroll " + ManyId(1000) + " " + ManyKey(1000)), "\"address\":\"10.9.1.146/32\""));
  // The list comes in pages that fit one reply.
  const auto first = f.Root("peers"), fifth = f.Root("peers 4"), sixth = f.Root("peers 5");
  CHECK(first.size() < kMaxResponse && Has(first, ManyId(0)) && !Has(first, ManyId(999)));
  CHECK(Has(fifth, ManyId(999)) && sixth == "[]" && f.Root("peers 99") == "INVALID");
  CHECK(f.leases->Sample(true));
  CHECK(Has(f.File("public/wireguard.json"), "\"configuredPeers\":1000"));
  // A restart puts all of them back with one call to the kernel, not a thousand.
  f.kernel.peers.clear();
  f.kernel.rules.clear();
  f.kernel.batches = 0;
  f.Open();
  CHECK(f.kernel.batches == 1 && f.kernel.peers.size() == 1000);
  // The kernel refuses the batch: each lease is then tried alone, and they all fit.
  f.kernel.peers.clear();
  f.kernel.rules.clear();
  f.kernel.fail_batch = true;
  f.Open();
  CHECK(f.kernel.peers.size() == 1000);
  // A lease whose address is outside a smaller subnet is set aside at start.
  f.options.subnet_bits = 24;
  f.options.peer_limit = 100;
  f.kernel.peers.clear();
  f.kernel.rules.clear();
  f.kernel.fail_batch = false;
  f.Open();
  CHECK(f.kernel.peers.size() == 253 && Has(f.File("state/peers.rejected"), ManyId(999)));
}

void SettingsThatNeedNoRestart() {
  Options current{.endpoint = "a.test:1",
                  .gateway = 0x0a090801,
                  .port = 51820,
                  .peer_limit = 32,
                  .lease_seconds = 3600,
                  .udp_packets = 2000,
                  .udp_source_packets = 1000,
                  .peer_kbytes = 256,
                  .total_kbytes = 1024,
                  .https_port = 443};
  auto wanted = current;
  wanted.peer_limit = 1000;
  wanted.lease_seconds = 600;
  wanted.delegated = true;
  wanted.enroll_cooldown_seconds = 5;
  wanted.public_min_peers = 1;
  wanted.endpoint = "b.test:2";
  CHECK(ApplySoftOptions(wanted, &current) == Applied::kInPlace);
  CHECK(current.peer_limit == 1000 && current.lease_seconds == 600 && current.delegated &&
        current.endpoint == "b.test:2");
  // A rate limit is written into firewall rules: it is copied, and the caller rewrites the rules.
  for (const auto change :
       {&Options::peer_kbytes, &Options::total_kbytes, &Options::udp_packets, &Options::udp_source_packets}) {
    auto other = current;
    other.*change += 1;
    CHECK(ApplySoftOptions(other, &current) == Applied::kLimits && current.*change == other.*change);
  }
  // The port, the subnet and the node's HTTPS port belong to the interface: nothing is copied.
  for (const auto change : {&Options::port, &Options::subnet_bits, &Options::https_port}) {
    auto other = current;
    other.*change += 1;
    other.peer_limit = 5;
    CHECK(ApplySoftOptions(other, &current) == Applied::kRestart && current.peer_limit == 1000);
  }
}

void RenewalKeepsTheSession() {
  Fixture f;
  f.options.delegated = true;
  const auto a = Id('a');
  const auto first = f.Node("enroll " + a + " " + K('k'));
  const auto deadline = f.wall + 100'000;
  // More than half of the term is left: nothing changes, however often the device asks.
  f.Advance(30);
  CHECK(f.Node("renew " + a + " " + K('k')) == first && f.kernel.extended == 0);
  // Less than half is left: a full term from now, on the same peer and address.
  f.Advance(30);
  const auto renewed = f.Node("renew " + a + " " + K('k'));
  CHECK(Has(renewed, "\"address\":\"10.9.8.2/32\"") &&
        Has(renewed, "\"expiresAtMs\":" + std::to_string(f.wall + 100'000)));
  CHECK(f.kernel.extended == 1 && f.kernel.extended_to == f.wall + 100'000 && f.kernel.peers.size() == 1);
  CHECK(Has(f.File("state/peers"), a + " " + K('k') + " " + std::to_string(f.wall + 100'000) + " 2 "));
  CHECK(f.Node("enroll " + a + " " + K('k')) == renewed);
  // The lease outlives its first deadline, and ends at the new one on both clocks.
  f.Advance(60);
  CHECK(f.wall > deadline);
  f.leases->Expire();
  CHECK(f.kernel.peers.size() == 1);
  f.Advance(40);
  f.leases->Expire();
  CHECK(f.kernel.peers.empty() && f.Node("renew " + a + " " + K('k')) == "MISSING");
  // Refusals: another key, a lease that was never claimed, a blocked device, an unknown device.
  const auto b = Id('b');
  CHECK(f.Node("enroll " + a + " " + K('k')).starts_with('{'));
  f.Advance(70);
  CHECK(f.Node("renew " + a + " " + K('x')) == "DENIED" && f.Node("renew " + b + " " + K('m')) == "MISSING");
  // The firewall refuses the new rules: the old deadline stands and the peer stays.
  f.kernel.fail_extend = true;
  const auto before = f.File("state/peers");
  CHECK(f.Node("renew " + a + " " + K('k')) == "UNAVAILABLE" && f.File("state/peers") == before);
  CHECK(f.kernel.peers.size() == 1 && !f.kernel.closed);
  f.kernel.fail_extend = false;
  // Operator-managed: the device cannot extend its own lease, the administrator can.
  f.options.delegated = false;
  CHECK(f.Node("renew " + a + " " + K('k')) == "DENIED");
  CHECK(f.Root("renew " + a).starts_with('{') && f.kernel.extended == 2);
  CHECK(f.Root("approve " + b + " " + K('m')) == "OK" && f.Root("renew " + b) == "DENIED");  // not claimed
  CHECK(f.Root("block " + a) == "OK" && f.Root("renew " + a) == "MISSING");
}

void ExitProfileFollowsKernelReadiness() {
  Fixture f;
  f.options.delegated = true;
  const auto id = Id('a');
  const auto request = id + " " + K('k');
  const auto legacy = f.Node("enroll " + request);
  CHECK(Has(legacy, R"("allowedIps":["10.9.8.1/32"])") && !Has(legacy, "exitProfile"));
  f.options.exit_ipv4 = true;
  f.options.exit_dns = {"1.1.1.1", "8.8.8.8"};
  CHECK(f.Node("enroll " + request) == legacy);
  f.kernel.exit_ready = true;
  const auto exit = f.Node("enroll " + request);
  CHECK(Has(exit, R"("exitProfile":{"allowedIps":["0.0.0.0/0"],"dns":["1.1.1.1","8.8.8.8"]})"));
  CHECK(f.Node("renew " + request) == exit);
  CHECK(Has(f.leases->Handle(0, {"status"}), R"("exitConfigured":true,"exitReady":true)"));
  f.kernel.exit_ready = false;
  CHECK(f.Node("renew " + request) == legacy);
  auto changed = f.options;
  changed.exit_ipv4 = false;
  CHECK(ApplySoftOptions(changed, &f.options) == Applied::kRestart && f.options.exit_ipv4);
}

void Validators() {
  CHECK(PublicKey(K('k')) && !PublicKey(std::string(43, 'A') + "=") && !PublicKey(K('k').substr(1)));
  CHECK(!PublicKey(std::string(42, 'k') + "B=") && !PublicKey(std::string(42, '-') + "A="));
  CHECK(Device(Id('a')) && !Device(Id('a') + "a") && !Device(std::string(25, 'D') + "/"));
  CHECK(NumericEndpoint("203.0.113.9:51820") && NumericEndpoint("[2001:db8::1]:51820"));
  CHECK(!NumericEndpoint("node.example:51820") && !NumericEndpoint("203.0.113.9:0") &&
        !NumericEndpoint("203.0.113.9:65536") && !NumericEndpoint("2001:db8::1:51820"));
}
}  // namespace

int main() {
  try {
    OperatorApprovalAndRetry();
    OwnStatisticsOnly();
    DelegatedEnrollmentBlockAndCooldown();
    ExpiryOnBothClocks();
    RefusedPeerIsUndoneAlone();
    UnconfirmedCleanupStopsTheHelper();
    RestoreKeepsWhatItCanUse();
    GuardAndSamplingFailClosed();
    PublicReportAndHistory();
    LeasesWhileTheServiceIsOff();
    AThousandLeases();
    SettingsThatNeedNoRestart();
    RenewalKeepsTheSession();
    ExitProfileFollowsKernelReadiness();
    Validators();
  } catch (const std::exception& error) {
    std::cerr << "wireguard_leases_test: unexpected exception: " << error.what() << '\n';
    return 1;
  }
  std::cout << "wireguard_leases_test: all passed\n";
}
