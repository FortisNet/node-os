#include "wireguard_leases.h"

#include "native_control_support.h"
#include <algorithm>
#include <arpa/inet.h>
#include <charconv>
#include <iostream>
#include <sstream>
#include <sys/stat.h>

namespace fortis::host::wireguard {
namespace {
namespace fs = std::filesystem;
using updates::AtomicFile;
using updates::Integer;
using updates::Quote;
using updates::Read;
using updates::Require;

constexpr size_t kMaxBlocked = 1024;
constexpr size_t kLeaseFileBytes = 1024 * 1024;  // 4096 leases with an IPv6 endpoint each need about 670 KB.

std::optional<unsigned> Number(std::string_view value, unsigned max) {
  unsigned result = 0;
  const auto parsed = std::from_chars(value.data(), value.data() + value.size(), result);
  if (parsed.ec != std::errc{} || parsed.ptr != value.data() + value.size() || result > max) return {};
  return result;
}

// One saved lease: device, key, deadline, address, keepalive and an optional endpoint.
bool ParseLeaseLine(const std::vector<std::string>& fields, Lease* lease) {
  try {
    if (fields.size() < 4 || fields.size() > 6 || !Device(fields[0]) || !PublicKey(fields[1])) return false;
    lease->key = fields[1];
    lease->expiry = Integer(fields[2]);
    lease->address = static_cast<unsigned>(Integer(fields[3], kMaxPeers + 1));
    if (fields.size() >= 5) lease->keepalive = static_cast<unsigned>(Integer(fields[4], 65535));
    if (fields.size() == 6) lease->endpoint = fields[5];
    return lease->address != 1 && (lease->endpoint.empty() || NumericEndpoint(lease->endpoint));
  } catch (const std::exception&) { return false; }
}

std::string LeaseLine(const std::string& id, const Lease& lease) {
  return id + ' ' + lease.key + ' ' + std::to_string(lease.expiry) + ' ' + std::to_string(lease.address) + ' ' +
         std::to_string(lease.keepalive) + (lease.endpoint.empty() ? "" : " " + lease.endpoint) + '\n';
}

std::set<std::string> ReadBlocked(const fs::path& file) {
  std::set<std::string> blocked;
  if (!fs::is_regular_file(file)) return blocked;
  for (const auto& id : Words(Read(file, 32 * 1024)))
    if (Device(id) && blocked.size() < kMaxBlocked) blocked.insert(id);
  return blocked;
}

void WriteBlocked(const fs::path& file, const std::set<std::string>& blocked) {
  std::string text;
  for (const auto& id : blocked) text.append(id).append("\n");
  AtomicFile(file, text);
}

std::string BlockedJson(const std::set<std::string>& blocked) {
  std::string text = "[";
  for (const auto& id : blocked) {
    if (text.size() > 1) text += ',';
    text += Quote(id);
  }
  return text + ']';
}
}  // namespace

std::string Options::Address(unsigned number) const {
  const uint32_t ip = gateway - 1 + number;
  return std::to_string(ip >> 24) + '.' + std::to_string((ip >> 16) & 255) + '.' + std::to_string((ip >> 8) & 255) +
         '.' + std::to_string(ip & 255);
}

// The subnet's first address is the network, its last the broadcast address.
unsigned Options::LastAddress() const {
  return static_cast<unsigned>(std::min<uint64_t>(kMaxPeers + 1, (uint64_t{1} << (32 - subnet_bits)) - 2));
}

Applied ApplySoftOptions(const Options& wanted, Options* current) {
  Options merged = *current;
  merged.endpoint = wanted.endpoint;
  merged.peer_limit = wanted.peer_limit;
  merged.lease_seconds = wanted.lease_seconds;
  merged.enroll_cooldown_seconds = wanted.enroll_cooldown_seconds;
  merged.public_min_peers = wanted.public_min_peers;
  merged.delegated = wanted.delegated;
  if (merged.gateway != wanted.gateway || merged.subnet_bits != wanted.subnet_bits || merged.port != wanted.port ||
      merged.https_port != wanted.https_port || merged.fwmark != wanted.fwmark ||
      merged.exit_ipv4 != wanted.exit_ipv4 || merged.exit_uplink != wanted.exit_uplink ||
      merged.exit_dns != wanted.exit_dns || merged.exit_blocked != wanted.exit_blocked)
    return Applied::kRestart;
  const bool limits = merged.udp_packets != wanted.udp_packets ||
                      merged.udp_source_packets != wanted.udp_source_packets ||
                      merged.peer_kbytes != wanted.peer_kbytes || merged.total_kbytes != wanted.total_kbytes;
  merged.udp_packets = wanted.udp_packets;
  merged.udp_source_packets = wanted.udp_source_packets;
  merged.peer_kbytes = wanted.peer_kbytes;
  merged.total_kbytes = wanted.total_kbytes;
  *current = merged;
  return limits ? Applied::kLimits : Applied::kInPlace;
}

std::vector<std::string> Words(const std::string& text) {
  std::istringstream stream(text);
  std::vector<std::string> result;
  for (std::string word; stream >> word;) result.push_back(std::move(word));
  return result;
}

bool PublicKey(std::string_view value) {
  constexpr std::string_view alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
  return value.size() == 44 && value.back() == '=' &&
         value.substr(0, 43).find_first_not_of(alphabet) == std::string_view::npos &&
         alphabet.find(value[42]) % 4 == 0 && value.substr(0, 43).find_first_not_of('A') != std::string_view::npos;
}

bool Device(std::string_view value) {
  return value.size() == 26 &&
         value.find_first_not_of("0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz") ==
             std::string_view::npos;
}

bool NumericEndpoint(std::string_view endpoint) {
  auto separator = endpoint.rfind(':');
  if (separator == std::string_view::npos || separator == 0 || endpoint.size() > 64) return false;
  const auto port = endpoint.substr(separator + 1);
  unsigned parsed = 0;
  const auto number = std::from_chars(port.data(), port.data() + port.size(), parsed);
  if (number.ec != std::errc{} || number.ptr != port.data() + port.size() || !parsed || parsed > 65535) return false;
  const auto host = endpoint.substr(0, separator);
  in_addr ipv4{};
  if (!host.starts_with('[')) return inet_pton(AF_INET, std::string(host).c_str(), &ipv4) == 1;
  in6_addr ipv6{};
  return host.ends_with(']') && inet_pton(AF_INET6, std::string(host.substr(1, host.size() - 2)).c_str(), &ipv6) == 1;
}

std::optional<std::string> KeyMaterial(const fs::path& file) {
  struct stat info {};
  if (!file.is_absolute() || lstat(file.c_str(), &info) != 0 || !S_ISREG(info.st_mode) || info.st_uid != 0 ||
      (info.st_mode & 0777) != 0600 || info.st_size <= 0 || info.st_size > 64)
    return {};
  auto bytes = Read(file, 64);
  if (bytes.ends_with('\n')) bytes.pop_back();
  if (!PublicKey(bytes)) return {};
  return bytes + '\n';
}

Leases::Leases(const fs::path& state, const fs::path& published, const Options& options, KernelPort& kernel,
               Clock clock)
    : file_(state / "peers"),
      published_(published / "wireguard.json"),
      published_history_(published / "wireguard-history.json"),
      history_file_(state / "history"),
      blocked_file_(state / "blocked"),
      options_(options),
      kernel_(kernel),
      clock_(std::move(clock)) {}

uint64_t Leases::Now() const { return clock_.wall ? clock_.wall() : updates::NowMs(); }
SteadyTime Leases::Steady() const { return clock_.steady ? clock_.steady() : std::chrono::steady_clock::now(); }

bool Leases::Expired(const Lease& lease, uint64_t now) const {
  return lease.expiry <= now || Steady() >= lease.steady_deadline;
}

fs::path Leases::Secret(const std::string& id) const { return file_.parent_path() / ("psk-" + id); }

void Leases::PreviousFailure(uint64_t at_ms, const std::string& reason) {
  if (at_ms) last_failure_ = "{\"atMs\":" + std::to_string(at_ms) + ",\"reason\":" + Quote(reason) + "}";
}

void Leases::Restore() {
  if (fs::is_regular_file(history_file_)) history_.Restore(Now(), Read(history_file_, 256 * 1024));
  blocked_ = ReadBlocked(blocked_file_);
  if (!fs::exists(file_)) return;
  std::istringstream stream(Read(file_, kLeaseFileBytes));
  const auto now = Now();
  std::string rejected;
  for (std::string line; std::getline(stream, line);) {
    const auto fields = Words(line);
    if (fields.empty()) continue;
    // One record that cannot be used must not keep every other peer offline.
    Lease lease;
    if (!ParseLeaseLine(fields, &lease) || lease.address > options_.LastAddress()) {
      rejected.append(line).append("\n");
      continue;
    }
    // A block also ends the lease. This covers a helper that stopped after
    // saving the block and before removing the lease.
    if (lease.expiry <= now || blocked_.contains(fields[0])) {
      fs::remove(Secret(fields[0]));
      continue;
    }
    if (peers_.size() >= kMaxPeers || peers_.contains(fields[0]) || KeyUsed(lease.key) ||
        (lease.address && !AddressFree(lease.address))) {
      rejected.append(line).append("\n");
      continue;
    }
    lease.steady_deadline = Steady() + std::chrono::milliseconds(lease.expiry - now);
    peers_.emplace(fields[0], std::move(lease));
  }
  // All claimed leases go in together: one WireGuard call and one firewall
  // transaction, however many there are. If the kernel refuses the batch,
  // each lease is tried alone so that only the one at fault stays out.
  const auto batch = ClaimedPeers();
  if (!batch.empty() && !kernel_.AddAll(batch)) {
    for (auto peer = peers_.begin(); peer != peers_.end();) {
      if (peer->second.address && Install(peer->first, peer->second) == Installed::kExpired) peer = peers_.erase(peer);
      else ++peer;
    }
  }
  if (!rejected.empty()) {
    AtomicFile(fs::path(file_.string() + ".rejected"), rejected);
    std::cerr << "WireGuard lease records that could not be used were moved to " << file_.string() << ".rejected\n";
  }
  Save();
}

std::vector<BatchPeer> Leases::ClaimedPeers() const {
  std::vector<BatchPeer> batch;
  batch.reserve(peers_.size());
  for (const auto& [id, lease] : peers_) {
    if (!lease.address) continue;
    const auto secret = Secret(id);
    batch.push_back({lease.key, lease.address, lease.expiry, lease.keepalive, lease.endpoint,
                     fs::is_regular_file(secret) ? secret : fs::path()});
  }
  return batch;
}

void Leases::Expire() {
  const auto now = Now();
  if (std::none_of(peers_.begin(), peers_.end(), [&](const auto& row) { return Expired(row.second, now); })) return;
  Sample(true);
  for (auto it = peers_.begin(); it != peers_.end();) {
    if (!Expired(it->second, now)) {
      ++it;
      continue;
    }
    if (it->second.address) kernel_.Remove(it->second.key, it->second.address);
    fs::remove(Secret(it->first));
    it = peers_.erase(it);
    history_.Record(now, Traffic{.expired = 1});
  }
  Save();
}

int Leases::PollTimeout() const {
  int64_t timeout = 1000;
  const auto now = Now();
  const auto steady = Steady();
  for (const auto& [device, lease] : peers_) {
    if (Expired(lease, now)) return 0;
    timeout = std::min<int64_t>(timeout, static_cast<int64_t>(lease.expiry - now));
    timeout = std::min<int64_t>(
        timeout, std::chrono::duration_cast<std::chrono::milliseconds>(lease.steady_deadline - steady).count());
  }
  return static_cast<int>(std::max<int64_t>(timeout, 0));
}

std::string Leases::Handle(uid_t uid, const std::vector<std::string>& words) {
  if (words.empty()) return "INVALID";
  const auto& op = words[0];
  if (uid == kNodeUser) {
    if (words.size() == 3 && op == "enroll" && Device(words[1]) && PublicKey(words[2]))
      return Enroll(words[1], words[2]);
    if (words.size() == 3 && op == "self" && Device(words[1])) return Detail(words[1], words[2], true);
    if (words.size() == 3 && op == "renew" && Device(words[1]) && PublicKey(words[2])) {
      if (!options_.delegated) return "DENIED";
      return Renew(words[1], &words[2]);
    }
    if (words.size() == 2 && op == "leave" && Device(words[1])) {
      if (!options_.delegated) return "DENIED";
      return Revoke(words[1]);
    }
    // The node revoked the device itself. Its tunnel ends in either mode: a
    // device that can no longer authenticate has no use for a lease.
    if (words.size() == 2 && op == "forget" && Device(words[1])) return Revoke(words[1]);
    return "INVALID";
  }
  if (uid != 0) return "DENIED";
  if (words.size() == 1 && op == "status") return Status();
  if ((words.size() == 1 || words.size() == 2) && (op == "peers" || op == "peers-cached")) {
    const auto page =
        Number(words.size() == 2 ? std::string_view(words[1]) : std::string_view("0"), kMaxPeers / kPeersPerPage);
    if (!page) return "INVALID";
    return List(op == "peers", *page);
  }
  if (words.size() == 1 && op == "reload") {
    updates::interrupted = 1;
    return "OK";
  }
  if (words.size() == 2 && (op == "block" || op == "unblock") && Device(words[1])) {
    if (op == "block") {
      if (blocked_.size() >= kMaxBlocked && !blocked_.contains(words[1])) return "FULL";
      blocked_.insert(words[1]);
    } else blocked_.erase(words[1]);
    WriteBlocked(blocked_file_, blocked_);
    return op == "block" ? Revoke(words[1]) : "OK";
  }
  if (words.size() == 1 && op == "blocked") return BlockedJson(blocked_);
  if (words.size() == 2 && op == "show" && std::find(kShow.begin(), kShow.end(), words[1]) != kShow.end())
    return "{\"output\":" + Quote(kernel_.Show(words[1])) + "}";
  if ((words.size() == 2 || words.size() == 3) && op == "peer" && Device(words[1]))
    return Detail(words[1], words.size() == 3 ? words[2] : "0", false);
  if (words.size() == 3 && op == "approve" && Device(words[1]) && PublicKey(words[2]))
    return Approve(words[1], words[2]);
  if (words.size() == 3 && op == "keepalive" && Device(words[1])) return SetKeepalive(words[1], words[2]);
  if (words.size() == 3 && op == "peer-endpoint" && Device(words[1]) && NumericEndpoint(words[2])) {
    const auto peer = peers_.find(words[1]);
    if (peer == peers_.end()) return "MISSING";
    peer->second.endpoint = words[2];
    Save();
    if (peer->second.address) kernel_.Endpoint(peer->second.key, words[2]);
    return "OK";
  }
  if (words.size() == 3 && op == "preshared-key" && Device(words[1])) return SetPresharedKey(words[1], words[2]);
  if (words.size() == 2 && op == "revoke" && Device(words[1])) return Revoke(words[1]);
  if (words.size() == 2 && op == "renew" && Device(words[1])) return Renew(words[1], nullptr);
  return "INVALID";
}

void Leases::Guard() {
  bool intact = false;
  try {
    intact = InputGuardIntact(kernel_.InputChainText());
  } catch (const std::exception&) {
    if (updates::interrupted) return;
  }
  if (intact) return;
  // Without this chain the interface would accept any port from a peer, with
  // no rate limit and no deadline. Close it before anything else.
  kernel_.Close();
  throw UncertainKernelState("the WireGuard firewall policy is missing");
}

bool Leases::Sample(bool force) {
  const auto clock = Steady();
  if (!force && clock < next_sample_) return sampled_;
  next_sample_ = clock + std::chrono::seconds(5);
  const auto now = Now();
  bool lost = false;
  try {
    // Every sample reads the counters and the two lease maps, which stay
    // small. The whole table, with every lease chain, is read once a minute.
    const bool audit = clock >= next_audit_;
    const auto counters = ParseCounters(kernel_.CountersText());
    const auto index = IndexPolicy(audit ? kernel_.PolicyText() : kernel_.MapsText());
    if (audit) next_audit_ = clock + std::chrono::minutes(1);
    std::map<std::string, PeerReading> readings;
    if (!peers_.empty()) readings = kernel_.ReadPeers();
    host_ = kernel_.ReadHost();
    Traffic global{
        .udp = counters.at("udp_dropped"), .peer = counters.at("peer_dropped"), .total = counters.at("total_dropped")};
    Traffic delta = Delta(firewall_, global);
    unsigned configured = 0, recent = 0;
    for (auto& [device, lease] : peers_) {
      if (!lease.address) continue;
      if (!LeaseIndexed(index, options_.Address(lease.address), lease.address, audit)) {
        lost = true;
        break;
      }
      ++configured;
      const auto& reading = readings.at(lease.key);
      Traffic traffic{.rx = reading.rx, .tx = reading.tx};
      traffic.peer = counters.at("drops_" + std::to_string(lease.address));
      lease.handshake = reading.handshake;
      if (lease.handshake && lease.handshake <= now / 1000 && now / 1000 - lease.handshake <= 180) ++recent;
      const auto peer_delta = Delta(lease.totals, traffic);
      lease.totals = traffic;
      lease.history.Record(now, peer_delta);
      delta.Add(Traffic{.rx = peer_delta.rx, .tx = peer_delta.tx});
      global.Add(Traffic{.rx = traffic.rx, .tx = traffic.tx});
    }
    if (!lost) {
      firewall_ = global;
      history_.Record(now, delta, configured, recent, static_cast<unsigned>(peers_.size()), true);
      observed_ = now;
      sampled_ = true;
      failed_samples_ = 0;
      Publish(now, configured, recent, global, clock);
    }
  } catch (const UncertainKernelState&) { throw; } catch (const std::exception&) {
    sampled_ = false;
    if (updates::interrupted) return false;
    // The counters, or a peer that has a lease, could not be read. Stop after
    // a few tries so the supervisor starts a helper that rebuilds the
    // interface and the rules from the lease file.
    Require(++failed_samples_ < kFailedSamples, "WireGuard kernel state no longer matches the leases");
  }
  if (lost) {
    // A peer is installed and its deadline and rate limit are not.
    kernel_.Close();
    throw UncertainKernelState("a WireGuard lease has lost its firewall entry");
  }
  return sampled_;
}

void Leases::Publish(uint64_t now, unsigned configured, unsigned recent, const Traffic& global, SteadyTime clock) {
  // With few peers the traffic totals describe single devices, so the public
  // report leaves them out. Drops and lease counts stay.
  const bool withheld = configured && configured < options_.public_min_peers;
  std::string report =
      "{\"enabled\":true,\"available\":true,\"kernelAvailable\":true,\"observedAtMs\":" + std::to_string(now) +
      ",\"bucketMs\":" + std::to_string(kBucketMs) + ",\"historyBuckets\":" + std::to_string(kHistoryBuckets) +
      ",\"configuredPeers\":" + std::to_string(configured) + ",\"reservedSlots\":" + std::to_string(peers_.size()) +
      ",\"peerLimit\":" + std::to_string(options_.peer_limit) +
      ",\"publicMinPeers\":" + std::to_string(options_.public_min_peers);
  if (withheld) report += ",\"trafficWithheld\":true";
  else
    report += ",\"recentPeers\":" + std::to_string(recent) + ",\"rxBytes\":" + std::to_string(global.rx) +
              ",\"txBytes\":" + std::to_string(global.tx);
  // The current, still changing bucket is here. Closed buckets are in the
  // history file, which is written once per bucket and not every sample.
  report += ",\"udpDrops\":" + std::to_string(global.udp) + ",\"peerDrops\":" + std::to_string(global.peer) +
            ",\"aggregateDrops\":" + std::to_string(global.total) + ",\"host\":" + HostJson(host_) +
            ",\"historyPath\":\"/wireguard-history.json\",\"buckets\":" +
            history_.Json(now, 0, 1, options_.public_min_peers) + "}";
  // A full disk must not look like lost kernel state. The last report
  // carries its own timestamp and ages out in the UI.
  try {
    AtomicFile(published_, report, 0644, false);
    if (now / kBucketMs != published_bucket_) {
      AtomicFile(published_history_,
                 "{\"bucketMs\":" + std::to_string(kBucketMs) + ",\"historyBuckets\":" +
                     std::to_string(kHistoryBuckets) + ",\"observedAtMs\":" + std::to_string(now) +
                     ",\"buckets\":" + history_.Json(now, 1, kHistoryBuckets, options_.public_min_peers) + "}",
                 0644, false);
      published_bucket_ = now / kBucketMs;
    }
    if (clock >= next_checkpoint_) {
      Checkpoint();
      next_checkpoint_ = clock + std::chrono::minutes(1);
    }
    unpublished_ = false;
  } catch (const std::exception& error) {
    if (!unpublished_) std::cerr << "WireGuard report was not written: " << error.what() << '\n';
    unpublished_ = true;  // Say it once, not every five seconds.
  }
}

void Leases::Checkpoint() const { AtomicFile(history_file_, history_.Save()); }

// Put a claimed lease into the kernel and the firewall. When the kernel
// refuses and nothing of the peer is left, the lease turns back into an
// unclaimed approval with its deadline unchanged: the same key can claim it
// again and the other peers stay connected. When a leftover cannot be ruled
// out, UncertainKernelState leaves this function and the helper stops.
Leases::Installed Leases::Install(const std::string& id, Lease& lease) {
  try {
    if (!kernel_.Add(lease.key, lease.address, lease.expiry)) return Installed::kExpired;
  } catch (const UncertainKernelState&) { throw; } catch (const std::exception& error) {
    if (updates::interrupted) throw;
    std::cerr << "WireGuard peer was not installed: " << error.what() << '\n';
    lease.address = 0;
    return Installed::kFailed;
  }
  try {
    ApplyPeerSettings(id, lease);
  } catch (const std::exception& error) {
    if (updates::interrupted) throw;
    std::cerr << "WireGuard peer settings were refused: " << error.what() << '\n';
    try {
      kernel_.Remove(lease.key, lease.address);
    } catch (const std::exception&) {
      // The peer or its firewall entries may still be there.
      kernel_.Close();
      throw UncertainKernelState("a WireGuard peer could not be removed after a failed installation");
    }
    lease.address = 0;
    return Installed::kFailed;
  }
  return Installed::kYes;
}

void Leases::ApplyPeerSettings(const std::string& id, const Lease& lease) {
  if (lease.keepalive) kernel_.Keepalive(lease.key, lease.keepalive);
  if (!lease.endpoint.empty()) kernel_.Endpoint(lease.key, lease.endpoint);
  const auto secret = Secret(id);
  if (fs::is_regular_file(secret)) kernel_.PresharedKey(lease.key, secret);
}

std::string Leases::SetPresharedKey(const std::string& id, const std::string& input) {
  const auto peer = peers_.find(id);
  if (peer == peers_.end()) return "MISSING";
  const auto target = Secret(id);
  if (input == "off") fs::remove(target);
  else {
    const auto data = KeyMaterial(input);
    if (!data) return "INVALID";
    AtomicFile(target, *data);
  }
  if (peer->second.address) kernel_.PresharedKey(peer->second.key, input == "off" ? fs::path("/dev/null") : target);
  return "OK";
}

void Leases::Save() const {
  std::string bytes;
  for (const auto& [id, lease] : peers_) bytes += LeaseLine(id, lease);
  AtomicFile(file_, bytes);
}

bool Leases::KeyUsed(std::string_view key) const {
  return std::any_of(peers_.begin(), peers_.end(), [&](const auto& peer) { return peer.second.key == key; });
}

bool Leases::AddressFree(unsigned address) const {
  return std::none_of(peers_.begin(), peers_.end(), [&](const auto& peer) { return peer.second.address == address; });
}

std::string Leases::Approve(const std::string& id, const std::string& key) {
  if (blocked_.contains(id)) return "DENIED";
  const auto found = peers_.find(id);
  if (found != peers_.end()) return found->second.key == key ? "OK" : "CONFLICT";
  if (KeyUsed(key) || key == kernel_.Key()) return "CONFLICT";
  if (peers_.size() >= options_.peer_limit) return "FULL";
  const auto now = Now();
  Lease lease{.key = key, .expiry = (now / 1000 + options_.lease_seconds) * 1000};
  lease.steady_deadline = Steady() + std::chrono::milliseconds(lease.expiry - now);
  fs::remove(Secret(id));
  peers_.emplace(id, std::move(lease));
  Save();
  history_.Record(now, Traffic{.approved = 1});
  return "OK";
}

std::string Leases::Enroll(const std::string& id, const std::string& key) {
  if (blocked_.contains(id)) {
    history_.Record(Now(), Traffic{.refused = 1});
    return "DENIED";
  }
  if (options_.delegated && !peers_.contains(id)) {
    // A device that leaves and enrolls again gets a new deadline each time.
    // The pause between two such leases bounds that, and the work it costs.
    const auto steady = Steady();
    const auto pause = std::chrono::seconds(options_.enroll_cooldown_seconds);
    if (const auto last = fresh_.find(id); last != fresh_.end() && steady - last->second < pause) {
      history_.Record(Now(), Traffic{.refused = 1});
      const auto left = std::chrono::duration_cast<std::chrono::seconds>(pause - (steady - last->second)).count();
      return "COOLDOWN " + std::to_string(left + 1);
    }
    const auto approved = Approve(id, key);
    if (approved != "OK") {
      history_.Record(Now(), Traffic{.refused = 1});
      return approved;
    }
    if (options_.enroll_cooldown_seconds) {
      if (fresh_.size() >= 4096) std::erase_if(fresh_, [&](const auto& row) { return steady - row.second >= pause; });
      if (fresh_.size() >= 4096) fresh_.clear();
      fresh_[id] = steady;
    }
  }
  const auto found = peers_.find(id);
  const auto now = Now();
  if (found == peers_.end() || found->second.key != key || Expired(found->second, now)) {
    history_.Record(now, Traffic{.refused = 1});
    return "DENIED";
  }
  auto& lease = found->second;
  if (!lease.address) {
    // The lowest free number. One pass over the leases, not one per candidate.
    std::set<unsigned> used;
    for (const auto& [other, held] : peers_) used.insert(held.address);
    for (unsigned address = 2; address <= options_.LastAddress(); ++address) {
      if (used.contains(address)) continue;
      lease.address = address;
      break;
    }
    if (!lease.address) {
      history_.Record(now, Traffic{.refused = 1});
      return "FULL";
    }
    Save();
    const auto installed = Install(id, lease);
    if (installed == Installed::kExpired) {
      peers_.erase(found);
      Save();
      return "DENIED";
    }
    if (installed == Installed::kFailed) {
      Save();
      return "UNAVAILABLE";
    }
  }
  return LeaseJson(lease);
}

std::string Leases::LeaseJson(const Lease& lease) const {
  std::string result = "{\"serverPublicKey\":" + Quote(kernel_.Key()) + ",\"endpoint\":" + Quote(options_.endpoint) +
                       ",\"address\":" + Quote(options_.Address(lease.address) + "/32") + ",\"allowedIps\":[" +
                       Quote(options_.Address(1) + "/32") + "],\"expiresAtMs\":" + std::to_string(lease.expiry);
  if (options_.exit_ipv4 && kernel_.ExitReady()) {
    result += R"(,"exitProfile":{"allowedIps":["0.0.0.0/0"],"dns":[)";
    for (size_t i = 0; i < options_.exit_dns.size(); ++i) {
      if (i) result += ',';
      result += Quote(options_.exit_dns[i]);
    }
    result += "]}";
  }
  return result + "}";
}

// Give a claimed lease a new full term without touching its WireGuard
// entry, so the client keeps its session and its address. `key` is the
// client's key when the device asks, and null when the administrator does.
// While more than half of the term is left the lease is returned as it is:
// asking often costs nothing and extends nothing.
std::string Leases::Renew(const std::string& id, const std::string* key) {
  const auto now = Now();
  const auto found = peers_.find(id);
  if (blocked_.contains(id) || found == peers_.end() || (key && found->second.key != *key) || !found->second.address ||
      Expired(found->second, now)) {
    history_.Record(now, Traffic{.refused = 1});
    return found == peers_.end() ? "MISSING" : "DENIED";
  }
  auto& lease = found->second;
  const uint64_t term = uint64_t{options_.lease_seconds} * 1000;
  if (lease.expiry - now > term / 2) return LeaseJson(lease);
  const uint64_t expiry = (now / 1000 + options_.lease_seconds) * 1000;
  try {
    kernel_.Extend(lease.key, lease.address, expiry);
  } catch (const std::exception& error) {
    if (updates::interrupted) throw;
    // The rules are replaced in one transaction, so the old deadline stands.
    std::cerr << "WireGuard lease was not renewed: " << error.what() << '\n';
    return "UNAVAILABLE";
  }
  lease.expiry = expiry;
  lease.steady_deadline = Steady() + std::chrono::milliseconds(expiry - now);
  Save();
  history_.Record(now, Traffic{.approved = 1});
  return LeaseJson(lease);
}

std::string Leases::Revoke(const std::string& id) {
  const auto found = peers_.find(id);
  if (found == peers_.end()) return "OK";
  Sample(true);
  const auto address = found->second.address;
  const auto key = found->second.key;
  peers_.erase(found);
  Save();
  if (address) kernel_.Remove(key, address);
  fs::remove(Secret(id));
  history_.Record(Now(), Traffic{.revoked = 1});
  return "OK";
}

std::string Leases::SetKeepalive(const std::string& id, std::string_view value) {
  const auto seconds = Number(value, 65535);
  if (!seconds) return "INVALID";
  const auto peer = peers_.find(id);
  if (peer == peers_.end()) return "MISSING";
  peer->second.keepalive = *seconds;
  Save();
  if (peer->second.address) kernel_.Keepalive(peer->second.key, *seconds);
  return "OK";
}

std::string Leases::Status() const {
  const auto configured =
      std::count_if(peers_.begin(), peers_.end(), [](const auto& row) { return row.second.address; });
  return "{\"enabled\":true,\"kernelAvailable\":true,\"interface\":\"fortis-wg0\",\"publicKey\":" +
         Quote(kernel_.Key()) + ",\"endpoint\":" + Quote(options_.endpoint) +
         ",\"listenPort\":" + std::to_string(options_.port) +
         ",\"address\":" + Quote(options_.Address(1) + "/" + std::to_string(options_.subnet_bits)) +
         ",\"fwmark\":" + std::to_string(options_.fwmark) + ",\"httpsPort\":" + std::to_string(options_.https_port) +
         ",\"exitConfigured\":" + (options_.exit_ipv4 ? "true" : "false") +
         ",\"exitReady\":" + (options_.exit_ipv4 && kernel_.ExitReady() ? "true" : "false") +
         ",\"leaseSeconds\":" + std::to_string(options_.lease_seconds) +
         ",\"configuredPeers\":" + std::to_string(configured) + ",\"reservedSlots\":" + std::to_string(peers_.size()) +
         ",\"peerLimit\":" + std::to_string(options_.peer_limit) +
         ",\"udpPacketsPerSecond\":" + std::to_string(options_.udp_packets) +
         ",\"udpSourcePacketsPerSecond\":" + std::to_string(options_.udp_source_packets) +
         ",\"peerKbytesPerSecond\":" + std::to_string(options_.peer_kbytes) +
         ",\"totalKbytesPerSecond\":" + std::to_string(options_.total_kbytes) +
         ",\"enrollCooldownSeconds\":" + std::to_string(options_.enroll_cooldown_seconds) +
         ",\"publicMinPeers\":" + std::to_string(options_.public_min_peers) + ",\"host\":" + HostJson(host_) +
         ",\"lastFailure\":" + last_failure_ + ",\"nodeManaged\":" + (options_.delegated ? "true}" : "false}");
}

std::string Leases::PeerFields(std::string_view id, const Lease& lease) const {
  return "\"deviceId\":" + Quote(id) + ",\"publicKey\":" + Quote(lease.key) +
         ",\"address\":" + (lease.address ? Quote(options_.Address(lease.address)) : "null") +
         ",\"expiresAtMs\":" + std::to_string(lease.expiry) + ",\"lastHandshake\":" + std::to_string(lease.handshake) +
         ",\"rxBytes\":" + std::to_string(lease.totals.rx) + ",\"txBytes\":" + std::to_string(lease.totals.tx) +
         ",\"peerDrops\":" + std::to_string(lease.totals.peer) +
         ",\"keepaliveSeconds\":" + std::to_string(lease.keepalive);
}

std::string Leases::List(bool force, unsigned page) {
  Sample(force);
  std::string result = "[";
  unsigned index = 0;
  for (const auto& [id, lease] : peers_) {
    const auto at = index++;
    if (at < page * kPeersPerPage) continue;
    if (at >= (page + 1) * kPeersPerPage) break;
    if (result.size() > 1) result += ',';
    result.append("{").append(PeerFields(id, lease)).append("}");
  }
  return result + ']';
}

std::string Leases::Detail(const std::string& id, std::string_view page_value, bool self) {
  const auto page = Number(page_value, kHistoryBuckets / kPeerPageSize - 1);
  if (!page) return "INVALID";
  const auto peer = peers_.find(id);
  if (peer == peers_.end() || (self && !peer->second.address)) return "MISSING";
  if (!Sample()) return "UNAVAILABLE";
  const auto& lease = peer->second;
  std::string report = "{" + PeerFields(id, lease);
  report += fs::is_regular_file(Secret(id)) ? ",\"hasPresharedKey\":true" : ",\"hasPresharedKey\":false";
  if (!self && lease.address) {
    report += ",\"remoteEndpoint\":" + Quote(kernel_.ObservedEndpoint(lease.key));
    report += ",\"configuredEndpoint\":" + Quote(lease.endpoint);
  }
  return report + ",\"allowedIps\":[" +
         (lease.address ? Quote(options_.Address(self ? 1 : lease.address) + "/32") : "") +
         "],\"observedAtMs\":" + std::to_string(observed_) + ",\"bucketMs\":" + std::to_string(kBucketMs) +
         ",\"historyBuckets\":" + std::to_string(kHistoryBuckets) + ",\"page\":" + std::to_string(*page) +
         ",\"pageSize\":" + std::to_string(kPeerPageSize) +
         ",\"buckets\":" + lease.history.Json(Now(), *page * kPeerPageSize, kPeerPageSize) + "}";
}

std::string OfflineEdit(const fs::path& state, const std::vector<std::string>& words, uint64_t now_ms) {
  if (words.empty()) return "INVALID";
  const auto& op = words[0];
  const auto file = state / "peers", blocked_file = state / "blocked";
  auto blocked = ReadBlocked(blocked_file);
  std::map<std::string, Lease> peers;
  std::string unreadable;
  if (fs::is_regular_file(file)) {
    std::istringstream stream(Read(file, kLeaseFileBytes));
    for (std::string line; std::getline(stream, line);) {
      const auto fields = Words(line);
      Lease lease;
      if (fields.empty()) continue;
      // Keep what cannot be read. The next helper sets it aside itself.
      if (!ParseLeaseLine(fields, &lease) || !peers.emplace(fields[0], std::move(lease)).second)
        unreadable.append(line).append("\n");
    }
  }
  const auto save = [&] {
    std::string bytes;
    for (const auto& [id, lease] : peers) bytes += LeaseLine(id, lease);
    AtomicFile(file, bytes + unreadable);
  };
  if (words.size() == 1 && op == "blocked") return BlockedJson(blocked);
  if (words.size() == 1 && op == "peers") {
    std::string result = "[";
    for (const auto& [id, lease] : peers) {
      if (lease.expiry <= now_ms) continue;
      if (result.size() > 1) result += ',';
      result += "{\"deviceId\":" + Quote(id) + ",\"publicKey\":" + Quote(lease.key) +
                ",\"claimed\":" + (lease.address ? "true" : "false") +
                ",\"expiresAtMs\":" + std::to_string(lease.expiry) + "}";
    }
    return result + ']';
  }
  if (words.size() != 2 || !Device(words[1])) return "INVALID";
  const auto& id = words[1];
  if (op == "unblock") {
    blocked.erase(id);
    WriteBlocked(blocked_file, blocked);
    return "OK";
  }
  if (op != "revoke" && op != "block") return "INVALID";
  if (op == "block") {
    if (blocked.size() >= kMaxBlocked && !blocked.contains(id)) return "FULL";
    blocked.insert(id);
    WriteBlocked(blocked_file, blocked);
  }
  if (peers.erase(id)) save();
  fs::remove(state / ("psk-" + id));
  return "OK";
}

}  // namespace fortis::host::wireguard
