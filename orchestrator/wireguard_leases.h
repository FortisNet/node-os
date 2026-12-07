#pragma once

#include "wireguard_stats.h"

#include <array>
#include <chrono>
#include <cstdint>
#include <filesystem>
#include <functional>
#include <map>
#include <optional>
#include <set>
#include <stdexcept>
#include <string>
#include <string_view>
#include <sys/types.h>
#include <vector>

// The lease rules of the WireGuard helper: who may hold a slot, for how long,
// and what the helper does when the kernel refuses a change. Everything that
// touches Linux goes through KernelPort, so the unit test runs these rules
// against a stand-in kernel.
namespace fortis::host::wireguard {

inline constexpr uid_t kNodeUser = 10001;
// The most leases one host holds. The tunnel subnet must be large enough: a
// /24 has room for 253, a /20 for 4093.
inline constexpr unsigned kMaxPeers = 4096;
// Peers in one answer to `peers`. A larger list is read page by page.
inline constexpr unsigned kPeersPerPage = 200;
inline constexpr size_t kMaxResponse = 96 * 1024;
// Consecutive failed readings of the kernel state, five seconds apart, before the helper rebuilds it.
inline constexpr unsigned kFailedSamples = 3;

// Fields of `wg show` an administrator may read. The private key is not one.
inline constexpr std::array<std::string_view, 10> kShow = {
    "public-key", "listen-port",          "fwmark",    "peers", "endpoints", "allowed-ips", "latest-handshakes",
    "transfer",   "persistent-keepalive", "interfaces"};

std::vector<std::string> Words(const std::string& text);
bool PublicKey(std::string_view value);
bool Device(std::string_view value);
bool NumericEndpoint(std::string_view endpoint);

struct Options {
  std::string endpoint;
  uint32_t gateway = 0;  // The node's tunnel address, the first of the subnet, in host byte order.
  unsigned subnet_bits = 24;
  unsigned port = 0;
  unsigned peer_limit = 0;
  unsigned lease_seconds = 0;
  unsigned udp_packets = 0;
  unsigned udp_source_packets = 0;
  unsigned peer_kbytes = 0;
  unsigned total_kbytes = 0;
  unsigned https_port = 0;
  unsigned enroll_cooldown_seconds = 0;
  unsigned public_min_peers = 1;
  uint32_t fwmark = 0;
  bool delegated = false;
  bool exit_ipv4 = false;
  std::string exit_uplink{};
  std::vector<std::string> exit_dns{}, exit_blocked{};

  // Address 1 is the node. A lease holds a number from 2 up to LastAddress().
  std::string Address(unsigned number) const;
  unsigned LastAddress() const;
};

// The kernel or the firewall may hold state that the helper could not
// confirm or undo. The only safe answer is to stop, remove the interface and
// rebuild everything from the lease file.
class UncertainKernelState : public std::runtime_error {
 public:
  using std::runtime_error::runtime_error;
};

struct BatchPeer {
  std::string key;
  unsigned address = 0;
  uint64_t expiry = 0;
  unsigned keepalive = 0;
  std::string endpoint;
  std::filesystem::path preshared_key;  // Empty when the peer has none.
};

struct PeerReading {
  uint64_t rx = 0, tx = 0, handshake = 0;
};

class KernelPort {
 public:
  virtual ~KernelPort() = default;
  virtual const std::string& Key() const = 0;
  virtual bool ExitReady() const { return false; }
  // Install a peer and its firewall entries as one step. False when the lease
  // has expired. On a refusal nothing of the peer is left and an ordinary
  // exception is thrown. If that could not be confirmed, UncertainKernelState.
  virtual bool Add(const std::string& key, unsigned address, uint64_t expiry) = 0;
  // Install many peers with one WireGuard call and one firewall transaction,
  // as a helper does at start. False when the kernel refused: nothing of the
  // batch is left then, and the caller installs the peers one by one to find
  // the one that cannot be installed.
  virtual bool AddAll(const std::vector<BatchPeer>& peers) = 0;
  // Give an installed peer a later deadline. Its firewall rules are replaced
  // in one transaction and its WireGuard entry is not touched, so the
  // session goes on. Throws when the firewall refuses: nothing changed then.
  virtual void Extend(const std::string& key, unsigned address, uint64_t expiry) = 0;
  // Write the current rate limits into the rules of the input chain, the
  // aggregate chains and every installed peer, in one transaction.
  virtual void Relimit(const std::vector<BatchPeer>& peers) = 0;
  // Remove the firewall entries and then the peer. Throws when either fails.
  virtual void Remove(const std::string& key, unsigned address) = 0;
  virtual void Keepalive(const std::string& key, unsigned seconds) = 0;
  virtual void PresharedKey(const std::string& key, const std::filesystem::path& file) = 0;
  virtual void Endpoint(const std::string& key, const std::string& endpoint) = 0;
  // `nft list table` of the helper's table: counters, maps and chains. Large
  // with many leases, so it is read about once a minute.
  virtual std::string PolicyText() = 0;
  // The counters alone, and the two lease maps alone. Read every sample.
  virtual std::string CountersText() = 0;
  virtual std::string MapsText() = 0;
  virtual HostReading ReadHost() = 0;
  // `nft list chain` of the input chain alone. Cheap enough for every second.
  virtual std::string InputChainText() = 0;
  virtual std::map<std::string, PeerReading> ReadPeers() = 0;
  virtual std::string ObservedEndpoint(const std::string& key) = 0;
  virtual std::string Show(const std::string& field) = 0;
  // Take the interface down so that it cannot serve without its policy.
  virtual void Close() noexcept = 0;
};

using SteadyTime = std::chrono::steady_clock::time_point;

// Replaced in the unit test to move time without waiting.
struct Clock {
  std::function<uint64_t()> wall;
  std::function<SteadyTime()> steady;
};

struct Lease {
  std::string key;
  uint64_t expiry = 0;
  unsigned address = 0;  // Zero denotes an approval that has not been claimed.
  unsigned keepalive = 0;
  std::string endpoint{};
  uint64_t handshake = 0;
  Traffic totals{};
  History history{};
  // The same deadline on the clock that cannot be set. A wall clock moved
  // back must not lengthen a lease while this helper runs.
  SteadyTime steady_deadline{};
};

class Leases {
 public:
  Leases(const std::filesystem::path& state, const std::filesystem::path& published, const Options& options,
         KernelPort& kernel, Clock clock = {});

  void Restore();
  void Expire();
  int PollTimeout() const;
  std::string Handle(uid_t uid, const std::vector<std::string>& words);
  bool Sample(bool force = false);
  // Stop at once, with the interface down, when the input chain no longer
  // limits the tunnel to HTTPS from leased addresses.
  void Guard();
  void Checkpoint() const;
  void PreviousFailure(uint64_t at_ms, const std::string& reason);
  // The claimed leases, as the kernel needs them to install or rewrite them.
  std::vector<BatchPeer> ClaimedPeers() const;

 private:
  enum class Installed { kYes, kExpired, kFailed };

  uint64_t Now() const;
  SteadyTime Steady() const;
  bool Expired(const Lease& lease, uint64_t now) const;
  std::filesystem::path Secret(const std::string& id) const;
  Installed Install(const std::string& id, Lease& lease);
  void ApplyPeerSettings(const std::string& id, const Lease& lease);
  std::string SetPresharedKey(const std::string& id, const std::string& input);
  void Save() const;
  bool KeyUsed(std::string_view key) const;
  bool AddressFree(unsigned address) const;
  std::string Approve(const std::string& id, const std::string& key);
  std::string Enroll(const std::string& id, const std::string& key);
  std::string Renew(const std::string& id, const std::string* key);
  std::string LeaseJson(const Lease& lease) const;
  std::string Revoke(const std::string& id);
  std::string SetKeepalive(const std::string& id, std::string_view value);
  std::string Status() const;
  std::string PeerFields(std::string_view id, const Lease& lease) const;
  std::string List(bool force, unsigned page);
  std::string Detail(const std::string& id, std::string_view page_value, bool self);
  void Publish(uint64_t now, unsigned configured, unsigned recent, const Traffic& global, SteadyTime clock);

  std::filesystem::path file_, published_, published_history_, history_file_, blocked_file_;
  const Options& options_;  // The helper changes some of these while it runs. See SoftOptions.
  KernelPort& kernel_;
  Clock clock_;
  std::map<std::string, Lease> peers_;
  std::set<std::string> blocked_;
  // When each device last received a fresh delegated lease.
  std::map<std::string, SteadyTime> fresh_;
  History history_;
  Traffic firewall_{};
  SteadyTime next_sample_{};
  SteadyTime next_checkpoint_{};
  SteadyTime next_audit_{};
  HostReading host_{};
  uint64_t published_bucket_ = 0;
  bool sampled_ = false;
  bool unpublished_ = false;
  unsigned failed_samples_ = 0;
  uint64_t observed_ = 0;
  std::string last_failure_ = "null";
};

// What a change of settings needs from a running helper.
enum class Applied {
  kRestart,  // The address, subnet, ports or mark changed: a new interface. Nothing was copied.
  kInPlace,  // Only settings the helper reads at each request changed. They were copied.
  kLimits,   // Rate limits changed as well. All were copied, and the firewall rules must be rewritten.
};
// Copy the settings that take effect without a new interface: the slot
// limit, lease length, delegation, the enrollment pause, the public minimum,
// the advertised endpoint, and the rate limits.
Applied ApplySoftOptions(const Options& wanted, Options* current);

// A key file the administrator names: absolute, root-owned, mode 0600.
std::optional<std::string> KeyMaterial(const std::filesystem::path& file);

// Lease changes while the service is off and no helper holds the state:
// revoke, block, unblock, blocked and peers. Returns what the helper would.
std::string OfflineEdit(const std::filesystem::path& state, const std::vector<std::string>& words, uint64_t now_ms);

}  // namespace fortis::host::wireguard
