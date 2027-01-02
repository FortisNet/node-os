#include "outbound_https.h"
#include "observation_store.h"
#include "memory_observer.h"
#include "acme_client.h"
#include "backup.h"
#include "cache_https.h"
#include "console.h"
#include "firewall.h"
#include "first_boot.h"
#include "maintenance_cache.h"
#include "node_keeper.h"
#include "page_server.h"
#include "pages.h"
#include "release_fetch.h"
#include "release_ledger.h"
#include "sandbox_report.h"
#include "update_plan.h"
#include "vpn_accelerator.h"
#include "vpn_enrollment.h"
#include "access_lists.h"
#include <arpa/inet.h>
#include <fstream>
#include <iostream>
#include <grp.h>
#include <sys/prctl.h>
#include <sys/resource.h>
#include <sys/statvfs.h>
#include <termios.h>
#include <unistd.h>

namespace fortis::host::updates {
namespace {
// The node's own writer lock inside its database folder.
constexpr char kDatabaseLock[] = "fortis.kv.lock";
constexpr size_t kNodeEnvBytes = 128 * 1024;
constexpr size_t kNodeEnvValueBytes = 4096;
constexpr char kNodeEnvFile[] = "operator-node.env";
constexpr char kNodeEnvRollback[] = "operator-node.env.rollback";
constexpr char kPriceWarmCoins[] = "FORTIS_PRICE_WARM_COINS";
constexpr char kHttpsDomain[] = "FORTIS_HTTPS_DOMAIN";
constexpr char kAdditionalIp[] = "FORTIS_HTTPS_ADDITIONAL_IP";
constexpr std::string_view kDefaultPriceWarmCoins =
    "bitcoin,ethereum,binancecoin,ripple,solana,algorand,tron,avalanche-2,"
    "the-open-network,dogecoin,cardano,polkadot,chainlink,litecoin,bitcoin-cash,stellar";
constexpr size_t kMaxWarmCoins = 100;
constexpr char kServiceOverrides[] = "FORTIS_NODE_SERVICE_OVERRIDES";
constexpr char kPromotionWatch[] = "promotion-watch";
constexpr std::string_view kPostPromotionJournal = "\npost-promotion\n";
constexpr uint64_t kCrashWindowMs = 60000;
constexpr unsigned kCrashThreshold = 3;
// Absolute path of this executable; the keeper is the same program.
std::string self_path;
constexpr uid_t kKeysUser = 10005;

// A child keeps blocking storage and certificate updates off each other's
// schedule. There is no listening socket and no signal back to the updater.
class ObservationService final {
  pid_t pid_ = -1;

 public:
  ~ObservationService() {
    if (pid_ > 0) {
      kill(pid_, SIGTERM);
      while (waitpid(pid_, nullptr, 0) < 0 && errno == EINTR) {}
    }
  }
  void Tick(const fs::path& directory) {
    if (pid_ > 0) {
      auto status = waitpid(pid_, nullptr, WNOHANG);
      if (status == 0 || (status < 0 && errno == EINTR)) return;
      pid_ = -1;
    }
    std::error_code ec;
    if (fs::create_directories("/run/fortis-observations", ec)) (void)chmod("/run/fortis-observations", 0755);
    const auto parent = getpid();
    pid_ = fork();
    if (pid_ != 0) return;
    if (prctl(PR_SET_PDEATHSIG, SIGTERM, 0, 0, 0) != 0 || getppid() != parent) _exit(1);
    (void)prctl(PR_SET_NAME, "fortis-metrics", 0, 0, 0);
    const fs::path gateway = "/var/lib/fortis/fortiswire";
    fortis::observations::Recorder recorder;
    fortis::memory::Observer memory;
    const bool monitorMemory = HostKind() == "machine" && fs::exists("/run/fortis-mounted");
    auto deadline = SteadyClock::now();
    while (!interrupted) {
      if (monitorMemory) {
        try {
          memory.sample();
        } catch (const std::exception&) { std::cerr << "Memory observation unavailable\n"; }
      }
      try {
        if (fs::is_directory(directory))
          recorder.sample(
              directory, "/proc", "/run", gateway, fs::exists("/etc/fortis/fortiswire.enabled"), std::time(nullptr),
              std::chrono::duration_cast<std::chrono::milliseconds>(SteadyClock::now().time_since_epoch()).count());
      } catch (const std::exception&) { std::cerr << "Host observations unavailable\n"; }
      // Skip missed ticks rather than inventing back-to-back samples.
      do { deadline += std::chrono::seconds(5); } while (deadline <= SteadyClock::now());
      while (!interrupted && SteadyClock::now() < deadline)
        std::this_thread::sleep_until(std::min(deadline, SteadyClock::now() + std::chrono::milliseconds(250)));
    }
    _exit(0);
  }
};

/** Run the identity service independently of node installation and updates.
 * The store is persistent. The socket lives in a separate runtime folder. */
class KeyService final {
 public:
  KeyService() = default;
  KeyService(const KeyService&) = delete;
  KeyService& operator=(const KeyService&) = delete;
  ~KeyService() {
    if (pid_ <= 0) return;
    (void)kill(pid_, SIGTERM);
    while (waitpid(pid_, nullptr, 0) < 0 && errno == EINTR) {}
  }

  void Tick(const fs::path& store) {
    if (pid_ > 0) {
      const auto exited = waitpid(pid_, nullptr, WNOHANG);
      if (exited == 0 || (exited < 0 && errno == EINTR)) return;
      pid_ = 0;
      std::cerr << "fortis-keyd stopped; retrying in five seconds\n";
      retry_ = SteadyClock::now() + std::chrono::seconds(5);
    }
    if (SteadyClock::now() < retry_) return;
    const fs::path executable = "/usr/libexec/fortis/fortis-keyd";
    // Older installations and standalone controller tests have no key service.
    if (access(executable.c_str(), X_OK) != 0) return;
    const fs::path sockets = "/run/fortis-keys";
    try {
      Prepare(store);
      Prepare(sockets);
      const auto parent = getpid();
      pid_ = Check(fork(), "start fortis-keyd");
      if (pid_ == 0) {
        (void)signal(SIGTERM, SIG_DFL);
        if (setgroups(0, nullptr) == 0 && setgid(kKeysUser) == 0 && setuid(kKeysUser) == 0 &&
            prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) == 0 && prctl(PR_SET_PDEATHSIG, SIGTERM, 0, 0, 0) == 0 &&
            getppid() == parent && !interrupted)
          execl(executable.c_str(), executable.c_str(), store.c_str(), sockets.c_str(), static_cast<char*>(nullptr));
        const char message[] = "Could not launch fortis-keyd as its service user\n";
        [[maybe_unused]] const auto written = write(STDERR_FILENO, message, sizeof(message) - 1);
        _exit(1);
      }
    } catch (const std::exception& error) {
      std::cerr << "fortis-keyd not started: " << error.what() << '\n';
      retry_ = SteadyClock::now() + std::chrono::seconds(5);
    }
  }

 private:
  static void Prepare(const fs::path& path) {
    Require(fs::canonical(path.parent_path()) == path.parent_path(), "key service parent must be canonical");
    struct stat parent {};
    Check(stat(path.parent_path().c_str(), &parent), "stat key service parent");
    Require(parent.st_uid == 0 && (parent.st_mode & 0022) == 0, "key service parent must be writable only by root");
    Require(mkdir(path.c_str(), 0700) == 0 || errno == EEXIST, "cannot create key service directory");
    const FileDescriptor directory(
        Check(open(path.c_str(), O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC), "open key service directory"));
    struct stat status {};
    Check(fstat(directory.get(), &status), "stat key service directory");
    // Recover a first boot interrupted between creating and owning the directory.
    if (status.st_uid == 0 && (status.st_mode & 0777) == 0700 && fs::is_empty(path)) {
      Check(fchown(directory.get(), kKeysUser, kKeysUser), "set key service directory owner");
      return;
    }
    Require(status.st_uid == kKeysUser && status.st_gid == kKeysUser && (status.st_mode & 0777) == 0700,
            "key service directory must be owned by UID/GID 10005 with mode 0700");
  }

  pid_t pid_ = 0;
  SteadyClock::time_point retry_{};
};
struct IncidentCount {
  uint64_t count = 0, first_ms = 0;
};
using IncidentCounts = std::map<std::string, IncidentCount>;
enum class ReleaseTrust { Signed, LocalDebugInput, Installed };

struct Release {
  std::string version, digest, source;
  uint64_t bytes = 0;
  bool metadata = false;
  unsigned host_interface = 1;  // what the release needs from its host
  std::string manifest_digest;
  bool unsigned_debug = false;
  NodeOsVersionRange node_os_versions{};
};
struct Settings {
  std::map<std::string, std::string> values, environment, operator_environment;
  fs::path config, root, data, backups, env, key, proc, sandbox_control, sandbox_spool, sandbox_tool, sandbox_policy,
      runtime_state;
  fs::path certificates, challenges, acme_state, recovery_key, fetch_state, baked_release;
  // The key service's store: the pages show the public part of its identity.
  fs::path keys_state;
  // Services asked for this host's public address when its own interface
  // shows a private one. Empty when switched off.
  std::vector<std::string> address_lookup;
  bool require_clock = false;
  // The release store as configured (shown on the host's pages), the https
  // address that spelling stands for, and how the store is laid out.
  std::string store, store_url;
  bool store_flat = false;
  // The release list this host follows, and whether and how it installs
  // from it by itself.
  std::string channel = "stable";
  bool allow_unsigned_local = false;
  bool auto_update = true, maintenance_cache = MaintenanceCache::kDefaultEnabled;
  unsigned update_check_seconds = 600, update_delay_seconds = 300;
  fs::path readiness_token;
  unsigned fetch_user = 10004;
  bool store_loopback = false;
  std::string name, domain, address, additional_ip, ca, acme_directory, acme_contact;
  CloudLocation location;
  unsigned acme_user = 10002;
  bool acme_loopback = false;
  unsigned port = 8080, health = 8080, http = 80, attempts = 30, observation = 30, samples = 10,
           observation_timeout = 120, rollback_watch_seconds = 1800;
  bool https = false, require_mount = true, preflight = true, verify_pid = true, emulated_fixture = false;
  std::string Value(const char* field, const std::string& fallback = {}) const {
    const auto found = values.find(field);
    return found == values.end() ? fallback : found->second;
  }
  std::string Environment(const char* field) const {
    const auto found = environment.find(field);
    return found == environment.end() ? "" : found->second;
  }
};
void PrivateFile(const fs::path& path) {
  struct stat info {};
  Require(lstat(path.c_str(), &info) == 0 && S_ISREG(info.st_mode) && (info.st_mode & 0777) == 0600 &&
              info.st_uid == geteuid(),
          "private administrator-owned configuration required");
}
void SafePath(const fs::path& path) {
  const auto text = path.string();
  Require(path.is_absolute() && text.size() <= 1024 && text != "/" && path.lexically_normal() == path,
          "absolute canonical path required");
  Require(std::all_of(text.begin(), text.end(),
                      [](char c) {
                        return c == '/' || (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') ||
                               c == '_' || c == '-' || c == '.';
                      }),
          "unsafe configured path");
}
bool Within(const fs::path& child, const fs::path& parent) {
  auto c = child.begin(), p = parent.begin();
  for (; p != parent.end(); ++p, ++c)
    if (c == child.end() || *p != *c) return false;
  return true;
}
/** FORTIS_NATIVE_RELEASE_STORE has three spellings:
 *
 *   https://host/path            a tree of files
 *   flat:https://host/prefix     the flat layout
 *   github:OWNER/REPO            the flat downloads of that repository's
 *                                releases on GitHub
 *
 * Sets `store_url` and `store_flat` from `store`. The address is shown on
 * the host's pages, so nothing that could carry a password is accepted in
 * it: no user part, no query. */
void ConfigureStore(Settings& c) {
  if (c.store.empty()) return;
  constexpr const char* refusal = "invalid release store settings";
  std::string_view address = c.store;
  constexpr std::string_view github = "github:", flat = "flat:";
  if (address.starts_with(github)) {
    const auto name = address.substr(github.size());
    const auto slash = name.find('/');
    Require(slash != std::string_view::npos, refusal);
    const auto owner = name.substr(0, slash), repository = name.substr(slash + 1);
    const auto spelled = [](std::string_view text, std::string_view punctuation) {
      return std::all_of(text.begin(), text.end(), [punctuation](char ch) {
        return (ch >= 'a' && ch <= 'z') || (ch >= 'A' && ch <= 'Z') || (ch >= '0' && ch <= '9') ||
               punctuation.find(ch) != std::string_view::npos;
      });
    };
    // GitHub's own rules for the name of an account and of a repository.
    Require(!owner.empty() && owner.size() <= 39 && spelled(owner, "-") && owner.front() != '-' &&
                owner.back() != '-' && owner.find("--") == std::string_view::npos && !repository.empty() &&
                repository.size() <= 100 && spelled(repository, "-_.") && repository != "." && repository != "..",
            refusal);
    c.store_url = "https://github.com/" + std::string(owner) + "/" + std::string(repository) + "/releases/download";
    c.store_flat = true;
    return;
  }
  c.store_flat = address.starts_with(flat);
  if (c.store_flat) address.remove_prefix(flat.size());
  Require(address.starts_with("https://") && address.back() != '/' && address.size() <= 1000 &&
              std::all_of(address.begin(), address.end(),
                          [](char ch) {
                            return ch > ' ' && ch <= '~' &&
                                   std::string_view("@?#\"<>\\").find(ch) == std::string_view::npos;
                          }),
          refusal);
  c.store_url = std::string(address);
}
bool OperatorEnvName(std::string_view name) {
  if (name.empty() || name.size() > 100 || name.front() < 'A' || name.front() > 'Z') return false;
  if (!std::all_of(name.begin(), name.end(),
                   [](char c) { return (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '_'; }))
    return false;
  // The operator can size HTTPS connection limits against the host's memory.
  // The node checks the ranges.
  if (name == "FORTIS_HTTPS_MAX_CONNECTIONS" || name == "FORTIS_HTTPS_MAX_CONNECTIONS_PER_ADDRESS" ||
      name == "FORTIS_HTTPS_KEEP_ALIVE_IDLE_SECONDS")
    return true;
  // The keeper supplies listener, identity and storage settings. Service
  // switches have their own command and its readiness check.
  for (const auto prefix : {"FORTIS_NATIVE_", "FORTIS_HTTPS_", "FORTIS_ACME_", "FORTIS_KEYS_", "FORTIS_SANDBOX_",
                            "FORTIS_FIREWALL_", "LD_"})
    if (name.starts_with(prefix)) return false;
  return name != kServiceOverrides && name != "FORTIS_ACTIVATION_FD" && name != "FORTIS_DATA_BACKUP_FD" &&
         name != "FORTIS_KV_DIR" && name != "FORTIS_KV_LOCK_MODE" && name != "FORTIS_RELEASE_STATUS_DIR" &&
         name != "FORTIS_LISTEN_FDS" && name != "FORTIS_HEALTH_PORT" && name != "FORTIS_HTTP_REDIRECT_PORT" &&
         name != "GLIBC_TUNABLES";
}
bool OperatorEnvValue(std::string_view value) {
  return value.size() <= kNodeEnvValueBytes &&
         std::all_of(value.begin(), value.end(), [](unsigned char c) { return c >= ' ' && c <= '~'; });
}
bool PriceWarmCoinId(std::string_view id) {
  return !id.empty() && id.size() <= 100 && !id.starts_with('-') &&
         id.find_first_not_of("abcdefghijklmnopqrstuvwxyz0123456789-") == std::string_view::npos;
}
std::vector<std::string> ParsePriceWarmCoins(std::string_view remaining) {
  Require(remaining.size() <= kNodeEnvValueBytes, "price warm list is full");
  std::vector<std::string> ids;
  if (remaining.empty()) return ids;
  for (;;) {
    const auto comma = remaining.find(',');
    const auto id = remaining.substr(0, comma);
    Require(ids.size() < kMaxWarmCoins && PriceWarmCoinId(id) && std::find(ids.begin(), ids.end(), id) == ids.end(),
            "invalid price warm list");
    ids.emplace_back(id);
    if (comma == std::string_view::npos) return ids;
    remaining.remove_prefix(comma + 1);
  }
}
bool ServiceId(std::string_view id) {
  return !id.empty() && id.size() <= 40 && id.front() >= 'a' && id.front() <= 'z' && id != "wireguard" &&
         std::all_of(id.begin(), id.end(),
                     [](unsigned char c) { return (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '-'; });
}
std::map<std::string, std::string> ServiceOverrides(std::string text) {
  Require(text.size() <= kNodeEnvValueBytes && (text.empty() || text.back() != ','),
          "invalid node service preferences");
  std::replace(text.begin(), text.end(), ',', '\n');
  auto values = KeyValues(text);
  for (const auto& [id, value] : values)
    Require(ServiceId(id) && (value == "0" || value == "1"), "invalid node service preference");
  return values;
}
std::string ServiceOverridesText(const std::map<std::string, std::string>& overrides) {
  std::string saved;
  for (const auto& [id, value] : overrides) {
    if (!saved.empty()) saved += ',';
    saved.append(id).append("=").append(value);
  }
  Require(OperatorEnvValue(saved), "node service preferences are full");
  return saved;
}
bool HttpsDomainName(std::string_view name) {
  if (name.size() > 253 || name.find('.') == std::string_view::npos) return false;
  for (;;) {
    const auto dot = name.find('.');
    const auto label = name.substr(0, dot);
    if (label.empty() || label.size() > 63 || label.front() == '-' || label.back() == '-' ||
        label.find_first_not_of("abcdefghijklmnopqrstuvwxyz0123456789-") != std::string_view::npos)
      return false;
    // A fully numeric last label would make this ambiguous with an address.
    if (dot == std::string_view::npos)
      return label.find_first_of("abcdefghijklmnopqrstuvwxyz") != std::string_view::npos;
    name.remove_prefix(dot + 1);
  }
}
bool ValidAdditionalIp(const Settings& settings, const std::string& address) {
  in_addr parsed{};
  return address != settings.address &&
         (PublicAddress(address) || (settings.acme_loopback && inet_pton(AF_INET, address.c_str(), &parsed) == 1));
}
void LoadNodeEnvironment(Settings& settings) {
  PrivateFile(settings.env);
  settings.environment = KeyValues(Read(settings.env, kNodeEnvBytes), true);
  settings.operator_environment.clear();
  const auto path = settings.root / kNodeEnvFile;
  if (fs::symlink_status(path).type() != fs::file_type::not_found) {
    PrivateFile(path);
    settings.operator_environment = KeyValues(Read(path, kNodeEnvBytes));
    for (const auto& [name, value] : settings.operator_environment) {
      Require((name == kServiceOverrides || name == kHttpsDomain || name == kAdditionalIp || OperatorEnvName(name)) &&
                  OperatorEnvValue(value),
              "invalid operator node environment");
      if (name == kHttpsDomain) Require(value.empty() || HttpsDomainName(value), "invalid saved HTTPS domain");
      settings.environment[name] = value;
    }
  }
  settings.domain = settings.Environment(kHttpsDomain);
  settings.additional_ip = settings.Environment(kAdditionalIp);
  Require(!settings.https || settings.additional_ip.empty() || ValidAdditionalIp(settings, settings.additional_ip),
          "the additional HTTPS IP must be a different public IPv4 address");
}
std::string EnvironmentText(const std::map<std::string, std::string>& environment) {
  std::string text;
  for (const auto& [name, value] : environment) text.append(name).append("=\"").append(value).append("\"\n");
  Require(text.size() <= kNodeEnvBytes, "operator node environment is full");
  return text;
}

class NoEcho final {
 public:
  NoEcho() : terminal_(isatty(STDIN_FILENO) != 0) {
    if (!terminal_) return;
    Check(tcgetattr(STDIN_FILENO, &saved_), "read terminal settings");
    auto hidden = saved_;
    hidden.c_lflag &= static_cast<tcflag_t>(~(ECHO | ECHONL));
    Check(tcsetattr(STDIN_FILENO, TCSANOW, &hidden), "disable terminal echo");
    std::cout << "Value (hidden): " << std::flush;
  }
  ~NoEcho() {
    if (terminal_) {
      (void)tcsetattr(STDIN_FILENO, TCSANOW, &saved_);
      std::cout << '\n';
    }
  }
  NoEcho(const NoEcho&) = delete;
  NoEcho& operator=(const NoEcho&) = delete;
  bool Terminal() const { return terminal_; }

 private:
  bool terminal_;
  termios saved_{};
};
std::string ReadOperatorEnvValue() {
  // Interrupted input must unwind the terminal guard, even while waiting on a line.
  struct sigaction stop {};
  stop.sa_handler = OnSignal;
  for (const int signal : {SIGINT, SIGTERM, SIGHUP}) (void)sigaction(signal, &stop, nullptr);
  NoEcho input;
  std::array<char, kNodeEnvValueBytes + 2> buffer{};
  Require(static_cast<bool>(std::cin.getline(buffer.data(), buffer.size())) && !interrupted,
          "expected one bounded environment value");
  // getline counts its delimiter in gcount() when the line ended in one.
  const auto count = static_cast<size_t>(std::cin.gcount()) - (std::cin.eof() ? 0 : 1);
  std::string value(buffer.data(), count);
  Require(OperatorEnvValue(value), "environment values must be a single printable line");
  Require(input.Terminal() || std::cin.peek() == std::char_traits<char>::eof(), "expected one environment value");
  return value;
}
Settings Configure(const fs::path& path, bool stopping) {
  PrivateFile(path);
  Settings c{};
  c.config = path;
  c.values = KeyValues(Read(path, 16384), true);
  c.location = {c.Value("FORTIS_NATIVE_LOCATION_PROVIDER"), c.Value("FORTIS_NATIVE_LOCATION_REGION"),
                c.Value("FORTIS_NATIVE_LOCATION_ZONE"), c.Value("FORTIS_NATIVE_LOCATION_COUNTRY"),
                c.Value("FORTIS_NATIVE_LOCATION_SOURCE", "operator")};
  Require(c.location.Valid(), "invalid host location settings");
  c.root = c.Value("FORTIS_NATIVE_ROOT");
  c.data = c.Value("FORTIS_NATIVE_DATA");
  c.env = c.Value("FORTIS_NATIVE_ENV");
  c.key = c.Value("FORTIS_NATIVE_PUBLIC_KEY");
  c.backups = c.Value("FORTIS_NATIVE_BACKUPS", (c.root / "backups").string());
  c.proc = c.Value("FORTIS_NATIVE_PROC_ROOT", "/proc");
  c.name = c.Value("FORTIS_NATIVE_NAME", "fortis-node");
  c.runtime_state = c.Value("FORTIS_NATIVE_RUNTIME_STATE", "/run/fortis-node");
  for (const auto& p : {c.root, c.data, c.env, c.key, c.backups, c.proc, c.runtime_state}) SafePath(p);
  Require(!Within(c.root, c.data) && !Within(c.data, c.root), "release state and database must be disjoint");
  Require(!Within(c.backups, c.data) && !Within(c.data, c.backups), "backup and database must be disjoint");
  PrivateFile(c.env);
  c.environment = KeyValues(Read(c.env, kNodeEnvBytes), true);
  Require(fs::is_regular_file(fs::symlink_status(c.key)), "public verification key absent");
  // The name, with "-preflight-<number>" added, becomes a container's host
  // name, which the kernel limits to 64 characters.
  Require(Token(c.name, 44), "invalid runtime identity");
  c.allow_unsigned_local = Integer(c.Value("FORTIS_NATIVE_ALLOW_UNSIGNED_LOCAL_RELEASES", "0"), 1) != 0;
  if (c.allow_unsigned_local) PrivateFile(c.config);
  // A second key that may sign releases and the release index, kept offline,
  // so a lost release key can be replaced without reinstalling the host.
  c.recovery_key = c.Value("FORTIS_NATIVE_RECOVERY_KEY");
  if (!c.recovery_key.empty()) {
    SafePath(c.recovery_key);
    Require(fs::is_regular_file(fs::symlink_status(c.recovery_key)), "recovery verification key absent");
  }
  // A node release that came with the image: installed by the supervisor
  // when nothing is installed yet.
  c.baked_release = c.Value("FORTIS_NATIVE_BAKED_RELEASE");
  if (!c.baked_release.empty()) SafePath(c.baked_release);
  // Certificates and signatures carry dates: on a real host nothing is
  // installed until the time service has set the clock.
  c.require_clock = Integer(c.Value("FORTIS_NATIVE_REQUIRE_CLOCK", "0"), 1) != 0;
  // A host behind address translation (a container, and machines on some
  // clouds) cannot see its public address on its own interface. These
  // services are then asked for it; "off" asks nobody.
  {
    std::istringstream services(
        c.Value("FORTIS_NATIVE_ADDRESS_LOOKUP", "https://checkip.amazonaws.com https://icanhazip.com"));
    for (std::string service; services >> service;) {
      if (service == "off") break;
      Require(service.starts_with("https://") && service.size() <= 1000 && c.address_lookup.size() < 4,
              "invalid address lookup service");
      c.address_lookup.push_back(service);
    }
  }
  // An explicit empty setting keeps a host on manual releases.
  c.store = c.Value("FORTIS_NATIVE_RELEASE_STORE", kDefaultReleaseStore);
  if (c.store == "github:FortisNet/node-os") c.store = kDefaultReleaseStore;
  c.fetch_state = c.Value("FORTIS_NATIVE_FETCH_STATE", "/var/lib/fortis-fetch");
  SafePath(c.fetch_state);
  c.keys_state = c.Value("FORTIS_NATIVE_KEYS_STATE", "/var/lib/fortis/keys");
  SafePath(c.keys_state);
  c.fetch_user = static_cast<unsigned>(Integer(c.Value("FORTIS_NATIVE_FETCH_USER", "10004"), 65534));
  c.store_loopback = Integer(c.Value("FORTIS_NATIVE_RELEASE_STORE_LOOPBACK", "0"), 1) != 0;
  Require(c.fetch_user >= 1000 && c.fetch_user != 10001 && c.fetch_user != kKeysUser, "invalid release store settings");
  ConfigureStore(c);
  // Which release list the host follows. Format 2 lists name their channel,
  // and a list for another channel is refused.
  c.channel = c.Value("FORTIS_NATIVE_CHANNEL", "stable");
  Require(KnownChannel(c.channel), "invalid release channel (FORTIS_NATIVE_CHANNEL)");
  // With a store, the host installs the newest release it can run by itself:
  // it looks every `update_check_seconds`, and waits a random time of at most
  // `update_delay_seconds` before installing, so that hosts do not all
  // download and restart in the same minute.
  c.auto_update = Integer(c.Value("FORTIS_NATIVE_AUTO_UPDATE", "1"), 1) != 0;
  c.update_check_seconds = static_cast<unsigned>(Integer(c.Value("FORTIS_NATIVE_UPDATE_CHECK_SECONDS", "600"), 86400));
  c.update_delay_seconds = static_cast<unsigned>(Integer(c.Value("FORTIS_NATIVE_UPDATE_DELAY_SECONDS", "300"), 3600));
  Require(c.update_check_seconds >= 30, "invalid automatic update settings");
  c.port = static_cast<unsigned>(Integer(c.Value("FORTIS_NATIVE_PORT", "8080"), 65535));
  const auto forwarded = static_cast<unsigned>(Integer(c.Value("FORTIS_NATIVE_HEALTH_HOST_PORT", "0"), 65535));
  Require(c.port && forwarded != c.port, "invalid health forwarding");
  c.health = forwarded ? forwarded : c.port;
  c.https = Integer(c.Value("FORTIS_NATIVE_HTTPS", "0"), 1) != 0;
  c.readiness_token = c.Value("FORTIS_NATIVE_READINESS_TOKEN_FILE");
  if (!c.readiness_token.empty()) {
    SafePath(c.readiness_token);
    Require(c.https, "authenticated readiness requires HTTPS");
  }
  c.require_mount = Integer(c.Value("FORTIS_NATIVE_REQUIRE_MOUNT", "1"), 1) != 0;
  Require(!c.require_mount || c.runtime_state == "/run/fortis-node",
          "production container state must use its dedicated runtime directory");
  c.attempts = static_cast<unsigned>(Integer(c.Value("FORTIS_NATIVE_HEALTH_ATTEMPTS", "30"), 120));
  c.observation = static_cast<unsigned>(Integer(c.Value("FORTIS_NATIVE_OBSERVE_SECONDS", "30"), 600));
  c.samples = static_cast<unsigned>(Integer(c.Value("FORTIS_NATIVE_MIN_REQUESTS", "10"), 100000));
  c.observation_timeout = static_cast<unsigned>(Integer(
      c.Value("FORTIS_NATIVE_OBSERVE_TIMEOUT_SECONDS", std::to_string(std::max(120U, c.observation * 3))), 1800));
  Require(c.observation_timeout > c.observation, "observation deadline must exceed observation duration");
  c.rollback_watch_seconds =
      static_cast<unsigned>(Integer(c.Value("FORTIS_NATIVE_ROLLBACK_WATCH_SECONDS", "1800"), 86400));
  Require(c.rollback_watch_seconds >= kCrashWindowMs / 1000, "post-promotion watch must last at least one minute");
  c.preflight = Integer(c.Value("FORTIS_NATIVE_PREFLIGHT", "1"), 1) != 0;
  c.verify_pid = Integer(c.Value("FORTIS_NATIVE_VERIFY_PID", "1"), 1) != 0;
  c.emulated_fixture = Integer(c.Value("FORTIS_NATIVE_EMULATED_FIXTURE", "0"), 1) != 0;
  Require(!c.emulated_fixture || !c.require_mount, "emulated identity is restricted to isolated fixtures");
  Require(c.attempts && (!c.require_mount || (c.observation >= 10 && c.samples >= 1 && c.preflight && c.verify_pid)),
          "production admission requires preflight, identity and observation");
  if (forwarded) Require(c.Environment("FORTIS_HEALTH_PORT") == "8081", "dedicated health environment mismatch");
  c.sandbox_control = c.Value("FORTIS_NATIVE_SANDBOX_CONTROL");
  if (!c.sandbox_control.empty()) {
    SafePath(c.sandbox_control);
    Require(!c.require_mount || c.sandbox_control == kSandboxControl,
            "production sandbox control must use its dedicated runtime directory");
    if (!stopping) {
      Require(fs::is_directory(c.sandbox_control) && fs::canonical(c.sandbox_control) == c.sandbox_control,
              "sandbox control directory absent or symlinked");
      struct stat control {};
      Check(lstat(c.sandbox_control.c_str(), &control), "inspect sandbox control directory");
      Require(control.st_uid == geteuid() && !(control.st_mode & 0022), "unsafe sandbox control directory");
      if (c.require_mount) {
        for (const auto& parent : {fs::path("/"), fs::path("/run")}) {
          Check(lstat(parent.c_str(), &control), "inspect sandbox control parent");
          Require(S_ISDIR(control.st_mode) && control.st_uid == 0 && !(control.st_mode & 0022),
                  "unsafe sandbox control parent");
        }
      }
    }
  }
  // Where the node leaves an agent's program for the sandbox broker to take.
  // It is the one host directory besides its data that the node may write.
  c.sandbox_spool = c.Value("FORTIS_NATIVE_SANDBOX_SPOOL");
  if (!c.sandbox_spool.empty()) {
    SafePath(c.sandbox_spool);
    Require(!c.sandbox_control.empty(), "a sandbox spool needs the sandbox control directory");
    Require(!c.require_mount || c.sandbox_spool == "/var/lib/fortis-sandbox-spool",
            "production sandbox spool must use its dedicated directory");
    if (!stopping) {
      Require(fs::is_directory(c.sandbox_spool) && fs::canonical(c.sandbox_spool) == c.sandbox_spool,
              "sandbox spool directory absent or symlinked");
      struct stat spool {};
      Check(lstat(c.sandbox_spool.c_str(), &spool), "inspect sandbox spool directory");
      Require(
          (spool.st_uid == 10001 || (!c.require_mount && spool.st_uid == geteuid())) && (spool.st_mode & 0777) == 0700,
          "sandbox spool must be the node's private directory");
    }
  }
  c.sandbox_tool = c.Value("FORTIS_NATIVE_SANDBOX_TOOL", kSandboxTool);
  c.sandbox_policy = c.Value("FORTIS_NATIVE_SANDBOX_POLICY", kSandboxPolicy);
  SafePath(c.sandbox_tool);
  SafePath(c.sandbox_policy);
  c.domain = c.Environment(kHttpsDomain);
  c.ca = c.Value("FORTIS_NATIVE_TLS_CA", "/etc/ssl/certs/ca-certificates.crt");
  if (c.https) {
    c.http = static_cast<unsigned>(Integer(c.Value("FORTIS_NATIVE_HTTP_PORT", "80"), 65535));
    Require(forwarded && c.http && c.http != c.health && c.http != c.port && c.domain.size() <= 253 &&
                std::all_of(c.domain.begin(), c.domain.end(),
                            [](char ch) {
                              return (ch >= 'a' && ch <= 'z') || (ch >= '0' && ch <= '9') || ch == '.' || ch == '-';
                            }),
            "invalid direct TLS configuration");
    for (const char* name : {"FORTIS_NATIVE_CERTIFICATES", "FORTIS_NATIVE_ACME_CHALLENGES"}) {
      const fs::path mount = c.Value(name);
      SafePath(mount);
      Require(
          fs::is_directory(mount) && fs::canonical(mount) == mount && !Within(c.data, mount) && !Within(mount, c.data),
          "unsafe TLS mount");
    }
    c.certificates = c.Value("FORTIS_NATIVE_CERTIFICATES");
    c.challenges = c.Value("FORTIS_NATIVE_ACME_CHALLENGES");
    c.address = c.Environment("FORTIS_HTTPS_IP");
    // The certificate process is unprivileged and cannot enter the
    // administrator's own directory, so its account and staging live apart.
    c.acme_state = c.Value("FORTIS_NATIVE_ACME_STATE", "/var/lib/fortis-acme");
    SafePath(c.acme_state);
    c.acme_directory = c.Value("FORTIS_NATIVE_ACME_DIRECTORY", "https://acme-v02.api.letsencrypt.org/directory");
    c.acme_contact = c.Value("FORTIS_NATIVE_ACME_CONTACT");
    c.acme_user = static_cast<unsigned>(Integer(c.Value("FORTIS_NATIVE_ACME_USER", "10002"), 65534));
    c.acme_loopback = Integer(c.Value("FORTIS_NATIVE_ACME_LOOPBACK", "0"), 1) != 0;
    c.additional_ip = c.Environment(kAdditionalIp);
    Require(c.additional_ip.empty() || ValidAdditionalIp(c, c.additional_ip),
            "the additional HTTPS IP must be a different public IPv4 address");
    Require(c.acme_user >= 1000 && c.acme_user != 10001 && c.acme_user != kKeysUser &&
                (!c.acme_loopback || !c.require_mount),
            "invalid certificate process settings");
    Require(c.Environment("FORTIS_HTTPS_CERT_DIR") == "/certificates" &&
                c.Environment("FORTIS_ACME_CHALLENGE_DIR") == "/acme" &&
                c.Environment("FORTIS_HTTP_REDIRECT_PORT") == "8082" && !c.Environment("FORTIS_HTTPS_IP").empty() &&
                fs::is_regular_file(c.ca),
            "direct HTTPS environment and mounts disagree");
  } else Require(c.Environment("FORTIS_HTTPS_CERT_DIR").empty(), "TLS environment requires direct ingress");
  if (!stopping)
    Require(fs::is_directory(c.data) && fs::canonical(c.data) == c.data,
            "persistent data directory absent or symlinked");
  if (!stopping && c.require_mount) {
    Require(MountPoint(c.data.parent_path()) && c.backups.parent_path() == c.data.parent_path(),
            "persistent parent mount and sibling backups required");
  }
  Directory(c.root, 0700);
  Require(fs::canonical(c.root) == c.root, "release root must be canonical");
  struct stat owner {};
  Check(stat(c.root.c_str(), &owner), "stat release root");
  Require(owner.st_uid == geteuid(), "release root must belong to administrator");
  return c;
}
/** A previous name can still have files in the selected generation. Only
 * offer the configured name to the worker when that certificate covers it. */
bool DomainServed(const Settings& c) {
  if (!c.https || c.domain.empty()) return false;
  try {
    return acme::CertificateMatchesHost(Read(c.certificates / "current" / "domain.pem", 64 * 1024), c.domain);
  } catch (const std::runtime_error&) { return false; }
}
std::string CertifiedAdditionalIp(const Settings& c) {
  if (c.additional_ip.empty()) return {};
  try {
    if (acme::CertificateMatchesHost(Read(c.certificates / "current" / "ip.pem", 64 * 1024), c.additional_ip))
      return c.additional_ip;
  } catch (const std::runtime_error&) { return {}; }
  return {};
}
/** The name this machine's node answers to over TLS right now. */
std::string ServedName(const Settings& c) { return DomainServed(c) ? c.domain : c.address; }
std::string CacheAuthority(const Settings& c) {
  return ServedName(c) + (c.port == 443 ? "" : ":" + std::to_string(c.port));
}
NodeMount Bound(std::string destination, const fs::path& source, bool writable, bool executable = false) {
  std::vector<std::string> options{"rbind", writable ? "rw" : "ro", "nosuid", "nodev"};
  if (!executable) options.emplace_back("noexec");
  return {std::move(destination), "bind", source.string(), std::move(options)};
}
std::vector<NodeMount> BaseMounts(const Settings& c) {
  std::vector<NodeMount> mounts{{"/proc", "proc", "proc", {"nosuid", "noexec", "nodev"}},
                                {"/dev", "tmpfs", "tmpfs", {"nosuid", "noexec", "strictatime", "mode=755", "size=64k"}},
                                {"/tmp", "tmpfs", "tmpfs", {"nosuid", "noexec", "nodev", "mode=1777", "size=16m"}}};
  if (fs::is_regular_file(c.ca)) mounts.push_back(Bound("/etc/ssl/certs/ca-certificates.crt", c.ca, false));
  return mounts;
}
// The serving node: the same restrictions it had as a Docker container, with
// the host's network and nothing to bind (the keeper hands it its sockets).
NodeContainer NodeRuntime(const Settings& c) {
  NodeContainer node;
  node.args = {"/app/current/fortis-node", "8080"};
  auto environment = c.environment;
  const auto saved = environment.find(kServiceOverrides);
  auto preferences = ServiceOverrides(saved == environment.end() ? "" : saved->second);
  // Translate existing settings at launch. Older signed nodes still read
  // their original switches, including after a rollback.
  for (const auto& legacy : kLegacyNodeServices) {
    if (const auto preference = preferences.find(legacy.id); preference != preferences.end()) {
      environment[legacy.setting] = preference->second;
    } else if (const auto previous = environment.find(legacy.setting);
               previous != environment.end() && (previous->second == "0" || previous->second == "1")) {
      preferences.emplace(legacy.id, previous->second);
    }
  }
  if (!preferences.empty()) environment[kServiceOverrides] = ServiceOverridesText(preferences);
  environment.erase("FORTIS_ACTIVATION_FD");
  environment.erase("FORTIS_DATA_BACKUP_FD");
  environment.erase("FORTIS_FIREWALL_AUDIT_FD");
  environment.erase("FORTIS_FIREWALL_AUDIT_STATS");
  // Never forward a legacy helper path from a persisted environment.
  environment.erase("FORTIS_WIREGUARD_SOCKET");
  environment["FORTIS_KV_DIR"] = "/data";
  environment["FORTIS_KV_LOCK_MODE"] = "native";
  environment.try_emplace("FORTIS_CA_BUNDLE_PATH", "/etc/ssl/certs/ca-certificates.crt");
  // A name without its certificate would stop the node from starting, so the
  // node serves the address alone until the name's certificate exists.
  if (c.https && !DomainServed(c)) environment.erase(kHttpsDomain);
  node.env.reserve(environment.size());
  for (const auto& [key, value] : environment) {
    std::string entry = key;
    entry += '=';
    entry += value;
    node.env.push_back(std::move(entry));
  }
  node.mounts = BaseMounts(c);
  for (const char* file : {"/etc/resolv.conf", "/etc/hosts"})
    if (fs::is_regular_file(file)) node.mounts.push_back(Bound(file, file, false));
  node.mounts.push_back(Bound("/app", c.root / "app", false, true));
  node.mounts.push_back(Bound("/data", c.data, true));
  node.mounts.push_back(Bound("/deployment", c.root / "deployment/public", false));
  if (c.root == "/var/lib/fortis/state" && fs::is_directory("/run/fortis-observations"))
    node.mounts.push_back(Bound("/observations", "/run/fortis-observations", false));
  if (!c.sandbox_control.empty()) {
    auto control = Bound(kSandboxControl, c.sandbox_control, false);
    node.sandbox_endpoints = c.sandbox_control == kSandboxControl;
    if (node.sandbox_endpoints) control.options.push_back("rslave");
    node.mounts.push_back(std::move(control));
  }
  if (!c.sandbox_spool.empty()) node.mounts.push_back(Bound("/var/lib/fortis-sandbox-spool", c.sandbox_spool, true));
  if (c.https) {
    node.mounts.push_back(Bound("/certificates", c.Value("FORTIS_NATIVE_CERTIFICATES"), false));
    node.mounts.push_back(Bound("/acme", c.Value("FORTIS_NATIVE_ACME_CHALLENGES"), false));
  }
  node.seccomp = !c.emulated_fixture;
  return node;
}
// A candidate under test: temporary data, no secrets, no configuration and an
// empty network namespace. Only the keeper's loopback socket reaches it.
NodeContainer PreflightRuntime(const Settings& c, const fs::path& release) {
  Require(fs::is_directory(release) && !fs::is_symlink(fs::symlink_status(release)), "preflight release absent");
  NodeContainer node;
  node.args = {"/app/current/fortis-node", "8080"};
  node.env = {"NODE_ENV=development", "FORTIS_KV_DIR=/data",
              "FORTIS_CA_BUNDLE_PATH=/etc/ssl/certs/ca-certificates.crt"};
  node.mounts = BaseMounts(c);
  node.mounts.push_back(
      {"/data", "tmpfs", "tmpfs", {"nosuid", "noexec", "nodev", "uid=10001", "gid=10001", "mode=0700", "size=64m"}});
  node.mounts.push_back(Bound("/app/current", release, false, true));
  node.tasks = 256;
  node.host_network = false;
  node.seccomp = !c.emulated_fixture;
  return node;
}
// Ports 80 and 443 (or the configured ones) belong to the keeper, so nothing
// unprivileged can take them and connections wait while the node restarts.
std::vector<NodeListener> Listeners(const Settings& c) {
  std::vector<NodeListener> listeners{{c.https ? "0.0.0.0" : "127.0.0.1", c.port, 8080}};
  if (c.https) listeners.push_back({"0.0.0.0", c.http, 8082});
  if (c.health != c.port) listeners.push_back({"127.0.0.1", c.health, 8081});
  return listeners;
}
// The stand-in for the public HTTP port while no node serves: this same
// program, alone in a container with the challenge directory and no network
// of its own. It holds one socket and can read nothing else.
NodeContainer PageRuntime(const Settings& c) {
  Require(c.https, "the page server needs a public HTTP port");
  NodeContainer page;
  page.args = {"/page/native-controller", "/acme", "page-server", "/pages"};
  page.mounts = {{"/proc", "proc", "proc", {"nosuid", "noexec", "nodev"}},
                 {"/dev", "tmpfs", "tmpfs", {"nosuid", "noexec", "strictatime", "mode=755", "size=64k"}}};
  page.mounts.push_back(Bound("/page/native-controller", self_path, false, true));
  page.mounts.push_back(Bound("/acme", c.challenges, false));
  // The first page and health, written by the orchestrator; read-only here.
  page.mounts.push_back(Bound("/pages", c.root / "deployment/public", false));
  page.memory_bytes = 64ULL * 1024 * 1024;
  page.tasks = 16;
  page.user = 10003;
  page.host_network = false;
  page.seccomp = !c.emulated_fixture;
  return page;
}
// Read the configuration again for every start: a change applies without
// restarting the keeper.
std::vector<NodeListener> PlannedListeners(const fs::path& config) { return Listeners(Configure(config, true)); }
NodeContainer PlannedNode(const fs::path& config) {
  auto settings = Configure(config, false);
  LoadNodeEnvironment(settings);
  return NodeRuntime(settings);
}
NodeContainer PlannedPage(const fs::path& config) { return PageRuntime(Configure(config, true)); }
unsigned CacheConnectionLimit(const Settings& c) {
  const auto preference = c.root / "cache-connections";
  if (fs::symlink_status(preference).type() == fs::file_type::not_found) return MaintenanceCache::kDefaultConnections;
  PrivateFile(preference);
  auto value = Read(preference, 16);
  Require(!value.empty() && value.back() == '\n', "invalid saved HTTPS maintenance connection limit");
  value.pop_back();
  const auto limit = Integer(value, MaintenanceCache::kMaxConnections);
  Require(limit > 0, "HTTPS maintenance connection limit must be positive");
  return static_cast<unsigned>(limit);
}

std::optional<uint64_t> MachineMemoryAvailable() {
  try {
    std::istringstream memory(Read("/proc/meminfo", 8192));
    std::string line;
    while (std::getline(memory, line)) {
      if (!line.starts_with("MemAvailable:")) continue;
      std::istringstream field(line.substr(13));
      uint64_t available = 0;
      std::string units;
      if (field >> available >> units && units == "kB" && available <= kMaxPublicInteger / 1024)
        return available * 1024;
      break;
    }
  } catch (const std::exception&) { return std::nullopt; }
  return std::nullopt;
}

std::string CgroupMemoryValue(const fs::path& file) {
  auto value = Read(file, 64);
  if (!value.empty() && value.back() == '\n') value.pop_back();
  return value;
}

uint64_t CacheMemoryAvailable() {
  auto available = MachineMemoryAvailable().value_or(0);
  if (!available) return 0;
  try {
    const fs::path root = "/sys/fs/cgroup";
    if (!fs::exists(root / "cgroup.controllers")) return 0;
    const auto worker_parent = fs::path(root.string() + std::string(kNodeCgroupParent));
    if (!fs::exists(root / "memory.current") && !fs::exists(worker_parent / "memory.current")) {
      std::istringstream controllers(Read(root / "cgroup.controllers", 1024));
      std::string controller;
      while (controllers >> controller && controller != "memory") {}
      if (controller != "memory") return 0;
    }
    for (const auto& parent : {root, worker_parent}) {
      std::optional<uint64_t> used;
      for (const char* filename : {"memory.max", "memory.high"}) {
        const auto path = parent / filename;
        if (!fs::exists(path)) continue;  // The true cgroup root has no limit.
        const auto limit = CgroupMemoryValue(path);
        if (limit == "max") continue;
        const auto maximum = Integer(limit);
        if (!used) used = Integer(CgroupMemoryValue(parent / "memory.current"));
        available = std::min(available, maximum > *used ? maximum - *used : 0);
      }
    }
  } catch (const std::exception&) {
    return 0;  // A partial accounting snapshot cannot justify an optional worker.
  }
  return available;
}

CacheHttpsPlan PlannedCacheHttps(const fs::path& config) {
  auto c = Configure(config, true);
  LoadNodeEnvironment(c);
  Require(c.https, "maintenance cache requires HTTPS");
  CacheHttpsPlan launch;
  launch.capacity = MaintenanceCache::CapacityFor(CacheConnectionLimit(c), CacheMemoryAvailable());
  if (!launch.capacity.connections) return launch;
  const auto generation = fs::canonical(c.certificates / "current");
  Require(generation.parent_path() == fs::canonical(c.certificates), "invalid maintenance certificate generation");
  auto& runtime = launch.runtime;
  runtime.args = {"/cache/fortis", "/tls", "cache-https", CacheAuthority(c)};
  runtime.env = {"FORTIS_CACHE_IP=" + c.address, "FORTIS_CACHE_DOMAIN=" + (DomainServed(c) ? c.domain : ""),
                 "FORTIS_CACHE_ADDITIONAL_IP=" + CertifiedAdditionalIp(c),
                 "FORTIS_CACHE_CONNECTIONS=" + std::to_string(launch.capacity.connections)};
  runtime.mounts = {{"/proc", "proc", "proc", {"nosuid", "noexec", "nodev"}},
                    {"/dev", "tmpfs", "tmpfs", {"nosuid", "noexec", "strictatime", "mode=755", "size=64k"}},
                    Bound("/cache/fortis", self_path, false, true),
                    Bound("/tls", generation, false)};
  runtime.memory_bytes = launch.capacity.budget_bytes();
  runtime.tasks = 8;
  runtime.host_network = false;
  runtime.seccomp = !c.emulated_fixture;
  return launch;
}
NodeContainer PlannedPreflight(const fs::path& config, const fs::path& release) {
  return PreflightRuntime(Configure(config, false), release);
}
struct Reply {
  int status = 0;
  std::string body;
};
bool LoopbackOnly(void*, uint32_t address) { return (address >> 24) == 127; }
/** One GET to this machine's own node on loopback. `host` is the name the
 * node answers to: with `ca` the connection is TLS, and the certificate must
 * be valid for that name under that trust file. No answer within the time
 * limit, a refused connection or a failed handshake gives no value. */
std::optional<Reply> Fetch(const std::string& host, unsigned port, const std::string& path, const char* ca,
                           uint32_t timeout_ms, const char* bearer = nullptr) {
  const auto port_text = std::to_string(port);
  http::OutboundRequest request;
  request.host = host.c_str();
  request.port = port_text.c_str();
  request.path = path.c_str();
  request.ca_file = ca;
  request.plaintext = ca == nullptr;
  request.connect_ipv4 = 0x7f000001;
  request.allow_address = LoopbackOnly;
  request.timeout_ms = timeout_ms;
  request.authorization_bearer = bearer;
  request.user_agent = "FortisNet-Orchestrator";
  // A readiness answer must come from a connection and handshake made now,
  // not from one pooled before an update or a certificate change.
  request.reuse_connection = false;
  std::vector<unsigned char> body(request.max_response_bytes);
  const auto response = http::OutboundHttpsRequest(request, body.data(), body.size());
  if (response.error != http::OutboundError::kNone) return std::nullopt;
  return Reply{response.status, std::string(reinterpret_cast<const char*>(body.data()), response.body_length)};
}
bool Answers(unsigned port, const std::string& path) {
  const auto reply = Fetch("127.0.0.1", port, path, nullptr, 2000);
  return reply && reply->status >= 200 && reply->status < 300;
}
KeeperPlan Plan(const fs::path& config) {
  const auto initial = Configure(config, true);
  KeeperPlan plan;
  plan.root = initial.root;
  plan.runtime_state = initial.runtime_state;
  plan.name = initial.name;
  plan.config = config;
  plan.listeners = PlannedListeners;
  plan.node = PlannedNode;
  plan.preflight = PlannedPreflight;
  plan.page = PlannedPage;
  plan.cache_https = PlannedCacheHttps;
  return plan;
}
uint64_t Little(std::string_view bytes, size_t at, size_t count) {
  Require(at <= bytes.size() && count <= bytes.size() - at && count <= 8, "ELF field out of bounds");
  uint64_t value = 0;
  for (size_t i = 0; i < count; ++i)
    value |= static_cast<uint64_t>(static_cast<unsigned char>(bytes[at + i])) << (8 * i);
  return value;
}

// Read only the ELF metadata. A view is borrowed until the next Window call.
// Positional reads leave the descriptor at the start for the digest pass.
class ElfReader {
 public:
  ElfReader(int descriptor, uint64_t size) : descriptor_(descriptor), size_(size) {}

  std::string_view Window(uint64_t at, size_t count) {
    Require(at <= size_ && count <= size_ - at && count <= buffer_.size(), "ELF field out of bounds");
    if (at < start_ || at - start_ > length_ || count > length_ - (at - start_)) {
      start_ = at;
      length_ = 0;
      const size_t wanted = static_cast<size_t>(std::min<uint64_t>(buffer_.size(), size_ - at));
      while (length_ < wanted) {
        const auto read =
            pread(descriptor_, buffer_.data() + length_, wanted - length_, static_cast<off_t>(start_ + length_));
        if (read < 0 && errno == EINTR) continue;
        Require(read > 0, "cannot read executable ELF metadata");
        length_ += static_cast<size_t>(read);
      }
    }
    return {buffer_.data() + (at - start_), count};
  }

 private:
  int descriptor_;
  uint64_t size_, start_ = 0;
  size_t length_ = 0;
  std::array<char, 8192> buffer_{};
};

void VerifyElf(int descriptor, uint64_t bytes) {
  ElfReader reader(descriptor, bytes);
  const auto header = reader.Window(0, 64);
  Require(header.substr(0, 7) == std::string_view("\x7f"
                                                  "ELF\x02\x01\x01",
                                                  7) &&
              Little(header, 18, 2) == kElfMachine && (Little(header, 16, 2) == 2 || Little(header, 16, 2) == 3),
          "invalid executable ELF");
  const auto offset = Little(header, 32, 8), size = Little(header, 54, 2), count = Little(header, 56, 2);
  Require(size >= 56 && offset <= bytes && count <= (bytes - offset) / size, "invalid ELF program bounds");
  bool stack = false;
  for (uint64_t i = 0; i < count; ++i) {
    const auto program = reader.Window(offset + i * size, 56);
    const auto kind = Little(program, 0, 4);
    Require(kind != 3, "ELF interpreter refused");
    if (kind == 0x6474e551) {
      stack = true;
      Require(!(Little(program, 4, 4) & 1) && Little(program, 40, 8) >= 2 * 1024 * 1024,
              "non-executable 2 MiB stack required");
    }
    if (kind == 2) {
      const auto start = Little(program, 8, 8), length = Little(program, 32, 8);
      Require(start <= bytes && length <= bytes - start && length % 16 == 0, "invalid ELF dynamic bounds");
      bool terminated = false;
      for (uint64_t position = start; position < start + length; position += 16) {
        const auto tag = Little(reader.Window(position, 8), 0, 8);
        Require(tag != 1 && tag != 15 && tag != 29, "shared library or search path refused");
        if (!tag) {
          terminated = true;
          break;
        }
      }
      Require(terminated, "unterminated ELF dynamic table");
    }
  }
  Require(stack, "ELF thread stack declaration absent");
}
/** Signed by the release key, or by the recovery key when one is installed. */
bool Signed(const Settings& c, std::string_view message, std::string_view signature) {
  return SignatureValid(c.key, message, signature) ||
         (!c.recovery_key.empty() && SignatureValid(c.recovery_key, message, signature));
}
constexpr char kUnsignedDebugMarker[] = "unsigned-debug";

Release Verify(const Settings& c, const fs::path& directory, ReleaseTrust trust = ReleaseTrust::Signed) {
  SafePath(directory);
  Require(fs::is_directory(directory) && !fs::is_symlink(fs::symlink_status(directory)),
          "release directory absent or symlinked");
  const auto manifest = Read(directory / "manifest", 1024);
  const auto manifest_digest = DigestBytes(manifest);
  // Only the installer creates this marker, inside an installed release.
  const auto marker = directory / kUnsignedDebugMarker;
  const bool installed_debug =
      trust == ReleaseTrust::Installed && fs::symlink_status(marker).type() != fs::file_type::not_found;
  const bool unsigned_debug = trust == ReleaseTrust::LocalDebugInput || installed_debug;
  if (unsigned_debug) {
    Require(c.allow_unsigned_local, "unsigned local releases require FORTIS_NATIVE_ALLOW_UNSIGNED_LOCAL_RELEASES=1");
    if (installed_debug) {
      PrivateFile(marker);
      Require(Read(marker, 65) == manifest_digest + "\n", "unsigned debug manifest changed since installation");
    }
  } else {
    Require(Signed(c, manifest, Read(directory / "manifest.sig", 16384)), "release signature verification failed");
  }
  const auto fields = KeyValues(manifest);
  const bool names_interface = fields.contains("host_interface");
  const bool has_minimum = fields.contains("min_node_os_version");
  const bool has_maximum = fields.contains("max_node_os_version");
  const size_t fixed_fields = fields.size() - names_interface - has_minimum - has_maximum;
  Require(fixed_fields == 7 || fixed_fields == 9, "manifest field count mismatch");
  const auto get = [&](const char* name) -> std::string {
    const auto it = fields.find(name);
    Require(it != fields.end(), "manifest field absent");
    return it->second;
  };
  const auto format = get("format");
  Require((format == "1" && fixed_fields == 7) || ((format == "2" || format == "3") && fixed_fields == 9),
          "unsupported release manifest");
  Require(has_minimum == (format == "3") && (!has_maximum || has_minimum),
          "release manifest version bounds need format 3 and a minimum");
  Release release{.version = get("version"),
                  .digest = get("sha256"),
                  .source = "",
                  .bytes = Integer(get("bytes"), 134217728),
                  .manifest_digest = manifest_digest,
                  .unsigned_debug = unsigned_debug};
  if (names_interface) {
    release.host_interface = static_cast<unsigned>(Integer(get("host_interface"), kHostInterfaceLimit));
    Require(release.host_interface >= 1, "invalid host interface in release manifest");
  }
  if (has_minimum) {
    const auto minimum = get("min_node_os_version");
    const auto maximum = has_maximum ? get("max_node_os_version") : std::string{};
    Require(!minimum.empty() && (!has_maximum || !maximum.empty()), "empty Node OS version bound");
    release.node_os_versions = ParseNodeOsVersionRange(minimum, maximum);
  }
  // Applies to downloaded, installed and local releases, before launching any worker.
  const auto refusal =
      CompatibilityRefusal(release.host_interface, release.node_os_versions, FORTIS_ORCHESTRATOR_VERSION);
  if (!refusal.empty()) throw std::runtime_error("this release " + refusal);
  if (get("architecture") != kArchitecture)
    throw std::runtime_error("this release is built for another processor architecture; this host is " +
                             std::string(kArchitecture));
  Require(Token(release.version) && Hex(release.digest) && release.bytes >= 64 &&
              get("runtime") == "linux-musl-static-v1" && get("storage_epoch") == "1",
          "release identity or compatibility refused");
  if (format != "1") {
    release.metadata = true;
    release.source = get("source_commit");
    if (release.source == "unknown") release.source.clear();
    Require(
        (release.source.empty() || Hex(release.source, 40) || Hex(release.source)) && Hex(get("build_inputs_sha256")),
        "invalid source provenance");
  }
  FileDescriptor binary(
      Check(::open((directory / "fortis-node").c_str(), O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC),
            "open release executable"));
  struct stat before {
  }, after{};
  Check(fstat(binary.get(), &before), "stat release executable");
  Require(S_ISREG(before.st_mode) && before.st_size == static_cast<off_t>(release.bytes), "executable hash mismatch");
  Require(Digest(binary.get(), release.bytes) == release.digest, "executable hash mismatch");
  VerifyElf(binary.get(), release.bytes);
  Check(fstat(binary.get(), &after), "restat release executable");
  Require(before.st_size == after.st_size && before.st_mtim.tv_sec == after.st_mtim.tv_sec &&
              before.st_mtim.tv_nsec == after.st_mtim.tv_nsec && before.st_ctim.tv_sec == after.st_ctim.tv_sec &&
              before.st_ctim.tv_nsec == after.st_ctim.tv_nsec,
          "release executable changed during verification");
  return release;
}
std::string Target(const fs::path& link) {
  if (!fs::is_symlink(fs::symlink_status(link))) return "NONE";
  const auto value = fs::read_symlink(link).string();
  Require(value.starts_with("releases/") && Token(std::string_view(value).substr(9)), "invalid recovery target");
  return value;
}
void Select(const Settings& c, std::string_view target, std::string_view name = "current") {
  Require(target.starts_with("releases/") && Token(target.substr(9)), "invalid release selector");
  const auto temporary = c.root / "app" / (".switch-" + std::to_string(getpid()));
  fs::create_symlink(target, temporary);
  Check(::rename(temporary.c_str(), (c.root / "app" / name).c_str()), "select release");
  SyncDirectory(c.root / "app");
}

// Only the controller reads or writes this file, under the update lock. The
// three most recent observed exits survive controller and host restarts.
struct PromotionWatch {
  std::string candidate, fallback, fallback_digest, manifest;
  uint64_t deployment = 0, promoted = 0, deadline = 0, last_launch = 0;
  std::array<uint64_t, kCrashThreshold> exits{};

  static std::optional<PromotionWatch> Load(const fs::path& path) {
    if (!fs::exists(path)) return std::nullopt;
    PrivateFile(path);
    const auto fields = KeyValues(Read(path, 2048));
    PromotionWatch watch;
    watch.candidate = fields.at("candidate");
    watch.fallback = fields.at("fallback");
    watch.fallback_digest = fields.at("fallback_digest");
    watch.manifest = fields.at("manifest");
    watch.deployment = Integer(fields.at("deployment"));
    watch.promoted = Integer(fields.at("promoted"));
    watch.deadline = Integer(fields.at("deadline"));
    watch.last_launch = Integer(fields.at("last_launch"));
    for (size_t i = 0; i < watch.exits.size(); ++i) watch.exits[i] = Integer(fields.at("exit" + std::to_string(i)));
    Require(Token(watch.candidate) && Token(watch.fallback) && watch.candidate != watch.fallback &&
                Hex(watch.fallback_digest) && Hex(watch.manifest) && watch.deployment &&
                watch.promoted < watch.deadline && std::is_sorted(watch.exits.begin(), watch.exits.end()),
            "invalid post-promotion watch");
    return watch;
  }

  void Save(const fs::path& path) const {
    std::string value = "candidate=" + candidate + "\nfallback=" + fallback + "\nfallback_digest=" + fallback_digest +
                        "\nmanifest=" + manifest + "\ndeployment=" + std::to_string(deployment) +
                        "\npromoted=" + std::to_string(promoted) + "\ndeadline=" + std::to_string(deadline) +
                        "\nlast_launch=" + std::to_string(last_launch) + "\n";
    for (size_t i = 0; i < exits.size(); ++i)
      value += "exit" + std::to_string(i) + "=" + std::to_string(exits[i]) + "\n";
    AtomicFile(path, value);
  }
};

struct DashboardDetails {
  std::vector<ReleaseEvent> history;
  std::vector<std::string> staged;
  std::vector<SkippedRelease> skipped;
  std::optional<acme::Validity> certificate;
  bool ip_certificate_matches = false, domain_ready = false;
  std::string additional_ip;
  uint64_t releases_checked = 0, newest_backup = 0;
  std::string newest_release;
};

struct DashboardCache {
  std::vector<NodeService> services;
  std::string worker;
  SteadyClock::time_point refresh_services_at{};
  std::optional<DashboardDetails> details;
  std::string identity;
  std::array<fs::file_time_type, 8> changed{};
  SteadyClock::time_point refresh_at{};
};

class Controller final {
 public:
  explicit Controller(Settings settings, DashboardCache* dashboard = nullptr)
      : c_(std::move(settings)),
        lock_(Check(::open((c_.root / "update.lock").c_str(), O_RDWR | O_CREAT | O_NOFOLLOW | O_CLOEXEC, 0600),
                    "update lock")),
        dashboard_(dashboard) {
    const char* wait_value = std::getenv("FORTIS_NATIVE_WAIT_LOCK");
    const bool wait = wait_value && std::string_view(wait_value) == "1";
    while (flock(lock_.get(), LOCK_EX | LOCK_NB) != 0) {
      Require((errno == EWOULDBLOCK || errno == EAGAIN) && wait, "another update is active");
      Pause(100);
    }
    // Configuration may have changed while this command waited for the lock.
    LoadNodeEnvironment(c_);
    const auto preference = c_.root / "auto-update";
    if (fs::symlink_status(preference).type() != fs::file_type::not_found) {
      PrivateFile(preference);
      const auto value = Read(preference, 2);
      Require(value == "0\n" || value == "1\n", "invalid saved auto-update setting");
      c_.auto_update = value == "1\n";
    }
    const auto cache_preference = c_.root / "maintenance-cache";
    if (fs::symlink_status(cache_preference).type() != fs::file_type::not_found) {
      PrivateFile(cache_preference);
      const auto value = Read(cache_preference, 2);
      Require(value == "0\n" || value == "1\n", "invalid saved maintenance cache setting");
      c_.maintenance_cache = value == "1\n";
    }
    Directory(c_.root / "app/releases", 0755);
    Check(chmod((c_.root / "app").c_str(), 0755), "app permissions");
    Directory(c_.backups, 0700);
    Require(fs::canonical(c_.backups) == c_.backups, "backup path must be canonical");
    // Keep a small physical reserve available to publish recovery metadata if
    // the host filesystem fills after the handover journal was committed.
    if (fs::exists(c_.root / "recovery.reserve") && fs::space(c_.root).available < 256 * 1024) {
      fs::remove(c_.root / "recovery.reserve");
      SyncDirectory(c_.root);
    }
    ledger_.emplace(c_.root / "deployment");
  }
  void Action(const std::string& action, const fs::path& package = {}, const fs::path& local = {});
  void EnvironmentAction(std::string_view mode, const std::string& name, const std::string& value);
  void PricesAction(std::string_view mode, std::string_view id);
  void DomainAction(std::string_view mode, std::string_view name);
  void IpAction(std::string_view mode, const std::string& address);
  const std::string& RestartedRelease() const { return restarted_release_; }

 private:
  Settings c_;
  FileDescriptor lock_;
  std::optional<ReleaseLedger> ledger_;
  DashboardCache* dashboard_;
  Deployment NewDeployment(const Release& release) {
    auto record = ledger_->New(release.version, release.digest, release.source);
    record.verified = !release.unsigned_debug;
    return record;
  }
  bool recovering_ = false;
  IncidentCounts baseline_nodes_, baseline_providers_;
  double baseline_p95_ = 0;
  std::string expected_metadata_, restarted_release_;
  // The keeper owns the listening sockets and is the node's parent. A missing
  // keeper means nothing is running; starting work brings one up.
  std::string Keep(std::string_view request, unsigned timeout = 30) {
    if (!KeeperPresent(c_.root)) SpawnKeeper();
    return KeeperRequest(c_.root, request, timeout);
  }
  void SpawnKeeper() const;
  std::optional<std::string> State() const {
    try {
      return KeeperRequest(c_.root, "state", 5);
    } catch (const std::runtime_error&) { return std::nullopt; }
  }
  bool Running() const {
    const auto state = State();
    return state && KeeperField(*state, "running") == 1;
  }
  // One process instance: the host PID and the keeper's start time for it.
  std::string Instance() const {
    const auto state = State();
    Require(state && KeeperField(*state, "running") == 1, "running process identity absent");
    return std::to_string(KeeperField(*state, "pid")) + "\n" + std::to_string(KeeperField(*state, "started")) + "\n";
  }
  bool Certificates(bool only_if_unusable);
  void RenewCertificates();
  HostFacts Facts(std::string_view state);
  std::vector<NodeService> CollectServices();
  DashboardDetails CollectDashboardDetails(std::string_view selected);
  void RefreshDashboard(DashboardCache& cache, const std::string& selected, std::string_view process, bool running);
  void InstallBakedRelease();
  bool FindPublicAddress();
  void PrepareFetchFolders();
  std::string waiting_for_;
  void PublishHealth(std::string_view state = {});
  void ShowPagesWhileStopped();
  ReleaseIndex CheckReleases(unsigned timeout = 150, bool keep_pages_fresh = false);
  void DownloadCandidate(const ReleaseIndexEntry& entry, unsigned timeout, bool keep_pages_fresh);
  fs::path AdmitDownload(const ReleaseIndexEntry& entry, std::string_view source = {});
  fs::path FetchRelease(const std::string& version, std::string_view source = {});
  void UpdateFromCommit(std::string_view source, const fs::path& local = {});
  void SetService(std::string_view mode, std::string_view id);
  void ApplyEnvironment(const std::map<std::string, std::string>& settings, bool restart,
                        const std::function<void()>& verify = {});
  void RecoverEnvironment();
  void ListReleases();
  // Automatic updates: the host installs the newest release it can run from
  // the store by itself. Off without a store.
  bool AutomaticUpdates() const { return c_.auto_update && !c_.store.empty(); }
  fs::path PlanFile() const { return c_.root / "update.plan"; }
  fs::path AcceptedIndex(bool versioned) const;
  fs::path FailureMark(const std::string& manifest_sha256) const;
  void RememberFailure(const std::string& manifest_sha256, const std::string& version);
  void Announce(UpdatePlan& plan, std::string_view state, std::string message);
  void SettleInterruptedStep(UpdatePlan& plan);
  std::optional<ReleaseIndexEntry> NewestToInstall(unsigned timeout);
  bool InstallCandidate(UpdatePlan& plan, const ReleaseIndexEntry& entry, unsigned download_timeout);
  void AutomaticUpdate();
  bool InstallNewestFromStore(std::string_view baked_version);
  uint64_t DownloadedSoFar(const UpdatePlan& plan) const;
  UpdateFacts UpdateReport() const;
  std::vector<ReleaseEvent> History() const;
  std::function<void()> KeepPagesFresh(bool wanted) {
    return wanted ? std::function<void()>([this] { PublishHealth(); }) : std::function<void()>();
  }
  // True during the first install: what the updater announces is then also
  // what the first page says the host is waiting for.
  bool announce_as_setup_ = false;
  fs::path CopyDatabase(const std::string& label);
  void RecordBackupManifest(const fs::path& folder);
  FileDescriptor LockDatabase() const;
  void NodeBackup();
  void DataBackup();
  void Restore(const fs::path& folder);
  void Preflight(const fs::path& directory, uint64_t id);
  void CleanPreflight(uint64_t id);
  void Start(std::string reason, uint64_t previous = 0, bool check_auth = false);
  void Stop(std::string reason);
  void WarmMaintenanceCache();
  void SetObservationCacheWatch(bool enabled);
  void Recover();
  bool CheckPromotionWatch(std::string_view state);
  void Update(const fs::path& package, std::string_view source = {}, ReleaseTrust trust = ReleaseTrust::Signed);
  void Adopt();
  void Identity(const Release& release, bool wait_for_exec = false);
  void Boot(Deployment& record, const Release& release, bool check_auth = false);
  bool Healthy(std::string_view expected_digest = {}, unsigned attempts = 0, bool require_persisted = true,
               unsigned preview = 0, bool authenticated = false);
  void CheckAuthenticatedCatalog(unsigned port) const;
  std::string Api(const std::string& path, bool status = false, unsigned timeout = 3000);
  void Observe(Deployment& record);
  void Phase(Deployment& record, const char* phase) {
    record.phase = phase;
    ledger_->Save(record);
  }
  void Quarantine(const std::string& digest, std::string_view reason) {
    Directory(c_.root / "quarantine", 0700);
    AtomicFile(c_.root / "quarantine" / digest, reason);
  }
};

void Controller::SpawnKeeper() const {
  Require(!self_path.empty(), "controller executable path unknown");
  Directory(c_.root / "log", 0700);
  FileDescriptor log(
      Check(::open((c_.root / "log/keeper.log").c_str(), O_WRONLY | O_CREAT | O_APPEND | O_NOFOLLOW | O_CLOEXEC, 0600),
            "open keeper log"));
  std::string program = self_path, config = c_.config.string(), mode = "keeper";
  char* const argv[] = {program.data(), config.data(), mode.data(), nullptr};
  const pid_t child = fork();
  Check(child < 0 ? -1 : 0, "fork keeper");
  if (!child) {
    // Detach fully: the keeper outlives this command and any terminal.
    if (setsid() < 0 || fork() != 0) _exit(0);
    const int null = ::open("/dev/null", O_RDWR);
    if (null < 0 || dup2(null, STDIN_FILENO) < 0 || dup2(null, STDOUT_FILENO) < 0 || dup2(log.get(), STDERR_FILENO) < 0)
      _exit(126);
    for (int descriptor = 3; descriptor < 256; ++descriptor) (void)close(descriptor);
    ::execv(argv[0], argv);
    _exit(127);
  }
  int status = 0;
  while (waitpid(child, &status, 0) < 0 && errno == EINTR) {}
  for (unsigned attempt = 0; attempt < 100; ++attempt) {
    if (KeeperPresent(c_.root)) return;
    Pause(50);
  }
  throw std::runtime_error("node keeper did not start; see log/keeper.log");
}
std::string Controller::Api(const std::string& path, bool status, unsigned timeout) {
  const auto reply = c_.https ? Fetch(ServedName(c_), c_.port, path, c_.ca.c_str(), timeout)
                              : Fetch("127.0.0.1", c_.port, path, nullptr, timeout);
  Require(reply.has_value(), "node did not answer on its public port");
  if (status) return std::to_string(reply->status);
  Require(reply->status >= 200 && reply->status < 300, "node refused a status request");
  return reply->body;
}
void Controller::CheckAuthenticatedCatalog(unsigned port) const {
  PrivateFile(c_.readiness_token);
  auto token = Read(c_.readiness_token, 1024);
  if (!token.empty() && token.back() == '\n') token.pop_back();
  Require(!token.empty() && token.find('\0') == std::string::npos, "invalid authenticated readiness credential");
  const auto reply = Fetch(ServedName(c_), port, "/api/v1/networks/catalog", c_.ca.c_str(), 3000, token.c_str());
  Require(reply && reply->status == 200, "authenticated catalog readiness check failed");
}
std::vector<NodeService> ParseNodeServices(std::string body);
bool Controller::Healthy(std::string_view expected_digest, unsigned attempts, bool require_persisted, unsigned preview,
                         bool authenticated) {
  if (!attempts) attempts = c_.attempts;
  const auto deadline = SteadyClock::now() + std::chrono::seconds(60);
  for (unsigned attempt = 0; attempt < attempts && SteadyClock::now() < deadline; ++attempt) {
    try {
      const auto fetch = [&](const char* path) {
        const auto reply = Fetch(c_.https ? ServedName(c_) : "127.0.0.1", preview ? preview : c_.port, path,
                                 c_.https ? c_.ca.c_str() : nullptr, 3000);
        Require(reply.has_value(), "node readiness request did not answer");
        return *reply;
      };
      if (Running() &&
          (preview && c_.health == c_.port ? fetch("/healthz").status == 200 : Answers(c_.health, "/healthz"))) {
        const auto errors = fetch("/errorsz");
        Require(errors.status == 200, "node error summary is unavailable");
        const Json doc(errors.body);
        const auto operational = doc.Field(doc.Root(), "operational");
        const int networks = fetch("/v1/networks").status;
        bool catalog_off = false;
        if (networks == 404) {
          const auto services = fetch("/node-services.json");
          if (services.status == 200) {
            const auto entries = ParseNodeServices(services.body);
            catalog_off = std::any_of(entries.begin(), entries.end(),
                                      [](const auto& service) { return service.id == "networks" && !service.enabled; });
          }
        }
        if ((!require_persisted || doc.Is(doc.Field(operational, "persisted"), codec::BoundedJsonType::kTrue)) &&
            doc.Is(doc.Field(operational, "writeFailed"), codec::BoundedJsonType::kFalse) &&
            (networks == 401 || catalog_off)) {
          if (authenticated) CheckAuthenticatedCatalog(preview ? preview : c_.port);
          if (!expected_digest.empty()) {
            const auto release = fetch("/releasesz");
            Require(release.status == 200, "node release snapshot is unavailable");
            const auto& snapshot = release.body;
            const Json metadata(snapshot);
            Require(metadata.Is(metadata.Field(metadata.Root(), "managed"), codec::BoundedJsonType::kTrue),
                    "controller metadata mount unavailable");
            if (require_persisted) {
              // Identity() already verified /proc/PID/exe. A normal restart has
              // no serving row until readiness passes: prove the exact mounted
              // snapshot instead of requiring that row prematurely.
              Require(snapshot == Read(ledger_->PublicDirectory() / "current.json"),
                      "worker metadata does not match controller snapshot");
            } else {
              // Observation tolerates the route's one-second snapshot cache.
              // The artifact identity remains unchanged across those snapshots.
              auto identity = metadata.Field(metadata.Root(), "candidate");
              if (metadata.Is(identity, codec::BoundedJsonType::kNull))
                identity = metadata.Field(metadata.Root(), "current");
              Require(metadata.String(metadata.Field(identity, "sha256")) == expected_digest,
                      "worker metadata identity mismatch");
            }
          }
          return true;
        }
      }
    } catch (const std::runtime_error&) {
      if (interrupted) throw;
    }
    if (attempt + 1 < attempts) Pause(1000);
  }
  return false;
}
void Controller::Identity(const Release& release, bool wait_for_exec) {
  if (!c_.verify_pid)
    return;  // Explicit isolated-fixture option; forbidden on mounted production
             // data.
  const auto instance = Instance();
  const auto pid = instance.substr(0, instance.find('\n'));
  Require(Integer(pid, INT32_MAX) > 1, "running process identity absent");
  const auto proc = c_.proc / pid;
  const auto exact_executable = [&] {
    if (Digest(proc / "exe") == release.digest) return true;
    if (!c_.emulated_fixture) return false;
    // An emulated x86 fixture executes Rosetta/QEMU as /proc/PID/exe.
    // Production always requires the native executable hash.
    const auto executable = fs::read_symlink(proc / "exe").string();
    const bool emulator = executable == "/run/rosetta/rosetta" || fs::path(executable).filename() == "qemu-x86_64" ||
                          fs::path(executable).filename() == "qemu-x86_64-static";
    const std::string argument("/app/current/fortis-node\0", 25);
    return emulator && Read(proc / "cmdline", 8192).find(argument) != std::string::npos &&
           Digest(proc / "root/app/current/fortis-node") == release.digest;
  };
  // crun can write its PID file while that PID is still completing exec.
  // Wait only for a newly started process and always require the same
  // keeper instance before accepting the signed binary.
  const auto deadline = SteadyClock::now() + std::chrono::seconds(3);
  while (!exact_executable()) {
    Require(wait_for_exec && SteadyClock::now() < deadline, "running executable does not match signed candidate");
    Require(Instance() == instance, "running process identity changed");
    Pause(50);
  }
  Require(Instance() == instance, "running process identity changed");
  AtomicFile(c_.root / "worker.identity", instance);
}
/** What the first page and the health report say right now. `state`, when
 * given, names what the orchestrator is doing ("updating", "recovering");
 * otherwise it is read off the host. Reads only local files and the node's
 * loopback health port. */
// The public part of the node's identity, as the key service publishes it
// (docs/fortis-did.md, section 9). Only shown, never trusted for anything:
// a file that is missing, too long or not exactly two well-formed values
// leaves the identity out of the pages.
void ReadIdentity(const fs::path& path, HostFacts& facts) {
  const auto hex = [](std::string_view text, size_t length) {
    return text.size() == length && std::all_of(text.begin(), text.end(), [](char c) {
             return (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f');
           });
  };
  if (!fs::is_regular_file(path)) return;
  try {
    const auto fields = KeyValues(Read(path, 512));
    const auto did = fields.at("did"), machine = fields.at("machine");
    constexpr std::string_view kPrefix = "did:fortis:pq2:";
    if (fields.size() != 2 || !did.starts_with(kPrefix) || !hex(std::string_view(did).substr(kPrefix.size()), 128) ||
        !hex(machine, 32))
      return;
    facts.did = did;
    facts.machine_id = machine;
  } catch (const std::exception&) {
    // Unreadable: the pages say the identity is not known.
    facts.did.clear();
    facts.machine_id.clear();
  }
}

std::vector<NodeService> ParseNodeServices(std::string body) {
  using Type = codec::BoundedJsonType;
  const Json report(std::move(body));
  const auto list = report.Field(report.Root(), "services");
  Require(report.Is(list, Type::kArray), "missing node services");
  std::vector<NodeService> services;
  const auto printable = [](unsigned char c) { return c >= 32 && c < 127; };
  for (auto item = report.Get().token(list)->first_child; item != codec::kBoundedJsonNoToken;
       item = report.Get().token(item)->next_sibling) {
    const auto name = report.String(report.Field(item, "name"));
    const auto enabled = report.Field(item, "enabled");
    const auto optional_string = [&](const char* key) {
      const auto token = report.Field(item, key);
      return report.Is(token, Type::kString) ? report.String(token) : std::string{};
    };
    auto id = optional_string("id");
    auto description = optional_string("description");
    auto page = optional_string("page");
    auto api = optional_string("api");
    if (id.empty()) {
      const auto* legacy = std::find_if(std::begin(kLegacyNodeServices), std::end(kLegacyNodeServices),
                                        [&](const auto& service) { return name == service.name; });
      if (legacy != std::end(kLegacyNodeServices)) {
        id = legacy->id;
        page = legacy->link;
        api.clear();
      }
    } else {
      Require(ServiceId(id), "invalid node service ID");
      if (page != "/" + id) page.clear();
      if (api != "/api/v1/" + id) api.clear();
    }
    Require(!name.empty() && name.size() <= 80 && services.size() < 32 &&
                std::all_of(name.begin(), name.end(), printable) &&
                (report.Is(enabled, Type::kTrue) || report.Is(enabled, Type::kFalse)) &&
                std::none_of(services.begin(), services.end(),
                             [&](const NodeService& service) {
                               return service.name == name || (!id.empty() && service.id == id);
                             }),
            "invalid node service entry");
    if (description.size() > 240 || !std::all_of(description.begin(), description.end(), printable))
      description.clear();
    services.push_back({name, description, page, report.Is(enabled, Type::kTrue), id, api});
  }
  return services;
}
std::vector<NodeService> Controller::CollectServices() {
  try {
    return ParseNodeServices(Api("/node-services.json", false, 500));
  } catch (const std::exception&) { return {}; }
}

DashboardDetails Controller::CollectDashboardDetails(std::string_view selected) {
  DashboardDetails details;
  if (c_.https) {
    try {
      const auto chain = Read(c_.certificates / "current/ip.pem", 64 * 1024);
      details.certificate = acme::ReadValidity(chain);
      details.ip_certificate_matches = acme::CertificateMatchesHost(chain, c_.address);
    } catch (const std::exception&) { details.certificate.reset(); }
    details.domain_ready = DomainServed(c_);
    if (const auto address = CertifiedAdditionalIp(c_); !address.empty()) {
      const auto reply = Fetch(address, c_.port, "/healthz", c_.ca.c_str(), 1000);
      if (reply && reply->status == 200) details.additional_ip = address;
    }
  }
  try {
    details.history = History();
  } catch (const std::exception&) { details.history.clear(); }
  if (!c_.store.empty()) {
    try {
      details.releases_checked = Integer(std::string_view(Read(c_.root / "releases.checked", 32)).substr(0, 13));
    } catch (const std::exception&) { details.releases_checked = 0; }
    try {
      const auto versioned = AcceptedIndex(true);
      const auto index = ParseReleaseIndex(Read(fs::exists(versioned) ? versioned : AcceptedIndex(false), 256 * 1024));
      if (details.releases_checked && !index.releases.empty()) details.newest_release = index.releases.back().version;
      if (AutomaticUpdates()) {
        auto choice = ChooseRelease(index, FORTIS_ORCHESTRATOR_VERSION);
        details.skipped = std::move(choice.skipped);
        if (choice.newest && "releases/" + choice.newest->version != selected &&
            fs::exists(FailureMark(choice.newest->manifest_sha256)))
          details.skipped.push_back(
              {choice.newest->version, "did not install on this host and is not tried again automatically", false});
      }
    } catch (const std::exception&) { details.skipped.clear(); }
  }
  if (fs::is_directory(c_.root / "staged"))
    for (const auto& entry : fs::directory_iterator(c_.root / "staged")) {
      const auto name = entry.path().filename().string();
      if (Token(name) && name.front() != '.' && "releases/" + name != selected) details.staged.push_back(name);
    }
  std::sort(details.staged.begin(), details.staged.end());
  if (fs::is_directory(c_.backups))
    for (const auto& entry : fs::directory_iterator(c_.backups)) {
      const auto name = entry.path().filename().string();
      const auto stamp = name.substr(0, name.find('-'));
      if (stamp.size() == 13 && std::all_of(stamp.begin(), stamp.end(), [](char ch) { return ch >= '0' && ch <= '9'; }))
        details.newest_backup = std::max(details.newest_backup, Integer(stamp));
    }
  return details;
}

void Controller::RefreshDashboard(DashboardCache& cache, const std::string& selected, std::string_view process,
                                  bool running) {
  const auto now = SteadyClock::now();
  constexpr auto kRefreshInterval = std::chrono::seconds(30);
  const auto endpoint = c_.root.string() + "\n" + c_.address + "\n" + c_.domain + "\n" + std::to_string(c_.port) +
                        "\n" + std::to_string(c_.https);
  if (running) {
    const auto worker = endpoint + "\n" + selected + "\n" + std::string(process);
    if (worker != cache.worker || now >= cache.refresh_services_at) {
      cache.services = CollectServices();
      cache.worker = worker;
      cache.refresh_services_at = now + kRefreshInterval;
    }
  } else {
    cache.worker.clear();
    cache.services.clear();
  }
  const auto identity = endpoint + "\n" + selected + "\n" + std::to_string(ledger_->Head().sequence) + "\n" +
                        c_.backups.string() + "\n" + c_.certificates.string() + "\n" + c_.store + "\n" + c_.channel +
                        "\n" + std::to_string(AutomaticUpdates());
  const auto modified = [](const fs::path& path) {
    std::error_code error;
    return fs::last_write_time(path, error);
  };
  const std::array changed{modified(c_.root / "staged"),
                           modified(c_.backups),
                           modified(c_.certificates / "current/ip.pem"),
                           modified(c_.certificates / "current/domain.pem"),
                           modified(c_.root / "releases.checked"),
                           modified(AcceptedIndex(false)),
                           modified(AcceptedIndex(true)),
                           modified(c_.root / "update-failed")};
  if (cache.details && cache.identity == identity && cache.changed == changed && now < cache.refresh_at) return;
  cache.details = CollectDashboardDetails(selected);
  cache.identity = identity;
  cache.changed = changed;
  // Bound staleness even if a file was replaced with matching timestamps.
  cache.refresh_at = now + kRefreshInterval;
}

HostFacts Controller::Facts(std::string_view state) {
  using Health = HealthCheck::State;
  HostFacts facts;
  facts.location = c_.location;
  if (c_.location.provider == "digitalocean") facts.gateway_request_key = EnrollmentHostKey("/etc");
  facts.maintenance_cache_enabled = c_.maintenance_cache;
  facts.cache_https_configured = c_.https;
  facts.cache_connections_limit = CacheConnectionLimit(c_);
  facts.cache_next_capacity = MaintenanceCache::CapacityFor(facts.cache_connections_limit, CacheMemoryAvailable());
  try {
    const auto stats = KeeperRequest(c_.root, "cache-stats", 1);
    facts.cache_hits = KeeperField(stats, "hits");
    facts.cache_misses = KeeperField(stats, "misses");
    facts.cache_bypasses = KeeperField(stats, "bypasses");
    facts.cache_seed_expirations = KeeperField(stats, "seed_expirations");
    facts.cache_response_expirations = KeeperField(stats, "response_expirations");
    facts.cache_purges = KeeperField(stats, "purges");
    facts.cache_body_bytes = KeeperField(stats, "seed_bytes") + KeeperField(stats, "responder_bytes");
    facts.cache_connections_active = KeeperField(stats, "connections");
    facts.cache_connections_peak = KeeperField(stats, "peak_connections");
    facts.cache_active_capacity = {KeeperField(stats, "available_bytes"),
                                   static_cast<unsigned>(KeeperField(stats, "connection_limit"))};
    facts.cache_stats_available = true;
  } catch (const std::exception&) {
    // Before the keeper starts, there is no cache activity to report.
    facts.cache_stats_available = false;
  }
  facts.generated_ms = NowMs();
  facts.orchestrator_version = FORTIS_ORCHESTRATOR_VERSION;
  facts.architecture = kArchitecture;
  const auto selected = Target(c_.root / "app/current");
  const bool installed = selected != "NONE";
  const auto worker = installed ? State() : std::nullopt;
  const bool running = worker && KeeperField(*worker, "running") == 1;
  facts.node_state = !state.empty()                    ? std::string(state)
                     : !installed                      ? "not-installed"
                     : fs::exists(c_.root / "pending") ? "updating"
                     : running                         ? "serving"
                                                       : "stopped";
  if (installed) {
    // The manifest was verified when the release was installed.
    try {
      const auto fields = KeyValues(Read(c_.root / "app" / selected / "manifest", 1024));
      facts.node_version = fields.at("version");
      facts.node_sha256 = fields.at("sha256");
      if (const auto needed = fields.find("host_interface"); needed != fields.end())
        facts.node_host_interface = static_cast<unsigned>(Integer(needed->second, kHostInterfaceLimit));
    } catch (const std::exception&) { facts.node_version = "unreadable"; }
  }
  facts.runs_in = HostKind();
  if (facts.runs_in == "machine" && fs::exists("/run/fortis-mounted")) {
    try {
      facts.memory_summary = fortis::memory::dashboard();
    } catch (const std::exception&) { facts.memory_summary = "Unavailable"; }
  }
  DashboardCache temporary;
  auto& dashboard = dashboard_ ? *dashboard_ : temporary;
  RefreshDashboard(dashboard, selected, worker.value_or(""), running);
  const auto& details = *dashboard.details;
  facts.services = dashboard.services;
  facts.history = details.history;
  facts.staged = details.staged;
  facts.newest_release = details.newest_release;
  ReadIdentity(c_.keys_state / "identity.public", facts);
  facts.orchestrator.push_back({"Orchestrator",
                                facts.runs_in == "container"
                                    ? "Supervising this host. It runs in a container."
                                    : "Supervising this host. It runs on a machine of its own.",
                                Health::kHealthy});
  facts.waiting_for = waiting_for_;
  if (!waiting_for_.empty()) facts.orchestrator.push_back({"Setup", waiting_for_, Health::kWaiting});
  if (c_.https) {
    facts.address = c_.address;
    facts.additional_ip = c_.additional_ip;
    facts.domain = c_.domain;
    HealthCheck certificate{"Certificate", "Not issued yet.", Health::kWaiting};
    if (details.certificate) {
      const auto& validity = *details.certificate;
      const uint64_t now = facts.generated_ms / 1000;
      facts.cache_tls_ready = validity.not_before <= now && now < validity.not_after;
      const bool expired = validity.not_after <= now + 3600;
      const bool due = !expired && validity.not_after - now < (validity.not_after - validity.not_before) / 3;
      certificate.detail = (expired ? "Expired or about to: "
                            : due   ? "Renewal is due. Valid until "
                                    : "Valid until ") +
                           PageDate(validity.not_after * 1000) + ".";
      certificate.state = expired ? Health::kFailing : due ? Health::kWaiting : Health::kHealthy;
    }
    if (running && facts.cache_tls_ready) {
      facts.public_https_port = c_.port;
      facts.public_https_ip = details.ip_certificate_matches && (PublicAddress(c_.address) || c_.acme_loopback);
      facts.public_https_domain = details.domain_ready;
      facts.public_https_additional_ip = details.additional_ip;
    }
    facts.orchestrator.push_back(std::move(certificate));
  }
  facts.store_configured = !c_.store.empty();
  facts.store = c_.store;
  facts.channel = c_.channel;
  facts.automatic_updates = AutomaticUpdates();
  facts.update = UpdateReport();
  if (facts.automatic_updates) facts.update.skipped = details.skipped;
  // An unreadable ledger entry does not stop publication.
  try {
    if (running && ledger_->Head().active) {
      const auto serving = ledger_->Load(ledger_->Head().active);
      facts.node_since_ms = serving.started ? serving.started : serving.ready;
    }
  } catch (const std::exception&) { facts.node_since_ms = 0; }
  if (facts.store_configured) {
    // A host that updates itself keeps asking the store by itself, so a
    // store that does not answer is said here but is no fault of this host.
    // Without automatic updates nobody asks unless the operator does, and a
    // list that old is worth their attention, as before.
    const auto unanswered = facts.automatic_updates ? Health::kHealthy : Health::kWaiting;
    HealthCheck releases{"Releases",
                         facts.automatic_updates ? "The release store has not answered yet. This host keeps asking."
                                                 : "The release store has not been checked yet.",
                         unanswered};
    if (const auto checked = details.releases_checked) {
      const bool recent = facts.generated_ms < checked + 48ULL * 3600 * 1000;
      releases.detail = "Last checked " + PageDate(checked) + (recent ? "." : ": more than two days ago.");
      releases.state = recent ? Health::kHealthy : unanswered;
    }
    facts.orchestrator.push_back(std::move(releases));
  }
  struct statvfs disk {};
  if (statvfs(c_.data.c_str(), &disk) == 0) {
    facts.disk_bytes = static_cast<uint64_t>(disk.f_blocks) * disk.f_frsize;
    facts.disk_free_bytes = static_cast<uint64_t>(disk.f_bavail) * disk.f_frsize;
  }
  // An update needs room for a backup and the new release.
  const bool room = facts.disk_free_bytes > 300ULL * 1024 * 1024;
  facts.orchestrator.push_back(
      {"Disk", room ? "Enough free space for an update." : "Less than 300 MB free: an update may not fit.",
       room ? Health::kHealthy : Health::kFailing});
  const auto newest_backup = details.newest_backup;
  facts.orchestrator.push_back({"Backups",
                                newest_backup ? "Last backup " + PageDate(newest_backup) + ", kept on this machine."
                                              : "None yet. One is made before every update.",
                                Health::kHealthy});
  const long processors = sysconf(_SC_NPROCESSORS_ONLN), pages = sysconf(_SC_PHYS_PAGES), page = sysconf(_SC_PAGE_SIZE);
  facts.processors = processors > 0 ? static_cast<unsigned>(processors) : 0;
  facts.memory_bytes = pages > 0 && page > 0 ? static_cast<uint64_t>(pages) * static_cast<uint64_t>(page) : 0;
  try {
    if (facts.runs_in == "container") {
      facts.memory_used_bytes = Integer(CgroupMemoryValue("/sys/fs/cgroup/memory.current"));
      facts.memory_scope = "node-os-container";
    } else {
      if (const auto available = MachineMemoryAvailable(); available && *available <= facts.memory_bytes) {
        facts.memory_used_bytes = facts.memory_bytes - *available;
        facts.memory_scope = "machine";
      }
    }
  } catch (const std::exception&) {
    facts.memory_used_bytes.reset();
    facts.memory_scope.clear();
  }
  if (installed) {
    if (facts.node_state == "serving") {
      const bool answers = Answers(c_.health, "/healthz");
      facts.node.push_back({"Running", "The node's process is running.", Health::kHealthy});
      facts.node.push_back(
          {"Answering", answers ? "The node answers its health check." : "The node does not answer its health check.",
           answers ? Health::kHealthy : Health::kFailing});
    } else {
      const bool busy = facts.node_state == "updating" || facts.node_state == "recovering";
      facts.node.push_back(
          {"Running",
           busy ? "Stopped for a moment while the release is changed." : "The node's process is not running.",
           busy ? Health::kWaiting : Health::kFailing});
    }
  }
  return facts;
}
/** Write the pages. A page that cannot be written never fails the work in
 * hand: the reader then sees an older report, which says how old it is. */
void Controller::PublishHealth(std::string_view state) {
  try {
    PublishPages(ledger_->PublicDirectory(), Facts(state));
  } catch (const std::exception& error) { std::cerr << "Pages not updated: " << error.what() << '\n'; }
  try {
    PublishKernelFirewall(ledger_->PublicDirectory(), HostKind() == "machine", NowMs());
  } catch (const std::exception& error) {
    std::cerr << "Kernel firewall counters not updated: " << error.what() << '\n';
  }
  try {
    PublishSandbox(ledger_->PublicDirectory(), c_.sandbox_tool, c_.sandbox_policy, NowMs());
  } catch (const std::exception& error) { std::cerr << "Sandbox report not updated: " << error.what() << '\n'; }
}
/** While no node serves, the page server shows the pages on the public HTTP
 * port. The keeper stops it again when a node starts. */
void Controller::ShowPagesWhileStopped() {
  if (!c_.https) return;
  try {
    (void)Keep("page-start", 40);
  } catch (const std::exception& error) { std::cerr << "Page server not started: " << error.what() << '\n'; }
}
/** On a new host: install the node release that came with the image, once
 * everything it needs is in place. Called at every supervisor tick while
 * nothing is installed, so a host that is waiting (for the clock, for a
 * certificate) gets there by itself, and says on its first page what it is
 * waiting for. Whatever outside the release can fail is settled before the
 * release is committed to, so such a failure is never blamed on it. */
void Controller::InstallBakedRelease() {
  std::optional<Release> baked;
  if (!c_.baked_release.empty() && fs::is_directory(c_.baked_release)) {
    try {
      auto release = Verify(c_, c_.baked_release);
      if (fs::exists(c_.root / "quarantine" / release.digest))
        waiting_for_ = "Installing the node release failed. An operator needs to look at this host.";
      else baked = std::move(release);
    } catch (const std::exception& error) {
      waiting_for_ = std::string("The node release in the image cannot be used: ") + error.what() + ".";
    }
  }
  if (!baked) {
    if (!AutomaticUpdates()) return;
    if (NowMs() < LoadUpdatePlan(PlanFile()).next_check_ms) {
      waiting_for_ = "Waiting for the next signed release check.";
      return;
    }
  }
  if (c_.require_clock && !ClockSynchronised()) {
    waiting_for_ = "Waiting for the clock to be set by the time service.";
    return;
  }
  if (c_.https) {
    // The settings are read again at the next tick, with the address found.
    if (!c_.acme_loopback && !PublicAddress(c_.address)) {
      (void)FindPublicAddress();
      return;
    }
    const auto marker = c_.root / "certificates.next";
    uint64_t not_before_ms = 0;
    try {
      if (fs::exists(marker)) not_before_ms = Integer(Read(marker, 32));
    } catch (const std::runtime_error&) { not_before_ms = 0; }
    if (NowMs() < not_before_ms) {
      waiting_for_ = "Waiting to ask for a certificate again; the last request did not succeed.";
      return;
    }
    waiting_for_ = "Asking the certificate authority for a certificate.";
    PublishHealth();
    try {
      (void)Certificates(true);
    } catch (const std::exception& error) {
      if (interrupted) throw;
      std::cerr << "First certificate not obtained: " << error.what() << '\n';
      AtomicFile(marker, std::to_string(NowMs() + 10 * 60 * 1000));
      waiting_for_ = "The certificate authority did not issue a certificate yet. Trying again in ten minutes.";
      ShowPagesWhileStopped();
      return;
    }
  }
  // A newer release than the one in the image, when the store has one this
  // host can run. Whatever goes wrong with it, the release in the image is
  // still there to install.
  if (InstallNewestFromStore(baked ? std::string_view(baked->version) : std::string_view{})) {
    waiting_for_.clear();
    return;
  }
  if (!baked) {
    waiting_for_ = "Waiting for a compatible signed node release.";
    return;
  }
  waiting_for_ = "Installing the node.";
  PublishHealth();
  try {
    Update(c_.baked_release);
    waiting_for_.clear();
  } catch (const std::exception& error) {
    if (interrupted) throw;
    std::cerr << "First install failed: " << error.what() << '\n';
    waiting_for_ = "Installing the node release failed. An operator needs to look at this host.";
    ShowPagesWhileStopped();
  }
}
/** What the unprivileged process needs to make requests: `base_url` is
 * left empty for requests that are not to the release store. */
StoreSettings HttpsClient(const Settings& c) {
  StoreSettings client;
  client.ca_file = c.ca;
  client.user_agent = "FortisNet-Orchestrator/1";
  client.allow_loopback = c.store_loopback;
  return client;
}
StoreSettings Store(const Settings& c) {
  Require(!c.store.empty(), "no release store is configured (FORTIS_NATIVE_RELEASE_STORE)");
  auto store = HttpsClient(c);
  store.layout = c.store_flat ? StoreLayout::kFlat : StoreLayout::kTree;
  // A tree store holds one tree per processor architecture and a host reads
  // its own; a flat store names the architecture in every file instead.
  store.base_url = c.store_flat ? c.store_url : c.store_url + "/" + std::string(kArchitecture);
  store.channel = c.channel;
  return store;
}
void Controller::PrepareFetchFolders() {
  Directory(c_.fetch_state, 0700);
  Directory(c_.fetch_state / "staging", 0700);
  if (geteuid() == 0)
    for (const auto& path : {c_.fetch_state, c_.fetch_state / "staging"})
      Check(chown(path.c_str(), c_.fetch_user, c_.fetch_user), "fetch process ownership");
}
/** A host whose own interface shows a private address (inside a container,
 * or on a cloud that translates addresses) asks the lookup services which
 * public address it is seen under, and writes the answer into the node's
 * environment as FORTIS_HTTPS_IP. The answer is only believed so far as to
 * ask for a certificate: the certificate authority then connects to that
 * address itself, and a wrong one simply gets no certificate. Every service
 * that answers must give the same public address. Returns true when the
 * address was found and saved; otherwise the first page says what to do. */
bool Controller::FindPublicAddress() {
  const std::string unknown =
      std::string(
          "This host's own network address is not a public one, and its public address could not be "
          "found, so no certificate can be issued. ") +
      (HostKind() == "container" ? "Start the container again with FORTIS_HTTPS_IP set to the server's public address."
                                 : "Set FORTIS_HTTPS_IP in " + c_.env.string() + " to its public address.");
  waiting_for_ = unknown;
  if (c_.address_lookup.empty()) return false;
  const auto marker = c_.root / "address.next";
  uint64_t not_before_ms = 0;
  try {
    if (fs::exists(marker)) not_before_ms = Integer(Read(marker, 32));
  } catch (const std::runtime_error&) { not_before_ms = 0; }
  if (NowMs() < not_before_ms) return false;
  AtomicFile(marker, std::to_string(NowMs() + 10 * 60 * 1000));
  PrepareFetchFolders();
  const auto worker = Command({self_path, c_.config.string(), "fetch-worker", "address"}, 200, 16 * 1024);
  if (!worker.output.empty()) std::cerr << worker.output;
  if (worker.exit != 0) return false;
  // Nothing the unprivileged process fetched is trusted before these checks.
  std::string found;
  for (size_t index = 0; index < c_.address_lookup.size(); ++index) {
    const auto answer = c_.fetch_state / "staging" / ("address." + std::to_string(index));
    if (!fs::exists(answer)) continue;
    auto text = Read(answer, 256);
    while (!text.empty() && (text.back() == '\n' || text.back() == '\r' || text.back() == ' ')) text.pop_back();
    std::error_code ignored;
    fs::remove(answer, ignored);
    if (!PublicAddress(text)) {
      std::cerr << "Address service " << index << " gave no public IPv4 address\n";
      return false;
    }
    if (!found.empty() && text != found) {
      std::cerr << "The address services disagree about this host's public address\n";
      return false;
    }
    found = text;
  }
  if (found.empty()) return false;
  // Replace the one line in the node's environment; everything else stays.
  std::istringstream lines(Read(c_.env, 128 * 1024));
  std::string updated;
  for (std::string line; std::getline(lines, line);)
    if (!line.starts_with("FORTIS_HTTPS_IP=")) updated.append(line).append("\n");
  updated.append("FORTIS_HTTPS_IP=").append(found).append("\n");
  AtomicFile(c_.env, updated, 0600);
  std::error_code ignored;
  fs::remove(marker, ignored);
  std::cout << "Public address found: " << found << " (this host's own interface shows " << c_.address << ")\n"
            << std::flush;
  waiting_for_ = "Found this host's public address, " + found + ". Continuing with the setup.";
  return true;
}
/** The unprivileged half of fetching: everything that talks to the release
 * store. It gives up administrator rights first and only writes downloads
 * into its own staging folder; it decides nothing. `what` is "index" or
 * "VERSION:BYTES". */
int FetchWorker(const Settings& c, const std::string& what) {
  if (geteuid() == 0) {
    Check(setgroups(0, nullptr), "drop supplementary groups");
    Check(setgid(c.fetch_user), "drop group");
    Check(setuid(c.fetch_user), "drop user");
    Require(setuid(0) != 0, "administrator rights were not given up");
  }
  const auto staging = c.fetch_state / "staging";
  if (what == "address") {
    DownloadAddressAnswers(HttpsClient(c), c.address_lookup, staging);
    return 0;
  }
  const auto store = Store(c);
  if (what == "index") {
    try {
      DownloadIndex(store, staging);
    } catch (const ReleaseIndexUnavailable&) { return kReleaseIndexUnavailableExit; }
    return 0;
  }
  const auto colon = what.find(':');
  Require(colon != std::string::npos, "invalid fetch request");
  DownloadRelease(store, staging, what.substr(0, colon), Integer(std::string_view(what).substr(colon + 1)));
  return 0;
}
/** The last release list this host accepted. Each channel has its own
 * lists with their own sequence numbers, so each has its own file here: a
 * host moved to another channel starts that channel's count afresh, and
 * moving back cannot be answered with an earlier list of the first. */
fs::path Controller::AcceptedIndex(bool versioned) const {
  std::string name = versioned ? "releases.index-v3" : "releases.index";
  if (c_.channel != "stable") name += "-" + c_.channel;
  return c_.root / name;
}
/** Download the release index and accept it only when it is signed by a key
 * this host trusts, is for this host's channel, has not expired and is not
 * older than one already accepted. An index with the sequence already seen
 * must be byte-for-byte the one seen. The accepted index is kept, so a later
 * check cannot be answered with an earlier list. `timeout` bounds the
 * download in seconds; with `keep_pages_fresh` the pages are rewritten while
 * it runs. */
ReleaseIndex Controller::CheckReleases(unsigned timeout, bool keep_pages_fresh) {
  // Say that no store is configured before anything is created for one.
  (void)Store(c_);
  PrepareFetchFolders();
  const auto worker = Command({self_path, c_.config.string(), "fetch-worker", "index"}, timeout, 16 * 1024,
                              KeepPagesFresh(keep_pages_fresh));
  if (worker.exit == kReleaseIndexUnavailableExit) throw ReleaseIndexUnavailable();
  if (worker.exit != 0)
    throw std::runtime_error(worker.output.empty() ? "release index download failed" : worker.output);
  // Nothing the unprivileged process fetched is trusted before these checks.
  const auto text = Read(c_.fetch_state / "staging/index", 256 * 1024);
  Require(Signed(c_, text, Read(c_.fetch_state / "staging/index.sig", 16384)),
          "release index signature verification failed");
  const auto index = ParseReleaseIndex(text);
  // A format 2 list says which channel it is for and until when it may be
  // used. The expiry is what stops a store from serving one old, validly
  // signed list for ever and so hiding every later release.
  Require(index.channel.empty() || index.channel == c_.channel,
          "the release list is for another channel than this host follows");
  Require(index.expires_ms == 0 || NowMs() < index.expires_ms, "the release list has expired");
  const auto extended = AcceptedIndex(true);
  const auto legacy = AcceptedIndex(false);
  Require(index.format == 3 || !fs::exists(extended), "the release store no longer offers the accepted index format");
  const auto accepted = index.format == 3 ? extended : legacy;
  const auto previous_file = fs::exists(accepted) ? accepted : legacy;
  if (fs::exists(previous_file)) {
    const auto previous_text = Read(previous_file, 256 * 1024);
    const auto previous = ParseReleaseIndex(previous_text);
    Require(index.sequence >= previous.sequence, "the release store offers an older index than one already accepted");
    Require(index.sequence > previous.sequence || text == previous_text,
            "the release store offers a different index under a sequence already accepted");
  }
  AtomicFile(accepted, text);
  AtomicFile(c_.root / "releases.checked", std::to_string(NowMs()) + "\n");
  return index;
}
/** `releases`: check the store and say what it offers. */
void Controller::ListReleases() {
  const auto index = CheckReleases();
  const auto current = Target(c_.root / "app/current");
  std::cout << "Release index " << index.sequence << ", " << index.releases.size() << " release(s)\n";
  for (const auto& entry : index.releases) {
    const bool staged = fs::is_directory(c_.root / "staged" / entry.version);
    const auto refusal =
        CompatibilityRefusal(entry.host_interface, entry.node_os_versions, FORTIS_ORCHESTRATOR_VERSION);
    std::cout << "  " << entry.version << (current == "releases/" + entry.version ? "  (running)" : "")
              << (staged ? "  (staged)" : "") << (refusal.empty() ? "" : "  (" + refusal + ")") << '\n';
  }
}
/** Have the unprivileged process download one release the accepted list
 * names, into its own staging folder. Nothing of it is trusted yet. */
void Controller::DownloadCandidate(const ReleaseIndexEntry& entry, unsigned timeout, bool keep_pages_fresh) {
  const auto worker =
      Command({self_path, c_.config.string(), "fetch-worker", entry.version + ":" + std::to_string(entry.bytes)},
              timeout, 16 * 1024, KeepPagesFresh(keep_pages_fresh));
  if (worker.exit != 0) throw std::runtime_error(worker.output.empty() ? "release download failed" : worker.output);
}
/** Verify what the unprivileged process downloaded and stage it. The
 * download is copied into the administrator's own folder before it is
 * verified, so what was verified cannot be swapped afterwards; anything
 * that fails is discarded. Returns the staged folder. */
fs::path Controller::AdmitDownload(const ReleaseIndexEntry& entry, std::string_view source) {
  const auto downloaded = c_.fetch_state / "staging" / entry.version;
  Directory(c_.root / "staged", 0700);
  const auto staged = c_.root / "staged" / entry.version;
  const auto incoming = c_.root / "staged" / (".incoming-" + std::to_string(getpid()));
  fs::remove_all(incoming);
  Directory(incoming, 0700);
  try {
    for (const char* name : {"fortis-node", "manifest", "manifest.sig"})
      CopyFile(downloaded / name, incoming / name, false);
    Require(DigestBytes(Read(incoming / "manifest", 1024)) == entry.manifest_sha256,
            "the downloaded release is not the one the index names");
    const auto release = Verify(c_, incoming);
    Require(source.empty() || release.source == source, "signed release does not match the requested source commit");
    Require(release.version == entry.version && release.bytes == entry.bytes &&
                release.host_interface == entry.host_interface && release.node_os_versions == entry.node_os_versions,
            "the downloaded release does not match its index entry");
    SyncDirectory(incoming);
    fs::remove_all(staged);
    fs::rename(incoming, staged);
    SyncDirectory(c_.root / "staged");
  } catch (...) {
    fs::remove_all(incoming);
    throw;
  }
  std::error_code ignored;
  fs::remove_all(downloaded, ignored);
  return staged;
}
/** `fetch VERSION`: download one release named by the accepted index and
 * stage it. Staging does not install: the operator runs `update VERSION`.
 * Returns the staged folder. */
fs::path Controller::FetchRelease(const std::string& version, std::string_view source) {
  Require(Token(version), "invalid release version");
  const auto index = CheckReleases();
  const auto* entry = index.Find(version);
  Require(entry != nullptr, "the release index does not list that version");
  // Said before the download rather than after it.
  const auto refusal =
      CompatibilityRefusal(entry->host_interface, entry->node_os_versions, FORTIS_ORCHESTRATOR_VERSION);
  if (!refusal.empty()) throw std::runtime_error("this release " + refusal);
  DownloadCandidate(*entry, 900, false);
  const auto staged = AdmitDownload(*entry, source);
  std::cout << "Staged release " << version << "; install it with: update " << version << '\n';
  return staged;
}
void Controller::UpdateFromCommit(std::string_view source, const fs::path& local) {
  Require(Hex(source, 40), "provide the full 40-character lowercase Git commit SHA");
  const auto version = "commit-" + std::string(source);
  const auto candidate = local.empty() ? c_.root / "staged" / version : local;
  Require(candidate.is_absolute(), "provide an absolute path to the signed release folder");
  if (!local.empty() || fs::is_directory(candidate)) {
    Update(candidate, source);
  } else {
    Update(FetchRelease(version, source), source);
  }
}
/** Marks a release whose install was started on this host and did not
 * complete. Such a release is not tried again automatically, whatever the
 * reason was: a host must never fall into installing and rolling back the
 * same release for ever. An operator can still install it by hand. The
 * mark is named after the release's manifest hash, as the list names it. */
fs::path Controller::FailureMark(const std::string& manifest_sha256) const {
  Require(Hex(manifest_sha256), "invalid release identity");
  return c_.root / "update-failed" / manifest_sha256;
}
void Controller::RememberFailure(const std::string& manifest_sha256, const std::string& version) {
  Directory(c_.root / "update-failed", 0700);
  AtomicFile(FailureMark(manifest_sha256), version + "\n");
}
/** Record what the updater is doing and show it: the plan is saved first,
 * so the pages written next (and by anyone later) say the same. */
void Controller::Announce(UpdatePlan& plan, std::string_view state, std::string message) {
  plan.state = std::string(state);
  plan.message = std::move(message);
  SaveUpdatePlan(PlanFile(), plan);
  if (announce_as_setup_) waiting_for_ = plan.message;
  PublishHealth();
}
/** A plan left in the middle of a step by a process that ended there.
 * Looking, downloading and verifying change nothing and are simply done
 * again. An install that was started is different: either it completed
 * (the candidate is the selected release) or it did not, and then the
 * release is not tried again. The interrupted update itself has already
 * been rolled back by `Recover` before this runs. */
void Controller::SettleInterruptedStep(UpdatePlan& plan) {
  if (plan.state == "installing" && !plan.candidate.empty()) {
    const auto version = plan.candidate;
    const bool installed = Target(c_.root / "app/current") == "releases/" + version;
    if (!installed) RememberFailure(plan.candidate_manifest, version);
    plan.Forget();
    plan.state = installed ? "idle" : "failed";
    plan.message = installed
                       ? "Release " + version + " was installed."
                       : "Installing release " + version + " was interrupted. It is not tried again automatically.";
    SaveUpdatePlan(PlanFile(), plan);
  } else if (plan.state == "looking" || plan.state == "downloading" || plan.state == "verifying") {
    plan.state = plan.candidate.empty() ? "idle" : "waiting";
    plan.message = "Continuing after a restart.";
    SaveUpdatePlan(PlanFile(), plan);
  }
}
/** Ask the store for its list and choose from it. Returns the release to
 * install: the newest this host can run, unless it is the selected one or
 * its install did not complete here before. Throws when the store cannot
 * be reached or its list is refused. */
std::optional<ReleaseIndexEntry> Controller::NewestToInstall(unsigned timeout) {
  const auto index = CheckReleases(timeout, true);
  const auto choice = ChooseRelease(index, FORTIS_ORCHESTRATOR_VERSION);
  if (!choice.newest || fs::exists(FailureMark(choice.newest->manifest_sha256))) return std::nullopt;
  const std::string selected = Target(c_.root / "app/current");
  if (selected.starts_with("releases/")) {
    const auto* running = index.Find(std::string_view(selected).substr(sizeof("releases/") - 1));
    // A later release on the same list might now be outside a version bound.
    // Never let automatic selection replace it with an earlier release.
    if (running && running >= index.Find(choice.newest->version)) return std::nullopt;
  }
  return choice.newest;
}
/** Download, verify and install one release chosen from the accepted list,
 * saying at each step what is happening. Returns true when it now runs.
 * A download or verification that fails changes nothing and is tried again
 * at the next check. An install that fails has been undone by `Update`, and
 * the release is then not tried again. */
bool Controller::InstallCandidate(UpdatePlan& plan, const ReleaseIndexEntry& entry, unsigned download_timeout) {
  const auto& version = entry.version;
  // The plan names it from here on, so the pages can, and so a process that
  // ends during the install leaves behind which release it was installing.
  if (plan.candidate != version || plan.candidate_manifest != entry.manifest_sha256) plan.Choose(entry, NowMs());
  fs::path staged;
  try {
    Announce(plan, "downloading", "Downloading release " + version + ".");
    DownloadCandidate(entry, download_timeout, true);
    Announce(plan, "verifying", "Checking that release " + version + " is signed, complete and made for this host.");
    staged = AdmitDownload(entry);
  } catch (const std::exception& error) {
    if (interrupted) throw;
    std::cerr << "Release " << version << " not downloaded: " << error.what() << '\n';
    plan.Forget();
    Announce(plan, "failed",
             "Release " + version + " could not be downloaded and checked (" + PublicReason(error.what()) +
                 "). Nothing was changed; this host will try again.");
    return false;
  }
  Announce(plan, "installing", "Installing release " + version + ". The node restarts once.");
  bool installed = false;
  try {
    // A release set aside after a failed install by hand is not installed
    // behind the operator's back either. Only now is its hash known: the
    // list names releases by their manifest.
    Require(!fs::exists(c_.root / "quarantine" / KeyValues(Read(staged / "manifest", 1024)).at("sha256")),
            "candidate quarantined: explicit reviewed retry required");
    Update(staged);
    installed = true;
  } catch (const std::exception& error) {
    std::cerr << "Release " << version << " not installed: " << error.what() << '\n';
    RememberFailure(entry.manifest_sha256, version);
    if (interrupted) {
      plan.Forget();
      plan.state = "failed";
      plan.message = "Installing release " + version + " was interrupted. It is not tried again automatically.";
      SaveUpdatePlan(PlanFile(), plan);
      throw;
    }
  }
  // Installed releases live under app/releases; the staged copy is done with.
  std::error_code ignored;
  fs::remove_all(staged, ignored);
  plan.Forget();
  if (installed) Announce(plan, "idle", "Release " + version + " was installed.");
  else
    Announce(plan, "failed",
             "Installing release " + version + " did not work and was undone. It is not tried again automatically.");
  return installed;
}
/** One step of automatic updates, from the supervisor's tick while the node
 * runs. When the time for a check has come: ask the store, choose, and
 * either remember the choice with a time to install it, or, when that time
 * has come, install it. The wait before installing is random, at most the
 * configured delay, and is chosen once for a release: the plan keeps it
 * across restarts. A store that does not answer is asked again one interval
 * later; the running node is not touched because of it.
 *
 * This runs only while the node runs. A node that is stopped is started by
 * the supervisor as it always was, with the release it had: an install never
 * is what starts a node somebody stopped. */
void Controller::AutomaticUpdate() {
  if (c_.store.empty()) return;
  auto plan = LoadUpdatePlan(PlanFile());
  SettleInterruptedStep(plan);
  const uint64_t interval_ms = c_.update_check_seconds * 1000ULL, delay_ms = c_.update_delay_seconds * 1000ULL;
  // Times further ahead than the settings allow come from a clock that was
  // set back, or from settings that were shortened: do not wait them out.
  if (plan.next_check_ms > NowMs() + interval_ms) plan.next_check_ms = 0;
  if (plan.install_at_ms > NowMs() + delay_ms) plan.install_at_ms = NowMs() + delay_ms;
  if (NowMs() < plan.next_check_ms) return;
  std::optional<ReleaseIndexEntry> found;
  Announce(plan, "looking", "Looking for a newer node release.");
  try {
    if (AutomaticUpdates()) found = NewestToInstall(60);
    else (void)CheckReleases(60, true);
  } catch (const ReleaseIndexUnavailable& error) {
    plan.Forget();
    plan.next_check_ms = NowMs() + interval_ms;
    Announce(plan, "idle", error.what());
    return;
  } catch (const std::exception& error) {
    if (interrupted) throw;
    std::cerr << "Release store not checked: " << error.what() << '\n';
    plan.next_check_ms = NowMs() + interval_ms;
    Announce(plan, "failed",
             "The release store could not be checked (" + PublicReason(error.what()) +
                 "). Nothing was changed; this host will ask again.");
    return;
  }
  plan.last_check_ms = NowMs();
  plan.next_check_ms = plan.last_check_ms + interval_ms;
  if (!AutomaticUpdates()) {
    plan.Forget();
    Announce(plan, "idle", "The release store was checked. Automatic installation is off.");
    return;
  }
  if (!found) {
    plan.Forget();
    Announce(plan, "idle", "The release store offers nothing newer that this host can run.");
    return;
  }
  if (plan.candidate != found->version || plan.candidate_manifest != found->manifest_sha256)
    plan.Choose(*found, NowMs() + RandomBelow(delay_ms + 1));
  if (NowMs() < plan.install_at_ms) {
    // The list is asked for once more when the wait is over, so a release
    // withdrawn or replaced by a newer one meanwhile is not installed.
    plan.next_check_ms = std::min(plan.next_check_ms, plan.install_at_ms);
    Announce(plan, "waiting", "Found release " + found->version + ". It will be installed shortly.");
    return;
  }
  (void)InstallCandidate(plan, *found, 900);
}
/** On first start, before the release in the image is installed: when the
 * store has a newer release this host can run, install that one at once,
 * with no random wait (nothing is serving yet, and many new hosts starting
 * together is not what the wait is for). Returns true when a release from
 * the store now runs. In every other case (no store, automatic updates off,
 * the store silent, nothing newer, the download or the install failing)
 * the caller installs the release in the image, and the periodic check
 * updates later. The whole attempt at the store is given about a minute. */
bool Controller::InstallNewestFromStore(std::string_view baked_version) {
  if (!AutomaticUpdates()) return false;
  const auto give_up = SteadyClock::now() + std::chrono::seconds(60);
  auto plan = LoadUpdatePlan(PlanFile());
  SettleInterruptedStep(plan);
  struct Setup {
    bool& flag;
    explicit Setup(bool& value) : flag(value) { flag = true; }
    ~Setup() { flag = false; }
    Setup(const Setup&) = delete;
    Setup& operator=(const Setup&) = delete;
  } setup(announce_as_setup_);
  const uint64_t interval_ms = c_.update_check_seconds * 1000ULL;
  std::optional<ReleaseIndexEntry> found;
  Announce(plan, "looking", "Looking for the newest node release.");
  try {
    found = NewestToInstall(30);
  } catch (const ReleaseIndexUnavailable& error) {
    plan.Forget();
    plan.next_check_ms = NowMs() + interval_ms;
    Announce(plan, "idle", error.what());
    return false;
  } catch (const std::exception& error) {
    if (interrupted) throw;
    std::cerr << "Release store not checked at first start: " << error.what() << '\n';
    plan.next_check_ms = NowMs() + interval_ms;
    Announce(
        plan, "failed",
        "The release store could not be checked (" + PublicReason(error.what()) + "). " +
            (baked_version.empty() ? "This host will ask again."
                                   : "Installing the release that came with the image; this host will ask again."));
    return false;
  }
  plan.last_check_ms = NowMs();
  plan.next_check_ms = plan.last_check_ms + interval_ms;
  if (!found || found->version == baked_version) {
    plan.Forget();
    Announce(plan, "idle", "The release store offers nothing newer that this host can run.");
    return false;
  }
  const auto left = std::chrono::duration_cast<std::chrono::seconds>(give_up - SteadyClock::now()).count();
  return InstallCandidate(plan, *found, static_cast<unsigned>(std::max<int64_t>(left, 10)));
}
/** How much of the candidate the unprivileged process has downloaded so
 * far. Only the size of its file is looked at, never its contents, and the
 * answer is capped at the size the list names. */
uint64_t Controller::DownloadedSoFar(const UpdatePlan& plan) const {
  const auto folder = c_.fetch_state / "staging" / plan.candidate;
  for (const char* name : {"fortis-node.partial", "fortis-node"}) {
    struct stat info {};
    if (lstat((folder / name).c_str(), &info) == 0 && S_ISREG(info.st_mode) && info.st_size > 0)
      return std::min<uint64_t>(static_cast<uint64_t>(info.st_size), plan.candidate_bytes);
  }
  return 0;
}
/** The saved plan and download progress, refreshed with the health page. */
UpdateFacts Controller::UpdateReport() const {
  UpdateFacts update;
  if (!AutomaticUpdates()) {
    update.message = c_.store.empty() ? "No release store is set. Releases are installed by the operator."
                                      : "Automatic updates are switched off. Releases are installed by the operator.";
    return update;
  }
  const auto plan = LoadUpdatePlan(PlanFile());
  update.state = plan.state;
  update.message = plan.message;
  update.candidate_version = plan.candidate;
  update.candidate_interface = plan.candidate_interface;
  update.candidate_bytes = plan.candidate_bytes;
  update.install_at_ms = plan.install_at_ms;
  update.last_check_ms = plan.last_check_ms;
  update.next_check_ms = plan.next_check_ms;
  if (plan.state == "downloading" && !plan.candidate.empty()) update.downloaded_bytes = DownloadedSoFar(plan);
  return update;
}
/** The last few installs and rollbacks, newest first, from the deployment
 * ledger. Restarts, adoptions and stops are left out: they are not changes
 * of release. The ledger keeps one record per start of the node and
 * overwrites its outcome when that node later stops, so an install is
 * recognised by what only `Update` leaves on a record: a measured
 * activation time, together with having been accepted as stable. Looks at
 * a bounded number of the newest records. */
std::vector<ReleaseEvent> Controller::History() const {
  constexpr uint64_t kLookedAt = 25;
  constexpr size_t kShown = 5;
  std::vector<ReleaseEvent> events;
  const auto newest = ledger_->Head().deployments;
  for (uint64_t id = newest; id > 0 && newest - id < kLookedAt && events.size() < kShown; --id) {
    const auto record = ledger_->Load(id);
    const bool installed = record.outcome == "accepted" || (record.duration_ms > 0 && record.stable != 0);
    const char* result = record.outcome == "rolled-back"    ? "rolled-back"
                         : record.outcome == "not-promoted" ? "refused"
                         : installed                        ? "installed"
                                                            : nullptr;
    if (result == nullptr) continue;
    // An installed release's record later holds why its node stopped, which
    // says nothing about the install.
    const bool rolled_back = record.outcome == "rolled-back";
    events.push_back({record.version, record.digest, result, installed && !rolled_back ? "none" : record.reason,
                      record.stable && !rolled_back ? record.stable : record.updated});
  }
  return events;
}
acme::Settings AcmeSettings(const Settings& c) {
  acme::Settings settings;
  settings.directory = c.acme_directory;
  settings.ca_file = c.ca;
  settings.contact = c.acme_contact;
  settings.user_agent = "FortisNet-Orchestrator/1";
  settings.account_key = c.acme_state / "fortisnet-account.key";
  settings.challenges = c.challenges;
  settings.allow_loopback = c.acme_loopback;
  return settings;
}
acme::Identifier CertificateFor(const Settings& c, std::string_view kind) {
  if (kind == "ip") return {true, c.address, c.additional_ip};
  if (kind == "primary-ip") return {true, c.address};
  Require(kind == "domain" && !c.domain.empty(), "unknown certificate kind");
  return {false, c.domain};
}
/** The unprivileged half: everything that talks to the certificate
 * authority. It gives up administrator rights before the first network byte
 * and leaves a certificate and key in its own staging directory. */
int CertificateWorker(const Settings& c, const std::string& kind) {
  Require(c.https, "certificates need direct HTTPS to be configured");
  const auto identifier = CertificateFor(c, kind);
  const auto settings = AcmeSettings(c);
  if (geteuid() == 0) {
    Check(setgroups(0, nullptr), "drop supplementary groups");
    Check(setgid(c.acme_user), "drop group");
    Check(setuid(c.acme_user), "drop user");
    Require(setuid(0) != 0, "administrator rights were not given up");
  }
  const auto issued = acme::Issue(settings, identifier);
  const auto staging = c.acme_state / "staging";
  for (const auto& [suffix, bytes] : {std::pair{".pem", &issued.chain}, std::pair{".key", &issued.key}}) {
    std::error_code ignored;
    fs::remove(staging / (kind + suffix), ignored);
    AtomicFile(staging / (kind + suffix), *bytes, 0600);
  }
  return 0;
}
/** Obtain whatever certificate is missing or close to expiry, check it as
 * the administrator, publish a complete new generation and have the node
 * load it. With `only_if_unusable`, a certificate that still works is left
 * alone even when it is due for renewal. Returns true when one was replaced. */
bool Controller::Certificates(bool only_if_unusable) {
  const auto current = c_.certificates / "current";
  std::vector<std::string> kinds{"ip"};
  if (!c_.domain.empty()) kinds.emplace_back("domain");
  std::map<std::string, std::pair<std::string, std::string>> pairs;  // kind -> chain, key
  std::vector<std::string> wanted;
  bool primary_due = true;
  for (const auto& kind : kinds) {
    try {
      auto chain = Read(current / (kind + ".pem"), 64 * 1024), key = Read(current / (kind + ".key"), 16 * 1024);
      const auto validity = acme::ReadValidity(chain);
      // Renew with a third of the lifetime left; "usable" means an hour.
      const uint64_t margin = only_if_unusable ? 3600 : (validity.not_after - validity.not_before) / 3;
      if (kind == "ip" && !c_.additional_ip.empty()) {
        // Keep a working primary address while the authority validates the second.
        (void)acme::CheckCertificate(chain, key, CertificateFor(c_, "primary-ip"), c_.ca, 3600);
        pairs[kind] = {chain, key};
        primary_due =
            !acme::CertificateMatchesHost(chain, c_.additional_ip) && validity.not_after - NowMs() / 1000 < margin;
      }
      (void)acme::CheckCertificate(chain, key, CertificateFor(c_, kind), c_.ca, margin);
      pairs[kind] = {std::move(chain), std::move(key)};
    } catch (const std::exception&) { wanted.push_back(kind); }
  }
  if (wanted.empty()) return false;
  const bool serving = Running();
  // The certificate process owns its state and the challenge files; the node
  // and the page server only read the latter.
  Directory(c_.acme_state, 0700);
  Directory(c_.acme_state / "staging", 0700);
  if (geteuid() == 0)
    for (const auto& path : {c_.acme_state, c_.acme_state / "staging", c_.challenges})
      Check(chown(path.c_str(), c_.acme_user, c_.acme_user), "certificate process ownership");
  Check(chmod(c_.challenges.c_str(), 0755), "challenge directory permissions");
  if (!serving) (void)Keep("page-start", 40);
  std::string failure;
  bool renewed = false;
  const auto issue = [this](const std::string& kind) {
    const auto worker = Command({self_path, c_.config.string(), "certificate-worker", kind}, 240, 16 * 1024);
    if (worker.exit != 0)
      throw std::runtime_error(worker.output.empty() ? "certificate process failed" : worker.output);
    auto chain = Read(c_.acme_state / "staging" / (kind + ".pem"), 64 * 1024),
         key = Read(c_.acme_state / "staging" / (kind + ".key"), 16 * 1024);
    (void)acme::CheckCertificate(chain, key, CertificateFor(c_, kind), c_.ca, 3600);
    return std::make_pair(std::move(chain), std::move(key));
  };
  for (const auto& kind : wanted) {
    try {
      pairs[kind] = issue(kind);
      renewed = true;
    } catch (const std::exception& error) {
      failure += (failure.empty() ? "" : "; ") + kind + ": " + error.what();
      if (kind == "ip" && !c_.additional_ip.empty() && primary_due) {
        try {
          pairs[kind] = issue("primary-ip");
          renewed = true;
        } catch (const std::exception& primary_error) {
          failure += std::string("; primary IP: ") + primary_error.what();
        }
      }
    }
  }
  if (!serving) {
    try {
      (void)KeeperRequest(c_.root, "page-stop", 40);
    } catch (const std::runtime_error&) {
      failure += failure.empty() ? "page server did not stop" : "; page server did not stop";
    }
  }
  if (renewed) {
    // A generation is complete or absent: the node loads every pair it is
    // configured for from one directory.
    const auto generation = "generation-" + std::to_string(NowMs());
    const auto directory = c_.certificates / generation;
    Directory(directory, 0700);
    for (const auto& [kind, pair] : pairs) {
      AtomicFile(directory / (kind + ".pem"), pair.first, 0400);
      AtomicFile(directory / (kind + ".key"), pair.second, 0400);
      if (geteuid() == 0)
        for (const char* suffix : {".pem", ".key"})
          Check(chown((directory / (kind + suffix)).c_str(), 10001, 10001), "certificate ownership");
    }
    if (geteuid() == 0) Check(chown(directory.c_str(), 10001, 10001), "certificate generation ownership");
    Check(chmod(directory.c_str(), 0500), "certificate generation permissions");
    const auto next = c_.certificates / "current.next";
    std::error_code ignored;
    fs::remove(next, ignored);
    fs::create_symlink(generation, next);
    fs::rename(next, current);
    SyncDirectory(c_.certificates);
    if (serving) {
      (void)Keep("reload", 30);
      bool loaded = false;
      for (unsigned attempt = 0; attempt < 10 && !loaded; ++attempt) {
        Pause(300);
        loaded = Fetch(ServedName(c_), c_.port, "/healthz", c_.ca.c_str(), 3000).has_value();
      }
      Require(loaded, "the node does not serve with the new certificate");
    }
  }
  // The address certificate is what the node cannot run without. A name that
  // does not resolve here yet is reported and tried again later.
  if (!failure.empty()) {
    std::cerr << "Certificate request failed: " << failure << '\n';
    Require(pairs.contains("ip"), "no usable certificate for the node's address");
  }
  return renewed;
}
/** Called from the supervisor's loop: at most one check every ten minutes,
 * and one attempt an hour after a failure. Never stops the supervisor. */
void Controller::RenewCertificates() {
  if (!c_.https) return;
  const auto marker = c_.root / "certificates.next";
  uint64_t not_before_ms = 0;
  try {
    if (fs::exists(marker)) not_before_ms = Integer(Read(marker, 32));
  } catch (const std::runtime_error&) {
    not_before_ms = 0;  // An unreadable marker only means the check runs now.
  }
  if (NowMs() < not_before_ms) return;
  uint64_t wait_ms = 10 * 60 * 1000;
  try {
    (void)Certificates(false);
    if ((!c_.domain.empty() && !fs::is_regular_file(c_.certificates / "current" / "domain.pem")) ||
        (!c_.additional_ip.empty() && CertifiedAdditionalIp(c_).empty()))
      wait_ms *= 6;
  } catch (const std::exception& error) {
    if (interrupted) throw;
    std::cerr << "Certificate renewal failed: " << error.what() << '\n';
    wait_ms *= 6;
  }
  AtomicFile(marker, std::to_string(NowMs() + wait_ms));
}
void Controller::CleanPreflight(uint64_t id) {
  try {
    (void)KeeperRequest(c_.root, "preflight-stop " + std::to_string(id), 40);
  } catch (const std::runtime_error&) {
    return;  // No keeper: no preflight can be alive.
  }
}
void Controller::Preflight(const fs::path& directory, uint64_t id) {
  if (!c_.preflight) return;
  // The candidate runs beside the serving node with temporary data, no
  // secrets and no network of its own. It is reached only through a loopback
  // socket the keeper opened for it.
  const auto port = static_cast<unsigned>(
      KeeperField(Keep("preflight " + std::to_string(id) + " " + directory.filename().string(), 40), "port"));
  bool ready = false;
  for (unsigned attempt = 0; attempt < 30; ++attempt) {
    if (Answers(port, "/healthz")) {
      ready = true;
      break;
    }
    Pause(200);
  }
  Require(ready, "isolated candidate preflight failed");
  const auto refusal = Fetch("127.0.0.1", port, "/v1/networks", nullptr, 2000);
  Require(refusal && refusal->status == 401, "isolated authentication preflight failed");
  CleanPreflight(id);
}
void Controller::Adopt() {
  if (ledger_->Head().active || !Running()) return;
  const auto selected = Target(c_.root / "app/current");
  Require(selected != "NONE", "running node has no selected release");
  const auto release = Verify(c_, c_.root / "app" / selected, ReleaseTrust::Installed);
  Identity(release);
  Require(Healthy(release.metadata ? release.digest : ""), "existing worker is not ready for adoption");
  auto record = NewDeployment(release);
  Require(ledger_->Head().instances < kMaxPublicInteger, "instance IDs exhausted");
  record.instance = ++ledger_->Head().instances;
  record.phase = "stable";
  record.outcome = "adopted";
  record.reason = "observed-existing-process";
  record.uncertain = true;
  ledger_->Head().active = record.id;
  ledger_->Save(record);
}
void Controller::Boot(Deployment& record, const Release& release, bool check_auth) {
  Require(ledger_->Head().instances < kMaxPublicInteger, "instance IDs exhausted");
  record.instance = ++ledger_->Head().instances;
  record.started = NowMs();
  record.uncertain = true;  // These are first-confirmed observations, not an
                            // instrumented accept timestamp.
  Phase(record, "starting");
  // The node refuses to start without a usable certificate for its address.
  if (c_.https) (void)Certificates(true);
  const bool gated = release.host_interface >= 2;
  const auto started = Keep(gated ? "start gated" : "start", 60);
  const auto preview = gated ? static_cast<unsigned>(KeeperField(started, "preview")) : 0U;
  Require(!gated || preview != 0, "candidate readiness listener unavailable");
  Identity(release, true);
  expected_metadata_ = release.metadata ? release.digest : "";
  const bool authenticated =
      !c_.readiness_token.empty() &&
      (check_auth || (gated && record.previous && ledger_->Head().candidate == record.id && !recovering_));
  Require(Healthy(expected_metadata_, 0, true, preview, authenticated), "new release readiness failed");
  record.ready = NowMs();
  if (gated) (void)Keep("activate " + std::to_string(KeeperField(started, "pid")), 5);
  record.enabled = NowMs();
  ledger_->Head().active = record.id;
  Phase(record, "observing");
}
void Controller::WarmMaintenanceCache() {
  if (!c_.https || !c_.maintenance_cache) return;
  try {
    const auto host = ServedName(c_);
    const auto port = std::to_string(c_.port);
    http::OutboundRequest request;
    request.host = host.c_str();
    request.port = port.c_str();
    request.path = MaintenanceCache::kPublicRoute.data();
    request.ca_file = c_.ca.c_str();
    request.connect_ipv4 = 0x7f000001;
    request.allow_address = LoopbackOnly;
    request.timeout_ms = 300;
    request.max_response_bytes = MaintenanceCache::kMaxBodyBytes;
    std::array<unsigned char, MaintenanceCache::kMaxBodyBytes> body;
    const auto started = SteadyClock::now();
    const auto reply = http::OutboundHttpsRequest(request, body.data(), body.size());
    const auto snapshot =
        reply.error == http::OutboundError::kNone && !reply.cache_unsafe
            ? MaintenanceCache::Capture({static_cast<unsigned>(reply.status),
                                         reply.content_type,
                                         reply.cache_control,
                                         {reinterpret_cast<const char*>(body.data()), reply.body_length}},
                                        CacheAuthority(c_), started)
            : std::nullopt;
    (void)KeeperRequest(c_.root, snapshot ? "cache-seed " + EncodeCacheSeed(*snapshot) : "cache-clear", 2);
  } catch (const std::exception& error) { std::cerr << "Maintenance cache not seeded: " << error.what() << '\n'; }
}

void Controller::SetObservationCacheWatch(bool enabled) {
  if (!c_.https || !c_.maintenance_cache) return;
  try {
    (void)KeeperRequest(c_.root, enabled ? "cache-watch" : "cache-unwatch", 2);
  } catch (const std::exception& error) {
    std::cerr << "Maintenance cache watch not updated: " << error.what() << '\n';
  }
}

void Controller::Stop(std::string reason) {
  const bool running = Running();
  const bool maintenance = c_.https && c_.maintenance_cache && fs::exists(c_.root / "pending") &&
                           (reason == "update" || reason == "recovery");
  std::optional<Deployment> record;
  if (ledger_->Head().active) {
    record = ledger_->Load(ledger_->Head().active);
    record->reason = std::move(reason);
    record->uncertain = true;
    if (running) record->disabled = NowMs();
    Phase(*record, running ? "draining" : "exited");
  }
  // Without a keeper nothing can be running and no exit was observed.
  uint64_t exit_code = 0;
  if (State()) {
    if (maintenance && running) WarmMaintenanceCache();
    const auto stopped = KeeperRequest(c_.root, "stop 180", 240);
    Require(KeeperField(stopped, "running") == 0, "worker did not stop");
    exit_code = KeeperField(stopped, "exit");
    if (maintenance) {
      try {
        (void)KeeperRequest(c_.root, "cache-start", 6);
      } catch (const std::exception& error) { std::cerr << "Maintenance HTTPS unavailable: " << error.what() << '\n'; }
    }
  }
  PublishHealth(recovering_ ? "recovering" : fs::exists(c_.root / "pending") ? "updating" : "");
  ShowPagesWhileStopped();
  const bool forced = exit_code == 137, clean = exit_code == 0;
  if (record) {
    record->stopped = running ? NowMs() : 0;
    record->drained = running && clean ? record->stopped : 0;
    record->phase = "stopped";
    record->outcome = forced ? "forced-stop" : (running && clean ? "stopped" : "crashed");
    ledger_->Save(*record);
    ledger_->Head().active = 0;
    ledger_->Save(*record);
  }
  if (!recovering_)
    Require(!forced && (!running || clean),
            "unclean or forced shutdown: previous release must recover before "
            "retrying");
}
void Controller::Start(std::string reason, uint64_t previous, bool check_auth) {
  const auto target = Target(c_.root / "app/current");
  Require(target != "NONE", "current release absent");
  const auto release = Verify(c_, c_.root / "app" / target, ReleaseTrust::Installed);
  Require(Read(c_.root / "storage-epoch", 16) == "1\n", "unsupported storage epoch");
  if (Running()) {
    Identity(release);
    Require(Healthy(release.metadata ? release.digest : ""), "readiness failed");
    Adopt();
    ledger_->Publish();
    return;
  }
  if (reason == "supervised-restart") restarted_release_ = release.digest;
  auto record = NewDeployment(release);
  record.reason = std::move(reason);
  record.previous = previous;
  ledger_->Save(record);
  Boot(record, release, check_auth);
  record.stable = NowMs();
  record.phase = "stable";
  record.outcome = previous ? "recovered" : "restarted";
  ledger_->Save(record);
}
struct Metrics {
  uint64_t successful = 0;
  IncidentCounts nodes, providers;
  double p95_ms = 0;
};
Metrics Sample(const std::string& errors, const std::string& stats) {
  Metrics result;
  const Json e(errors), s(stats);
  const auto op = e.Field(e.Root(), "operational");
  const auto records = e.Field(op, "records");
  if (e.Is(records, codec::BoundedJsonType::kArray)) {
    for (auto item = e.Get().token(records)->first_child; item != codec::kBoundedJsonNoToken;
         item = e.Get().token(item)->next_sibling) {
      const auto origin = e.Field(item, "origin");
      const bool node = e.Get().StringEquals(origin, "node"), provider = e.Get().StringEquals(origin, "third_party");
      if (!node && !provider) continue;
      std::string key;
      for (const char* field : {"service", "code", "identifier", "provider"})
        key += Quote(e.String(e.Field(item, field))) + ",";
      const auto status = e.Field(item, "httpStatus");
      key += e.Is(status, codec::BoundedJsonType::kNull) ? "null" : std::to_string(e.Unsigned(status));
      (node ? result.nodes : result.providers)[key] = {e.Unsigned(e.Field(item, "count")),
                                                       e.Unsigned(e.Field(item, "firstSeenMs"))};
    }
  }
  const auto groups = s.Field(s.Root(), "groups");
  Require(s.Is(groups, codec::BoundedJsonType::kArray), "required traffic evidence absent");
  for (auto item = s.Get().token(groups)->first_child; item != codec::kBoundedJsonNoToken;
       item = s.Get().token(item)->next_sibling) {
    const auto total = s.Unsigned(s.Field(item, "requests"));
    const auto client = s.Unsigned(s.Field(item, "errors4xx")), server = s.Unsigned(s.Field(item, "errors5xx"));
    Require(client <= total && server <= total - client &&
                total - client - server <= static_cast<uint64_t>(INT64_MAX) - result.successful,
            "invalid request evidence");
    result.successful += total - client - server;
    double p95 = 0;
    if (s.Get().Number(s.Field(item, "p95Ms"), &p95) && p95 >= 0 && p95 > result.p95_ms) result.p95_ms = p95;
  }
  return result;
}
uint64_t IncidentDelta(const IncidentCounts& current, const IncidentCounts& baseline) {
  uint64_t total = 0;
  for (const auto& [key, incident] : current) {
    const auto prior = baseline.find(key);
    const auto delta =
        prior == baseline.end() || prior->second.first_ms != incident.first_ms || incident.count < prior->second.count
            ? incident.count
            : incident.count - prior->second.count;
    total += std::min(delta, kMaxPublicInteger - total);
  }
  return total;
}
void Controller::Observe(Deployment& record) {
  if (!c_.observation && !c_.samples) {
    record.stable = NowMs();
    record.outcome = "accepted";
    record.phase = "stable";
    ledger_->Head().candidate = 0;
    ledger_->Save(record);
    return;
  }
  const auto start = SteadyClock::now(), deadline = start + std::chrono::seconds(c_.observation_timeout);
  SetObservationCacheWatch(true);
  unsigned bad_windows = 0, good_windows = 0;
  while (SteadyClock::now() < deadline) {
    Require(Healthy(expected_metadata_, 1, false), "candidate lost readiness");
    WarmMaintenanceCache();
    const auto now = Sample(Api("/errorsz"), Api("/statsz"));
    const auto node_events = IncidentDelta(now.nodes, baseline_nodes_);
    const auto provider_events = IncidentDelta(now.providers, baseline_providers_);
    const bool node_regression = node_events >= 3;
    // Latency alone is not causal evidence: require new node incidents and no
    // new provider incidents before using a severe cold-start-resistant limit.
    const bool latency_regression = now.successful >= 20 && node_events > 0 && provider_events == 0 &&
                                    now.p95_ms > std::max(1000.0, baseline_p95_ * 5);
    bad_windows = node_regression || latency_regression ? bad_windows + 1 : 0;
    good_windows = bad_windows ? 0 : good_windows + 1;
    Require(bad_windows < 3, "sustained node regression");
    record.request_samples = now.successful;
    record.node_events = node_events;
    record.provider_events = provider_events;
    record.p95_ms = now.p95_ms > 1000000000.0 ? 1000000000ULL : static_cast<uint64_t>(now.p95_ms);
    record.observation_ms = static_cast<uint64_t>(
        std::chrono::duration_cast<std::chrono::milliseconds>(SteadyClock::now() - start).count());
    ledger_->Save(record);
    if (good_windows >= 3 && now.successful >= c_.samples &&
        SteadyClock::now() - start >= std::chrono::seconds(c_.observation)) {
      SetObservationCacheWatch(false);
      record.stable = NowMs();
      record.outcome = "accepted";
      record.phase = "stable";
      ledger_->Head().candidate = 0;
      ledger_->Save(record);
      return;
    }
    Pause(1000);
  }
  throw std::runtime_error("observation inconclusive: insufficient required evidence");
}
/** Take the database's own writer lock; the node must be stopped. The lock
 * is released when the returned descriptor is. */
FileDescriptor Controller::LockDatabase() const {
  const auto lock_path = c_.data / kDatabaseLock;
  const bool existed = fs::exists(lock_path);
  FileDescriptor data_lock(
      Check(::open(lock_path.c_str(), O_RDWR | O_CREAT | O_NOFOLLOW | O_CLOEXEC, 0600), "database lock"));
  // Only an administrator can give the lock to the node; an unprivileged
  // controller (tests) could not start a real node anyway.
  if (!existed && geteuid() == 0) Check(fchown(data_lock.get(), 10001, 10001), "database lock owner");
  Require(flock(data_lock.get(), LOCK_EX | LOCK_NB) == 0, "another database writer is active");
  return data_lock;
}
/** Copy the stopped, locked database into a new backup folder and write its
 * manifest, so the folder can later be checked and restored anywhere.
 * A failed copy leaves no folder behind. Returns the folder. */
fs::path Controller::CopyDatabase(const std::string& label) {
  // A full copy must fit and still leave the database 64 MiB to grow into.
  const auto needed = TreeBytes(c_.data);
  const auto available = AvailableBytes(c_.backups);
  Require(available > needed && available - needed > 64ULL * 1024 * 1024,
          "insufficient space for backup and database reserve");
  const auto backup = c_.backups / (std::to_string(NowMs()) + "-" + label);
  Directory(backup, 0700);
  try {
    CopyTree(c_.data, backup, SteadyClock::now() + std::chrono::seconds(180));
    RecordBackupManifest(backup);
    SyncDirectory(c_.backups);
  } catch (const std::exception&) {
    fs::remove_all(backup);
    throw std::runtime_error("backup failed; partial copy removed");
  }
  return backup;
}
void Controller::RecordBackupManifest(const fs::path& folder) {
  const auto selected = Target(c_.root / "app/current");
  if (selected == "NONE") (void)WriteBackupManifest(folder, "none", "none");
  else {
    const auto release = Verify(c_, c_.root / "app" / selected, ReleaseTrust::Installed);
    (void)WriteBackupManifest(folder, release.version, release.digest);
  }
  SyncDirectory(folder);
}

/** `node_backup`: a coherent copy of the database, with the node stopped for as
 * long as the copy takes and started again whatever the outcome. */
void Controller::NodeBackup() {
  Require(fs::exists(c_.root / "storage-epoch"), "nothing is installed to back up");
  const bool serving = Running();
  if (serving) Stop("backup");
  fs::path folder;
  std::exception_ptr failure;
  try {
    const auto data_lock = LockDatabase();
    folder = CopyDatabase("manual");
  } catch (...) { failure = std::current_exception(); }
  if (serving) Start("backup");
  if (failure) std::rethrow_exception(failure);
  std::cout << "Backup written: " << folder.string() << '\n';
}

void Controller::DataBackup() {
  Require(fs::exists(c_.root / "storage-epoch") && Running(), "data_backup needs a running node");
  std::string pattern = (c_.backups / ".data-backup-XXXXXX").string();
  char* created = mkdtemp(pattern.data());
  Require(created != nullptr, "could not create private checkpoint staging directory");
  const fs::path staging(created);
  const auto suffix = staging.filename().string().substr(std::string_view(".data-backup-").size());
  const auto folder = c_.backups / (std::to_string(NowMs()) + "-data-" + suffix);
  try {
    ReceiveDataCheckpoint(c_.root, c_.data, staging);
    RecordBackupManifest(staging);
    fs::rename(staging, folder);
    SyncDirectory(c_.backups);
  } catch (...) {
    std::error_code cleanup;
    fs::remove_all(staging, cleanup);
    throw;
  }
  std::cout << "Backup written: " << folder.string() << '\n';
}
/** `restore FOLDER`: replace the database with a backup made by `backup` or
 * before an update, here or on another machine. The backup is checked in
 * full before anything is touched; the database it replaces is kept as a
 * backup of its own; and if the node does not come up healthy on the restored
 * data, the previous database is put back. */
void Controller::Restore(const fs::path& folder) {
  SafePath(folder);
  Require(fs::is_directory(folder) && fs::canonical(folder) == folder && !Within(folder, c_.data) &&
              !Within(c_.data, folder),
          "the backup must be a folder outside the database");
  const auto manifest = Read(folder / kBackupManifest, 64 * 1024 * 1024);
  const auto summary = VerifyBackup(folder);
  Require(summary.storage_epoch == "1" && Read(c_.root / "storage-epoch", 16) == "1\n",
          "the backup's storage format is not supported by this installation");
  Require(Target(c_.root / "app/current") != "NONE", "install a node release before restoring");
  // The database being replaced is moved aside, not copied, so both folders
  // must be on one filesystem; the restored copy needs room of its own.
  struct stat data_info {
  }, backups_info{};
  Check(stat(c_.data.c_str(), &data_info), "inspect database folder");
  Check(stat(c_.backups.c_str(), &backups_info), "inspect backup folder");
  Require(data_info.st_dev == backups_info.st_dev, "backups must be on the database's filesystem to restore");
  const auto available = AvailableBytes(c_.data);
  Require(available > summary.bytes && available - summary.bytes > 64ULL * 1024 * 1024,
          "insufficient space to restore and keep the database reserve");
  if (Running()) Stop("restore");
  auto data_lock = LockDatabase();
  const std::string lock_name = kDatabaseLock;
  const auto aside = c_.backups / (std::to_string(NowMs()) + "-before-restore");
  Directory(aside, 0700);
  const auto move_all = [&](const fs::path& from, const fs::path& to) {
    for (const auto& entry : fs::directory_iterator(from)) {
      const auto name = entry.path().filename().string();
      if (name == lock_name || name == kBackupManifest) continue;
      fs::rename(entry.path(), to / name);
    }
    SyncDirectory(from);
    SyncDirectory(to);
  };
  move_all(c_.data, aside);
  bool restored = false;
  try {
    const auto selected = Verify(c_, c_.root / "app" / Target(c_.root / "app/current"), ReleaseTrust::Installed);
    (void)WriteBackupManifest(aside, selected.version, selected.digest);
    CopyTree(folder, c_.data, SteadyClock::now() + std::chrono::seconds(600), {lock_name, kBackupManifest});
    if (geteuid() == 0) {
      // A backup from another machine may carry other owners.
      for (const auto& entry : fs::recursive_directory_iterator(c_.data))
        Check(lchown(entry.path().c_str(), 10001, 10001), "restored file owner");
    }
    // What is now in place must be exactly what the manifest describes.
    (void)VerifyTree(c_.data, manifest, {lock_name, kBackupManifest});
    restored = true;
    data_lock.reset();
    Start("restore");
  } catch (const std::exception& failure) {
    const std::string reason = failure.what();
    interrupted = 0;  // Put the previous database back even if a signal asked to stop.
    try {
      if (restored && Running()) Stop("restore-failed");
      if (data_lock.get() < 0) data_lock = LockDatabase();
      for (const auto& entry : fs::directory_iterator(c_.data))
        if (entry.path().filename() != lock_name) fs::remove_all(entry.path());
      move_all(aside, c_.data);
      fs::remove_all(aside);
      data_lock.reset();
      Start("restore-rollback");
    } catch (const std::exception& second) {
      throw std::runtime_error("restore failed (" + reason + ") and the previous database could not be put back (" +
                               second.what() + "); it is in " + aside.string());
    }
    throw std::runtime_error("restore failed and the previous database was put back: " + reason);
  }
  std::cout << "Restored " << summary.entries << " entries from " << folder.string()
            << "; the previous database is kept in " << aside.string() << '\n';
}
bool Controller::CheckPromotionWatch(std::string_view state) {
  // An older keeper does not report unexpected exits. A missing keeper,
  // explicit stop, or host restart is not evidence against this release.
  if (!state.ends_with(" unexpected=1") || KeeperField(state, "running")) return false;
  const auto path = c_.root / kPromotionWatch;
  auto watch = PromotionWatch::Load(path);
  if (!watch || Target(c_.root / "app/current") != "releases/" + watch->candidate) return false;
  const auto now = NowMs();
  if (now < watch->promoted || now < watch->exits.back() || now >= watch->deadline) return false;
  const auto launch = KeeperField(state, "started");
  if (launch > watch->last_launch) {
    std::rotate(watch->exits.begin(), watch->exits.begin() + 1, watch->exits.end());
    watch->exits.back() = now;
    watch->last_launch = launch;
    watch->Save(path);
  }
  if (!watch->exits.front() || now - watch->exits.front() > kCrashWindowMs) return false;

  // Reuse the update journal, so an interruption cannot restart the failed
  // release or lose the already-counted crashes.
  AtomicFile(c_.root / "pending", "releases/" + watch->fallback + std::string(kPostPromotionJournal));
  Recover();
  return true;
}

void Controller::Recover() {
  const auto pending = c_.root / "pending";
  if (!fs::exists(pending)) {
    if (ledger_->Head().candidate) {
      auto abandoned = ledger_->Load(ledger_->Head().candidate);
      CleanPreflight(abandoned.id);
      abandoned.phase = "aborted";
      abandoned.outcome = "not-promoted";
      abandoned.reason = "interrupted-before-handover";
      ledger_->Head().candidate = 0;
      ledger_->Save(abandoned);
    }
    return;
  }
  auto old = Read(pending, 256);
  std::optional<PromotionWatch> watch;
  if (old.ends_with(kPostPromotionJournal)) {
    old.resize(old.size() - kPostPromotionJournal.size());
    watch = PromotionWatch::Load(c_.root / kPromotionWatch);
    Require(watch && old == "releases/" + watch->fallback, "post-promotion recovery watch is missing or mismatched");
    const auto current = Target(c_.root / "app/current");
    Require(current == old || current == "releases/" + watch->candidate, "post-promotion selection changed");
    const auto fallback = Verify(c_, c_.root / "app" / old, ReleaseTrust::Installed);
    Require(fallback.digest == watch->fallback_digest && !fs::exists(c_.root / "quarantine" / fallback.digest),
            "post-promotion recovery release is no longer eligible");
    const auto failed = ledger_->Load(watch->deployment);
    Require(failed.version == watch->candidate && Hex(failed.digest) && failed.digest != fallback.digest,
            "post-promotion deployment does not match the watch");
    Quarantine(failed.digest, "post-promotion-crash-loop\n");
    RememberFailure(watch->manifest, failed.version);
  } else if (!old.empty() && old.back() == '\n') {
    old.pop_back();
  }
  Require(old == "NONE" || (old.starts_with("releases/") && Token(std::string_view(old).substr(9))),
          "invalid recovery target");
  recovering_ = true;
  const uint64_t failed_id =
      watch ? watch->deployment : (ledger_->Head().candidate ? ledger_->Head().candidate : ledger_->Head().active);
  const auto failure_reason = failed_id ? ledger_->Load(failed_id).reason : "none";
  Stop("recovery");
  if (failed_id) {
    auto failed = ledger_->Load(failed_id);
    failed.phase = "rolled-back";
    failed.outcome = "rolled-back";
    failed.reason =
        watch ? "post-promotion-crash-loop" : (failure_reason == "none" ? "interrupted-update" : failure_reason);
    if (!watch || !failed.stopped) failed.stopped = NowMs();
    failed.uncertain = true;
    ledger_->Head().candidate = 0;
    ledger_->Save(failed);
  }
  if (old == "NONE") {
    fs::remove(c_.root / "app/current");
    SyncDirectory(c_.root / "app");
  } else {
    if (!watch) (void)Verify(c_, c_.root / "app" / old, ReleaseTrust::Installed);
    Select(c_, old);
    Start("rollback", failed_id, watch.has_value());
  }
  fs::remove(pending);
  SyncDirectory(c_.root);
  recovering_ = false;
  std::cout << "Recovered previous binary; database retained without restoring "
               "stale data\n";
}
void Controller::Update(const fs::path& package, std::string_view source, ReleaseTrust trust) {
  Require(!fs::exists(c_.root / "pending"), "interrupted update: recover first");
  Adopt();
  Release release;
  try {
    release = Verify(c_, package, trust);
    Require(source.empty() || release.source == source, "signed release does not match the requested source commit");
  } catch (...) {
    auto rejected = ledger_->New("unverified", "");
    rejected.verified = false;
    rejected.phase = "rejected";
    rejected.outcome = "not-promoted";
    rejected.reason = trust == ReleaseTrust::LocalDebugInput ? "invalid-local-debug-package" : "invalid-signed-package";
    ledger_->Save(rejected);
    throw;
  }
  auto record = NewDeployment(release);
  record.previous = ledger_->Head().active;
  ledger_->Head().candidate = record.id;
  ledger_->Save(record);
  const auto started = SteadyClock::now();
  bool journal = false;
  try {
    Require(!fs::exists(c_.root / "quarantine" / release.digest),
            "candidate quarantined: explicit reviewed retry required");
    const auto target = "releases/" + release.version;
    const auto installed = c_.root / "app" / target;
    Phase(record, "staging");
    if (fs::exists(installed)) {
      const auto existing = Verify(c_, installed, ReleaseTrust::Installed);
      Require(existing.manifest_digest == release.manifest_digest && existing.unsigned_debug == release.unsigned_debug,
              "version already exists with different content or signing mode");
    } else {
      const auto staging =
          c_.root / "app/releases" / (".upload-" + std::to_string(getpid()) + "-" + std::to_string(record.id));
      Directory(staging, 0700);
      try {
        CopyFile(package / "fortis-node", staging / "fortis-node", false);
        CopyFile(package / "manifest", staging / "manifest", false);
        if (!release.unsigned_debug) CopyFile(package / "manifest.sig", staging / "manifest.sig", false);
        const auto copied = Verify(c_, staging, trust);
        Require(copied.manifest_digest == release.manifest_digest, "staged release identity changed during upload");
        if (release.unsigned_debug) AtomicFile(staging / kUnsignedDebugMarker, release.manifest_digest + "\n");
        Check(chmod((staging / "fortis-node").c_str(), 0555), "executable permissions");
        Check(chmod((staging / "manifest").c_str(), 0444), "manifest permissions");
        if (!release.unsigned_debug) Check(chmod((staging / "manifest.sig").c_str(), 0444), "signature permissions");
        Check(chmod(staging.c_str(), 0555), "immutable release permissions");
        SyncDirectory(staging);
        fs::rename(staging, installed);
        SyncDirectory(installed.parent_path());
      } catch (...) {
        fs::remove_all(staging);
        throw;
      }
    }
    if (fs::exists(c_.root / "storage-epoch"))
      Require(Read(c_.root / "storage-epoch", 16) == "1\n", "unsupported storage epoch");
    else {
      Require(fs::is_empty(c_.data), "existing database requires an explicit audited adoption");
      AtomicFile(c_.root / "storage-epoch", "1\n");
    }
    const auto old = Target(c_.root / "app/current");
    if (old == target && Running()) {
      record.phase = "unchanged";
      record.outcome = "already-selected";
      ledger_->Head().candidate = 0;
      ledger_->Save(record);
      return;
    }
    Phase(record, "preflight");
    Preflight(installed, record.id);
    const auto fallback = old != "NONE" && old != target && Running()
                              ? std::optional(Verify(c_, c_.root / "app" / old, ReleaseTrust::Installed))
                              : std::nullopt;
    if (old != "NONE" && release.host_interface >= 2 && !c_.readiness_token.empty()) {
      Require(Running(), "authenticated readiness requires a running release before update");
      CheckAuthenticatedCatalog(c_.port);
    }
    if (old != "NONE" && (c_.observation || c_.samples)) {
      Require(Running(), "recover the current worker before requesting an update");
      const auto baseline = Sample(Api("/errorsz"), Api("/statsz"));
      baseline_nodes_ = baseline.nodes;
      baseline_providers_ = baseline.providers;
      baseline_p95_ = baseline.p95_ms;
    }
    AtomicFile(c_.root / "recovery.reserve", std::string(1024 * 1024, '\0'));
    AtomicFile(c_.root / "pending", old + "\n");
    journal = true;
    Phase(record, "draining");
    Stop("update");
    Phase(record, "backing-up");
    auto data_lock = LockDatabase();
    (void)CopyDatabase(std::to_string(record.id));
    Phase(record, "selecting");
    Select(c_, target);
    data_lock.reset();
    Boot(record, release);
    Observe(record);
    if (old != "NONE") Select(c_, old, "previous");
    if (fallback && fallback->digest != release.digest) {
      PromotionWatch watch;
      watch.candidate = release.version;
      watch.fallback = fallback->version;
      watch.fallback_digest = fallback->digest;
      watch.manifest = Digest(installed / "manifest");
      watch.deployment = record.id;
      watch.promoted = record.stable;
      watch.deadline = record.stable + c_.rollback_watch_seconds * 1000ULL;
      watch.Save(c_.root / kPromotionWatch);
    }
    record.duration_ms = static_cast<uint64_t>(
        std::chrono::duration_cast<std::chrono::milliseconds>(SteadyClock::now() - started).count());
    ledger_->Save(record);
    fs::remove(c_.root / "pending");
    SyncDirectory(c_.root);
    journal = false;
    std::cout << (release.unsigned_debug ? "Accepted unsigned debug release " : "Verified and accepted release ")
              << release.version << " " << release.digest << '\n';
  } catch (...) {
    const auto error = std::current_exception();
    record.duration_ms = static_cast<uint64_t>(
        std::chrono::duration_cast<std::chrono::milliseconds>(SteadyClock::now() - started).count());
    // Finish journal recovery even if the initiating request was interrupted,
    // then put the request to stop back: the supervisor installs releases
    // from its own loop and must still see that it was asked to end.
    const bool was_interrupted = interrupted != 0;
    interrupted = 0;
    CleanPreflight(record.id);
    if (journal) {
      try {
        std::rethrow_exception(error);
      } catch (const std::exception& failure) {
        const std::string_view message = failure.what();
        record.reason =
            message.find("inconclusive") != std::string_view::npos ? "insufficient-evidence"
            : message.find("regression") != std::string_view::npos ? "node-regression"
            : message.find("Forced") != std::string_view::npos || message.find("forced") != std::string_view::npos
                ? "forced-shutdown"
            : message.find("readiness") != std::string_view::npos ? "readiness-failed"
                                                                  : "activation-failed";
      }
      fs::remove(c_.root / "recovery.reserve");
      SyncDirectory(c_.root);
      try {
        ledger_->Save(record);
      } catch (const std::exception&) { std::cerr << "Failure checkpoint unavailable; retaining recovery journal\n"; }
      try {
        Quarantine(release.digest, "activation-failed\n");
      } catch (const std::exception&) { std::cerr << "Quarantine checkpoint unavailable\n"; }
      try {
        Recover();
      } catch (...) { std::cerr << "Recovery incomplete; journal retained\n"; }
    } else {
      record.phase = "rejected";
      record.outcome = "not-promoted";
      record.reason = "preflight-or-admission-failed";
      ledger_->Head().candidate = 0;
      ledger_->Save(record);
    }
    if (was_interrupted) interrupted = 1;
    std::rethrow_exception(error);
  }
}
void Controller::SetService(std::string_view mode, std::string_view id) {
  Require((mode == "on" || mode == "off") && ServiceId(id), "usage: fortis service on|off SERVICE");
  Require(!fs::exists(c_.root / "pending"), "interrupted update: recover first");
  const auto reported = [&]() {
    const auto services = CollectServices();
    const auto entry =
        std::find_if(services.begin(), services.end(), [&](const auto& service) { return service.id == id; });
    Require(entry != services.end(), "the running node did not report the requested service ID");
    return entry->enabled;
  };
  const bool enabled = mode == "on";
  const bool running = Running();
  const bool restart = running && reported() != enabled;
  auto settings = c_.operator_environment;
  // Use the merged input so a first-boot ID list survives its first edit.
  const auto original = c_.environment.find(kServiceOverrides);
  auto overrides = ServiceOverrides(original == c_.environment.end() ? "" : original->second);
  overrides[std::string(id)] = enabled ? "1" : "0";
  settings[kServiceOverrides] = ServiceOverridesText(overrides);
  if (settings != c_.operator_environment || restart)
    ApplyEnvironment(settings, restart,
                     [&] { Require(reported() == enabled, "the node refused the service setting"); });
  PublishHealth();
  std::cout << id << (running ? " is set to " : " saved for next start: ") << mode << '\n';
}
void Controller::RecoverEnvironment() {
  const auto journal = c_.root / kNodeEnvRollback;
  if (fs::symlink_status(journal).type() == fs::file_type::not_found) return;
  PrivateFile(journal);
  AtomicFile(c_.root / kNodeEnvFile, Read(journal, kNodeEnvBytes));
  LoadNodeEnvironment(c_);
  if (Running()) {
    // A worker rejecting its startup configuration can already be exiting.
    // Still restore service after an unclean exit, as in release recovery.
    recovering_ = true;
    try {
      Stop("environment-rollback");
    } catch (...) {
      recovering_ = false;
      throw;
    }
    recovering_ = false;
  }
  Start("environment-rollback");
  fs::remove(journal);
  SyncDirectory(c_.root);
  PublishHealth();
}
void Controller::PricesAction(std::string_view mode, std::string_view id) {
  if (mode != "list") {
    Require(PriceWarmCoinId(id),
            "invalid coin ID: use 1-100 lowercase letters, digits or hyphens and start with a letter or digit");
    Require(!fs::exists(c_.root / "pending"), "interrupted update: recover first");
    RecoverEnvironment();
  }

  const auto setting = c_.environment.find(kPriceWarmCoins);
  auto ids = ParsePriceWarmCoins(setting == c_.environment.end() ? kDefaultPriceWarmCoins : setting->second);
  if (mode == "list") {
    for (const auto& coin : ids) std::cout << coin << '\n';
    return;
  }

  const bool adding = mode == "add";
  const auto found = std::find(ids.begin(), ids.end(), id);
  if (adding == (found != ids.end())) {
    std::cout << id << (adding ? " is already on the warm list\n" : " is already off the warm list\n");
    return;
  }
  if (adding) {
    Require(ids.size() < kMaxWarmCoins, "price warm list is full");
    ids.emplace_back(id);
  } else {
    ids.erase(found);
  }
  std::string value;
  for (const auto& coin : ids) {
    if (!value.empty()) value += ',';
    value += coin;
  }
  Require(OperatorEnvValue(value), "price warm list is full");

  auto settings = c_.operator_environment;
  settings[kPriceWarmCoins] = value;
  const bool running = Running();
  ApplyEnvironment(settings, running);
  if (running) PublishHealth();
  std::cout << id << (adding ? " added to the warm list" : " removed from the warm list")
            << (running ? "; node restarted\n" : "; saved for the next start\n");
}
void Controller::DomainAction(std::string_view mode, std::string_view name) {
  Require(c_.https, "domains require direct HTTPS");
  if (mode == "list") {
    if (!c_.domain.empty()) std::cout << c_.domain << '\n';
    return;
  }
  std::string domain(name);
  for (auto& ch : domain)
    if (ch >= 'A' && ch <= 'Z') ch = static_cast<char>(ch - 'A' + 'a');
  Require(HttpsDomainName(domain), "expected a DNS hostname such as node.example.org");
  Require(!fs::exists(c_.root / "pending"), "interrupted update: recover first");
  RecoverEnvironment();
  const bool adding = mode == "add";
  Require(c_.domain.empty() || c_.domain == domain, "a different domain is configured; remove it first");
  const bool running = Running();
  if ((adding && c_.domain == domain && (!running || DomainServed(c_))) || (!adding && c_.domain.empty())) {
    std::cout << domain << (adding ? " is already configured\n" : " is already removed\n");
    return;
  }

  auto settings = c_.operator_environment;
  // An empty override also disables a hostname that came from first-boot
  // provisioning. Keep the base environment intact.
  settings[kHttpsDomain] = adding ? domain : "";
  ApplyEnvironment(settings, running, [&] {
    Require(!adding || DomainServed(c_), "the certificate authority did not validate the domain");
  });
  PublishHealth();
  std::cout << domain << (adding ? " configured" : " removed")
            << (running ? "; node restarted\n" : "; saved for the next start\n");
}
void Controller::IpAction(std::string_view mode, const std::string& address) {
  Require(c_.https, "IP management requires direct HTTPS");
  if (mode == "list") {
    if (!c_.address.empty()) std::cout << "Primary: " << c_.address << '\n';
    if (!c_.additional_ip.empty()) std::cout << "Additional: " << c_.additional_ip << '\n';
    return;
  }
  Require(ValidAdditionalIp(c_, address), "the additional HTTPS IP must be a different public IPv4 address");
  Require(!fs::exists(c_.root / "pending"), "interrupted update: recover first");
  RecoverEnvironment();
  const bool adding = mode == "add";
  Require(c_.additional_ip.empty() || c_.additional_ip == address,
          "a different additional IP is configured; remove it first");
  const bool running = Running();
  if ((adding && c_.additional_ip == address && (!running || CertifiedAdditionalIp(c_) == address)) ||
      (!adding && c_.additional_ip.empty())) {
    std::cout << address << (adding ? " is already configured\n" : " is already removed\n");
    return;
  }
  auto settings = c_.operator_environment;
  settings[kAdditionalIp] = adding ? address : "";
  ApplyEnvironment(settings, running, [&] {
    Require(!adding || CertifiedAdditionalIp(c_) == address,
            "the certificate authority did not validate the additional IP");
  });
  PublishHealth();
  std::cout << address << (adding ? " configured" : " removed")
            << (running ? "; node restarted\n" : "; saved for the next start\n");
}
void Controller::EnvironmentAction(std::string_view mode, const std::string& name, const std::string& value) {
  if (mode == "list") {
    for (const auto& [key, ignored] : c_.environment)
      if (OperatorEnvName(key)) std::cout << key << '\n';
    return;
  }
  Require(OperatorEnvName(name), "invalid or host-managed environment name");
  if (mode == "get") {
    const auto setting = c_.environment.find(name);
    Require(setting != c_.environment.end(), "environment setting is not set");
    std::cout << setting->second << '\n';
    return;
  }
  Require(!fs::exists(c_.root / "pending"), "interrupted update: recover first");
  RecoverEnvironment();
  auto settings = c_.operator_environment;
  if (mode == "set") settings[name] = value;
  else settings.erase(name);
  if (settings == c_.operator_environment) {
    std::cout << name << " is unchanged\n";
    return;
  }
  const bool running = Running();
  ApplyEnvironment(settings, running);
  if (running) PublishHealth();
  std::cout << name << (running ? " applied; node restarted\n" : " saved for the next start\n");
}
void Controller::ApplyEnvironment(const std::map<std::string, std::string>& settings, bool restart,
                                  const std::function<void()>& verify) {
  const auto text = EnvironmentText(settings);
  const auto file = c_.root / kNodeEnvFile;
  if (!restart) {
    AtomicFile(file, text);
    LoadNodeEnvironment(c_);
    return;
  }

  const auto journal = c_.root / kNodeEnvRollback;
  AtomicFile(journal, EnvironmentText(c_.operator_environment));
  try {
    Stop("environment-configuration");
    AtomicFile(file, text);
    LoadNodeEnvironment(c_);
    Start("environment-configuration");
    if (verify) verify();
    fs::remove(journal);
    SyncDirectory(c_.root);
  } catch (...) {
    const bool was_interrupted = interrupted != 0;
    interrupted = 0;
    try {
      RecoverEnvironment();
    } catch (...) {
      if (was_interrupted) interrupted = 1;
      throw std::runtime_error("environment change failed; recovery incomplete, run fortis recover");
    }
    if (was_interrupted) interrupted = 1;
    throw std::runtime_error("environment change failed; previous settings restored");
  }
}
void Controller::Action(const std::string& action, const fs::path& package, const fs::path& local) {
  if (action == "auto-update") {
    const auto mode = package.string();
    Require(local.empty() && (mode == "status" || mode == "on" || mode == "off"),
            "usage: fortis auto-update status|on|off");
    if (mode != "status") {
      if (mode == "on" && !c_.auto_update) {
        auto plan = LoadUpdatePlan(PlanFile());
        plan.next_check_ms = 0;
        SaveUpdatePlan(PlanFile(), plan);
      }
      AtomicFile(c_.root / "auto-update", mode == "on" ? "1\n" : "0\n");
      c_.auto_update = mode == "on";
      PublishHealth();
    }
    std::cout << (c_.auto_update ? "on" : "off");
    if (c_.auto_update && c_.store.empty()) std::cout << " (no release store configured)";
    std::cout << '\n';
    return;
  }
  if (action == "cache") {
    const auto mode = package.string();
    if (mode == "connections") {
      if (!local.empty()) {
        const auto value = Integer(local.string(), MaintenanceCache::kMaxConnections);
        Require(value > 0, "HTTPS maintenance connection limit must be positive");
        AtomicFile(c_.root / "cache-connections", std::to_string(value) + "\n");
        PublishHealth();
      }
      std::cout << CacheConnectionLimit(c_) << '\n';
      return;
    }
    Require(local.empty() && (mode == "status" || mode == "on" || mode == "off" || mode == "purge"),
            "usage: fortis cache status|stats|on|off|purge or fortis cache connections [COUNT]");
    if (mode == "purge") {
      if (State()) (void)KeeperRequest(c_.root, "cache-purge", 6);
      std::cout << "Maintenance cache cleared\n";
      PublishHealth();
      return;
    }
    const auto preference = c_.root / "maintenance-cache";
    if (mode != "status") {
      c_.maintenance_cache = mode == "on";
      AtomicFile(preference, c_.maintenance_cache ? "1\n" : "0\n");
      if (mode == "off" && State()) {
        try {
          (void)KeeperRequest(c_.root, "cache-off", 6);
        } catch (const std::exception& error) {
          std::cerr << "Maintenance cache disabled in settings, but the keeper could not be notified: " << error.what()
                    << '\n';
        }
      }
      PublishHealth();
    }
    std::cout << (c_.maintenance_cache ? "on" : "off") << " (" << MaintenanceCache::kLifetimeSeconds
              << " s TTL; default " << (MaintenanceCache::kDefaultEnabled ? "on" : "off") << "; "
              << MaintenanceCache::kMaxCacheBytes / 1'000'000 << " MB ceiling; "
              << MaintenanceCache::kMaxBodyBytes / 1024 << " KiB slot)\n"
              << "Maintenance HTTPS connections: " << CacheConnectionLimit(c_) << " (default "
              << MaintenanceCache::kDefaultConnections << ")\n";
    const auto capacity = MaintenanceCache::CapacityFor(CacheConnectionLimit(c_), CacheMemoryAvailable());
    std::cout << "Next maintenance HTTPS budget: " << capacity.budget_bytes() << " bytes (" << capacity.connections
              << " connections; " << capacity.available_bytes << " bytes available)\n";
    return;
  }
  if (action == "tick" || action == "start" || action == "recover" || action == "update" || action == "update-commit" ||
      action == "retry" || action == "service")
    RecoverEnvironment();
  if (action == "service") {
    SetService(package.string(), local.string());
    return;
  }
  if (action == "adopt") {
    Adopt();
    ledger_->Publish();
    return;
  }
  if (action == "status") {
    Adopt();
    ledger_->Publish();
    std::cout << Read(ledger_->PublicDirectory() / "current.json") << '\n';
    // The health report, as /health.json has it, for the operator's terminal.
    std::cout << RenderHealthJson(Facts({}));
    return;
  }
  if (action == "recover") {
    Recover();
    return;
  }
  if (action == "stop") {
    Stop("operator-stop");
    return;
  }
  if (action == "releases") {
    ListReleases();
    return;
  }
  if (action == "fetch") {
    (void)FetchRelease(package.string());
    PublishHealth();
    return;
  }
  if (action == "update-commit") {
    UpdateFromCommit(package.string(), local);
    PublishHealth();
    return;
  }
  if (action == "update") {
    // A bare version names a release staged by `fetch`; a path names a folder.
    const auto selection = package.string();
    if (selection == "--unsigned") {
      Require(local.is_absolute(), "usage: fortis update --unsigned /absolute/path/to/release");
      Update(local, {}, ReleaseTrust::LocalDebugInput);
    } else if (selection.starts_with("commit:")) {
      UpdateFromCommit(std::string_view(selection).substr(7));
    } else {
      Update(package.is_absolute() ? package : c_.root / "staged" / package);
    }
    PublishHealth();
    return;
  }
  if (action == "retry") {
    const auto release = Verify(c_, package);
    fs::remove(c_.root / "quarantine" / release.digest);
    SyncDirectory(c_.root / "quarantine");
    Update(package);
    PublishHealth();
    return;
  }
  if (action == "node_backup" || action == "backup") {
    NodeBackup();
    PublishHealth();
    return;
  }
  if (action == "data_backup") {
    DataBackup();
    PublishHealth();
    return;
  }
  if (action == "restore") {
    Restore(package);
    PublishHealth();
    return;
  }
  if (action == "certificates") {
    Require(c_.https, "certificates need direct HTTPS to be configured");
    std::cout << (Certificates(false) ? "Certificates renewed\n" : "Certificates are current\n");
    return;
  }
  Require(action == "start" || action == "tick", "unknown controller action");
  Recover();
  if (action == "tick") {
    const auto state = State();
    if (state && CheckPromotionWatch(*state)) {
      PublishHealth();
      return;
    }
  }
  if (action == "tick" && Running() && ledger_->Head().active) {
    if (c_.verify_pid &&
        (!fs::exists(c_.root / "worker.identity") || Read(c_.root / "worker.identity", 256) != Instance())) {
      auto previous = ledger_->Load(ledger_->Head().active);
      previous.phase = "exited";
      previous.outcome = "unobserved-restart";
      previous.uncertain = true;
      ledger_->Save(previous);
      ledger_->Head().active = 0;
      Adopt();
    }
    ledger_->Publish();
    WarmMaintenanceCache();
    RenewCertificates();
    // Nothing that goes wrong with an automatic update may stop the
    // supervisor from watching the node it has.
    try {
      AutomaticUpdate();
    } catch (const std::exception& error) {
      if (interrupted) throw;
      std::cerr << "Automatic update not completed: " << error.what() << '\n';
    }
    PublishHealth();
    return;
  }
  if (!Running() && ledger_->Head().active) {
    auto previous = ledger_->Load(ledger_->Head().active);
    previous.phase = "exited";
    previous.outcome = "crashed";
    previous.reason = "worker-exited";
    previous.uncertain = true;
    ledger_->Save(previous);
    ledger_->Head().active = 0;
  }
  if (Target(c_.root / "app/current") == "NONE") {
    // Nothing is installed yet. Show the pages, and on a new host install the
    // release that came with the image.
    PublishHealth();
    ShowPagesWhileStopped();
    InstallBakedRelease();
    PublishHealth();
    return;
  }
  Start("supervised-restart");
  PublishHealth();
}
}  // namespace
}  // namespace fortis::host::updates

int CertificateGuard();
int GatewayLifecycle();
int GatewayGuard(int argc, char** argv);

int main(int argc, char** argv) {
  using namespace fortis::host::updates;
  const rlimit no_core{0, 0};
  if (setrlimit(RLIMIT_CORE, &no_core) != 0) return 1;
  if (argc && std::string_view(argv[0]).ends_with("/certificate-guard")) return CertificateGuard();
  if (argc && std::string_view(argv[0]).ends_with("/gateway-guard")) return GatewayGuard(argc, argv);
  (void)signal(SIGPIPE, SIG_IGN);
  (void)signal(SIGTERM, OnSignal);
  (void)signal(SIGINT, OnSignal);
  (void)signal(SIGHUP, OnSignal);
  try {
    if (argc >= 3 && std::string_view(argv[2]) == "memory") {
      Require(geteuid() == 0 && HostKind() == "machine" && fs::exists("/run/fortis-mounted"),
              "Memory management requires a Node OS VM and root privileges");
      return fortis::memory::command({argv + 3, argv + argc});
    }
    // Capacity is owned by the running VPN supervisor. Forward only to its
    // dedicated command, without taking the node update lock or restarting it.
    if (argc >= 3 && std::string_view(argv[2]) == "vpn") {
      if (argc == 4 && std::string_view(argv[3]) == "help") {
        std::cout
            << "fortis vpn enable (allow FortisNet managed enrollment on DigitalOcean) | enrollment | lifecycle | "
               "activate | quiesce | disable\n"
               "fortis vpn status | stats | protocol | transport [history] | slots | slots set N | drain | resume\n"
               "fortis vpn accelerator [status | on | off]   TCP accelerator with BBR, on by default\n"
               "N includes the reserved monitor where configured. Existing tunnels finish normally.\n";
        return 0;
      }
      Require(geteuid() == 0, "VPN administration requires root");
      if (argc == 4 && std::string_view(argv[3]) == "lifecycle") return GatewayLifecycle();
      if (argc == 4 && RegionalGateway(argv[3])) return 0;
      if (argc >= 4 && std::string_view(argv[3]) == "transport") {
        Require(argc == 4 || (argc == 5 && std::string_view(argv[4]) == "history"),
                "usage: fortis vpn transport [history]");
        std::cout << fortis::observations::TransportObservation::report(
            std::time(nullptr), argc == 5, [](const std::string& name) {
              try {
                return Read("/run/fortis-transport/" + name, 2048);
              } catch (const std::exception&) { return std::string{}; }
            });
        return 0;
      }
      if (argc >= 4 && std::string_view(argv[3]) == "accelerator") {
        Require(argc <= 5, "usage: fortis vpn accelerator [status|on|off]");
        std::cout << fortis::host::Accelerator(argc == 5 ? argv[4] : "status") << '\n';
        return 0;
      }
      char program[] = "/usr/libexec/fortis/fortiswired";
      // Ask the installed executable. The OS version and directory entry
      // cannot establish which handshake its independently signed package uses.
      if (argc >= 4 && std::string_view(argv[3]) == "protocol") {
        Require(argc == 4, "usage: fortis vpn protocol");
        char info[] = "--cipher-info";
        char* parameters[] = {program, info, nullptr};
        char* empty_environment[] = {nullptr};
        execve(program, parameters, empty_environment);
        throw std::runtime_error("cannot read installed FortisWire capabilities");
      }
      char command[] = "--capacity";
      Require(argc <= 6, "too many VPN arguments");
      std::array<char*, 6> args{program, command};
      std::copy_n(argv + 3, argc - 3, args.begin() + 2);
      char* environment[] = {nullptr};
      execve(program, args.data(), environment);
      throw std::runtime_error("cannot run the installed FortisWire capacity command");
    }
    // PID 1 runs this beside an enabled gateway and stops it with SIGTERM.
    if (argc == 3 && std::string_view(argv[2]) == "access-lists") {
      Require(geteuid() == 0, "access lists require root");
      (void)signal(SIGTERM, SIG_DFL);
      (void)signal(SIGINT, SIG_DFL);
      fortis::host::access_lists::Run();
    }
    if (argc >= 3 && std::string_view(argv[2]) == "sandbox") {
      const auto settings = Configure(argv[1], true);
      return SandboxOperator(settings.sandbox_tool, settings.sandbox_policy, argc - 3, argv + 3);
    }
    Require(argc >= 3 && (argc <= 4 ||
                          (argc == 5 &&
                           (std::string_view(argv[2]) == "update-commit" || std::string_view(argv[2]) == "service" ||
                            std::string_view(argv[2]) == "env" || std::string_view(argv[2]) == "firewall" ||
                            std::string_view(argv[2]) == "cache" || std::string_view(argv[2]) == "prices" ||
                            std::string_view(argv[2]) == "domain" || std::string_view(argv[2]) == "ip" ||
                            (std::string_view(argv[2]) == "update" && std::string_view(argv[3]) == "--unsigned")))),
            "usage: native-controller CONFIG "
            "start|stop|update|update-commit|auto-update|cache|service|env|prices|domain|ip|firewall|"
            "sandbox|recover|status|adopt|retry|supervise|certificates|node_backup|data_backup|backup-dir|restore|"
            "releases|fetch|"
            "console|first-boot|keeper [PACKAGE|FOLDER|VERSION|SHA [FOLDER]|--unsigned /absolute/FOLDER]");
    const fs::path config = argv[1];
    const std::string action = argv[2];
    std::error_code unresolved;
    self_path = fs::read_symlink("/proc/self/exe", unresolved).string();
    if (unresolved) self_path = fs::absolute(argv[0]).string();
    if (action == "page-server") return RunPageServer(config, argc == 4 ? fs::path(argv[3]) : fs::path{});
    if (action == "cache-https") {
      Require(argc == 4, "maintenance HTTPS authority required");
      return RunCacheHttps(config, argv[3]);
    }
    if (action == "cache" && argc == 4 && std::string_view(argv[3]) == "stats") {
      // Read-only so an operator can see expiry even during an update.
      std::cout << KeeperRequest(Configure(config, true).root, "cache-stats", 2) << '\n';
      return 0;
    }
    if (action == "backup-dir") {
      Require(argc == 3, "usage: native-controller CONFIG backup-dir");
      std::cout << Configure(config, true).backups.string() << '\n';
      return 0;
    }
    if (action == "first-boot") {
      // Before any configuration exists: lay the host out. The optional
      // argument is a folder to do it under, for tests.
      const bool configured = FirstBoot(config, argc == 4 ? fs::path(argv[3]) : fs::path{});
      // vm-start calls first-boot on every boot, after root growth. Failure
      // must never prevent the administrator from reaching the machine.
      if (argc == 3 && HostKind() == "machine" && fs::exists("/run/fortis-mounted")) {
        try {
          fortis::memory::prepare();
          const fortis::memory::MemoryLock lock;
          fortis::memory::apply(lock, fortis::memory::settings(), false);
        } catch (const std::exception& e) { std::cerr << "Memory policy deferred: " << e.what() << '\n'; }
      }
      std::cout << (configured ? "Host configured" : "Host already configured") << " (runs in: " << HostKind() << ")\n";
      return 0;
    }
    if (action == "fetch-worker") {
      Require(argc == 4, "fetch request required");
      try {
        return FetchWorker(Configure(config, true), argv[3]);
      } catch (const std::exception& error) {
        std::cout << error.what() << '\n';
        return 1;
      }
    }
    if (action == "certificate-worker") {
      Require(argc == 4, "certificate kind required");
      // The administrator's side captures standard output: say there why
      // the request failed.
      try {
        auto settings = Configure(config, true);
        // The worker joins the caller's certificate operation while it
        // holds the update lock. Read the same effective domain setting.
        LoadNodeEnvironment(settings);
        return CertificateWorker(settings, argv[3]);
      } catch (const std::exception& error) {
        std::cout << error.what() << '\n';
        return 1;
      }
    }
    if (action == "console") {
      // The console reads published reports and local diagnostics without taking the update lock.
      const auto published = Configure(config, true).root / "deployment" / "public";
      if (argc == 4) {
        Require(std::string_view(argv[3]) == "snapshot", "console takes no argument but snapshot");
        std::cout << fortis::host::console::Snapshot(fortis::host::console::Load(published), 100);
        return 0;
      }
      return fortis::host::console::Run(published, self_path, config, "/var/log/fortis-orchestrator.log");
    }
    if (action == "firewall") {
      Require(geteuid() == 0, "firewall request details require a host administrator");
      std::string request = "firewall";
      if (argc >= 4) {
        const std::string_view address(argv[3]);
        Require(!address.empty() && address.size() < 46 &&
                    address.find_first_not_of("0123456789abcdefABCDEF.:") == std::string_view::npos,
                "invalid IP address");
        request += " " + std::string(address);
        if (argc == 5) {
          const uint64_t before = Integer(argv[4]);
          Require(before > 0, "invalid firewall cursor");
          request += " " + std::to_string(before);
        }
      }
      const auto root = Configure(config, true).root;
      std::cout << KeeperRequest(root, request, 3) << '\n';
      return 0;
    }
    if (action == "keeper") {
      const auto plan = Plan(config);
      return RunKeeper(plan);
    }
    if (action == "ip") {
      const std::string_view mode = argc >= 4 ? argv[3] : "";
      Require((mode == "list" && argc == 4) || ((mode == "add" || mode == "remove") && argc == 5),
              "usage: fortis ip list | add ADDRESS | remove ADDRESS");
      Controller controller(Configure(config, false));
      controller.IpAction(mode, argc == 5 ? argv[4] : "");
      return 0;
    }
    if (action == "domain") {
      const std::string_view mode = argc >= 4 ? argv[3] : "";
      Require((mode == "list" && argc == 4) || ((mode == "add" || mode == "remove") && argc == 5),
              "usage: fortis domain list | add HOSTNAME | remove HOSTNAME");
      Controller controller(Configure(config, false));
      controller.DomainAction(mode, argc == 5 ? argv[4] : "");
      return 0;
    }
    if (action == "prices") {
      const std::string_view mode = argc >= 4 ? argv[3] : "";
      Require((mode == "list" && argc == 4) || ((mode == "add" || mode == "remove") && argc == 5),
              "usage: fortis prices list | add COIN-ID | remove COIN-ID");
      Controller controller(Configure(config, false));
      controller.PricesAction(mode, argc == 5 ? argv[4] : "");
      return 0;
    }
    if (action == "env") {
      const std::string_view mode = argc >= 4 ? argv[3] : "";
      Require((mode == "list" && argc == 4) || ((mode == "get" || mode == "set" || mode == "unset") && argc == 5),
              "usage: fortis env list | get NAME | set NAME | unset NAME");
      const std::string name = argc == 5 ? argv[4] : "";
      if (mode != "list") Require(OperatorEnvName(name), "invalid or host-managed environment name");
      auto settings = Configure(config, false);
      // Read before taking the update lock so an idle prompt cannot block the supervisor.
      const std::string value = mode == "set" ? ReadOperatorEnvValue() : "";
      Controller controller(std::move(settings));
      controller.EnvironmentAction(mode, name, value);
      return 0;
    }
    if (action != "supervise") {
      Controller controller(Configure(config, action == "stop"));
      controller.Action(action, argc >= 4 ? fs::path(argv[3]) : fs::path{}, argc == 5 ? fs::path(argv[4]) : fs::path{});
      return 0;
    }
    std::cout << "Orchestrator supervising; runs in: " << HostKind() << '\n' << std::flush;
    KeyService keys;
    DashboardCache dashboard;
    ObservationService observations;
    unsigned failures = 0, fast_restarts = 0;
    std::string restart_release;
    auto last_restart = SteadyClock::now() - std::chrono::seconds(61);
    while (!interrupted) {
      try {
        auto settings = Configure(config, false);
        keys.Tick(settings.keys_state);
        if (!settings.emulated_fixture && settings.root == "/var/lib/fortis/state")
          observations.Tick(settings.root / "deployment/public");
        Controller controller(std::move(settings), &dashboard);
        controller.Action("tick");
        failures = 0;
        if (!controller.RestartedRelease().empty()) {
          const auto now = SteadyClock::now();
          const bool same_release = restart_release == controller.RestartedRelease();
          fast_restarts = same_release && now - last_restart < std::chrono::seconds(60) ? fast_restarts + 1 : 1;
          restart_release = controller.RestartedRelease();
          last_restart = now;
          if (fast_restarts >= 5) throw std::runtime_error("Repeated native node crashes; operator attention required");
        }
      } catch (const std::exception&) {
        if (interrupted) break;
        if (fast_restarts >= 5 || ++failures >= 5)
          throw std::runtime_error(
              "Repeated native node crashes or controller "
              "failures; operator attention required");
      }
      try {
        Pause(Configure(config, false).require_mount ? 5000 : 1000);
      } catch (const std::runtime_error&) {
        if (!interrupted) throw;
      }
    }
    interrupted = 0;
    const auto stopping = Configure(config, true);
    Controller(stopping).Action("stop");
    // The service is stopping: release the ports as well.
    if (KeeperPresent(stopping.root)) (void)KeeperRequest(stopping.root, "shutdown", 10);
    return 0;
  } catch (const std::exception& error) {
    std::cerr << "native-controller: " << error.what() << '\n';
    return 1;
  }
}
