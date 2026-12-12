// Linux host tool only. Never linked into the API server or Unikraft guest.
#include "sandbox_spec.h"
#include "native_control_support.h"
#include "sandbox_socket.h"
#include "sandbox_wire.h"

#include <cstring>
#include <iostream>
#include <limits>
#include <optional>
#include <set>
#include <sys/resource.h>
#include <tuple>
#ifdef __linux__
#include <linux/magic.h>
#include <sys/syscall.h>
#include <sys/socket.h>
#include <sys/un.h>
#include <sys/vfs.h>
#endif

namespace fortis::host::sandbox {
namespace {
namespace io = updates;
namespace fs = std::filesystem;
void Require(bool condition, const char* message) {
  if (!condition) throw std::runtime_error(message);
}

#ifdef __linux__
volatile std::sig_atomic_t cancelled = 0;
void Interrupt(int) { cancelled = 1; }

void TrustedPath(const fs::path& path, bool directory) {
  Require(path.is_absolute() && path.lexically_normal() == path, "unsafe host path");
  struct stat root {};
  Check(lstat("/", &root), "inspect host root");
  Require(S_ISDIR(root.st_mode) && root.st_uid == 0 && !(root.st_mode & 0022), "untrusted host root");
  fs::path at = "/";
  for (const auto& part : path.relative_path()) {
    at /= part;
    struct stat info {};
    Check(lstat(at.c_str(), &info), "inspect protected path");
    Require(!S_ISLNK(info.st_mode) && info.st_uid == 0 && !(info.st_mode & 0022), "untrusted host path");
    Require(at == path && !directory ? S_ISREG(info.st_mode) : S_ISDIR(info.st_mode), "wrong host object type");
  }
}

void MakeDirectory(const fs::path& path, mode_t mode) {
  TrustedPath(path.parent_path(), true);
  if (mkdir(path.c_str(), mode) != 0 && errno != EEXIST) Check(-1, "create sandbox directory");
  TrustedPath(path, true);
  struct stat info {};
  Check(stat(path.c_str(), &info), "stat sandbox directory");
  Require((info.st_mode & 0777) == mode, "sandbox directory permissions mismatch");
}

std::string Digest(std::string_view bytes) {
  std::array<unsigned char, 32> hash{};
  Require(mbedtls_sha256(reinterpret_cast<const unsigned char*>(bytes.data()), bytes.size(), hash.data(), 0) == 0,
          "sandbox checksum failed");
  std::string out;
  for (unsigned char c : hash) {
    out += "0123456789abcdef"[c >> 4];
    out += "0123456789abcdef"[c & 15];
  }
  return out;
}

std::string FileDigest(const fs::path& path) {
  TrustedPath(path, false);
  FileDescriptor file(Check(open(path.c_str(), O_RDONLY | O_NOFOLLOW | O_CLOEXEC), "open sandbox runtime"));
  struct stat info {};
  Check(fstat(file.get(), &info), "stat sandbox runtime");
  Require((info.st_mode & 0111) && !(info.st_mode & 06000) && info.st_size > 0 && info.st_size <= 512 * 1024 * 1024,
          "invalid sandbox runtime executable");
  struct Hash {
    mbedtls_sha256_context context{};
    Hash() { mbedtls_sha256_init(&context); }
    ~Hash() { mbedtls_sha256_free(&context); }
  } hash;
  Require(mbedtls_sha256_starts(&hash.context, 0) == 0, "runtime hash initialization failed");
  std::array<unsigned char, 16384> bytes{};
  for (;;) {
    const ssize_t n = read(file.get(), bytes.data(), bytes.size());
    if (n < 0 && errno == EINTR) continue;
    Check(n < 0 ? -1 : 0, "read sandbox runtime");
    if (!n) break;
    Require(mbedtls_sha256_update(&hash.context, bytes.data(), static_cast<size_t>(n)) == 0, "runtime hash failed");
  }
  std::array<unsigned char, 32> sum{};
  Require(mbedtls_sha256_finish(&hash.context, sum.data()) == 0, "runtime hash finish failed");
  std::string out;
  for (unsigned char c : sum) {
    out += "0123456789abcdef"[c >> 4];
    out += "0123456789abcdef"[c & 15];
  }
  return out;
}

FileDescriptor Lock(const fs::path& path, bool wait = true) {
  FileDescriptor file(Check(open(path.c_str(), O_RDWR | O_CREAT | O_NOFOLLOW | O_CLOEXEC, 0600), "open sandbox lock"));
  struct stat info {};
  Check(fstat(file.get(), &info), "stat sandbox lock");
  Require(S_ISREG(info.st_mode) && info.st_uid == 0 && !(info.st_mode & 0077), "untrusted sandbox lock");
  if (flock(file.get(), LOCK_EX | (wait ? 0 : LOCK_NB)) < 0) {
    if (!wait && (errno == EWOULDBLOCK || errno == EAGAIN)) return FileDescriptor{};
    Check(-1, "lock sandbox state");
  }
  return file;
}

struct Record {
  std::string id;
  std::string image;
  std::string state = "starting";
  uint64_t slot = 0;
  uint64_t cpu = 0;
  uint64_t memory = 0;
  uint64_t created = 0;
  uint64_t finished = 0;
  uint64_t cpu_usec = 0;
  uint64_t memory_peak = 0;
  uint64_t oom_kills = 0;
  uint64_t output_bytes = 0;
  uint64_t task_limit_hits = 0;
  uint64_t deadline_mono_ms = 0;
  bool metrics_sampled = false;
  int exit_code = -1;
  uint32_t owner_uid = 0;
  std::string request_hash;
  /// The job's whole time limit in seconds; grows when the limit is extended. Zero in records written before it
  /// existed.
  uint64_t timeout = 0;
  /// Disk reserved for the job in MiB, released when it finishes.
  uint64_t disk = 0;
  /// Rolling output only: bytes from the start of the stream that are no longer kept.
  uint64_t output_dropped = 0;
  bool rolling = false;
  /// The job has a socket directory under the policy's endpointRoot.
  bool endpoint = false;
  /// Why a job ended as it did, where the state alone does not say. See docs/sandbox.md.
  std::string reason;
};

/// The smallest memory limit under gVisor. The runtime's own share was 25 to 29 MiB in measurements.
constexpr uint64_t kGvisorMemoryMiB = 128;
/// A rolling output file starts with the stream position of its first byte: 20 decimal digits and a newline.
constexpr size_t kSegmentHeader = 21;

bool ReasonText(std::string_view value) {
  return value.size() <= 32 &&
         std::all_of(value.begin(), value.end(), [](char c) { return (c >= 'a' && c <= 'z') || c == '_'; });
}

bool Terminal(std::string_view state) {
  return state == "succeeded" || state == "failed" || state == "timed_out" || state == "cancelled" ||
         state == "oom_killed" || state == "task_limit" || state == "output_limit" || state == "interrupted";
}

std::string RecordJson(const Record& r) {
  return "{\"schemaVersion\":1,\"id\":" + Quote(r.id) + ",\"image\":" + Quote(r.image) +
         ",\"state\":" + Quote(r.state) + ",\"slot\":" + std::to_string(r.slot) +
         ",\"cpuLimitMillicores\":" + std::to_string(r.cpu) + ",\"memoryLimitMiB\":" + std::to_string(r.memory) +
         ",\"createdAtMs\":" + std::to_string(r.created) + ",\"finishedAtMs\":" + std::to_string(r.finished) +
         ",\"cpuUsageUsec\":" + std::to_string(r.cpu_usec) + ",\"memoryPeakBytes\":" + std::to_string(r.memory_peak) +
         ",\"oomKills\":" + std::to_string(r.oom_kills) + ",\"outputBytes\":" + std::to_string(r.output_bytes) +
         ",\"deadlineMonotonicMs\":" + std::to_string(r.deadline_mono_ms) +
         ",\"taskLimitHits\":" + std::to_string(r.task_limit_hits) +
         ",\"metricsSampled\":" + std::string(r.metrics_sampled ? "true" : "false") +
         ",\"timeoutSeconds\":" + std::to_string(r.timeout) + ",\"diskMiB\":" + std::to_string(r.disk) +
         ",\"outputMode\":" + (r.rolling ? "\"rolling\"" : "\"capped\"") +
         ",\"outputDroppedBytes\":" + std::to_string(r.output_dropped) +
         ",\"httpEndpoint\":" + (r.endpoint ? "true" : "false") + ",\"reason\":" + Quote(r.reason) +
         ",\"exitCode\":" + std::to_string(r.exit_code) + "}";
}

void Store(const fs::path& job, const Record& record) {
  auto json = RecordJson(record);
  json.pop_back();
  json += ",\"ownerUid\":" + std::to_string(record.owner_uid) + ",\"requestHash\":" + Quote(record.request_hash) + "}";
  io::AtomicFile(job / "record", json + '\n' + Digest(json) + '\n');
}

Record Load(const fs::path& job, const Policy& policy) {
  TrustedPath(job, true);
  const auto bytes = io::Read(job / "record", 8192);
  const size_t end = bytes.find('\n');
  Require(end != std::string::npos && bytes.substr(end + 1) == Digest(std::string_view(bytes).substr(0, end)) + '\n',
          "sandbox record checksum mismatch");
  const io::Json json(bytes.substr(0, end));
  const auto field = [&](const char* key) { return json.Field(json.Root(), key); };
  Require(json.Unsigned(field("schemaVersion")) == 1, "unsupported sandbox record");
  Record r;
  if (field("ownerUid") != codec::kBoundedJsonNoToken) {
    const auto uid = json.Unsigned(field("ownerUid"));
    Require(uid <= UINT32_MAX, "invalid sandbox owner");
    r.owner_uid = static_cast<uint32_t>(uid);
    r.request_hash = json.String(field("requestHash"));
    Require(r.request_hash.empty() ? r.owner_uid == 0 : io::Hex(r.request_hash, 64), "invalid request identity");
  }
  r.id = json.String(field("id"));
  r.image = json.String(field("image"));
  r.state = json.String(field("state"));
  r.slot = json.Unsigned(field("slot"));
  r.cpu = json.Unsigned(field("cpuLimitMillicores"));
  r.memory = json.Unsigned(field("memoryLimitMiB"));
  r.created = json.Unsigned(field("createdAtMs"));
  r.finished = json.Unsigned(field("finishedAtMs"));
  r.cpu_usec = json.Unsigned(field("cpuUsageUsec"));
  r.memory_peak = json.Unsigned(field("memoryPeakBytes"));
  r.oom_kills = json.Unsigned(field("oomKills"));
  r.output_bytes = json.Unsigned(field("outputBytes"));
  r.task_limit_hits = json.Unsigned(field("taskLimitHits"));
  r.deadline_mono_ms = json.Unsigned(field("deadlineMonotonicMs"));
  r.metrics_sampled = json.Is(field("metricsSampled"), codec::BoundedJsonType::kTrue);
  // Absent in records written before these members existed.
  if (field("timeoutSeconds") != codec::kBoundedJsonNoToken) {
    r.timeout = json.Unsigned(field("timeoutSeconds"));
    r.disk = json.Unsigned(field("diskMiB"));
    r.output_dropped = json.Unsigned(field("outputDroppedBytes"));
    r.rolling = json.String(field("outputMode")) == "rolling";
    r.reason = json.String(field("reason"));
    Require(ReasonText(r.reason) && r.timeout <= policy.limits.timeout_seconds, "invalid sandbox record");
  }
  r.endpoint = json.Is(field("httpEndpoint"), codec::BoundedJsonType::kTrue);
  const auto code = json.Get().token(field("exitCode"));
  Require(code != nullptr, "missing sandbox exit code");
  const auto literal = std::string_view(bytes).substr(code->start, code->length);
  if (literal != "-1") r.exit_code = static_cast<int>(io::Integer(literal, 255));
  Require(Identifier(r.id) && Identifier(r.image) && r.id == job.filename() && r.slot < policy.limits.jobs &&
              r.cpu >= 10 && r.cpu <= policy.limits.cpu_millicores && r.memory >= 64 &&
              r.memory <= policy.limits.memory_mib && r.created > 0 &&
              (Terminal(r.state) || r.state == "starting" || r.state == "running" || r.state == "cleanup_failed"),
          "invalid sandbox record");
  return r;
}

std::vector<fs::path> Jobs(const Policy& policy) {
  std::vector<fs::path> jobs;
  for (const auto& entry : fs::directory_iterator(fs::path(policy.state_root) / "jobs")) {
    Require(Identifier(entry.path().filename().string()), "unexpected sandbox state entry");
    jobs.push_back(entry.path());
    Require(jobs.size() <= kHistoryCapacity, "sandbox history capacity exhausted");
  }
  std::sort(jobs.begin(), jobs.end());
  return jobs;
}

fs::path Cgroup(const Policy& policy, std::string_view id = {}) {
  const fs::path parent("/sys/fs/cgroup" + policy.cgroup_parent);
  return id.empty() ? parent : parent / std::string(id);
}

std::string Control(const fs::path& path) {
  FileDescriptor file(Check(open(path.c_str(), O_RDONLY | O_NOFOLLOW | O_CLOEXEC), "open cgroup control"));
  std::array<char, 8192> bytes{};
  const ssize_t n = read(file.get(), bytes.data(), bytes.size());
  Check(n < 0 ? -1 : 0, "read cgroup control");
  Require(n >= 0 && static_cast<size_t>(n) < bytes.size(), "cgroup control too large");
  return {bytes.data(), static_cast<size_t>(n)};
}

void SetControl(const fs::path& path, std::string_view value) {
  FileDescriptor file(Check(open(path.c_str(), O_WRONLY | O_NOFOLLOW | O_CLOEXEC), "open cgroup setting"));
  WriteAll(file.get(), value.data(), value.size());
}

void CgroupReady(const Policy& policy) {
#ifdef __linux__
  struct statfs info {};
  Check(statfs("/sys/fs/cgroup", &info), "inspect cgroup mount");
  Require(static_cast<unsigned long>(info.f_type) == CGROUP2_SUPER_MAGIC, "cgroup v2 required");
#else
  throw std::runtime_error("Linux cgroup v2 required");
#endif
  TrustedPath(Cgroup(policy), true);
  const auto enabled = Control(Cgroup(policy) / "cgroup.subtree_control");
  for (const char* name : {"cpu", "memory", "pids"})
    Require((" " + enabled + " ").find(" " + std::string(name) + " ") != std::string::npos ||
                enabled.starts_with(std::string(name) + '\n') ||
                enabled.find(std::string(name) + '\n') != std::string::npos,
            "required delegated cgroup controller unavailable");
  Require(fs::exists(Cgroup(policy) / "cgroup.kill"), "kernel cgroup.kill support required");
}

// Root runtimes can map arbitrary IDs. Require an explicit exclusive reservation
// rather than relying on a high number that might belong to another tenant.
void ReservedIds(const Policy& policy) {
  const uint64_t begin = policy.uid_base;
  const uint64_t count = policy.limits.jobs * 65536;
  for (const char* name : {"/etc/subuid", "/etc/subgid"}) {
    TrustedPath(name, false);
    std::istringstream lines(io::Read(name, 131072));
    std::string line;
    bool found = false;
    while (std::getline(lines, line)) {
      if (line.empty() || line.front() == '#') continue;
      const auto first = line.find(':');
      const auto second = line.find(':', first == std::string::npos ? first : first + 1);
      Require(
          first != std::string::npos && second != std::string::npos && line.find(':', second + 1) == std::string::npos,
          "invalid subordinate ID registry");
      const auto start = io::Integer(std::string_view(line).substr(first + 1, second - first - 1), UINT32_MAX);
      const auto length = io::Integer(std::string_view(line).substr(second + 1), UINT32_MAX);
      Require(length && start + length <= uint64_t{UINT32_MAX} + 1, "invalid subordinate ID range");
      if (start < begin + count && begin < start + length) {
        Require(!found && line.substr(0, first) == "fortis-sandbox" && start == begin && length == count,
                "sandbox subordinate IDs are not exclusively reserved");
        found = true;
      }
    }
    Require(found, "dedicated fortis-sandbox subordinate ID reservation required");
  }
}

void Installation(const Policy& policy) {
  Require(geteuid() == 0, "sandbox host operations require root");
  ReservedIds(policy);
  for (const auto& path : {fs::path(policy.state_root), fs::path(policy.state_root) / "jobs",
                           fs::path(policy.state_root) / "runtime", fs::path(policy.state_root) / "programs"}) {
    TrustedPath(path, true);
    struct stat permissions {};
    Check(stat(path.c_str(), &permissions), "inspect private sandbox directory");
    Require((permissions.st_mode & 0777) == 0700, "sandbox state must be private");
  }
  TrustedPath(policy.image_root, true);
  if (!policy.spool_root.empty()) {
    // The directory itself belongs to the caller that leaves bundles in it;
    // everything above it must be the administrator's.
    TrustedPath(fs::path(policy.spool_root).parent_path(), true);
    struct stat spool {};
    Check(lstat(policy.spool_root.c_str(), &spool), "inspect sandbox spool");
    Require(S_ISDIR(spool.st_mode) && !(spool.st_mode & 0022), "sandbox spool must be a private directory");
  }
  if (!policy.endpoint_root.empty()) {
    // Root's directory, which only the authorized caller's group may enter:
    // each job's socket directory is made inside it.
    TrustedPath(policy.endpoint_root, true);
    struct stat endpoints {};
    Check(stat(policy.endpoint_root.c_str(), &endpoints), "inspect sandbox endpoint directory");
    Require(!(endpoints.st_mode & 0007), "sandbox endpoint directory must be closed to other users");
  }
  if (policy.limits.work_mib)
    Require(io::Command({"mkfs.ext4", "-V"}, 5, 4096, {}, true).exit == 0,
            "mkfs.ext4 is required for sandbox work disks");
  Require(FileDigest(policy.runtime) == policy.runtime_sha256, "sandbox runtime hash mismatch");
  const auto version = io::Command({policy.runtime, "--version"}, 5, 4096);
  Require(version.exit == 0 &&
              version.output.find(policy.isolation == "gvisor" ? "runsc version" : "crun version") != std::string::npos,
          "runtime does not match configured isolation class");
  if (policy.isolation == "gvisor") {
    const auto sidecars = fs::path(policy.runtime).parent_path() / "gvisor-bin";
    TrustedPath(sidecars, true);
    // Minimal systrap profile: the Sentry and all lifecycle/security helpers.
    // Never substitute direct host execution when an essential helper is absent.
    for (const char* name : {"gvisor_sentry", "gvisor-sentry-prewarmer", "runsc-fd-parking", "gvisor-proc-umounter"}) {
      const auto file = sidecars / name;
      TrustedPath(file, false);
      struct stat permissions {};
      Check(stat(file.c_str(), &permissions), "inspect required gVisor sidecar");
      Require((permissions.st_mode & 0111) && !(permissions.st_mode & 06000), "invalid gVisor sidecar executable");
    }
    for (const auto& file : fs::recursive_directory_iterator(sidecars)) TrustedPath(file.path(), file.is_directory());
  }
  auto lock = Lock(fs::path(policy.state_root) / "admission.lock");
  const auto identity = PolicyIdentity(policy);
  const auto path = fs::path(policy.state_root) / "policy.json";
  if (fs::exists(path)) Require(io::Read(path) == identity, "sandbox installation policy changed");
  else io::AtomicFile(path, identity);
  CgroupReady(policy);
}

void Image(const fs::path& root) {
  TrustedPath(root, true);
  size_t count = 0;
  for (const auto& entry : fs::recursive_directory_iterator(root)) {
    Require(++count <= 100000, "sandbox image entry bound exceeded");
    struct stat info {};
    Check(lstat(entry.path().c_str(), &info), "inspect sandbox image");
    Require(info.st_uid == 0 && (S_ISLNK(info.st_mode) || !(info.st_mode & 0022)), "image is not administrator-owned");
    Require(S_ISDIR(info.st_mode) || S_ISREG(info.st_mode) || S_ISLNK(info.st_mode), "special file in sandbox image");
    if (S_ISREG(info.st_mode)) Require(!(info.st_mode & 0222), "sandbox image file is writable");
  }
  for (const char* name : {"proc", "tmp", "dev"}) TrustedPath(root / name, true);
  Require(fs::is_empty(root / "proc") && fs::is_empty(root / "tmp") && fs::is_empty(root / "dev"),
          "sandbox mount targets must be empty");
}

/// The places in an approved image where this job's bundle and work disk are mounted.
void MountTargets(const fs::path& root, const Spec& spec) {
  if (!spec.bundle_sha256.empty()) {
    TrustedPath(root / "bundle", false);
    Require(fs::file_size(root / "bundle") == 0, "image has no empty /bundle file for a bundle");
  }
  if (spec.work_mib) {
    TrustedPath(root / "work", true);
    Require(fs::is_empty(root / "work"), "image has no empty /work directory for a work disk");
  }
  if (spec.http_endpoint) {
    TrustedPath(root / "run" / "app", true);
    Require(fs::is_empty(root / "run" / "app"), "image has no empty /run/app directory for an HTTP endpoint");
  }
}

class Sha256 {
 public:
  Sha256() {
    mbedtls_sha256_init(&context_);
    Require(mbedtls_sha256_starts(&context_, 0) == 0, "hash initialization failed");
  }
  Sha256(const Sha256&) = delete;
  Sha256& operator=(const Sha256&) = delete;
  ~Sha256() { mbedtls_sha256_free(&context_); }
  void Update(const unsigned char* bytes, size_t size) {
    Require(mbedtls_sha256_update(&context_, bytes, size) == 0, "hash failed");
  }
  std::string Hex() {
    std::array<unsigned char, 32> sum{};
    Require(mbedtls_sha256_finish(&context_, sum.data()) == 0, "hash finish failed");
    std::string out;
    out.reserve(64);
    for (unsigned char c : sum) {
      out += "0123456789abcdef"[c >> 4];
      out += "0123456789abcdef"[c & 15];
    }
    return out;
  }

 private:
  mbedtls_sha256_context context_{};
};

/** Copy the job's bundle out of the spool into its private directory and
 * compare it with the hash in the request. The spool belongs to the caller,
 * so nothing in it is trusted: the file is opened without following links,
 * must be a regular file within the reserved size, and only the bytes that
 * were hashed are kept. On failure `record.reason` says which step refused.
 */
/** The program store: files that jobs brought, kept under their SHA-256 in
 * `programs/`. A job's `bundle` is a hard link to the stored file, so a file
 * in use has more than one link. Files no job uses are deleted, least
 * recently used first, until the store fits the policy's size; with a size of
 * zero that is as soon as their last job ends. Callers hold `programs.lock`.
 */
void TrimPrograms(const Policy& policy) {
  struct Kept {
    int64_t used = 0;
    uint64_t bytes = 0;
    fs::path path;
    bool idle = false;
  };
  std::vector<Kept> files;
  uint64_t total = 0;
  for (const auto& entry : fs::directory_iterator(fs::path(policy.state_root) / "programs")) {
    struct stat info {};
    if (!io::Hex(entry.path().filename().string(), 64) || lstat(entry.path().c_str(), &info) != 0 ||
        !S_ISREG(info.st_mode))
      continue;
    Require(files.size() < 4096, "sandbox program store entry bound exceeded");
    files.push_back({info.st_mtime, static_cast<uint64_t>(info.st_size), entry.path(), info.st_nlink == 1});
    total += static_cast<uint64_t>(info.st_size);
  }
  std::sort(files.begin(), files.end(), [](const Kept& a, const Kept& b) { return a.used < b.used; });
  for (const auto& file : files) {
    if (total <= policy.program_store_mib * 1024 * 1024) break;
    if (!file.idle) continue;
    Check(unlink(file.path.c_str()), "delete stored sandbox program");
    total -= file.bytes;
  }
}

void TrimProgramsLocked(const Policy& policy) noexcept {
  try {
    auto store = Lock(fs::path(policy.state_root) / "programs.lock");
    TrimPrograms(policy);
  } catch (...) { return; }
}

/// Link a stored program into the job, if the store has this hash. The file was hashed when it was stored.
bool StoredBundle(const Policy& policy, const Spec& spec, const fs::path& job) {
  const auto kept = fs::path(policy.state_root) / "programs" / spec.bundle_sha256;
  auto store = Lock(fs::path(policy.state_root) / "programs.lock");
  struct stat info {};
  if (lstat(kept.c_str(), &info) != 0) return false;
  Require(S_ISREG(info.st_mode) && info.st_uid == 0 && !(info.st_mode & 0222) &&
              static_cast<uint64_t>(info.st_size) <= spec.bundle_mib * 1024 * 1024,
          "stored sandbox program does not fit the request");
  Check(link(kept.c_str(), (job / "bundle").c_str()), "link stored sandbox program");
  // Its use is what keeps it: the least recently used file goes first.
  Check(utimensat(AT_FDCWD, kept.c_str(), nullptr, AT_SYMLINK_NOFOLLOW), "mark stored sandbox program used");
  return true;
}

void TakeBundle(const Policy& policy, const Spec& spec, const fs::path& job, uint32_t owner_uid, Record& record) {
  record.reason = "bundle_missing";
  if (StoredBundle(policy, spec, job)) {
    record.reason.clear();
    return;
  }
  TrustedPath(fs::path(policy.spool_root).parent_path(), true);
  FileDescriptor spool(
      Check(open(policy.spool_root.c_str(), O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC), "open sandbox spool"));
  struct stat directory {};
  Check(fstat(spool.get(), &directory), "inspect sandbox spool");
  Require(
      S_ISDIR(directory.st_mode) && !(directory.st_mode & 0022) && (owner_uid == 0 || directory.st_uid == owner_uid),
      "sandbox spool does not belong to the caller");
  FileDescriptor source(Check(openat(spool.get(), spec.id.c_str(), O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC),
                              "open sandbox bundle"));
  struct stat info {};
  Check(fstat(source.get(), &info), "inspect sandbox bundle");
  const uint64_t limit = spec.bundle_mib * 1024 * 1024;
  Require(S_ISREG(info.st_mode) && info.st_size > 0 && static_cast<uint64_t>(info.st_size) <= limit,
          "sandbox bundle is not a regular file within its reserved size");
  record.reason = "bundle_mismatch";
  FileDescriptor target(
      Check(open((job / "bundle").c_str(), O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, 0500),
            "create sandbox bundle"));
  Sha256 hash;
  std::array<unsigned char, 65536> bytes{};
  uint64_t total = 0;
  for (;;) {
    const ssize_t n = read(source.get(), bytes.data(), bytes.size());
    if (n < 0 && errno == EINTR) continue;
    Check(n < 0 ? -1 : 0, "read sandbox bundle");
    if (!n) break;
    // The file may still grow under us; never keep more than was reserved.
    Require(static_cast<uint64_t>(n) <= limit - total, "sandbox bundle grew past its reserved size");
    hash.Update(bytes.data(), static_cast<size_t>(n));
    WriteAll(target.get(), bytes.data(), static_cast<size_t>(n));
    total += static_cast<uint64_t>(n);
  }
  Require(hash.Hex() == spec.bundle_sha256, "sandbox bundle does not match the requested hash");
  // Readable and executable inside the sandbox, where the host's root is nobody.
  Check(fchmod(target.get(), 0555), "sandbox bundle permissions");
  Check(fsync(target.get()), "sync sandbox bundle");
  (void)unlinkat(spool.get(), spec.id.c_str(), 0);
  {
    // Keep it under its hash for later jobs. Another job may have stored the same bytes meanwhile.
    auto store = Lock(fs::path(policy.state_root) / "programs.lock");
    const auto kept = fs::path(policy.state_root) / "programs" / spec.bundle_sha256;
    if (link((job / "bundle").c_str(), kept.c_str()) != 0 && errno != EEXIST) Check(-1, "store sandbox program");
    TrimPrograms(policy);
  }
  record.reason.clear();
}

/** Give the job its /work: an ext4 image of the requested size, mounted on
 * the job's `work` directory. The mount is synchronous on purpose: with
 * delayed writes the unwritten pages count against the job's memory limit,
 * and a program that writes fast is killed for memory it never asked for.
 */
void MakeWork(const fs::path& job, const Spec& spec, uint32_t uid_base, Record& record) {
  record.reason = "work_setup";
  const auto image = job / "work.img";
  {
    FileDescriptor file(Check(open(image.c_str(), O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, 0600),
                              "create sandbox work image"));
    Check(ftruncate(file.get(), static_cast<off_t>(spec.work_mib * 1024 * 1024)), "size sandbox work image");
  }
  // The file system's root belongs to the job's user (1000 in its namespace).
  const auto owner = std::to_string(uid_base + 1000);
  Require(io::Command({"mkfs.ext4", "-q", "-F", "-m", "0", "-O", "^has_journal", "-E",
                       "root_owner=" + owner + ":" + owner, image.string()},
                      60, 8192)
                  .exit == 0,
          "cannot format sandbox work image");
  if (mkdir((job / "work").c_str(), 0700) < 0) Check(-1, "create sandbox work directory");
  Require(io::Command({"mount", "-t", "ext4", "-o", "loop,sync,nosuid,nodev", image.string(), (job / "work").string()},
                      30, 8192)
                  .exit == 0,
          "cannot mount sandbox work image");
  record.reason.clear();
}

/// Unmount what is mounted on `directory`, if anything, and remove the directory. False when the mount would not go
/// away.
bool Unmounted(const fs::path& directory) {
  struct stat inside {
  }, outside{};
  if (lstat(directory.c_str(), &inside) != 0) return true;
  Require(S_ISDIR(inside.st_mode), "sandbox mount point is not a directory");
  Check(lstat(directory.parent_path().c_str(), &outside), "inspect sandbox mount parent");
  // The runtime's file server may hold the mount for a moment after it is killed.
  for (unsigned attempt = 0; attempt < 40 && inside.st_dev != outside.st_dev; ++attempt) {
    (void)io::Command({"umount", directory.string()}, 10, 8192);
    Check(lstat(directory.c_str(), &inside), "inspect sandbox mount point");
    if (inside.st_dev != outside.st_dev) std::this_thread::sleep_for(std::chrono::milliseconds(50));
  }
  if (inside.st_dev != outside.st_dev) return false;
  (void)rmdir(directory.c_str());
  return true;
}

/// Unmount and delete what MakeWork and TakeBundle left. False when the mount would not go away.
bool ReleaseDisk(const fs::path& job) noexcept {
  try {
    if (!Unmounted(job / "work")) return false;
    (void)unlink((job / "work.img").c_str());
    (void)unlink((job / "bundle").c_str());
    return true;
  } catch (...) { return false; }
}

/// Remove a job's socket directory. False when its mount would not go away.
bool ReleaseEndpoint(const Policy& policy, std::string_view id) noexcept {
  try {
    return policy.endpoint_root.empty() || Unmounted(fs::path(policy.endpoint_root) / std::string(id));
  } catch (...) { return false; }
}

/** Give the job the directory in which it creates its socket,
 * `endpointRoot/ID`, mounted at /run/app. It is a memory file system of its
 * own, a few kilobytes and a few entries large and owned by the job's user,
 * so that a job cannot fill the host's runtime directory through it.
 */
fs::path MakeEndpoint(const Policy& policy, const Spec& spec, uint32_t uid_base, Record& record) {
  record.reason = "endpoint_setup";
  TrustedPath(policy.endpoint_root, true);
  const auto directory = fs::path(policy.endpoint_root) / spec.id;
  Require(ReleaseEndpoint(policy, spec.id), "an earlier sandbox endpoint is still mounted");
  if (mkdir(directory.c_str(), 0755) < 0) Check(-1, "create sandbox endpoint");
  const auto owner = std::to_string(uid_base + 1000);
  Require(io::Command({"mount", "-t", "tmpfs", "-o",
                       "size=64k,nr_inodes=16,mode=0755,uid=" + owner + ",gid=" + owner + ",nosuid,nodev,noexec",
                       "tmpfs", directory.string()},
                      30, 8192)
                  .exit == 0,
          "cannot mount sandbox endpoint");
  record.reason.clear();
  return directory;
}

/// Delete a finished job's record, output and disk. The caller holds the admission lock.
void RemoveJob(const fs::path& job) {
  TrustedPath(job, true);
  Require(ReleaseDisk(job), "sandbox work disk is still mounted");
  fs::remove_all(job);
}

/** A job's output on disk. Capped: one file, `output.log`, and Write refuses
 * what does not fit. Rolling: two files, `output.0` and `output.1`, each
 * beginning with the stream position of its first byte; when one is full the
 * other is replaced, so at least `limit` of the newest bytes are always kept.
 * A file is replaced by rename, so a reader that has one open keeps reading
 * consistent bytes.
 */
class OutputLog {
 public:
  OutputLog(const fs::path& job, bool rolling, uint64_t limit) : job_(job), rolling_(rolling), limit_(limit) {
    if (rolling_) Rotate();
    else
      file_.reset(Check(open((job / "output.log").c_str(), O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, 0600),
                        "create bounded sandbox log"));
  }
  /// False when a capped log is full and some of these bytes were not kept.
  bool Write(const char* data, size_t size) {
    while (size) {
      if (used_ == limit_) {
        if (!rolling_) return false;
        Rotate();
      }
      const size_t take = static_cast<size_t>(std::min<uint64_t>(size, limit_ - used_));
      WriteAll(file_.get(), data, take);
      used_ += take;
      total_ += take;
      data += take;
      size -= take;
    }
    return true;
  }
  void Sync() const { Check(fsync(file_.get()), "sync bounded sandbox log"); }
  uint64_t total() const { return total_; }
  uint64_t dropped() const { return dropped_; }

 private:
  void Rotate() {
    const auto temporary = job_ / "output.next";
    (void)unlink(temporary.c_str());
    FileDescriptor file(Check(open(temporary.c_str(), O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, 0600),
                              "create rolling sandbox log"));
    auto header = std::to_string(total_);
    header.insert(0, kSegmentHeader - 1 - header.size(), '0');
    header += '\n';
    WriteAll(file.get(), header.data(), header.size());
    Check(rename(temporary.c_str(), (job_ / ("output." + std::to_string(next_))).c_str()),
          "publish rolling sandbox log");
    // The file just replaced held everything before the previous file's first byte.
    dropped_ = previous_;
    previous_ = total_;
    file_.reset(file.release());
    used_ = 0;
    next_ ^= 1U;
  }
  fs::path job_;
  bool rolling_;
  uint64_t limit_;
  FileDescriptor file_;
  uint64_t used_ = 0, total_ = 0, dropped_ = 0, previous_ = 0;
  unsigned next_ = 0;
};

struct OutputSlice {
  uint64_t from = 0, to = 0, skipped = 0, total = 0;
  std::string data;
};

/** Read kept output from stream position `position`, at most `limit` bytes.
 * A position before the oldest kept byte is moved forward and the distance
 * reported as `skipped`; one past the end is moved back to the end. A file
 * that is being replaced at this moment is left out, so the result may be
 * short or empty: the caller asks again from `to`.
 */
OutputSlice ReadOutput(const fs::path& job, uint64_t position, size_t limit) {
  struct Segment {
    FileDescriptor file;
    uint64_t base = 0, size = 0;
    off_t offset = 0;
  };
  std::vector<Segment> segments;
  segments.reserve(2);
  const auto add = [&](const char* name, bool header) {
    Segment segment;
    segment.file.reset(open((job / name).c_str(), O_RDONLY | O_NOFOLLOW | O_CLOEXEC));
    struct stat info {};
    if (segment.file.get() < 0 || fstat(segment.file.get(), &info) != 0 || !S_ISREG(info.st_mode)) return;
    if (header) {
      std::array<char, kSegmentHeader> text{};
      if (pread(segment.file.get(), text.data(), text.size(), 0) != static_cast<ssize_t>(text.size()) ||
          text.back() != '\n' || static_cast<size_t>(info.st_size) < text.size())
        return;
      const auto parsed = std::from_chars(text.data(), text.data() + text.size() - 1, segment.base);
      if (parsed.ec != std::errc{} || parsed.ptr != text.data() + text.size() - 1) return;
      segment.offset = static_cast<off_t>(text.size());
    }
    segment.size = static_cast<uint64_t>(info.st_size - segment.offset);
    segments.push_back(std::move(segment));
  };
  add("output.log", false);
  if (segments.empty()) {
    add("output.0", true);
    add("output.1", true);
  }
  OutputSlice slice;
  slice.from = slice.to = position;
  if (segments.empty()) return slice;
  std::sort(segments.begin(), segments.end(), [](const Segment& a, const Segment& b) { return a.base < b.base; });
  slice.total = segments.back().base + segments.back().size;
  position = std::min(position, slice.total);
  if (position < segments.front().base) {
    slice.skipped = segments.front().base - position;
    position = segments.front().base;
  }
  slice.from = slice.to = position;
  for (const auto& segment : segments) {
    if (position < segment.base || position >= segment.base + segment.size) continue;
    slice.data.resize(static_cast<size_t>(std::min<uint64_t>(limit, segment.base + segment.size - position)));
    size_t have = 0;
    while (have < slice.data.size()) {
      const ssize_t n = pread(segment.file.get(), slice.data.data() + have, slice.data.size() - have,
                              segment.offset + static_cast<off_t>(position - segment.base + have));
      if (n < 0 && errno == EINTR) continue;
      if (n <= 0) break;
      have += static_cast<size_t>(n);
    }
    slice.data.resize(have);
    slice.to = position + have;
    break;
  }
  return slice;
}

/// Why a job was cancelled: who wrote the cancel file, or which signal reached the manager.
std::string CancelReason(const fs::path& job, uint32_t owner_uid) {
  std::string text;
  try {
    if (fs::exists(job / "cancel")) text = io::Read(job / "cancel", 64);
  } catch (const std::exception&) { text.clear(); }
  if (text == "shutdown\n") return "host_shutdown";
  // A broker that stops signals the managers it started before it writes the file.
  if (text == "broker-shutdown\n" || (text.empty() && owner_uid != 0)) return "broker_shutdown";
  return "requested";
}

/// The total time limit an Extend left for the manager, or zero.
uint64_t RequestedTimeout(const fs::path& job, const Policy& policy) {
  try {
    if (!fs::exists(job / "deadline")) return 0;
    const auto text = io::Read(job / "deadline", 32);
    if (text.empty() || text.back() != '\n') return 0;
    return io::Integer(std::string_view(text).substr(0, text.size() - 1), policy.limits.timeout_seconds);
  } catch (const std::exception&) { return 0; }
}

std::vector<std::string> RuntimeArgs(const Policy& policy) {
  std::vector<std::string> command{policy.runtime, "--root", (fs::path(policy.state_root) / "runtime").string()};
  if (policy.isolation == "gvisor") {
    command.emplace_back("--platform=systrap");
    command.emplace_back("--network=none");
    command.emplace_back("--directfs=false");
    command.emplace_back("--oci-seccomp=true");
    command.emplace_back("--netgofer=off");
    command.emplace_back("--metric-server=");
    command.emplace_back("--sidecar-release-enforcement-policy=ALWAYS");
  }
  return command;
}

bool EmptyCgroup(const Policy& policy, const Record& record) {
  const auto path = Cgroup(policy, record.id);
  if (!fs::exists(path)) return true;
  return Control(path / "cgroup.events").find("populated 0") != std::string::npos;
}

bool Cleanup(const Policy& policy, const Record& record) noexcept {
  try {
    const auto group = Cgroup(policy, record.id);
    if (fs::exists(group)) SetControl(group / "cgroup.kill", "1");
    auto kill = RuntimeArgs(policy);
    kill.insert(kill.end(), {"kill", record.id, "KILL"});
    (void)io::Command(kill, 5, 8192);
    auto remove = RuntimeArgs(policy);
    remove.insert(remove.end(), {"delete", "--force", record.id});
    (void)io::Command(remove, 5, 8192);
    for (unsigned attempt = 0; attempt < 50; ++attempt) {
      if (EmptyCgroup(policy, record)) return true;
      std::this_thread::sleep_for(std::chrono::milliseconds(20));
    }
  } catch (...) { return false; }
  return false;
}

void Sample(const Policy& policy, Record& record) {
  const auto group = Cgroup(policy, record.id);
  if (!fs::exists(group)) return;
  record.metrics_sampled = true;
  for (const auto& [name, output] :
       std::array<std::pair<const char*, uint64_t*>, 3>{{{"memory.peak", &record.memory_peak},
                                                         {"memory.events", &record.oom_kills},
                                                         {"pids.events", &record.task_limit_hits}}}) {
    const auto text = Control(group / name);
    if (std::string_view(name) == "memory.peak") {
      *output = std::max(*output, io::Integer(std::string_view(text).substr(0, text.find('\n'))));
    } else {
      std::istringstream lines(text);
      std::string key;
      uint64_t value = 0;
      while (lines >> key >> value)
        if (key == (std::string_view(name) == "pids.events" ? "max" : "oom_kill")) *output = std::max(*output, value);
    }
  }
  std::istringstream cpu(Control(group / "cpu.stat"));
  std::string key;
  uint64_t value = 0;
  while (cpu >> key >> value)
    if (key == "usage_usec") record.cpu_usec = std::max(record.cpu_usec, value);
}

class Child {
 public:
  Child(std::vector<std::string>& command, int output, const fs::path& launcher) {
    int barrier[2]{};
    Check(pipe(barrier), "sandbox start barrier");
    FileDescriptor ready(barrier[0]), release(barrier[1]);
    Check(fcntl(ready.get(), F_SETFD, FD_CLOEXEC), "sandbox start read close-on-exec");
    Check(fcntl(release.get(), F_SETFD, FD_CLOEXEC), "sandbox start write close-on-exec");
    std::vector<char*> argv;
    argv.reserve(command.size() + 1);
    for (auto& arg : command) argv.push_back(arg.data());
    argv.push_back(nullptr);
    // This CLI is single-threaded. Snapshot every inherited descriptor before
    // fork, without allocating in the child. Bounded fallback supports syscall
    // emulators reporting ENOSYS; permission failures still refuse execution.
    std::vector<int> inherited;
    for (const auto& entry : fs::directory_iterator("/proc/self/fd")) {
      Require(inherited.size() < 8192, "too many inherited sandbox descriptors");
      const auto fd = io::Integer(entry.path().filename().string(), std::numeric_limits<int>::max());
      if (fd >= 3) inherited.push_back(static_cast<int>(fd));
    }
    pid_ = fork();
    Check(pid_ < 0 ? -1 : 0, "fork sandbox runtime");
    if (!pid_) {
      (void)close(release.get());
      char start = 0;
      ssize_t n = 0;
      do { n = read(ready.get(), &start, 1); } while (n < 0 && errno == EINTR);
      if (n != 1 || start != '1') _exit(126);
      (void)setpgid(0, 0);
      (void)signal(SIGINT, SIG_DFL);
      (void)signal(SIGTERM, SIG_DFL);
      (void)signal(SIGPIPE, SIG_DFL);
      if (dup2(output, STDOUT_FILENO) < 0 || dup2(output, STDERR_FILENO) < 0 || fcntl(STDOUT_FILENO, F_SETFD, 0) < 0 ||
          fcntl(STDERR_FILENO, F_SETFD, 0) < 0)
        _exit(126);
      const int input = open("/dev/null", O_RDONLY);
      if (input < 0 || dup2(input, STDIN_FILENO) < 0) _exit(126);
      if (input > STDERR_FILENO) (void)close(input);
      sigset_t empty;
      (void)sigemptyset(&empty);
      (void)sigprocmask(SIG_SETMASK, &empty, nullptr);
      // musl does not expose the glibc close_range wrapper.
      if (::syscall(SYS_close_range, 3U, ~0U, 0U) < 0) {
        if (errno != ENOSYS) _exit(126);
        for (int fd : inherited) (void)close(fd);
      }
      ::execv(argv[0], argv.data());
      _exit(127);
    }
    (void)setpgid(pid_, pid_);
    try {
      SetControl(launcher / "cgroup.procs", std::to_string(pid_));
      WriteAll(release.get(), "1", 1);
    } catch (...) {
      (void)kill(pid_, SIGKILL);
      while (waitpid(pid_, nullptr, 0) < 0 && errno == EINTR) {}
      pid_ = -1;
      throw;
    }
  }
  Child(const Child&) = delete;
  Child& operator=(const Child&) = delete;
  ~Child() {
    if (pid_ > 0) {
      (void)kill(-pid_, SIGKILL);
      while (waitpid(pid_, nullptr, 0) < 0 && errno == EINTR) {}
    }
  }
  bool Poll(int& code) {
    int status = 0;
    const pid_t result = waitpid(pid_, &status, WNOHANG);
    if (!result || (result < 0 && errno == EINTR)) return false;
    Check(result < 0 ? -1 : 0, "reap sandbox runtime");
    code = WIFEXITED(status) ? WEXITSTATUS(status) : 128 + WTERMSIG(status);
    pid_ = -1;
    return true;
  }

 private:
  pid_t pid_ = -1;
};

void WatchdogReady(const Policy& policy);

int Run(const Policy& policy, const Spec& spec, uint32_t owner_uid = 0) {
  Validate(spec, policy.limits);
  if (policy.isolation == "gvisor")
    Require(spec.memory_mib >= kGvisorMemoryMiB, "gVisor minimum reservation is 128 MiB including runtime");
  const auto image = fs::path(policy.image_root) / spec.image / "rootfs";
  Image(image);
  MountTargets(image, spec);
  Record record;
  record.owner_uid = owner_uid;
  record.request_hash = Digest(SpecIdentity(spec));
  record.id = spec.id;
  record.image = spec.image;
  record.cpu = spec.cpu_millicores;
  record.memory = spec.memory_mib;
  record.timeout = spec.timeout_seconds;
  record.disk = DiskReservation(spec);
  record.rolling = spec.output_mode == OutputMode::kRolling;
  record.endpoint = spec.http_endpoint;
  record.created = io::NowMs();
  record.deadline_mono_ms =
      static_cast<uint64_t>(
          std::chrono::duration_cast<std::chrono::milliseconds>(io::SteadyClock::now().time_since_epoch()).count()) +
      spec.timeout_seconds * 1000;
  const auto job = fs::path(policy.state_root) / "jobs" / spec.id;
  FileDescriptor owned;
  {
    auto admission = Lock(fs::path(policy.state_root) / "admission.lock");
    WatchdogReady(policy);
    uint64_t memory = 0, cpu = 0, disk = 0;
    std::set<uint64_t> slots;
    // Finished jobs, oldest first: (finished, created, directory).
    std::vector<std::tuple<uint64_t, uint64_t, fs::path>> finished;
    auto jobs = Jobs(policy);
    finished.reserve(jobs.size());
    for (const auto& existing : jobs) {
      const auto r = Load(existing, policy);
      if (Terminal(r.state)) {
        finished.emplace_back(r.finished, r.created, existing);
        continue;
      }
      memory += r.memory;
      cpu += r.cpu;
      disk += r.disk;
      slots.insert(r.slot);
    }
    // Keep the newest finished jobs and delete the rest, so that history
    // never fills up. The request's own ID is never deleted to make room for itself.
    std::sort(finished.begin(), finished.end());
    size_t kept = finished.size();
    for (const auto& [ended, created, path] : finished) {
      if (kept <= policy.retain_jobs) break;
      if (path == job) continue;
      RemoveJob(path);
      --kept;
    }
    Require(slots.size() + kept < kHistoryCapacity && !fs::exists(job), "sandbox ID or history capacity unavailable");
    Require(slots.size() < policy.limits.jobs && memory + record.memory <= policy.limits.memory_mib &&
                cpu + record.cpu <= policy.limits.cpu_millicores &&
                (policy.limits.disk_mib == 0 || disk + record.disk <= policy.limits.disk_mib),
            "sandbox admission capacity exhausted");
    while (slots.contains(record.slot)) ++record.slot;
    Require(record.slot < policy.limits.jobs, "no reserved sandbox identity");
    MakeDirectory(job, 0700);
    owned = Lock(job / "owner.lock");
    Store(job, record);
  }
  const uint32_t uid_base = policy.uid_base + static_cast<uint32_t>(record.slot) * 65536;
  try {
    const auto group = Cgroup(policy, spec.id);
    if (mkdir(group.c_str(), 0700) < 0) Check(-1, "create sandbox resource envelope");
    SetControl(group / "memory.max", std::to_string(spec.memory_mib * 1024 * 1024));
    SetControl(group / "memory.swap.max", "0");
    SetControl(group / "memory.oom.group", "1");
    SetControl(group / "cpu.max", std::to_string(spec.cpu_millicores * 100) + " 100000");
    SetControl(group / "pids.max", std::to_string(spec.processes));
    SetControl(group / "cgroup.subtree_control", "+cpu +memory +pids");
    if (mkdir((group / "launcher").c_str(), 0700) < 0) Check(-1, "create runtime resource group");
    // A failure in either step is recorded with its reason by the handler below.
    if (!spec.bundle_sha256.empty()) TakeBundle(policy, spec, job, owner_uid, record);
    if (spec.work_mib) MakeWork(job, spec, uid_base, record);
    const auto endpoint = spec.http_endpoint ? MakeEndpoint(policy, spec, uid_base, record).string() : std::string();
    io::AtomicFile(job / "config.json",
                   OciConfig(spec, image.string(), policy.cgroup_parent + '/' + spec.id + "/payload", uid_base,
                             spec.bundle_sha256.empty() ? "" : (job / "bundle").string(),
                             spec.work_mib ? (job / "work").string() : "", endpoint));
    int descriptors[2]{};
    Check(pipe(descriptors), "sandbox output pipe");
    FileDescriptor input(descriptors[0]), output(descriptors[1]);
    Check(fcntl(input.get(), F_SETFD, FD_CLOEXEC), "sandbox pipe close-on-exec");
    Check(fcntl(output.get(), F_SETFD, FD_CLOEXEC), "sandbox pipe close-on-exec");
    Check(fcntl(input.get(), F_SETFL, O_NONBLOCK), "sandbox pipe nonblocking");
    OutputLog log(job, record.rolling, spec.output_bytes);
    auto command = RuntimeArgs(policy);
    // Only a job with an endpoint may create a socket that the host can see,
    // and only in the one directory mounted for it. It can open none of the host's.
    if (spec.http_endpoint && policy.isolation == "gvisor") command.emplace_back("--host-uds=create");
    command.insert(command.end(), {"run", "--bundle", job.string(), spec.id});
    const auto started = io::SteadyClock::now();
    Child child(command, output.get(), Cgroup(policy, spec.id) / "launcher");
    output.reset();
    record.state = "running";
    Store(job, record);
    std::cout << RecordJson(record) << '\n' << std::flush;
    auto saved = started, refilled = started, consulted = started;
    uint64_t timeout = spec.timeout_seconds;
    // Bytes the job may still write now. It starts with one second's worth
    // and never holds more, so a quiet job cannot save up a large burst.
    uint64_t allowance = spec.output_rate;
    bool throttled = false;
    const auto drain = [&](bool limited) {
      std::array<char, 8192> buffer{};
      limited = limited && spec.output_rate != 0;
      throttled = false;
      for (size_t burst = 0; burst < 8; ++burst) {
        size_t want = buffer.size();
        if (limited) {
          want = static_cast<size_t>(std::min<uint64_t>(want, allowance));
          // Not reading is the limit: the pipe fills and the job's write blocks.
          if (!want) {
            throttled = true;
            return false;
          }
        }
        const ssize_t n = read(input.get(), buffer.data(), want);
        if (n < 0 && errno == EINTR) continue;
        if ((n < 0 && (errno == EAGAIN || errno == EWOULDBLOCK)) || n == 0) return false;
        Check(n < 0 ? -1 : 0, "read sandbox output");
        if (limited) allowance -= static_cast<uint64_t>(n);
        const bool kept = log.Write(buffer.data(), static_cast<size_t>(n));
        record.output_bytes = log.total();
        record.output_dropped = log.dropped();
        if (!kept) {
          record.state = "output_limit";
          return false;
        }
      }
      return true;
    };
    // Take over a longer time limit that an Extend left for this job.
    const auto extend = [&] {
      consulted = io::SteadyClock::now();
      const auto requested = RequestedTimeout(job, policy);
      if (requested <= timeout) return;
      record.deadline_mono_ms += (requested - timeout) * 1000;
      record.timeout = timeout = requested;
      Store(job, record);
    };
    bool done = false;
    while (!done) {
      const auto now = io::SteadyClock::now();
      if (spec.output_rate) {
        const auto elapsed = std::chrono::duration_cast<std::chrono::milliseconds>(now - refilled).count();
        const uint64_t earned = spec.output_rate * static_cast<uint64_t>(elapsed) / 1000;
        if (earned) {
          allowance = std::min(spec.output_rate, allowance + earned);
          refilled = now;
        }
      }
      (void)drain(true);
      Sample(policy, record);
      if (record.state == "output_limit") break;
      if (cancelled || fs::exists(job / "cancel")) {
        record.state = "cancelled";
        record.reason = CancelReason(job, owner_uid);
        break;
      }
      if (now - consulted >= std::chrono::milliseconds(100)) extend();
      if (fs::exists(job / "expired")) {
        record.state = "timed_out";
        record.reason = "watchdog";
        break;
      }
      if (now - started >= std::chrono::seconds(timeout)) {
        // Look once more before giving up: an extension may be a moment old.
        extend();
        if (now - started >= std::chrono::seconds(timeout)) {
          record.state = "timed_out";
          record.reason = "deadline";
          break;
        }
      }
      if (child.Poll(record.exit_code)) {
        record.state = record.exit_code == 0 ? "succeeded" : "failed";
        done = true;
      }
      if (io::SteadyClock::now() - saved >= std::chrono::seconds(1)) {
        Store(job, record);
        saved = io::SteadyClock::now();
      }
      if (!done) {
        // While throttled the pipe is always readable; waiting on it would spin.
        pollfd fd{input.get(), POLLIN, 0};
        (void)poll(&fd, throttled ? 0 : 1, 20);
      }
    }
    bool cleaned = Cleanup(policy, record);
    while (record.state != "output_limit" && drain(false)) {}
    Sample(policy, record);
    if (record.task_limit_hits) record.state = "task_limit";
    if (record.oom_kills) record.state = "oom_killed";
    if (record.task_limit_hits || record.oom_kills) record.reason.clear();
    log.Sync();
    cleaned = ReleaseDisk(job) && cleaned;
    cleaned = ReleaseEndpoint(policy, spec.id) && cleaned;
    TrimProgramsLocked(policy);
    if (!cleaned) record.state = "cleanup_failed";
    record.finished = io::NowMs();
    Store(job, record);
  } catch (...) {
    bool cleaned = Cleanup(policy, record);
    cleaned = ReleaseDisk(job) && cleaned;
    cleaned = ReleaseEndpoint(policy, spec.id) && cleaned;
    TrimProgramsLocked(policy);
    record.state = cleaned ? "failed" : "cleanup_failed";
    record.finished = io::NowMs();
    Store(job, record);
    throw;
  }
  std::cout << RecordJson(record) << '\n';
  return record.state == "succeeded" ? 0 : 1;
}

void Recover(const Policy& policy, std::optional<std::string_view> selected = std::nullopt) {
  auto admission = Lock(fs::path(policy.state_root) / "admission.lock");
  for (const auto& job : Jobs(policy)) {
    if (selected && job.filename() != *selected) continue;
    auto record = Load(job, policy);
    if (Terminal(record.state)) continue;
    auto owner = Lock(job / "owner.lock", false);
    if (owner.get() < 0) continue;
    bool cleaned = Cleanup(policy, record);
    cleaned = ReleaseDisk(job) && cleaned;
    cleaned = ReleaseEndpoint(policy, record.id) && cleaned;
    TrimProgramsLocked(policy);
    Sample(policy, record);
    record.state = cleaned ? "interrupted" : "cleanup_failed";
    record.reason = "manager_lost";
    record.finished = io::NowMs();
    Store(job, record);
  }
}

uint64_t MonotonicMs() {
  const auto now =
      std::chrono::duration_cast<std::chrono::milliseconds>(io::SteadyClock::now().time_since_epoch()).count();
  Require(now > 0, "monotonic clock unavailable");
  return static_cast<uint64_t>(now);
}

void WatchdogReady(const Policy& policy) {
  auto absent = Lock(fs::path(policy.state_root) / "supervisor.lock", false);
  Require(absent.get() < 0 && !fs::exists(fs::path(policy.state_root) / "stopping"),
          "sandbox supervisor must be running");
  auto text = io::Read(fs::path(policy.state_root) / "heartbeat", 32);
  const auto stamp = io::Integer(text);
  const auto now = MonotonicMs();
  Require(stamp <= now && now - stamp < 2000, "sandbox supervisor heartbeat unavailable");
}

void Heartbeat(const fs::path& root) {
  const auto temporary = root / "heartbeat.next";
  FileDescriptor file(
      Check(open(temporary.c_str(), O_WRONLY | O_CREAT | O_TRUNC | O_NOFOLLOW | O_CLOEXEC, 0600), "open heartbeat"));
  const auto stamp = std::to_string(MonotonicMs());
  WriteAll(file.get(), stamp.data(), stamp.size());
  Check(rename(temporary.c_str(), (root / "heartbeat").c_str()), "publish heartbeat");
}

void Supervise(const Policy& policy) {
  auto exclusive = Lock(fs::path(policy.state_root) / "supervisor.lock", false);
  Require(exclusive.get() >= 0, "sandbox supervisor already running");
  (void)signal(SIGINT, Interrupt);
  (void)signal(SIGTERM, Interrupt);
  Recover(policy);
  (void)unlink((fs::path(policy.state_root) / "stopping").c_str());
  std::cout << "{\"supervising\":true}\n" << std::flush;
  while (!cancelled) {
    Heartbeat(policy.state_root);
    {
      auto admission = Lock(fs::path(policy.state_root) / "admission.lock");
      for (const auto& job : Jobs(policy)) {
        const auto record = Load(job, policy);
        // An extension the manager has not stored yet still counts.
        const auto requested = RequestedTimeout(job, policy);
        const auto deadline = record.deadline_mono_ms +
                              (record.timeout && requested > record.timeout ? (requested - record.timeout) * 1000 : 0);
        if (!Terminal(record.state) && deadline <= MonotonicMs()) {
          io::AtomicFile(job / "expired", "expired\n");
          if (fs::exists(Cgroup(policy, record.id))) SetControl(Cgroup(policy, record.id) / "cgroup.kill", "1");
        }
      }
    }
    Recover(policy);
    std::this_thread::sleep_for(std::chrono::milliseconds(200));
  }
  {
    auto admission = Lock(fs::path(policy.state_root) / "admission.lock");
    io::AtomicFile(fs::path(policy.state_root) / "stopping", "shutdown\n");
    for (const auto& job : Jobs(policy)) {
      const auto record = Load(job, policy);
      if (!Terminal(record.state)) {
        io::AtomicFile(job / "cancel", "shutdown\n");
        (void)Cleanup(policy, record);
      }
    }
  }
  Recover(policy);
  (void)unlink((fs::path(policy.state_root) / "heartbeat").c_str());
}

namespace wire = codec::sandbox;
namespace channel = compat::sandbox;
struct BrokerReply {
  wire::ReplyCode code;
  std::string body;
};
BrokerReply BrokerError(wire::ReplyCode code) {
  const char* value = code == wire::ReplyCode::NotFound     ? "not_found"
                      : code == wire::ReplyCode::Conflict   ? "conflict"
                      : code == wire::ReplyCode::Denied     ? "denied"
                      : code == wire::ReplyCode::Busy       ? "busy"
                      : code == wire::ReplyCode::BadRequest ? "bad_request"
                                                            : "unavailable";
  return {code, "{\"error\":" + Quote(value) + "}"};
}

class BrokerSocket {
 public:
  BrokerSocket(const fs::path& path, uint32_t uid) : path_(path) {
    Require(path.string().starts_with("/run/fortis-sandbox/") && path.lexically_normal() == path,
            "broker socket must use protected runtime directory");
    TrustedPath(path.parent_path(), true);
    sockaddr_un address{};
    const auto text = path.string();
    Require(text.size() < sizeof(address.sun_path), "broker socket path too long");
    address.sun_family = AF_UNIX;
    std::memcpy(address.sun_path, text.data(), text.size());
    struct stat existing {};
    if (lstat(path.c_str(), &existing) == 0) {
      Require(S_ISSOCK(existing.st_mode) && existing.st_uid == uid && (existing.st_mode & 0777) == 0600,
              "unexpected broker socket object");
      FileDescriptor probe(
          Check(socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC | SOCK_NONBLOCK, 0), "probe broker socket"));
      const int connected = connect(probe.get(), reinterpret_cast<const sockaddr*>(&address), sizeof(address));
      Require(connected < 0 && errno == ECONNREFUSED, "broker socket is already active");
      Check(unlink(path.c_str()), "remove stale broker socket");
    } else Require(errno == ENOENT, "cannot inspect broker socket");
    listener_.reset(Check(socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC | SOCK_NONBLOCK, 0), "create broker socket"));
    Check(bind(listener_.get(), reinterpret_cast<const sockaddr*>(&address), sizeof(address)), "bind broker socket");
    Check(lstat(path.c_str(), &identity_), "identify broker socket");
    bound_ = true;
    try {
      Check(chmod(path.c_str(), 0600), "protect broker socket");
      Check(chown(path.c_str(), uid, 0), "authorize node account");
      Check(listen(listener_.get(), 16), "listen for local control");
    } catch (...) {
      (void)unlink(path.c_str());
      bound_ = false;
      throw;
    }
  }
  BrokerSocket(const BrokerSocket&) = delete;
  BrokerSocket& operator=(const BrokerSocket&) = delete;
  ~BrokerSocket() {
    struct stat current {};
    if (bound_ && lstat(path_.c_str(), &current) == 0 && current.st_dev == identity_.st_dev &&
        current.st_ino == identity_.st_ino)
      (void)unlink(path_.c_str());
  }
  int get() const { return listener_.get(); }

 private:
  fs::path path_;
  FileDescriptor listener_;
  bool bound_ = false;
  struct stat identity_ {};
};

class BrokerWorkers {
 public:
  explicit BrokerWorkers(size_t limit) : limit_(limit) { children_.reserve(limit); }
  BrokerWorkers(const BrokerWorkers&) = delete;
  BrokerWorkers& operator=(const BrokerWorkers&) = delete;
  ~BrokerWorkers() {
    for (pid_t pid : children_) (void)kill(pid, SIGTERM);
    const auto end = io::SteadyClock::now() + std::chrono::seconds(15);
    while (!children_.empty() && io::SteadyClock::now() < end) {
      Reap();
      std::this_thread::sleep_for(std::chrono::milliseconds(20));
    }
    for (pid_t pid : children_) (void)kill(pid, SIGKILL);
    // The independent supervisor reclaims orphaned cgroups if a manager is stuck.
    for (pid_t pid : children_) (void)waitpid(pid, nullptr, WNOHANG);
  }
  void Reap() noexcept {
    for (auto at = children_.begin(); at != children_.end();) {
      const pid_t result = waitpid(*at, nullptr, WNOHANG);
      if (result == *at || (result < 0 && errno == ECHILD)) at = children_.erase(at);
      else ++at;
    }
  }
  bool Full() const { return children_.size() >= limit_; }
  void Add(pid_t pid) { children_.push_back(pid); }

 private:
  std::vector<pid_t> children_;
  size_t limit_;
};

/// The operator's limits, as the broker's Features reply and the summary publish them.
std::string LimitsJson(const Policy& policy) {
  const auto& l = policy.limits;
  return "{\"maxJobs\":" + std::to_string(l.jobs) + ",\"cpuBudgetMillicores\":" + std::to_string(l.cpu_millicores) +
         ",\"memoryBudgetMiB\":" + std::to_string(l.memory_mib) + ",\"maxProcesses\":" + std::to_string(l.processes) +
         ",\"maxTimeoutSeconds\":" + std::to_string(l.timeout_seconds) +
         ",\"maxScratchMiB\":" + std::to_string(l.scratch_mib) +
         ",\"maxOutputBytes\":" + std::to_string(l.output_bytes) + ",\"maxBundleMiB\":" + std::to_string(l.bundle_mib) +
         ",\"maxWorkMiB\":" + std::to_string(l.work_mib) + ",\"diskBudgetMiB\":" + std::to_string(l.disk_mib) +
         ",\"retainJobs\":" + std::to_string(policy.retain_jobs) +
         ",\"minMemoryMiB\":" + std::to_string(policy.isolation == "gvisor" ? kGvisorMemoryMiB : 64) + "}";
}

/** What unfinished jobs reserve now. `records`, when given, receives every
 * job's record; `states`, the number of kept jobs in each state.
 */
std::string UsageJson(const Policy& policy, std::string* records = nullptr,
                      std::map<std::string, uint64_t>* states = nullptr) {
  uint64_t jobs = 0, cpu = 0, memory = 0, disk = 0, finished = 0;
  for (const auto& job : Jobs(policy)) {
    const auto record = Load(job, policy);
    if (records) *records += (records->empty() ? "" : ",") + RecordJson(record);
    if (states) ++(*states)[record.state];
    if (Terminal(record.state)) {
      ++finished;
      continue;
    }
    ++jobs;
    cpu += record.cpu;
    memory += record.memory;
    disk += record.disk;
  }
  return "{\"jobs\":" + std::to_string(jobs) + ",\"cpuMillicores\":" + std::to_string(cpu) +
         ",\"memoryMiB\":" + std::to_string(memory) + ",\"diskMiB\":" + std::to_string(disk) +
         ",\"finishedJobs\":" + std::to_string(finished) + "}";
}

/// The names of the approved images, so that a caller knows which runtimes a host offers.
std::string ImagesJson(const Policy& policy) {
  std::vector<std::string> names;
  for (const auto& entry : fs::directory_iterator(policy.image_root)) {
    const auto name = entry.path().filename().string();
    if (names.size() < 64 && Identifier(name) && fs::is_directory(entry.path() / "rootfs")) names.push_back(name);
  }
  std::sort(names.begin(), names.end());
  std::string out = "[";
  for (const auto& name : names) out += (out.size() > 1 ? "," : "") + Quote(name);
  return out + ']';
}

BrokerReply ExistingStart(const Policy& policy, const Spec& spec, uint32_t uid) {
  const auto record = Load(fs::path(policy.state_root) / "jobs" / spec.id, policy);
  if (record.owner_uid != uid) return BrokerError(wire::ReplyCode::Denied);
  if (record.request_hash != Digest(SpecIdentity(spec))) return BrokerError(wire::ReplyCode::Conflict);
  return {wire::ReplyCode::Ok, RecordJson(record)};
}

BrokerReply DispatchBroker(const Policy& policy, wire::Operation operation, std::string_view body, uint32_t uid,
                           BrokerWorkers& workers, int listener, int peer, int broker_lock) {
  const auto jobs = fs::path(policy.state_root) / "jobs";
  if (operation == wire::Operation::Features) {
    if (body != "features") return BrokerError(wire::ReplyCode::BadRequest);
    auto admission = Lock(fs::path(policy.state_root) / "admission.lock");
    return {wire::ReplyCode::Ok,
            "{\"protocol\":1,\"operations\":[1,2,3,4,5,6,7],\"requestVersions\":[1,2],\"outputChunkBytes\":" +
                std::to_string(wire::kOutputChunk) + ",\"isolation\":" + Quote(policy.isolation) +
                ",\"bundles\":" + (policy.spool_root.empty() ? "false" : "true") +
                ",\"endpoints\":" + (policy.endpoint_root.empty() ? "false" : "true") +
                ",\"architecture\":" + Quote(io::kArchitecture) + ",\"images\":" + ImagesJson(policy) +
                ",\"limits\":" + LimitsJson(policy) + ",\"used\":" + UsageJson(policy) + "}"};
  }
  if (operation != wire::Operation::Start) {
    // Output and Extend carry one number after the job ID.
    const bool numbered = operation == wire::Operation::Output || operation == wire::Operation::Extend;
    const auto space = body.find(' ');
    if ((space != std::string_view::npos) != numbered) return BrokerError(wire::ReplyCode::BadRequest);
    const auto id = body.substr(0, space);
    uint64_t number = 0;
    if (numbered) {
      const auto text = body.substr(space + 1);
      const auto parsed = std::from_chars(text.data(), text.data() + text.size(), number);
      if (text.empty() || text.front() < '0' || text.front() > '9' || parsed.ec != std::errc{} ||
          parsed.ptr != text.data() + text.size())
        return BrokerError(wire::ReplyCode::BadRequest);
    }
    if (!Identifier(id)) return BrokerError(wire::ReplyCode::BadRequest);
    const auto job = jobs / std::string(id);
    if (!fs::exists(job)) return BrokerError(wire::ReplyCode::NotFound);
    auto record = Load(job, policy);
    if (record.owner_uid != uid) return BrokerError(wire::ReplyCode::NotFound);
    if (operation == wire::Operation::Output) {
      // The record is read first: once it says the job has ended, the output read after it is complete.
      const auto slice = ReadOutput(job, number, wire::kOutputChunk);
      return {wire::ReplyCode::Ok, "{\"from\":" + std::to_string(slice.from) + ",\"to\":" + std::to_string(slice.to) +
                                       ",\"skipped\":" + std::to_string(slice.skipped) +
                                       ",\"total\":" + std::to_string(slice.total) +
                                       ",\"state\":" + Quote(record.state) + "}\n" + slice.data};
    }
    if (operation == wire::Operation::Extend) {
      // The number is the whole limit since the job started, so a repeated request changes nothing.
      if (number > policy.limits.timeout_seconds) return BrokerError(wire::ReplyCode::BadRequest);
      if (Terminal(record.state) || record.state == "cleanup_failed" || !record.timeout || number < record.timeout)
        return BrokerError(wire::ReplyCode::Conflict);
      if (number > record.timeout) {
        io::AtomicFile(job / "deadline", std::to_string(number) + '\n');
        // The manager stores the new limit within a moment; report it once it has.
        for (unsigned attempt = 0; attempt < 50 && record.timeout != number && !Terminal(record.state); ++attempt) {
          std::this_thread::sleep_for(std::chrono::milliseconds(20));
          record = Load(job, policy);
        }
        if (record.timeout != number) return BrokerError(wire::ReplyCode::Unavailable);
      }
      return {wire::ReplyCode::Ok, RecordJson(record)};
    }
    if (operation == wire::Operation::Remove) {
      if (!Terminal(record.state)) return BrokerError(wire::ReplyCode::Conflict);
      auto admission = Lock(fs::path(policy.state_root) / "admission.lock");
      // The manager holds this lock until it has exited.
      auto owner = Lock(job / "owner.lock", false);
      if (owner.get() < 0) return BrokerError(wire::ReplyCode::Unavailable);
      RemoveJob(job);
      return {wire::ReplyCode::Ok, "{\"removed\":true}"};
    }
    if (operation == wire::Operation::Stop && !Terminal(record.state)) {
      io::AtomicFile(job / "cancel", "local-control\n");
      Recover(policy, id);
      record = Load(job, policy);
    }
    return {wire::ReplyCode::Ok, RecordJson(record)};
  }
  Spec spec;
  try {
    spec = ParseSpec(body);
    Validate(spec, policy.limits);
  } catch (const std::exception&) { return BrokerError(wire::ReplyCode::BadRequest); }
  if (fs::exists(jobs / spec.id)) return ExistingStart(policy, spec, uid);
  WatchdogReady(policy);
  workers.Reap();
  if (workers.Full()) return BrokerError(wire::ReplyCode::Busy);
  Require(!cancelled, "broker is stopping");
  const pid_t pid = fork();
  Check(pid < 0 ? -1 : 0, "fork job manager");
  if (!pid) {
    (void)close(listener);
    (void)close(peer);
    (void)close(broker_lock);
    cancelled = 0;
    const int sink = open("/dev/null", O_WRONLY);
    if (sink < 0 || dup2(sink, STDOUT_FILENO) < 0 || dup2(sink, STDERR_FILENO) < 0) _exit(2);
    if (sink > STDERR_FILENO) (void)close(sink);
    int code = 2;
    try {
      code = Run(policy, spec, uid);
    } catch (...) { code = 2; }
    _exit(code);
  }
  workers.Add(pid);
  const auto end = io::SteadyClock::now() + std::chrono::seconds(3);
  while (!cancelled && io::SteadyClock::now() < end) {
    // Creation of the directory precedes the atomic durable record publication.
    if (fs::exists(jobs / spec.id / "record")) {
      auto reply = ExistingStart(policy, spec, uid);
      if (reply.code == wire::ReplyCode::Ok) reply.code = wire::ReplyCode::Accepted;
      return reply;
    }
    workers.Reap();
    if (kill(pid, 0) < 0 && errno == ESRCH) break;
    std::this_thread::sleep_for(std::chrono::milliseconds(10));
  }
  // A lost/late acknowledgement must be retried with the same id/spec.
  return BrokerError(wire::ReplyCode::Unavailable);
}

void Broker(const Policy& policy, const fs::path& path, uint32_t uid) {
  Require(uid > 0 && uid < 65534 && policy.isolation == "gvisor", "broker requires a dedicated host UID and gVisor");
  auto exclusive = Lock(fs::path(policy.state_root) / "broker.lock", false);
  Require(exclusive.get() >= 0, "broker already running");
  WatchdogReady(policy);
  BrokerSocket listener(path, uid);
  BrokerWorkers workers(static_cast<size_t>(policy.limits.jobs));
  (void)signal(SIGINT, Interrupt);
  (void)signal(SIGTERM, Interrupt);
  std::cout << "{\"brokerReady\":true}\n" << std::flush;
  while (!cancelled) {
    workers.Reap();
    pollfd poller{listener.get(), POLLIN, 0};
    const int ready = poll(&poller, 1, 100);
    if (ready < 0 && errno == EINTR) continue;
    Check(ready < 0 ? -1 : 0, "poll local broker");
    if (!ready) continue;
    FileDescriptor peer(accept4(listener.get(), nullptr, nullptr, SOCK_CLOEXEC | SOCK_NONBLOCK));
    if (peer.get() < 0 && (errno == EAGAIN || errno == EINTR)) continue;
    Check(peer.get(), "accept local broker peer");
    const auto deadline = io::SteadyClock::now() + std::chrono::seconds(2);
    BrokerReply reply = BrokerError(wire::ReplyCode::Unavailable);
    bool dispatching = false;
    size_t reply_limit = wire::kReplyLimit;
    try {
      if (channel::PeerUid(peer.get()) != uid) reply = BrokerError(wire::ReplyCode::Denied);
      else {
        wire::Header header{};
        channel::Receive(peer.get(), header.data(), header.size(), deadline);
        uint8_t code = 0;
        uint32_t length = 0;
        if (!wire::Decode(header, false, code, length)) reply = BrokerError(wire::ReplyCode::BadRequest);
        else {
          std::string body(length, '\0');
          channel::Receive(peer.get(), body.data(), body.size(), deadline);
          channel::EndOfMessage(peer.get(), deadline);
          dispatching = true;
          reply_limit = wire::ReplyLimit(static_cast<wire::Operation>(code));
          reply = DispatchBroker(policy, static_cast<wire::Operation>(code), body, uid, workers, listener.get(),
                                 peer.get(), exclusive.get());
        }
      }
    } catch (const std::exception&) {
      reply = BrokerError(dispatching ? wire::ReplyCode::Unavailable : wire::ReplyCode::BadRequest);
    }
    try {
      const auto write_end = io::SteadyClock::now() + std::chrono::seconds(1);
      Require(!reply.body.empty() && reply.body.size() <= reply_limit, "invalid broker reply size");
      const auto header =
          wire::Encode(true, static_cast<uint8_t>(reply.code), static_cast<uint32_t>(reply.body.size()));
      channel::Transmit(peer.get(), header.data(), header.size(), write_end);
      channel::Transmit(peer.get(), reply.body.data(), reply.body.size(), write_end);
    } catch (const std::exception&) {
      // Abandon this connection; durable acceptance survives a lost reply.
      peer.reset();
    }
  }
  // Cancel this principal's jobs, including managers orphaned by an older broker.
  for (const auto& job : Jobs(policy)) {
    const auto record = Load(job, policy);
    if (record.owner_uid == uid && !Terminal(record.state)) io::AtomicFile(job / "cancel", "broker-shutdown\n");
  }
}

#endif

void StandardStreams() {
  // Never let private state/lock files occupy a closed standard descriptor.
  // Adopt /dev/null as process-owned stdio; other descriptors remain RAII-owned.
  for (int descriptor = 0; descriptor < 3; ++descriptor) {
    if (fcntl(descriptor, F_GETFD) >= 0) continue;
    Require(errno == EBADF, "cannot inspect standard stream");
    FileDescriptor stream(Check(open("/dev/null", O_RDWR | O_CLOEXEC), "open standard stream"));
    Check(dup2(stream.get(), descriptor), "initialize standard stream");
    Check(fcntl(descriptor, F_SETFD, 0), "retain standard stream");
    if (stream.get() == descriptor) (void)stream.release();
  }
}

int Main(int argc, char** argv) {
  StandardStreams();
  Require(argc >= 3,
          "usage: fortis-sandbox validate SPEC | plan POLICY SPEC | "
          "POLICY init|doctor|summary|report|run|status|list|stop|output|remove|recover [SPEC|ID [POSITION]]");
  if (std::string_view(argv[1]) == "validate") {
    Require(argc == 3, "validate requires one specification");
    const auto spec = ParseSpec(io::Read(argv[2], 16384));
    std::cout << "{\"valid\":true,\"schemaVersion\":" << spec.schema << ",\"id\":" << Quote(spec.id) << "}\n";
    return 0;
  }
  if (std::string_view(argv[1]) == "plan") {
    Require(argc == 4, "plan requires policy and specification");
    const auto policy = ParsePolicy(io::Read(argv[2], 16384));
    const auto spec = ParseSpec(io::Read(argv[3], 16384));
    Validate(spec, policy.limits);
    std::cout << OciConfig(spec, (fs::path(policy.image_root) / spec.image / "rootfs").string(),
                           policy.cgroup_parent + '/' + spec.id + "/payload", policy.uid_base)
              << '\n';
    return 0;
  }
#ifndef __linux__
  throw std::runtime_error("sandbox execution is available only on Linux");
#else
  Require(geteuid() == 0, "sandbox host operations require root");
  TrustedPath(argv[1], false);
  struct stat policy_permissions {};
  Check(stat(argv[1], &policy_permissions), "inspect sandbox policy permissions");
  Require((policy_permissions.st_mode & 0777) == 0600, "sandbox policy must be mode 0600");
  const auto policy = ParsePolicy(io::Read(argv[1], 16384));
  Require(policy.state_root.starts_with("/var/lib/fortis-sandboxes") ||
              policy.state_root.starts_with("/run/fortis-sandboxes"),
          "sandbox state must use the dedicated FortisNet prefix");
  Check(clearenv(), "clear sandbox manager environment");
  Check(setenv("PATH", "/usr/sbin:/usr/bin:/sbin:/bin", 1), "set trusted host path");
  Check(setenv("LANG", "C", 1), "set sandbox manager locale");
  umask(0077);
  (void)signal(SIGPIPE, SIG_IGN);
  const std::string_view operation(argv[2]);
  if (operation == "summary" || operation == "report") {
    // What `fortis sandbox` (summary) and the host's public page (report)
    // show. They are asked for often, so they do not hash the runtime as
    // `doctor` does; `ready` is whether the supervisor's heartbeat is fresh,
    // which is what a start requires. The report names no job: it holds
    // limits, reservations and how many jobs are in each state.
    Require(argc == 3, "summary and report take no job argument");
    Require(geteuid() == 0, "sandbox host operations require root");
    TrustedPath(fs::path(policy.state_root) / "jobs", true);
    bool ready = true;
    try {
      WatchdogReady(policy);
    } catch (const std::exception&) { ready = false; }
    auto admission = Lock(fs::path(policy.state_root) / "admission.lock");
    std::string records;
    std::map<std::string, uint64_t> states;
    const auto used = UsageJson(policy, &records, &states);
    std::cout << "{\"schemaVersion\":1,\"ready\":" << (ready ? "true" : "false")
              << ",\"isolation\":" << Quote(policy.isolation)
              << ",\"bundles\":" << (policy.spool_root.empty() ? "false" : "true")
              << ",\"limits\":" << LimitsJson(policy) << ",\"used\":" << used;
    if (operation == "summary") std::cout << ",\"jobs\":[" << records << ']';
    else {
      std::cout << ",\"states\":{";
      bool first = true;
      for (const auto& [state, count] : states) {
        std::cout << (first ? "" : ",") << Quote(state) << ':' << count;
        first = false;
      }
      std::cout << '}';
    }
    std::cout << "}\n";
    return 0;
  }
  if (operation == "init") {
    Require(argc == 3, "init takes no job argument");
    MakeDirectory(policy.state_root, 0700);
    MakeDirectory(fs::path(policy.state_root) / "jobs", 0700);
    MakeDirectory(fs::path(policy.state_root) / "runtime", 0700);
    MakeDirectory(fs::path(policy.state_root) / "programs", 0700);
    const auto parent = Cgroup(policy);
    TrustedPath(parent.parent_path(), true);
    if (mkdir(parent.c_str(), 0755) < 0 && errno != EEXIST) Check(-1, "create delegated cgroup");
    SetControl(parent / "cgroup.subtree_control", "+cpu +memory +pids");
  }
  Installation(policy);
  if (operation == "init" || operation == "doctor") {
    Require(argc == 3, "doctor takes no job argument");
    std::cout << "{\"ready\":true,\"platform\":\"linux\",\"cgroupVersion\":2,\"isolation\":" << Quote(policy.isolation)
              << ",\"runtimeSha256\":" << Quote(policy.runtime_sha256) << "}\n";
  } else if (operation == "run") {
    Require(argc == 4, "run requires one specification");
    (void)signal(SIGINT, Interrupt);
    (void)signal(SIGTERM, Interrupt);
    WatchdogReady(policy);
    Recover(policy);
    return Run(policy, ParseSpec(io::Read(argv[3], 16384)));
  } else if (operation == "broker") {
    Require(argc == 5, "broker requires socket path and authorized UID");
    Broker(policy, argv[3], static_cast<uint32_t>(io::Integer(argv[4], 65533)));
  } else if (operation == "supervise") {
    Require(argc == 3, "supervise takes no job argument");
    Supervise(policy);
  } else if (operation == "recover") {
    Require(argc == 3, "recover takes no job argument");
    Recover(policy);
  } else if (operation == "list") {
    Require(argc == 3, "list takes no job argument");
    auto admission = Lock(fs::path(policy.state_root) / "admission.lock");
    std::cout << '[';
    bool first = true;
    for (const auto& job : Jobs(policy)) {
      if (!first) std::cout << ',';
      first = false;
      std::cout << RecordJson(Load(job, policy));
    }
    std::cout << "]\n";
  } else if (operation == "output") {
    // Kept output from a stream position (default 0) to the end, raw, on standard output.
    Require((argc == 4 || argc == 5) && Identifier(argv[3]), "valid sandbox ID required");
    const auto job = fs::path(policy.state_root) / "jobs" / argv[3];
    (void)Load(job, policy);
    uint64_t position = argc == 5 ? io::Integer(argv[4]) : 0;
    for (;;) {
      const auto slice = ReadOutput(job, position, wire::kOutputChunk);
      if (slice.data.empty()) break;
      WriteAll(STDOUT_FILENO, slice.data.data(), slice.data.size());
      position = slice.to;
    }
  } else if (operation == "remove") {
    Require(argc == 4 && Identifier(argv[3]), "valid sandbox ID required");
    const auto job = fs::path(policy.state_root) / "jobs" / argv[3];
    auto admission = Lock(fs::path(policy.state_root) / "admission.lock");
    Require(Terminal(Load(job, policy).state), "only a finished sandbox job can be removed");
    auto owner = Lock(job / "owner.lock", false);
    Require(owner.get() >= 0, "the job's manager is still running");
    RemoveJob(job);
    std::cout << "{\"removed\":true}\n";
  } else if (operation == "status" || operation == "stop") {
    Require(argc == 4 && Identifier(argv[3]), "valid sandbox ID required");
    const auto job = fs::path(policy.state_root) / "jobs" / argv[3];
    auto record = Load(job, policy);
    if (operation == "stop" && !Terminal(record.state)) {
      io::AtomicFile(job / "cancel", "cancel\n");
      Recover(policy, argv[3]);
      record = Load(job, policy);
    }
    std::cout << RecordJson(record) << '\n';
  } else Require(false, "unknown sandbox operation");
  return 0;
#endif
}
}  // namespace
}  // namespace fortis::host::sandbox

int main(int argc, char** argv) {
  try {
    return fortis::host::sandbox::Main(argc, argv);
  } catch (const std::exception& error) {
    std::cerr << "sandbox operation refused: " << error.what() << '\n';
    return 2;
  }
}
