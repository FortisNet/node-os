#pragma once

#include <cstdint>
#include <string>
#include <string_view>
#include <vector>

namespace fortis::host::sandbox {

/// What happens when a job writes more than its output limit.
enum class OutputMode : uint8_t {
  kCapped,   ///< The job is stopped and its state becomes output_limit.
  kRolling,  ///< The newest output is kept; older output is dropped.
};

/** A caller-owned, versioned execution request. No parsed-input borrows survive.
 * Environment overrides, host mounts, network access and privileged execution
 * are deliberately absent. Requests cannot select a weaker runtime.
 *
 * Version 2 adds the members after `schema`. A version 1 request leaves them
 * at their defaults, and its identity (SpecIdentity) is the same as before
 * version 2 existed.
 */
struct Spec {
  std::string id;
  std::string image;
  std::vector<std::string> args;
  uint64_t cpu_millicores = 1000;
  uint64_t memory_mib = 256;
  uint64_t processes = 64;
  uint64_t timeout_seconds = 60;
  uint64_t scratch_mib = 64;
  uint64_t output_bytes = 1024 * 1024;
  uint64_t schema = 1;
  /// SHA-256 of the caller's one application file, mounted read-only at /bundle. Empty: none.
  std::string bundle_sha256;
  /// The largest bundle accepted for this job; disk is reserved for it. Zero without a bundle.
  uint64_t bundle_mib = 0;
  /// Size of the disk-backed /work directory. Zero: none.
  uint64_t work_mib = 0;
  OutputMode output_mode = OutputMode::kCapped;
  /// Output above this rate blocks the job's writes. Zero: no limit.
  uint64_t output_rate = 0;
  /// The job may listen on the Unix socket /run/app/http.sock, which the authorized caller can connect to.
  bool http_endpoint = false;
};

/** Operator ceilings. Accounting reserves each job's maximum, not observed use.
 * All instances sharing a state directory must use the same policy.
 */
struct Limits {
  uint64_t jobs = 8;
  uint64_t cpu_millicores = 4000;
  uint64_t memory_mib = 4096;
  uint64_t processes = 256;
  uint64_t timeout_seconds = 3600;
  uint64_t scratch_mib = 512;
  uint64_t output_bytes = 1024 * 1024;
  /// Zero switches the feature off: no bundles, no /work.
  uint64_t bundle_mib = 0;
  uint64_t work_mib = 0;
  /// Disk reserved by all unfinished jobs together: bundle, /work and output.
  uint64_t disk_mib = 0;
  /// Whether a job may have an HTTP endpoint: the policy names a directory for the sockets.
  bool endpoints = false;
};

/// The smallest /work, and the smallest and largest output rate limit.
inline constexpr uint64_t kMinWorkMiB = 8;
inline constexpr uint64_t kMinOutputRate = 1024;
inline constexpr uint64_t kMaxOutputRate = 16 * 1024 * 1024;
/// Finished jobs and unfinished jobs together never exceed this many records.
inline constexpr uint64_t kHistoryCapacity = 128;

/** Root-owned installation policy, never supplied by an agent. The runtime's
 * exact executable hash is pinned; gVisor is the default isolation class.
 * UID/GID ranges must be exclusively reserved for this installation.
 */
struct Policy {
  std::string state_root = "/var/lib/fortis-sandboxes";
  std::string image_root = "/opt/fortis-sandboxes/images";
  std::string runtime = "/usr/local/bin/runsc";
  std::string runtime_sha256;
  std::string isolation = "gvisor";
  std::string cgroup_parent = "/fortis-sandboxes";
  uint32_t uid_base = 1048576;
  /// Where the authorized caller leaves bundles, one file named after the job. Empty: bundles are off.
  std::string spool_root;
  /// Finished jobs kept for status and output; older ones are deleted when a job is admitted.
  uint64_t retain_jobs = 64;
  /** Where each job with an HTTP endpoint gets a directory for its socket. Root
   * owns it and only the authorized caller's group may enter it. Empty: endpoints are off.
   */
  std::string endpoint_root;
  /** Program files are kept under their hash after the job that brought them,
   * up to this many MiB, so a later job that names a stored hash needs no
   * upload. Zero: a file is deleted when no job uses it any more.
   */
  uint64_t program_store_mib = 0;
  Limits limits;
};

/** Parse a strict bounded request; rejects unknown/duplicate fields and overflow.
 * Throws runtime_error on invalid input. Thread-safe with distinct input owners;
 * returned strings/vectors own their bytes, including when input is temporary.
 */
Spec ParseSpec(std::string_view json);
/// Parse strict operator policy with fixed upper ceilings; owns all returned data.
Policy ParsePolicy(std::string_view json);
/// Canonical owned request identity for hashing; includes arguments and must stay private.
std::string SpecIdentity(const Spec& spec);
/// Canonical private installation identity; no workload arguments or credentials.
std::string PolicyIdentity(const Policy& policy);
/// Validate identifiers, command and all ceilings without modifying either value.
void Validate(const Spec& spec, const Limits& limits);
/// Disk a job reserves from Limits::disk_mib: bundle, /work and its output files, in MiB.
uint64_t DiskReservation(const Spec& spec);
/// A lowercase ASCII identifier, 1–48 characters, beginning with a letter.
bool Identifier(std::string_view value);
/// Quote one JSON string without retaining the input. Throws on embedded NUL or invalid UTF-8.
std::string Quote(std::string_view value);

/** Produce an owned OCI configuration for a root-owned approved root filesystem.
 * The runtime must apply the complete configuration before executing the payload.
 * uid_base selects a disjoint 65,536-ID user namespace; cgroup is host-managed.
 * No shell, command execution, filesystem reads or shared state are involved.
 */
std::string OciConfig(const Spec& spec, std::string_view rootfs, std::string_view cgroup, uint32_t uid_base);
/** The same, with the host files this job mounts: `bundle` (a regular file,
 * read-only at /bundle) and `work` (a directory, read-write at /work). An
 * empty path leaves that mount out. Both must be absolute, host-created paths.
 * `endpoint`, a directory the job's user owns, is mounted read-write at
 * /run/app for a job with an HTTP endpoint; nothing in it can be executed.
 */
std::string OciConfig(const Spec& spec, std::string_view rootfs, std::string_view cgroup, uint32_t uid_base,
                      std::string_view bundle, std::string_view work, std::string_view endpoint = {});

}  // namespace fortis::host::sandbox
