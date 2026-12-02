#include "sandbox_spec.h"

#include <cassert>
#include <functional>
#include <limits>
#include <stdexcept>
#include <thread>
#include <utility>

using namespace fortis::host::sandbox;
namespace {
const std::string kRequest = R"({"schemaVersion":1,"id":"job-a","image":"approved","args":["/bin/probe","hello"]})";
const std::string kPolicy = R"({"schemaVersion":1,"runtimeSha256":")" + std::string(64, 'a') + "\"}";
void Refused(const std::function<void()>& operation) {
  bool refused = false;
  try {
    operation();
  } catch (const std::runtime_error&) { refused = true; }
  assert(refused);
}
std::string Field(const std::string& extra) { return kRequest.substr(0, kRequest.size() - 1) + ',' + extra + '}'; }
}  // namespace
int main() try {
  auto spec = ParseSpec(std::string(kRequest));
  auto moved = std::move(spec);
  assert(moved.id == "job-a" && moved.args[1] == "hello");
  auto policy = ParsePolicy(std::string(kPolicy));
  assert(ParsePolicy(PolicyIdentity(policy)).runtime_sha256 == policy.runtime_sha256);
  Validate(moved, policy.limits);
  assert(SpecIdentity(ParseSpec(SpecIdentity(moved))) == SpecIdentity(moved));
  auto different = moved;
  different.args.push_back("changed");
  assert(SpecIdentity(different) != SpecIdentity(moved));
  // Version 2: the caller's bundle, a work disk and the output modes. A
  // version 1 request keeps the identity, and so the hash, it always had.
  assert(
      SpecIdentity(moved) ==
      R"({"schemaVersion":1,"id":"job-a","image":"approved","args":["/bin/probe","hello"],"cpuLimitMillicores":1000,)"
      R"("memoryLimitMiB":256,"maxProcesses":64,"timeoutSeconds":60,"scratchLimitMiB":64,"outputLimitBytes":1048576})");
  const std::string hash(64, 'b');
  const auto second = [&](const std::string& extra) {
    return R"({"schemaVersion":2,"id":"job-b","image":"approved","args":["/bundle"])" +
           (extra.empty() ? "" : "," + extra) + "}";
  };
  auto roomy = policy.limits;
  roomy.bundle_mib = 8;
  roomy.work_mib = 64;
  roomy.disk_mib = 128;
  const auto full = ParseSpec(second("\"bundleSha256\":\"" + hash +
                                     R"(","bundleMiB":4,"workMiB":32,"outputMode":"rolling",)"
                                     R"("outputRateBytesPerSecond":4096)"));
  assert(full.schema == 2 && full.bundle_sha256 == hash && full.bundle_mib == 4 && full.work_mib == 32 &&
         full.output_mode == OutputMode::kRolling && full.output_rate == 4096);
  Validate(full, roomy);
  // Disk: bundle, work and two rolling output files of 1 MiB.
  assert(DiskReservation(full) == 4 + 32 + 2 && DiskReservation(moved) == 1);
  assert(SpecIdentity(ParseSpec(SpecIdentity(full))) == SpecIdentity(full));
  assert(SpecIdentity(ParseSpec(second(""))) != SpecIdentity(ParseSpec(second("\"workMiB\":8"))));
  // A host that has not switched the features on refuses them.
  Refused([&] { Validate(full, policy.limits); });
  for (const auto* extra : {"\"bundleSha256\":\"\"", "\"bundleSha256\":\"abc\"", "\"bundleMiB\":1", "\"workMiB\":7",
                            "\"workMiB\":16385", "\"outputMode\":\"ring\"", "\"outputRateBytesPerSecond\":1023",
                            "\"outputRateBytesPerSecond\":16777217", "\"bundlePath\":\"/etc\""})
    Refused([&] { (void)ParseSpec(second(extra)); });
  Refused([&] { (void)ParseSpec(second("\"bundleSha256\":\"" + std::string(64, 'B') + "\",\"bundleMiB\":1")); });
  Refused([&] { (void)ParseSpec(second("\"bundleSha256\":\"" + hash + "\"")); });
  Refused([&] { (void)ParseSpec(second("\"bundleSha256\":\"" + hash + "\",\"bundleMiB\":1025")); });
  // The new fields belong to version 2 only, whatever the order of fields.
  for (const auto* extra : {"\"workMiB\":8", "\"outputMode\":\"capped\"", "\"outputRateBytesPerSecond\":0"})
    Refused([&] { (void)ParseSpec(Field(extra)); });
  const auto mounted = OciConfig(full, "/approved/rootfs", "/fortis-sandboxes/job/payload", policy.uid_base,
                                 "/state/jobs/job-b/bundle", "/state/jobs/job-b/work");
  assert(
      mounted.find(
          R"({"destination":"/bundle","type":"bind","source":"/state/jobs/job-b/bundle","options":["bind","ro","nosuid","nodev"]})") !=
      std::string::npos);
  assert(
      mounted.find(
          R"({"destination":"/work","type":"bind","source":"/state/jobs/job-b/work","options":["bind","rw","nosuid","nodev"]})") !=
      std::string::npos);
  Refused([&] { (void)OciConfig(full, "/approved/rootfs", "/a", policy.uid_base, "", "/state/work"); });
  Refused([&] { (void)OciConfig(moved, "/approved/rootfs", "/a", policy.uid_base, "/state/bundle", ""); });
  Refused([&] { (void)OciConfig(full, "/approved/rootfs", "/a", policy.uid_base, "relative", "/state/work"); });
  const auto disks = ParsePolicy(
      kPolicy.substr(0, kPolicy.size() - 1) +
      R"(,"spoolRoot":"/var/lib/spool","maxBundleMiB":8,"maxWorkMiB":64,"diskBudgetMiB":128,"retainJobs":10})");
  assert(disks.spool_root == "/var/lib/spool" && disks.limits.work_mib == 64 && disks.retain_jobs == 10);
  assert(PolicyIdentity(ParsePolicy(PolicyIdentity(disks))) == PolicyIdentity(disks));
  // An HTTP endpoint: a version 2 field that the host must allow, with a
  // socket directory mounted where nothing can be executed.
  const auto served = ParseSpec(second("\"httpEndpoint\":true"));
  assert(served.http_endpoint && !ParseSpec(second("\"httpEndpoint\":false")).http_endpoint);
  assert(SpecIdentity(ParseSpec(second("\"httpEndpoint\":false"))) == SpecIdentity(ParseSpec(second(""))));
  assert(SpecIdentity(served) != SpecIdentity(ParseSpec(second(""))) &&
         SpecIdentity(ParseSpec(SpecIdentity(served))) == SpecIdentity(served));
  Refused([&] { Validate(served, roomy); });
  roomy.endpoints = true;
  Validate(served, roomy);
  for (const auto* extra : {"\"httpEndpoint\":1", "\"httpEndpoint\":\"true\"", "\"httpEndpoint\":null"})
    Refused([&] { (void)ParseSpec(second(extra)); });
  Refused([&] { (void)ParseSpec(Field("\"httpEndpoint\":true")); });
  const auto socket = OciConfig(served, "/approved/rootfs", "/fortis-sandboxes/job/payload", policy.uid_base, "", "",
                                "/run/fortis-sandbox/apps/job-b");
  assert(socket.find(R"({"destination":"/run/app","type":"bind","source":"/run/fortis-sandbox/apps/job-b",)"
                     R"("options":["bind","rw","nosuid","nodev","noexec"]})") != std::string::npos);
  assert(socket.find(R"("user":{"uid":1000,"gid":1000,"umask":0})") != std::string::npos);
  assert(mounted.find("umask") == std::string::npos && mounted.find("/run/app") == std::string::npos);
  Refused([&] { (void)OciConfig(served, "/approved/rootfs", "/a", policy.uid_base, "", "", ""); });
  Refused([&] { (void)OciConfig(moved, "/approved/rootfs", "/a", policy.uid_base, "", "", "/run/apps/x"); });
  const auto endpoints = ParsePolicy(kPolicy.substr(0, kPolicy.size() - 1) +
                                     R"(,"spoolRoot":"/var/lib/spool","maxBundleMiB":8,"diskBudgetMiB":64,)"
                                     R"("endpointRoot":"/run/fortis-sandbox/apps","programStoreMiB":256})");
  assert(endpoints.limits.endpoints && endpoints.endpoint_root == "/run/fortis-sandbox/apps" &&
         endpoints.program_store_mib == 256 && !policy.limits.endpoints);
  assert(PolicyIdentity(ParsePolicy(PolicyIdentity(endpoints))) == PolicyIdentity(endpoints));
  for (const auto* value : {"", "../escape", "Upper", "a/b", "a.b", "1a", "a_b"}) assert(!Identifier(value));
  assert(Identifier("a") && Identifier(std::string(48, 'a')) && !Identifier(std::string(49, 'a')));
  for (const auto* json : {"", "[]", "{}", "{", "null", "true", "1", "{\"schemaVersion\":2}"})
    Refused([&] { (void)ParseSpec(json); });
  for (const auto* extra :
       {"\"id\":\"duplicate\"", "\"env\":[]", "\"mounts\":[]", "\"network\":true", "\"isolation\":\"process\"",
        "\"cpuLimitMillicores\":0", "\"cpuLimitMillicores\":1.5", "\"cpuLimitMillicores\":1e3",
        "\"cpuLimitMillicores\":-1", "\"cpuLimitMillicores\":18446744073709551616", "\"memoryLimitMiB\":63",
        "\"memoryLimitMiB\":65537", "\"maxProcesses\":0", "\"maxProcesses\":1025", "\"timeoutSeconds\":0",
        "\"timeoutSeconds\":86401", "\"scratchLimitMiB\":257", "\"outputLimitBytes\":1023",
        "\"outputLimitBytes\":16777217"})
    Refused([&] { (void)ParseSpec(Field(extra)); });
  Refused([&] { (void)ParseSpec(kRequest + "x"); });
  Refused([&] { (void)ParseSpec(std::string(16385, ' ')); });
  auto nul = kRequest;
  nul.replace(nul.find("hello"), 5, "\\u0000");
  Refused([&] { (void)ParseSpec(nul); });
  auto unicode = kRequest;
  unicode.replace(unicode.find("hello"), 5, "caf\\u00e9");
  assert(ParseSpec(unicode).args[1] == "caf\xc3\xa9");
  assert(Quote("a\n\"\\") == "\"a\\u000a\\\"\\\\\"");
  Refused([] { (void)Quote(std::string_view("a\0b", 3)); });
  for (const auto* invalid : {"\xc0\xaf", "\xed\xa0\x80", "\xf4\x90\x80\x80", "\xc3"})
    Refused([&] { (void)Quote(invalid); });
  auto boundary = moved;
  boundary.cpu_millicores = 10;
  boundary.memory_mib = 64;
  boundary.scratch_mib = 64;
  boundary.processes = 1;
  boundary.timeout_seconds = 1;
  boundary.output_bytes = 1024;
  Validate(boundary, policy.limits);
  boundary.args.assign(64, std::string(128, 'a'));
  boundary.args[0][0] = '/';
  Validate(boundary, policy.limits);
  boundary.args.back() += 'x';
  Refused([&] { Validate(boundary, policy.limits); });
  boundary = moved;
  boundary.args[0] = "relative";
  Refused([&] { Validate(boundary, policy.limits); });
  boundary = moved;
  boundary.args = {"/bin/probe", std::string(4097, 'a')};
  Refused([&] { Validate(boundary, policy.limits); });
  boundary = moved;
  boundary.cpu_millicores = std::numeric_limits<uint64_t>::max();
  Refused([&] { Validate(boundary, policy.limits); });
  for (const auto* extra :
       {"\"runtime\":\"relative\"", "\"runtime\":\"/a/../b\"", "\"runtime\":\"/a//b\"", "\"runtime\":\"/a/.\"",
        "\"isolation\":\"unsafe\"", "\"maxJobs\":33", "\"uidBase\":4294967295", "\"uidBase\":0", "\"unexpected\":0",
        "\"maxBundleMiB\":8", "\"spoolRoot\":\"/var/lib/spool\"", "\"spoolRoot\":\"relative\",\"maxBundleMiB\":8",
        "\"maxWorkMiB\":64", "\"maxWorkMiB\":4,\"diskBudgetMiB\":64", "\"retainJobs\":97", "\"diskBudgetMiB\":1048577",
        "\"endpointRoot\":\"apps\"", "\"programStoreMiB\":64", "\"programStoreMiB\":1048577"}) {
    const auto json = kPolicy.substr(0, kPolicy.size() - 1) + ',' + extra + '}';
    Refused([&] { (void)ParsePolicy(json); });
  }
  const auto config = OciConfig(moved, "/approved/rootfs", "/fortis-sandboxes/job/payload", policy.uid_base);
  assert(config.find("\"readonly\":true") != std::string::npos);
  assert(config.find("\"noNewPrivileges\":true") != std::string::npos);
  assert(config.find("SCMP_ACT_ERRNO") != std::string::npos);
  Refused([&] { (void)OciConfig(moved, "relative", "/a", policy.uid_base); });
  Refused([&] { (void)OciConfig(moved, "/root", "/", policy.uid_base); });
  Refused([&] { (void)OciConfig(moved, "/root", "/a", UINT32_MAX); });
  std::vector<std::thread> readers;
  for (unsigned i = 0; i < 8; ++i)
    readers.emplace_back([&] {
      for (unsigned j = 0; j < 100; ++j) assert(ParseSpec(kRequest).args == moved.args);
    });
  for (auto& reader : readers) reader.join();
}

catch (...) {
  return 2;
}
