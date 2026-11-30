#include "wireguard_stats.h"

#include <algorithm>
#include <cassert>

int main() {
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
}
