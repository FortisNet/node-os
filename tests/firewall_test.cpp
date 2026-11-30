#include "firewall.h"
#include "native_control_support.h"
#include <cassert>
#include <cstdio>
#include <exception>
#include <sys/socket.h>

using fortis::host::FileDescriptor;
using namespace fortis::host::updates;

namespace {
constexpr uint64_t kWindowMs = 900000;
constexpr uint64_t kNow = kWindowMs + 1000;
constexpr std::string_view kRequest = "192.0.2.42 GET 200 /api/v1/wallet";

class AuditFixture {
 public:
  AuditFixture() {
    int sockets[2];
    const int result = socketpair(AF_UNIX, SOCK_DGRAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0, sockets);
    assert(result == 0);
    reader_.reset(sockets[0]);
    writer_.reset(sockets[1]);
  }

  void Record(uint64_t now, std::string_view event, size_t count = 1) {
    for (size_t i = 0; i < count; ++i) {
      const ssize_t sent = send(writer_.get(), event.data(), event.size(), 0);
      assert(sent == static_cast<ssize_t>(event.size()));
      if (i % 16 == 15) audit.Drain(reader_.get(), now);
    }
    audit.Drain(reader_.get(), now);
  }

  void Publish(const fs::path& directory, uint64_t now) {
    const auto snapshot = audit.Snapshot(now);
    assert(snapshot);
    WriteFirewallSnapshot(directory, now, snapshot->json, snapshot->html);
  }

  FirewallAudit audit;

 private:
  FileDescriptor reader_, writer_;
};

uint64_t Number(const Json& json, const char* key) { return json.Unsigned(json.Field(json.Root(), key)); }

std::vector<uint32_t> Items(const Json& json, const char* key) {
  const auto field = json.Field(json.Root(), key);
  assert(json.Is(field, fortis::codec::BoundedJsonType::kArray));
  std::vector<uint32_t> items;
  for (auto child = json.Get().token(field)->first_child; child != fortis::codec::kBoundedJsonNoToken;
       child = json.Get().token(child)->next_sibling) {
    items.push_back(child);
  }
  return items;
}

std::string PublicHash(const fs::path& directory) {
  const Json report(Read(directory / "firewall.json", 32768));
  const auto sources = Items(report, "sources");
  assert(sources.size() == 1);
  const auto hash = report.String(report.Field(sources.front(), "sourceHash"));
  assert(hash.size() == 24 && hash.find_first_not_of("0123456789abcdef") == std::string::npos);
  return hash;
}

void HashRotationAndRetention(const fs::path& directory) {
  AuditFixture fixture;
  fixture.Record(kNow, kRequest, 24);
  fixture.Publish(directory, kNow);
  const auto first = PublicHash(directory);
  fixture.Publish(directory, kNow + 6000);
  assert(PublicHash(directory) == first);

  fixture.Record(kNow + kWindowMs, kRequest, 24);
  fixture.Publish(directory, kNow + kWindowMs);
  assert(PublicHash(directory) != first);
  const Json beforeExpiry(fixture.audit.PrivateReport("", 0, kNow + 2 * kWindowMs - 1));
  assert(Number(beforeExpiry, "retained") == 24);
  const Json expired(fixture.audit.PrivateReport("", 0, kNow + 2 * kWindowMs));
  assert(Number(expired, "retained") == 0);

  fixture.Record(kNow + 2 * kWindowMs, kRequest, 17000);
  const Json capped(fixture.audit.PrivateReport("", 0, kNow + 2 * kWindowMs));
  assert(Number(capped, "retained") == 16384);
  assert(Number(capped, "historyEvictionsSinceKeeperStart") == 616);
}

void RejectMalformedEvents() {
  AuditFixture fixture;
  const std::string oversized = std::string(kRequest) + std::string(256, ' ');
  const std::string_view invalid[] = {
      "invalid-ip GET 200 /api/v1/wallet",
      "192.0.2.42 TRACE 200 /api/v1/wallet",
      "192.0.2.42 GET 600 /api/v1/wallet",
      "192.0.2.42 GET 20x /api/v1/wallet",
      "192.0.2.42 GET 200",
      "192.0.2.42 GET 200 /api/v1/wallet?private=value",
      "192.0.2.42 GET 200 /api/v1/wallet extra",
      oversized,
  };
  for (const auto event : invalid) fixture.Record(kNow, event);
  fixture.Record(kNow, "2001:0DB8:0:0:0:0:0:42 HEAD 404 unmatched");

  const Json summary(fixture.audit.PrivateReport("", 0, kNow));
  assert(Number(summary, "rejectedAuditEvents") == std::size(invalid));
  assert(Number(summary, "retained") == 1);
  const Json detail(fixture.audit.PrivateReport("2001:db8::42", 0, kNow));
  assert(detail.String(detail.Field(detail.Root(), "address")) == "2001:db8::42");
  const auto requests = Items(detail, "requests");
  assert(requests.size() == 1);
  assert(detail.String(detail.Field(requests.front(), "method")) == "HEAD");
  assert(detail.Unsigned(detail.Field(requests.front(), "status")) == 404);
}

void PrivateCursorExcludesNewAndUnrelatedRequests() {
  AuditFixture fixture;
  fixture.Record(kNow, "192.0.2.42 GET 200 /oldest");
  fixture.Record(kNow, "192.0.2.77 GET 200 /unrelated");
  fixture.Record(kNow, "192.0.2.42 GET 202 /cursor-boundary");
  fixture.Record(kNow, kRequest, 255);

  const Json first(fixture.audit.PrivateReport("192.0.2.42", 0, kNow));
  const auto firstRequests = Items(first, "requests");
  assert(firstRequests.size() == 256);
  assert(first.String(first.Field(firstRequests.back(), "route")) == "/cursor-boundary");
  const auto cursor = Number(first, "nextBefore");
  assert(cursor != 0);

  fixture.Record(kNow + 1, "192.0.2.42 GET 200 /new");
  const Json second(fixture.audit.PrivateReport("192.0.2.42", cursor, kNow + 1));
  const auto secondRequests = Items(second, "requests");
  assert(secondRequests.size() == 1);
  assert(second.String(second.Field(secondRequests.front(), "route")) == "/oldest");
  assert(Number(second, "nextBefore") == 0);
}

void PublicReportSuppressesAndRoundsSources(const fs::path& directory) {
  AuditFixture fixture;
  fixture.Record(kNow, kRequest, 23);
  fixture.Record(kNow, "192.0.2.42 GET 503 /api/v1/wallet");
  fixture.Record(kNow, "192.0.2.13 GET 429 /low-volume", 19);
  fixture.Record(kNow, "127.0.0.1 GET 503 /loopback", 24);
  fixture.Record(kNow, "::1 GET 503 /loopback", 24);
  fixture.Publish(directory, kNow);

  const auto body = Read(directory / "firewall.json", 32768);
  const auto html = Read(directory / "firewall.html", 32768);
  for (const auto privateValue :
       {"192.0.2.42", "192.0.2.13", "127.0.0.1", "::1", "/api/v1/wallet", "/low-volume", "/loopback"}) {
    assert(body.find(privateValue) == std::string::npos);
    assert(html.find(privateValue) == std::string::npos);
  }

  const Json report(body);
  const auto sources = Items(report, "sources");
  assert(sources.size() == 1);
  assert(report.Unsigned(report.Field(sources.front(), "requestsRoundedDown")) == 20);
  assert(html.find(PublicHash(directory)) != std::string::npos);
  assert(Number(report, "requestsObserved") == 43);
  assert(Number(report, "http429Or503") == 20);

  const Json summary(fixture.audit.PrivateReport("", 0, kNow));
  assert(Number(summary, "retained") == 91);
  assert(Items(summary, "sources").size() == 4);
}
void PublicTotalsOutliveHistory(const fs::path& directory) {
  AuditFixture fixture;
  fixture.Record(kNow, "192.0.2.42 GET 429 /api/v1/wallet", 25);
  fixture.Record(kNow + 1, kRequest, 17000);
  fixture.Publish(directory, kNow + 1);
  const Json busy(Read(directory / "firewall.json", 32768));
  assert(Number(busy, "requestsObserved") == 17025);
  assert(Number(busy, "http429Or503") == 25);
  assert(Number(busy, "historyEvictionsSinceKeeperStart") == 641);
  fixture.Record(kNow + kWindowMs, kRequest);
  fixture.Publish(directory, kNow + kWindowMs);
  const Json next(Read(directory / "firewall.json", 32768));
  assert(Number(next, "requestsObserved") == 1 && Number(next, "http429Or503") == 0);
}

void SourceCapacityDoesNotDropAggregateCounts(const fs::path& directory) {
  AuditFixture fixture;
  for (unsigned i = 0; i < 4096; ++i)
    fixture.Record(kNow, "198.18." + std::to_string(i / 256) + "." + std::to_string(i % 256) + " GET 200 /");
  fixture.Record(kNow, kRequest, 30);
  fixture.Record(kNow, "198.18.0.0 GET 200 /", 24);
  fixture.Publish(directory, kNow);
  const Json report(Read(directory / "firewall.json", 32768));
  assert(Number(report, "requestsObserved") == 4150);
  assert(Number(report, "sourceEventsUnattributed") == 30);
  const auto sources = Items(report, "sources");
  assert(sources.size() == 1);
  assert(report.Unsigned(report.Field(sources.front(), "requestsRoundedDown")) == 25);
}

void SenderCountersSurviveSocketReplacement(const fs::path& directory) {
  AuditFixture fixture;
  fixture.Record(kNow, "@stats 5 10 15");
  fixture.Record(kNow, "@stats 5 10 15");  // Replayed samples must not inflate totals.
  fixture.Record(kNow, "@stats 4 9 14");   // Regressions on the same socket are invalid.
  fixture.Record(kNow, "@stats 5 10 15 extra");
  fixture.Record(kNow, "@stats 18446744073709551616 10 15");
  fixture.Publish(directory, kNow);
  const Json first(Read(directory / "firewall.json", 32768));
  assert(Number(first, "auditDropsSinceKeeperStart") == 5);
  assert(Number(first, "early429SinceKeeperStart") == 10);
  assert(Number(first, "early503SinceKeeperStart") == 15);
  assert(Number(first, "nodeCountersObservedAtMs") == kNow);
  assert(Number(first, "requestsObserved") == 0);

  fixture.audit.NewSender();
  fixture.Publish(directory, kNow + 5000);
  const Json awaiting(Read(directory / "firewall.json", 32768));
  assert(awaiting.Is(awaiting.Field(awaiting.Root(), "nodeCountersAvailable"), fortis::codec::BoundedJsonType::kFalse));
  assert(
      awaiting.Is(awaiting.Field(awaiting.Root(), "nodeCountersObservedAtMs"), fortis::codec::BoundedJsonType::kNull));
  fixture.Record(kNow + 6000, "@stats 1 2 3");
  fixture.Publish(directory, kNow + 10000);
  const Json next(Read(directory / "firewall.json", 32768));
  assert(Number(next, "auditDropsSinceKeeperStart") == 6);
  assert(Number(next, "early429SinceKeeperStart") == 12);
  assert(Number(next, "early503SinceKeeperStart") == 18);
  const Json privateReport(fixture.audit.PrivateReport("", 0, kNow + 10000));
  assert(Number(privateReport, "rejectedAuditEvents") == 3 && Number(privateReport, "retained") == 0);
}
}  // namespace

int main() try {
  char path[] = "/tmp/fortis-firewall-test-XXXXXX";
  const char* directoryName = mkdtemp(path);
  assert(directoryName);
  const fs::path directory(directoryName);
  HashRotationAndRetention(directory);
  RejectMalformedEvents();
  PrivateCursorExcludesNewAndUnrelatedRequests();
  PublicReportSuppressesAndRoundsSources(directory);
  PublicTotalsOutliveHistory(directory);
  SourceCapacityDoesNotDropAggregateCounts(directory);
  SenderCountersSurviveSocketReplacement(directory);
  fs::remove_all(directory);
} catch (const std::exception& error) {
  std::fprintf(stderr, "firewall test failed: %s\n", error.what());
  return 1;
}
