#include "maintenance_cache.h"

#include <cassert>
#include <cstdio>
#include <exception>

using fortis::host::MaintenanceCache;
using namespace std::chrono_literals;

int main() try {
  const MaintenanceCache::Clock::time_point now{};
  constexpr std::string_view host = "node.example";
  constexpr std::string_view request = "GET /node-features.json HTTP/1.1\r\nHost: node.example\r\n\r\n";
  const MaintenanceCache::Response ok{200, "application/json; charset=utf-8", "public, max-age=60",
                                      "{\"features\":[]}"};

  auto snapshot = MaintenanceCache::Capture(ok, host, now);
  assert(snapshot && snapshot->expires == now + 3s);
  const auto first = MaintenanceCache::Find(snapshot, request, host, now + 1s);
  assert(first && first->body == ok.body && first->age == 1s);
  constexpr std::string_view other_request = "GET /node-features.json HTTP/1.1\r\nHost: other.example\r\n\r\n";
  assert(!MaintenanceCache::Find(snapshot, other_request, "other.example", now + 1s));
  assert(MaintenanceCache::Find(snapshot, request, host, now + 2999ms));
  assert(!MaintenanceCache::Find(snapshot, request, host, now + 3s));
  assert(!MaintenanceCache::Find(snapshot, request, host, now + 5s));
  assert(!MaintenanceCache::Expire(snapshot, now + 2999ms));
  assert(MaintenanceCache::Expire(snapshot, now + 3s) && !snapshot);
  assert(!MaintenanceCache::Expire(snapshot, now + 3s));
  using Outcome = MaintenanceCache::Outcome;
  assert(MaintenanceCache::Lookup(nullptr, request, host, now) == Outcome::kMiss);
  assert(MaintenanceCache::Lookup(nullptr, "POST / HTTP/1.1\r\nHost: node.example\r\n\r\n", host, now) ==
         Outcome::kBypass);
  assert(MaintenanceCache::kDefaultConnections == 10240);
  assert(MaintenanceCache::ResponderMemoryLimit(10240) == 1312ULL * 1024 * 1024);
  assert(MaintenanceCache::ResponderMemoryLimit(64) == 40ULL * 1024 * 1024);
  constexpr uint64_t mib = 1024 * 1024;
  constexpr auto constrained = MaintenanceCache::CapacityFor(10240, 100 * mib);
  static_assert(constrained.budget_bytes() == 50 * mib && constrained.connections == 144);
  static_assert(MaintenanceCache::CapacityFor(64, 100 * mib).budget_bytes() == 40 * mib);
  static_assert(MaintenanceCache::CapacityFor(10240, 64 * mib).connections == 0);
  static_assert(MaintenanceCache::CapacityFor(10240, 64 * mib + 2 * 128 * 1024 - 1).budget_bytes() == 0);
  static_assert(MaintenanceCache::CapacityFor(10240, 64 * mib + 2 * 128 * 1024).connections == 1);
  static_assert(MaintenanceCache::CapacityFor(10240, 0).budget_bytes() == 0);

  for (const std::string_view header :
       {"Authorization: Bearer secret", "Cookie: session=secret", "Cache-Control: no-cache", "cAcHe-CoNtRoL: no-store",
        "Pragma: no-cache", "Range: bytes=0-1", "If-None-Match: example", "Host: node.example", "Content-Length: 1",
        "Transfer-Encoding: chunked", "Accept: text/html", "Accept-Encoding: identity;q=0",
        "X-Forwarded-Host: other.example"}) {
    const auto with_header = std::string(request.substr(0, request.size() - 2)) + std::string(header) + "\r\n\r\n";
    assert(!MaintenanceCache::SamePublicRequest(with_header, host));
  }
  assert(!MaintenanceCache::SamePublicRequest(request, "other.example"));
  assert(!MaintenanceCache::SamePublicRequest("GET /node-features.json?x=true HTTP/1.1\r\nHost: node.example\r\n\r\n",
                                              host));
  assert(!MaintenanceCache::SamePublicRequest("POST /api/v1/ai/conversations HTTP/1.1\r\nHost: node.example\r\n\r\n",
                                              host));
  assert(!MaintenanceCache::SamePublicRequest("GET /node-features.json HTTP/1.1\r\n\r\n", host));
  assert(
      MaintenanceCache::SamePublicRequest("GET /node-features.json HTTP/1.1\r\nHost: Node.Example\r\n"
                                          "Accept: */*\r\nAccept-Encoding: identity\r\n\r\n",
                                          host));
  assert(
      MaintenanceCache::SamePublicRequest("GET /node-features.json HTTP/1.1\r\nHost: node.example:443\r\n\r\n", host));
  for (const auto directive : {"no-store", "no-cache", "private, max-age=1", "public, max-age=3, no-store",
                               "public, max-age=", "public, max-age=-1", "public, max-age=0"}) {
    auto refused = ok;
    refused.cache_control = directive;
    assert(!MaintenanceCache::Capture(refused, host, now));
  }
  auto invalid = ok;
  invalid.has_set_cookie = true;
  assert(!MaintenanceCache::Capture(invalid, host, now));
  invalid = ok;
  invalid.has_vary = true;
  assert(!MaintenanceCache::Capture(invalid, host, now));
  invalid = ok;
  invalid.encoded = true;
  assert(!MaintenanceCache::Capture(invalid, host, now));
  invalid = ok;
  invalid.status = 503;
  assert(!MaintenanceCache::Capture(invalid, host, now));
  const std::string oversize(MaintenanceCache::kMaxBodyBytes + 1, 'x');
  invalid = ok;
  invalid.body = oversize;
  assert(!MaintenanceCache::Capture(invalid, host, now));

  auto shorter = ok;
  shorter.cache_control = "public, max-age=1";
  snapshot = MaintenanceCache::Capture(shorter, host, now);
  assert(snapshot && snapshot->expires == now + 1s);
  MaintenanceCache::Expire(snapshot, now + 999ms);
  assert(snapshot);
  MaintenanceCache::Expire(snapshot, now + 1s);
  assert(!snapshot);
} catch (const std::exception& error) {
  std::fprintf(stderr, "maintenance cache test failed: %s\n", error.what());
  return 1;
}
