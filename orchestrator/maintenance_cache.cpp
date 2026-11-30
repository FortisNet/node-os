#include "maintenance_cache.h"

#include <algorithm>
#include <charconv>
#include <strings.h>

namespace fortis::host {
namespace {

// Accept only the exact, explicit policy defined for the first public
// representation. Unknown or additional directives always bypass the cache.
std::chrono::seconds PublicLifetime(std::string_view policy) {
  constexpr std::string_view prefix = "public, max-age=";
  if (!policy.starts_with(prefix)) return {};
  policy.remove_prefix(prefix.size());
  if (policy.empty()) return {};
  unsigned lifetime = 0;
  const auto result = std::from_chars(policy.data(), policy.data() + policy.size(), lifetime);
  if (result.ec != std::errc{} || result.ptr != policy.data() + policy.size()) return {};
  return std::chrono::seconds(std::min(lifetime, MaintenanceCache::kLifetimeSeconds));
}

}  // namespace

bool MaintenanceCache::SamePublicRequest(std::string_view headers, std::string_view authority) {
  constexpr std::string_view method = "GET ", protocol = " HTTP/1.1";
  const auto line_end = headers.find("\r\n");
  const auto first = headers.substr(0, line_end);
  if (line_end == std::string_view::npos || !first.starts_with(method) || !first.ends_with(protocol) ||
      first.size() != method.size() + kPublicRoute.size() + protocol.size() ||
      first.substr(method.size(), kPublicRoute.size()) != kPublicRoute || !headers.ends_with("\r\n\r\n") ||
      headers.find("\r\n\r\n") != headers.size() - 4)
    return false;
  headers.remove_prefix(line_end + 2);
  bool host_seen = false;
  while (headers != "\r\n") {
    const auto end = headers.find("\r\n");
    const auto line = headers.substr(0, end);
    const auto colon = line.find(':');
    if (colon == std::string_view::npos || colon == 0) return false;
    const auto key = line.substr(0, colon);
    auto value = line.substr(colon + 1);
    while (!value.empty() && (value.front() == ' ' || value.front() == '\t')) value.remove_prefix(1);
    while (!value.empty() && (value.back() == ' ' || value.back() == '\t')) value.remove_suffix(1);
    if (std::any_of(value.begin(), value.end(), [](unsigned char ch) { return ch < 0x20 || ch >= 0x7f; })) return false;
    const auto is = [key](std::string_view expected) {
      return key.size() == expected.size() && strncasecmp(key.data(), expected.data(), key.size()) == 0;
    };
    if (is("host")) {
      if (authority.find(':') == std::string_view::npos && value.ends_with(":443")) value.remove_suffix(4);
      if (host_seen || value.size() != authority.size() ||
          strncasecmp(value.data(), authority.data(), value.size()) != 0)
        return false;
      host_seen = true;
    } else if (is("accept")) {
      if (value != "*/*" && value != "application/json") return false;
    } else if (is("accept-encoding")) {
      if (value != "identity") return false;
    } else if (!is("connection") && !is("user-agent")) {
      // Every unrecognized header, including Authorization, Cookie,
      // Cache-Control, Pragma, Range and validators, bypasses the cache.
      return false;
    }
    headers.remove_prefix(end + 2);
  }
  return host_seen;
}

std::optional<MaintenanceCache::Snapshot> MaintenanceCache::Capture(const Response& response,
                                                                    std::string_view authority,
                                                                    Clock::time_point started) {
  const auto lifetime = PublicLifetime(response.cache_control);
  const bool json =
      response.content_type == "application/json" || response.content_type == "application/json; charset=utf-8";
  if (response.status != 200 || !json || response.body.empty() || response.body.size() > kMaxBodyBytes ||
      response.age < std::chrono::milliseconds::zero() || response.age >= lifetime || response.has_set_cookie ||
      response.has_vary || response.encoded)
    return std::nullopt;
  return Snapshot{std::string(authority), std::string(response.body), started, started + lifetime - response.age};
}

std::optional<MaintenanceCache::Hit> MaintenanceCache::Find(const std::optional<Snapshot>& snapshot,
                                                            std::string_view headers, std::string_view authority,
                                                            Clock::time_point now) {
  if (Lookup(snapshot ? &*snapshot : nullptr, headers, authority, now) != Outcome::kHit) return std::nullopt;
  return Hit{snapshot->body, std::chrono::duration_cast<std::chrono::milliseconds>(now - snapshot->stored)};
}

MaintenanceCache::Outcome MaintenanceCache::Lookup(const Snapshot* snapshot, std::string_view headers,
                                                   std::string_view authority, Clock::time_point now) {
  if (!SamePublicRequest(headers, authority)) return Outcome::kBypass;
  if (!snapshot || snapshot->authority != authority || now < snapshot->stored || Expired(*snapshot, now))
    return Outcome::kMiss;
  return Outcome::kHit;
}

bool MaintenanceCache::Expire(std::optional<Snapshot>& snapshot, Clock::time_point now) {
  if (!snapshot || !Expired(*snapshot, now)) return false;
  snapshot.reset();
  return true;
}

}  // namespace fortis::host
