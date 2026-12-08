#include "pages.h"
#include "maintenance_cache.h"
#include <algorithm>
#include <ctime>

namespace fortis::host::updates {
namespace {
#include "page_shell.inc"

using State = HealthCheck::State;

std::string Escape(std::string_view text) {
  std::string out;
  out.reserve(text.size());
  for (const char c : text) {
    switch (c) {
      case '&': out += "&amp;"; break;
      case '<': out += "&lt;"; break;
      case '>': out += "&gt;"; break;
      case '"': out += "&quot;"; break;
      case '\'': out += "&#39;"; break;
      default: out += c;
    }
  }
  return out;
}
/** "25 November 2026, 04:40 UTC". */
std::string Date(uint64_t milliseconds) {
  static constexpr std::array<const char*, 12> kMonths{"January",   "February", "March",    "April",
                                                       "May",       "June",     "July",     "August",
                                                       "September", "October",  "November", "December"};
  const auto seconds = static_cast<time_t>(milliseconds / 1000);
  struct tm parts {};
  if (gmtime_r(&seconds, &parts) == nullptr) return "unknown";
  std::array<char, 64> text{};
  std::snprintf(text.data(), text.size(), "%d %s %d, %02d:%02d UTC", parts.tm_mday,
                kMonths.at(static_cast<size_t>(parts.tm_mon)), parts.tm_year + 1900, parts.tm_hour, parts.tm_min);
  return text.data();
}
std::string Size(uint64_t bytes) {
  std::array<char, 32> text{};
  const double gigabytes = static_cast<double>(bytes) / (1024.0 * 1024.0 * 1024.0);
  if (gigabytes >= 1) std::snprintf(text.data(), text.size(), "%.1f GB", gigabytes);
  else std::snprintf(text.data(), text.size(), "%.0f MB", static_cast<double>(bytes) / (1024.0 * 1024.0));
  return text.data();
}
bool Serving(const HostFacts& facts) { return facts.node_state == "serving"; }
/** The node's state in plain words: a headline and one sentence. */
std::pair<std::string, std::string> StateWords(const HostFacts& facts) {
  if (facts.node_state == "serving")
    return {"The node is running", "It answers wallets and applications at this address."};
  if (facts.node_state == "updating")
    return {"The node is being updated",
            "A new release is being checked and switched in. This page refreshes by itself."};
  if (facts.node_state == "recovering")
    return {"The node is recovering", "The previous release is being started again after a failed update."};
  if (facts.node_state == "stopped")
    return {"The node is stopped", "A release is installed but not running. The orchestrator will start it."};
  return {"This host is being set up", "No node release is installed yet. This page refreshes by itself."};
}
const char* Class(State state) { return state == State::kHealthy ? "ok" : state == State::kWaiting ? "wait" : "bad"; }
const char* Mark(State state) {
  return state == State::kHealthy ? "&#10003;" : state == State::kWaiting ? "&#8230;" : "&#10007;";
}
const char* Word(State state) {
  return state == State::kHealthy ? "HEALTHY" : state == State::kWaiting ? "WAITING" : "NEEDS ATTENTION";
}
struct CacheStatus {
  const char* label;
  const char* detail;
  const char* style;
  const char* mark;
};
CacheStatus MaintenanceStatus(const HostFacts& facts) {
  if (!facts.maintenance_cache_enabled) return {"OFF", "Maintenance caching is disabled.", "off", "&#8212;"};
  if (!facts.cache_https_configured)
    return {"WAITING", "Maintenance caching requires HTTPS.", "wait", Mark(State::kWaiting)};
  if (!facts.cache_tls_ready)
    return {"WAITING", "A usable HTTPS certificate is unavailable.", "wait", Mark(State::kWaiting)};
  if (!facts.cache_stats_available)
    return {"WAITING", "Cache statistics from the host are unavailable.", "wait", Mark(State::kWaiting)};
  if (!facts.cache_next_capacity.connections && !facts.cache_active_capacity.connections)
    return {"WAITING", "There is too little free memory to start the maintenance responder.", "wait",
            Mark(State::kWaiting)};
  return {"HEALTHY", "The host reports cache statistics and capacity. The responder starts when needed.", "ok",
          Mark(State::kHealthy)};
}
std::string CacheActivity(const HostFacts& facts) {
  if (!facts.cache_stats_available)
    return "<dt>Cache requests</dt><dd>Unavailable</dd><dt>Cached response memory</dt><dd>Unavailable</dd>";
  return "<dt>Cache requests</dt><dd>" + std::to_string(facts.cache_hits + facts.cache_misses + facts.cache_bypasses) +
         " · " + std::to_string(facts.cache_hits) + " hits · " + std::to_string(facts.cache_misses) + " misses · " +
         std::to_string(facts.cache_bypasses) + " bypasses</dd><dt>Cached response memory</dt><dd>" +
         std::to_string(facts.cache_body_bytes) + " bytes · " + std::to_string(facts.cache_response_expirations) +
         " expired responses</dd>";
}
std::string NodeChecks(const HostFacts& facts) {
  std::string out = "<ul class=\"checks\">";
  for (size_t i = 0; i < facts.node.size(); ++i) {
    const auto& check = facts.node[i];
    auto state = check.state;
    std::string_view detail = check.detail;
    if (check.name == "Running" && i + 1 < facts.node.size() && facts.node[i + 1].name == "Answering") {
      state = facts.node[++i].state;
      detail = state == State::kHealthy ? "The node is running and answers its health check."
                                        : "The node is running, but its health check is not answering.";
    }
    out += std::string("<li class=\"") + Class(state) + "\"><span class=\"check\" aria-hidden=\"true\">" + Mark(state) +
           "</span><div><strong>" + Escape(check.name) + "</strong><p>" + Escape(detail) +
           "</p></div><span class=\"state\">" + Word(state) + "</span></li>";
  }
  const auto status = MaintenanceStatus(facts);
  out += std::string("<li class=\"caching ") + status.style + "\"><span class=\"check\" aria-hidden=\"true\">" +
         status.mark +
         "</span><div><strong><a href=\"/cache\">Caching</a></strong>"
         "<dl class=\"facts\"><dt>Maintenance cache</dt><dd>";
  out += facts.maintenance_cache_enabled ? "On" : "Off";
  out += " · default ";
  out += MaintenanceCache::kDefaultEnabled ? "on" : "off";
  out += " · " + std::to_string(MaintenanceCache::kLifetimeSeconds) + " seconds · " +
         std::to_string(MaintenanceCache::kMaxCacheBytes / 1'000'000) + " MB ceiling</dd>";
  return out + CacheActivity(facts) + "</dl></div><span class=\"state\">" + status.label + "</span></li></ul>";
}
std::string Section(std::string_view id, std::string_view title, std::string_view label, std::string_view body) {
  return "<section aria-labelledby=\"" + std::string(id) + "\"><div class=\"section-head\"><h2 id=\"" +
         std::string(id) + "\">" + std::string(title) + "</h2><span>" + std::string(label) + "</span></div>" +
         std::string(body) + "</section>\n";
}
/** The foot of the left column, on every page: the machine in tags
 * (processors, memory, disk), then the node's state, which Node OS and node
 * release run here, its active HTTPS endpoints, and since when it has run. */
std::string FootFacts(const HostFacts& facts) {
  // The node's state first, as one attribute: a dot coloured as the state is
  // (serving, on its way, stopped), its headline, and what the host is
  // waiting for, if anything.
  const auto [headline, sentence] = StateWords(facts);
  (void)sentence;
  const char* kind = Serving(facts) ? "ok" : facts.node_state == "stopped" ? "bad" : "wait";
  // The machine in three tags, then the attributes.
  std::string out =
      "<ul class=\"tags\" aria-label=\"This machine\"><li>" + std::to_string(facts.processors) +
      (facts.processors == 1 ? " processor" : " processors") + "</li><li>" + Size(facts.memory_bytes) +
      " memory</li><li>" + Size(facts.disk_bytes) + " disk, " + Size(facts.disk_free_bytes) +
      " free</li><li>Max HTTPS connections (maintenance) " + std::to_string(facts.cache_connections_limit) +
      "</li></ul><dl class=\"foot-facts\"><dt>Status</dt><dd role=\"status\"><span class=\"dot " + kind +
      "\" aria-hidden=\"true\"></span>" + headline +
      (facts.waiting_for.empty() ? std::string() : "<small>" + Escape(facts.waiting_for) + "</small>") +
      "</dd><dt>Node OS</dt><dd>" + Escape(facts.orchestrator_version) + "</dd><dt>Node release</dt><dd>" +
      (facts.node_version.empty() ? std::string("None installed") : Escape(facts.node_version)) + "</dd>";
  if (facts.public_https_port) {
    const auto endpoint = [&](std::string_view label, const std::string& host, std::string_view country = {}) {
      const auto escaped = Escape(host);
      const auto port = facts.public_https_port == 443 ? std::string{} : ":" + std::to_string(facts.public_https_port);
      out += "<dt>" + std::string(label) + "</dt><dd class=\"endpoint\"><a href=\"https://" + escaped + port + "/\">" +
             escaped + "</a>";
      if (!country.empty()) out += " " + Escape(country);
      out += "</dd>";
    };
    if (facts.public_https_ip) endpoint("Public IP", facts.address, facts.location.country_code);
    if (!facts.public_https_additional_ip.empty())
      endpoint("Additional public IP", facts.public_https_additional_ip, facts.location.country_code);
    if (facts.public_https_domain) endpoint("Domain", facts.domain);
  }
  out += "<dt>Maintenance HTTPS budget</dt><dd>";
  if (facts.cache_next_capacity.connections) {
    out += Size(facts.cache_next_capacity.budget_bytes()) + " · " +
           std::to_string(facts.cache_next_capacity.connections) + " connections at current headroom";
  } else {
    out += "Paused until sufficient memory is available";
  }
  if (facts.cache_active_capacity.connections)
    out += " · active limit " + Size(facts.cache_active_capacity.budget_bytes());
  out += "</dd><dt>Memory in use</dt><dd>";
  out += facts.memory_used_bytes
             ? Size(*facts.memory_used_bytes) +
                   (facts.memory_scope == "node-os-container" ? " · Node OS container" : " · machine")
             : "Unavailable";
  out += "</dd>";
  out += "<dt>Running since</dt><dd>" +
         (facts.node_since_ms ? Escape(Date(facts.node_since_ms)) : std::string("Not running")) + "</dd></dl>";
  return out;
}
/** The node's identity, as a card, on both
 * pages: its DID and machine, or that it has not been created yet. A DID is
 * long: it wraps anywhere. */
std::string IdentityCard(const HostFacts& facts) {
  if (facts.did.empty())
    return "<div class=\"banner wait identity\"><strong>Node Identity</strong><span>Not created yet. The key service "
           "makes this node's identity the first time it starts.</span></div>\n";
  // Each value with a copy button, which the page's one script shows and
  // makes work; without scripts there is no button, and the value can still
  // be selected.
  const auto value = [](std::string_view label, const std::string& text) {
    return "<dt>" + std::string(label) + "</dt><dd><code class=\"did\">" + Escape(text) +
           "</code><button class=\"copy\" type=\"button\" hidden aria-label=\"Copy the " + std::string(label) +
           "\">COPY</button></dd>";
  };
  return "<div class=\"banner identity\"><strong>Node Identity</strong><dl class=\"facts\">" + value("DID", facts.did) +
         value("Machine", facts.machine_id) + "</dl></div>\n";
}
/** FortisNet's line. The first page has it above its headline; the other
 * pages at the foot of the left column. */
constexpr std::string_view kTagline = "Intelligence needs somewhere to connect";
std::string NodeUpdates(const HostFacts& facts);
/** What the host does about node releases, in the first page's node section: what
 * automatic updates are doing, or, without them, the operator's next command. */
std::string Updates(const HostFacts& facts) {
  if (facts.automatic_updates)
    return NodeUpdates(facts) +
           "<p class=\"note\">This host looks for new node releases by itself. It installs one only when it is "
           "signed with the key in this image, and goes back to the release before it if the new one does not "
           "hold.</p>";
  if (!facts.store_configured)
    return "<p class=\"note\">No release store is set. Releases are installed by the operator.</p>";
  if (!facts.staged.empty()) {
    std::string out =
        "<p class=\"note\">Downloaded, verified and waiting. Nothing is installed until the operator says so:</p>";
    for (const auto& version : facts.staged) out += "<p><code>fortis update " + Escape(version) + "</code></p>";
    return out;
  }
  if (!facts.newest_release.empty() && facts.newest_release != facts.node_version)
    return "<p class=\"note\">Release " + Escape(facts.newest_release) +
           " is available. To download and verify it:</p><p><code>fortis fetch " + Escape(facts.newest_release) +
           "</code></p>";
  return "<p class=\"note\">The installed release is the newest one published.</p>";
}
/** What the node provides, very short: each service with a dot that is
 * lit when it is on and the node serves, in two columns. Its name links to
 * the node's page about it while the node serves; before, the list is what
 * the node will provide once it runs. */
std::string NodeServices(const HostFacts& facts) {
  if (facts.services.empty())
    return Section("services", "Node services", "", "<p class=\"note\">Service report unavailable.</p>");
  const bool serving = Serving(facts);
  size_t on = 0;
  std::string items;
  for (const auto& service : facts.services) {
    if (service.enabled) ++on;
    const bool answering = service.id == "wireguard" ? facts.wireguard_ready : serving;
    const char* dot = !service.enabled ? "off" : answering ? "ok" : "idle";
    // Current nodes serve service information pages even when a service is off.
    const bool linked =
        service.id == "wireguard" || (serving && !service.link.empty() && (service.enabled || !service.id.empty()));
    const std::string open =
        linked ? "<a class=\"service\" href=\"" + Escape(service.link) + "\">" : std::string("<div class=\"service\">");
    items += std::string("<li class=\"") + (service.enabled ? "on" : "off") + "\">" + open + "<span class=\"dot " +
             dot + "\" aria-hidden=\"true\"></span><div><strong>" + Escape(service.name) + "</strong><span>" +
             (service.enabled ? Escape(service.description) : std::string("Not enabled")) + "</span></div>" +
             (linked ? "</a>" : "</div>") + "</li>";
  }
  std::string body = "<ul class=\"services\">" + items + "</ul>";
  // WireGuard is the host's own row and is always listed. The other rows come
  // from the node's report, so say when that report is missing.
  if (std::none_of(facts.services.begin(), facts.services.end(),
                   [](const auto& service) { return service.id != "wireguard"; }))
    body = "<p class=\"note\">Service report unavailable.</p>" + body;
  return Section("services", "Node services",
                 std::to_string(on) + " OF " + std::to_string(facts.services.size()) + " ENABLED", body);
}
/** Fill the shell. Every value is already escaped or fixed text. */
std::string Page(const HostFacts& facts, std::string_view title, std::string_view description, std::string_view eyebrow,
                 std::string_view headline, std::string_view content) {
  std::string page(reinterpret_cast<const char*>(kPageShell), sizeof(kPageShell));
  const auto put = [&page](std::string_view marker, std::string_view value) {
    const auto at = page.find(marker);
    Require(at != std::string::npos, "page shell lacks a marker");
    page.replace(at, marker.size(), value);
  };
  put("@TITLE@", title);
  put("@DESCRIPTION@", description);
  // While the node is not serving, or a release is on its way in, things are
  // changing: look again soon.
  const auto& update = facts.update.state;
  const bool settled = Serving(facts) && (update == "off" || update == "idle" || update == "failed");
  put("@REFRESH@", settled ? "" : "\n<meta http-equiv=\"refresh\" content=\"5\">");
  put("@EYEBROW@", eyebrow);
  put("@HEADLINE@", headline);
  // Once on a page: at the foot, unless it is already above the headline.
  put("@TAGLINE@", eyebrow == kTagline ? "" : "<p>Intelligence needs somewhere<br>to connect</p>");
  put("@FACTS@", FootFacts(facts));
  put("@CONTENT@", content);
  return page;
}
std::string JsonChecks(const std::vector<HealthCheck>& checks) {
  std::string out = "[";
  for (const auto& check : checks) {
    if (out.size() > 1) out += ',';
    out += "{\"name\":" + Quote(check.name) + ",\"state\":\"" +
           (check.state == State::kHealthy   ? "healthy"
            : check.state == State::kWaiting ? "waiting"
                                             : "failing") +
           "\",\"detail\":" + Quote(check.detail) + "}";
  }
  return out + "]";
}
/** "less than a minute", "about a minute", "about 5 minutes", "about 2 hours". */
std::string About(uint64_t seconds) {
  if (seconds < 60) return "less than a minute";
  const uint64_t minutes = (seconds + 30) / 60;
  if (minutes == 1) return "about a minute";
  if (minutes < 90) return "about " + std::to_string(minutes) + " minutes";
  return "about " + std::to_string((minutes + 30) / 60) + " hours";
}
/** Seconds until the waiting release is installed; 0 when that is due. */
uint64_t InstallIn(const HostFacts& facts) {
  const auto& update = facts.update;
  return update.install_at_ms > facts.generated_ms ? (update.install_at_ms - facts.generated_ms + 999) / 1000 : 0;
}
/** What the host is doing about node releases, in one sentence. The plan
 * holds the sentence for most states; the two that count (a wait, a
 * download) are worded here, from the numbers of this very report. */
std::string UpdateSentence(const HostFacts& facts) {
  const auto& update = facts.update;
  if (update.state == "waiting" && !update.candidate_version.empty()) {
    const auto seconds = InstallIn(facts);
    return "Found release " + update.candidate_version + ". It will be installed " +
           (seconds ? "in " + About(seconds) : std::string("in a moment")) + ".";
  }
  if (update.state == "downloading" && !update.candidate_version.empty() && update.candidate_bytes) {
    const auto percent = std::min<uint64_t>(100, update.downloaded_bytes * 100 / update.candidate_bytes);
    return "Downloading release " + update.candidate_version + ": " + std::to_string(percent) + "% so far.";
  }
  return update.message;
}
/** The "Node" entry of the Updates section, on both pages: the sentence
 * above, then one line for every newer release that was not taken. */
std::string NodeUpdates(const HostFacts& facts) {
  std::string out = "<dl class=\"facts\"><dt>Node</dt><dd>" + Escape(UpdateSentence(facts)) + "</dd>";
  for (const auto& skipped : facts.update.skipped)
    out += "<dt>Skipped</dt><dd>A newer release, " + Escape(skipped.version) + ", was not installed: it " +
           Escape(skipped.reason) + "." + (skipped.needs_newer_host ? " A newer Node OS can run it." : "") + "</dd>";
  return out + "</dl>";
}
std::string JsonNumberOrNull(uint64_t value) { return value ? std::to_string(value) : "null"; }
/** "identity":{"did":...,"machine":...}, null for each value not known. */
std::string JsonLocation(const CloudLocation& location) {
  if (location.provider.empty() && location.region.empty() && location.zone.empty() && location.country_code.empty())
    return "null";
  const auto optional = [](const std::string& value) { return value.empty() ? "null" : Quote(value); };
  return "{\"provider\":" + optional(location.provider) + ",\"region\":" + optional(location.region) +
         ",\"zone\":" + optional(location.zone) + ",\"countryCode\":" + optional(location.country_code) +
         ",\"source\":" + optional(location.source) + "}";
}

std::string JsonIdentity(const HostFacts& facts) {
  return ",\"identity\":{\"did\":" + (facts.did.empty() ? std::string("null") : Quote(facts.did)) +
         ",\"machine\":" + (facts.machine_id.empty() ? std::string("null") : Quote(facts.machine_id)) + "}";
}
/** Replace `path` in one step, without forcing it to storage: these files
 * are rewritten every few seconds and rebuilt from scratch after a restart. */
void Replace(const fs::path& path, std::string_view bytes) {
  const auto temporary = path.string() + ".new";
  {
    FileDescriptor file(
        Check(::open(temporary.c_str(), O_WRONLY | O_CREAT | O_TRUNC | O_NOFOLLOW | O_CLOEXEC, 0644), "write page"));
    WriteAll(file.get(), bytes.data(), bytes.size());
    Check(fchmod(file.get(), 0644), "page permissions");
  }
  Check(::rename(temporary.c_str(), path.c_str()), "publish page");
}
}  // namespace

std::string PageDate(uint64_t milliseconds) { return Date(milliseconds); }

int HealthStatus(const HostFacts& facts) {
  const auto healthy = [](const std::vector<HealthCheck>& checks) {
    return std::all_of(checks.begin(), checks.end(), [](const HealthCheck& c) { return c.state == State::kHealthy; });
  };
  return Serving(facts) && healthy(facts.orchestrator) && healthy(facts.node) ? 200 : 503;
}

std::string RenderHealthJson(const HostFacts& facts) {
  const int status = HealthStatus(facts);
  std::string out = "{\"schemaVersion\":1,\"generatedMs\":" + std::to_string(facts.generated_ms) +
                    ",\"status\":" + std::to_string(status) + ",\"healthy\":" + (status == 200 ? "true" : "false") +
                    ",\"orchestrator\":{\"version\":" + Quote(facts.orchestrator_version) +
                    ",\"architecture\":" + Quote(facts.architecture) + ",\"runsIn\":" + Quote(facts.runs_in) +
                    ",\"location\":" + JsonLocation(facts.location) + ",\"checks\":" + JsonChecks(facts.orchestrator) +
                    "}" + JsonIdentity(facts) + ",\"node\":{\"state\":" + Quote(facts.node_state);
  if (!facts.node_version.empty())
    out += ",\"version\":" + Quote(facts.node_version) + ",\"sha256\":" + Quote(facts.node_sha256);
  return out + ",\"checks\":" + JsonChecks(facts.node) + "}}\n";
}

std::string RenderNodeJson(const HostFacts& facts) {
  const auto& update = facts.update;
  std::string out = "{\"schemaVersion\":1,\"generatedMs\":" + std::to_string(facts.generated_ms) + ",\"running\":";
  // "running" names the installed release; its process may be stopped for a
  // moment, which `sinceMs` being null says.
  if (facts.node_version.empty() || facts.node_sha256.empty()) out += "null";
  else
    out += "{\"version\":" + Quote(facts.node_version) + ",\"sha256\":" + Quote(facts.node_sha256) +
           ",\"hostInterface\":" + std::to_string(facts.node_host_interface) +
           ",\"sinceMs\":" + JsonNumberOrNull(facts.node_since_ms) + "}";
  out += ",\"host\":{\"nodeOsVersion\":" + Quote(facts.orchestrator_version) +
         ",\"architecture\":" + Quote(facts.architecture) + ",\"runsIn\":" + Quote(facts.runs_in) +
         ",\"hostInterfaceMin\":" + std::to_string(kHostInterfaceMin) +
         ",\"hostInterfaceMax\":" + std::to_string(kHostInterfaceMax) + ",\"channel\":" + Quote(facts.channel) +
         ",\"automaticUpdates\":" + (facts.automatic_updates ? "true" : "false") +
         ",\"maintenanceCache\":{\"enabled\":" + (facts.maintenance_cache_enabled ? "true" : "false") +
         ",\"defaultEnabled\":" + (MaintenanceCache::kDefaultEnabled ? "true" : "false") +
         ",\"ttlSeconds\":" + std::to_string(MaintenanceCache::kLifetimeSeconds) +
         ",\"maxBytes\":" + std::to_string(MaintenanceCache::kMaxCacheBytes) +
         ",\"entryMaxBytes\":" + std::to_string(MaintenanceCache::kMaxBodyBytes) +
         ",\"requests\":" + std::to_string(facts.cache_hits + facts.cache_misses + facts.cache_bypasses) +
         ",\"hits\":" + std::to_string(facts.cache_hits) + ",\"misses\":" + std::to_string(facts.cache_misses) +
         ",\"bypasses\":" + std::to_string(facts.cache_bypasses) +
         ",\"bodyBytes\":" + std::to_string(facts.cache_body_bytes) +
         ",\"seedExpirations\":" + std::to_string(facts.cache_seed_expirations) +
         ",\"responseExpirations\":" + std::to_string(facts.cache_response_expirations) +
         ",\"purges\":" + std::to_string(facts.cache_purges) +
         ",\"maxHttpsConnections\":" + std::to_string(facts.cache_connections_limit) +
         ",\"activeHttpsConnections\":" + std::to_string(facts.cache_connections_active) +
         ",\"peakHttpsConnections\":" + std::to_string(facts.cache_connections_peak) +
         ",\"availableMemoryBytes\":" + std::to_string(facts.cache_next_capacity.available_bytes) +
         ",\"effectiveHttpsConnections\":" + std::to_string(facts.cache_next_capacity.connections) +
         ",\"responderMemoryLimitBytes\":" + std::to_string(facts.cache_next_capacity.budget_bytes()) +
         ",\"activeResponderMemoryLimitBytes\":" + std::to_string(facts.cache_active_capacity.budget_bytes()) +
         ",\"activeResponderConnectionLimit\":" + std::to_string(facts.cache_active_capacity.connections) + "}" +
         ",\"store\":" + (facts.store.empty() ? "null" : Quote(facts.store)) +
         ",\"address\":" + (facts.address.empty() ? "null" : Quote(facts.address)) +
         ",\"location\":" + JsonLocation(facts.location) +
         ",\"additionalIp\":" + (facts.additional_ip.empty() ? "null" : Quote(facts.additional_ip)) +
         ",\"name\":" + (facts.domain.empty() ? "null" : Quote(facts.domain)) +
         "},\"machine\":{\"processors\":" + std::to_string(facts.processors) +
         ",\"memoryBytes\":" + std::to_string(facts.memory_bytes) + ",\"memoryUsedBytes\":" +
         (facts.memory_used_bytes ? std::to_string(*facts.memory_used_bytes) : std::string("null")) +
         ",\"memoryUsedScope\":" + (facts.memory_scope.empty() ? "null" : Quote(facts.memory_scope)) +
         ",\"diskBytes\":" + std::to_string(facts.disk_bytes) +
         ",\"diskFreeBytes\":" + std::to_string(facts.disk_free_bytes) +
         "},\"waitingFor\":" + (facts.waiting_for.empty() ? std::string("null") : Quote(facts.waiting_for)) +
         JsonIdentity(facts) + ",\"services\":[";
  for (const auto& service : facts.services) {
    if (out.back() != '[') out += ',';
    out += "{\"name\":" + Quote(service.name) + ",\"enabled\":" + (service.enabled ? "true" : "false");
    if (!service.description.empty() && service.id != "wireguard")
      out += ",\"description\":" + Quote(service.description);
    if (!service.id.empty())
      out += ",\"id\":" + Quote(service.id) + ",\"page\":" + Quote(service.link) + ",\"api\":" + Quote(service.api);
    out += '}';
  }
  out += "],\"update\":{\"state\":" + Quote(update.state) + ",\"candidate\":";
  if (update.candidate_version.empty()) out += "null";
  else
    out += "{\"version\":" + Quote(update.candidate_version) +
           ",\"hostInterface\":" + std::to_string(update.candidate_interface) +
           ",\"bytes\":" + std::to_string(update.candidate_bytes) + "}";
  const bool waiting = update.state == "waiting", downloading = update.state == "downloading";
  out += ",\"installInSeconds\":" + (waiting ? std::to_string(InstallIn(facts)) : "null") +
         ",\"downloadedBytes\":" + (downloading ? std::to_string(update.downloaded_bytes) : "null") +
         ",\"lastCheckMs\":" + JsonNumberOrNull(update.last_check_ms) +
         ",\"nextCheckMs\":" + JsonNumberOrNull(update.next_check_ms) + ",\"message\":" + Quote(UpdateSentence(facts)) +
         ",\"newest\":" + (facts.newest_release.empty() ? std::string("null") : Quote(facts.newest_release)) +
         ",\"staged\":[";
  for (const auto& version : facts.staged) {
    if (out.back() != '[') out += ',';
    out += Quote(version);
  }
  out += "]},\"skipped\":[";
  for (const auto& skipped : update.skipped) {
    if (out.back() != '[') out += ',';
    out += "{\"version\":" + Quote(skipped.version) + ",\"reason\":" + Quote(skipped.reason) + "}";
  }
  out += "],\"history\":[";
  for (const auto& event : facts.history) {
    if (out.back() != '[') out += ',';
    out += "{\"version\":" + Quote(event.version) +
           ",\"sha256\":" + (event.sha256.empty() ? "null" : Quote(event.sha256)) +
           ",\"result\":" + Quote(event.result) + ",\"reason\":" + Quote(event.reason) +
           ",\"atMs\":" + JsonNumberOrNull(event.at_ms) + "}";
  }
  return out + "]}\n";
}

/** The node on the first page: its state and release, its health checks,
 * and what the host is doing about newer releases. */
std::string NodeSection(const HostFacts& facts) {
  std::string body = "<p class=\"note\">" + Escape(StateWords(facts).second);
  if (!facts.node_version.empty()) body += " Release " + Escape(facts.node_version) + ".";
  body += "</p>" + NodeChecks(facts) + Updates(facts);
  return Section("node", "FortisNet node", facts.node_version.empty() ? "NOT INSTALLED" : "RELEASES", body);
}

/** /health as a page is no longer shown: it sends the browser to the first
 * page. The file stays, because the page server and the node answer /health
 * from it, with the report's status code (200 or 503), which monitoring may
 * read; /health.json is the report itself. */
std::string RenderHealthPage(const HostFacts&) {
  return "<!DOCTYPE html>\n<html lang=\"en\"><head><meta charset=\"utf-8\"><meta name=\"robots\" content=\"noindex\">"
         "<meta http-equiv=\"refresh\" content=\"0; url=/\"><title>FortisNet node</title></head>"
         "<body><a href=\"/\">FortisNet node</a></body></html>\n";
}

std::string RenderFirstPage(const HostFacts& facts) {
  std::string content = IdentityCard(facts) + NodeServices(facts) + NodeSection(facts);
  return Page(facts, "FortisNet node", "A FortisNet node: what this host is and how it is doing.", kTagline,
              "One node.<br>Many<br><span>possibilities.</span>", content);
}

static std::string RenderCachePage(const HostFacts& facts) {
  const auto status = MaintenanceStatus(facts);
  const auto& next = facts.cache_next_capacity;
  const auto& active = facts.cache_active_capacity;
  const std::string settings =
      std::string("<dl class=\"facts\"><dt>Maintenance cache</dt><dd>") +
      (facts.maintenance_cache_enabled ? "On" : "Off") + "</dd><dt>Default</dt><dd>" +
      (MaintenanceCache::kDefaultEnabled ? "On" : "Off") + "</dd><dt>Maximum freshness</dt><dd>" +
      std::to_string(MaintenanceCache::kLifetimeSeconds) + " seconds</dd><dt>Maximum response size</dt><dd>" +
      std::to_string(MaintenanceCache::kMaxBodyBytes / 1024) + " KiB</dd><dt>Cache size ceiling</dt><dd>" +
      std::to_string(MaintenanceCache::kMaxCacheBytes / 1'000'000) +
      " MB</dd><dt>Configured connection ceiling</dt><dd>" + std::to_string(facts.cache_connections_limit) +
      "</dd><dt>Estimated capacity at next launch</dt><dd>" +
      (next.connections ? std::to_string(next.connections) + " connections · " + Size(next.budget_bytes())
                        : std::string("Unavailable")) +
      "</dd><dt>Active responder</dt><dd>" +
      (active.connections ? std::to_string(active.connections) + " connection limit · " + Size(active.budget_bytes())
       : facts.cache_stats_available ? std::string("Idle")
                                     : std::string("Unavailable")) +
      "</dd></dl><p class=\"note\">The responder can use up to half of available memory. Its connection limit may "
      "be lower than the configured ceiling.</p>";
  const std::string activity =
      "<dl class=\"facts\">" + CacheActivity(facts) +
      "</dl><p class=\"note\">"
      "Counters cover requests handled during maintenance. A hit serves a fresh copy. A miss means an eligible "
      "request had no fresh copy. A bypass is an ineligible request. Cached response memory counts the response "
      "body copies.</p><p class=\"note\">Reported " +
      Date(facts.generated_ms) + " · <a href=\"/cache\">Refresh</a> · <a href=\"/node.json\">View JSON report</a></p>";
  const std::string summary =
      std::string("<p class=\"note\">") + status.detail +
      "</p><p class=\"note\">During an update or rollback, Node OS can briefly reply with a fresh copy of "
      "<code>GET /node-features.json</code>. Signed-in requests and writes need the running node. "
      "Once a copy expires it cannot be served.</p><p class=\"note\"><a href=\"/\">Back to the node</a></p>";
  const std::string content = Section("summary", "How it works", status.label, summary) +
                              Section("settings", "Cache settings", "", settings) +
                              Section("activity", "Cache activity", "", activity);
  return Page(facts, "Maintenance cache · FortisNet node", "Public settings and activity for the maintenance cache.",
              "FortisNet node", "Maintenance<br><span>cache.</span>", content);
}

void PublishPages(const fs::path& directory, const HostFacts& facts) {
  Replace(directory / kCachePageFile, RenderCachePage(facts));
  Replace(directory / kFirstPageFile, RenderFirstPage(facts));
  Replace(directory / kHealthPageFile, RenderHealthPage(facts));
  Replace(directory / kHealthJsonFile, RenderHealthJson(facts));
  Replace(directory / kNodeJsonFile, RenderNodeJson(facts));
  // Last: a reader that sees the new status also sees the new report.
  Replace(directory / kHealthStatusFile,
          std::to_string(HealthStatus(facts)) + " " + std::to_string(facts.generated_ms) + "\n");
}

}  // namespace fortis::host::updates
