#include "firewall.h"
#include "native_control_support.h"
#include "bounded_json.h"

#include <arpa/inet.h>
#include <charconv>
#include <cstring>
#include <ctime>
#include <mbedtls/md.h>
#include <sys/random.h>
#include <sys/socket.h>

namespace fortis::host::updates {
namespace {

constexpr size_t kMaxRequests = 16384;
constexpr size_t kMaxPublicRows = 20;
constexpr size_t kMaxWindowSources = 4096;
constexpr size_t kDetailRows = 256;
constexpr uint64_t kWindowMs = 15 * 60 * 1000;
constexpr uint64_t kPublishIntervalMs = 5000;
constexpr uint64_t kPublicMinimum = 20;

std::string Address(std::string_view input) {
  if (input.empty() || input.size() >= INET6_ADDRSTRLEN || input.find('\0') != std::string_view::npos) return {};
  char source[INET6_ADDRSTRLEN]{};
  std::memcpy(source, input.data(), input.size());
  unsigned char bytes[16]{};
  char result[INET6_ADDRSTRLEN]{};
  for (const int family : {AF_INET, AF_INET6})
    if (inet_pton(family, source, bytes) == 1 && inet_ntop(family, bytes, result, sizeof(result)))
      return result;
  return {};
}

bool Route(std::string_view input) {
  if (input == "unmatched" || input == "unparsed") return true;
  return !input.empty() && input.size() <= 160 && input.front() == '/' &&
         std::all_of(input.begin(), input.end(), [](char c) {
           return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') ||
                  std::string_view("/._:-").find(c) != std::string_view::npos;
         });
}

std::string Tag(const unsigned char* key, std::string_view address) {
  unsigned char digest[32]{};
  const auto* sha = mbedtls_md_info_from_type(MBEDTLS_MD_SHA256);
  Require(sha && mbedtls_md_hmac(sha, key, 32, reinterpret_cast<const unsigned char*>(address.data()),
                                 address.size(), digest) == 0, "firewall source hashing unavailable");
  constexpr char digits[] = "0123456789abcdef";
  std::string result;
  for (size_t i = 0; i < 12; ++i) {
    result += digits[digest[i] >> 4];
    result += digits[digest[i] & 15];
  }
  return result;
}

void Seed(unsigned char (&key)[32]) {
  size_t offset = 0;
  while (offset < sizeof(key)) {
    const ssize_t count = getrandom(key + offset, sizeof(key) - offset, GRND_NONBLOCK);
    if (count < 0 && errno == EINTR) continue;
    Require(count > 0, "firewall randomness unavailable");
    offset += static_cast<size_t>(count);
  }
}

using Counts = std::vector<std::pair<std::string_view, uint64_t>>;

template <class Compare>
Counts Ranked(const std::map<std::string, uint64_t, Compare>& counts, size_t limit, uint64_t minimum = 1) {
  Counts rows;
  for (const auto& [address, count] : counts)
    if (count >= minimum) rows.emplace_back(address, count);
  const auto end = rows.begin() + static_cast<Counts::difference_type>(std::min(limit, rows.size()));
  std::partial_sort(rows.begin(), end, rows.end(), [](const auto& left, const auto& right) {
    return left.second != right.second ? left.second > right.second : left.first < right.first;
  });
  rows.erase(end, rows.end());
  return rows;
}

class Fields {
 public:
  explicit Fields(std::string_view remaining) : remaining_(remaining) {}
  std::string_view Next() {
    constexpr std::string_view whitespace = " \t\r\n\v\f";
    const auto first = remaining_.find_first_not_of(whitespace);
    if (first == std::string_view::npos) return {};
    remaining_.remove_prefix(first);
    const auto field = remaining_.substr(0, remaining_.find_first_of(whitespace));
    remaining_.remove_prefix(field.size());
    return field;
  }

 private:
  std::string_view remaining_;
};

template <class IntegerType>
bool Decimal(std::string_view field, IntegerType& value) {
  if (field.empty()) return false;
  const auto* end = field.data() + field.size();
  const auto parsed = std::from_chars(field.data(), end, value);
  return parsed.ec == std::errc{} && parsed.ptr == end;
}

void AddDelta(uint64_t previous, uint64_t current, uint64_t& total) {
  total += std::min(current - previous, UINT64_MAX - total);
}

struct KernelCounts {
  uint64_t observed_ms = 0, connections = 0, source_over = 0, global_over = 0, dropped = 0;
  bool available = false, enforcing = false;
};

uint64_t Number(const codec::BoundedJsonDocument& document, uint32_t object, const char* key) {
  const auto* token = document.token(document.FindObjectValue(object, key));
  if (!token || token->type != codec::BoundedJsonType::kNumber) return 0;
  uint64_t number = 0;
  const auto* begin = reinterpret_cast<const char*>(document.input() + token->start);
  const auto parsed = std::from_chars(begin, begin + token->length, number);
  return parsed.ec == std::errc{} && parsed.ptr == begin + token->length ? number : 0;
}

KernelCounts ReadKernel(const fs::path& path) {
  if (!fs::is_regular_file(path)) return {};
  const auto bytes = Read(path, 1024);
  codec::BoundedJsonDocument document;
  codec::BoundedJsonError error{};
  codec::BoundedJsonToken tokens[48];
  if (!document.Parse(reinterpret_cast<const unsigned char*>(bytes.data()), bytes.size(), tokens, std::size(tokens),
                      &error)) return {};
  const auto root = document.root();
  const auto* available = document.token(document.FindObjectValue(root, "available"));
  return {Number(document, root, "observedAtMs"), Number(document, root, "newConnectionAttempts"),
          Number(document, root, "sourceOverThreshold"), Number(document, root, "globalOverThreshold"),
          Number(document, root, "droppedConnections"), available && available->type == codec::BoundedJsonType::kTrue,
          document.StringEquals(document.FindObjectValue(root, "mode"), "enforce")};
}

std::string SnapshotTime(uint64_t milliseconds) {
  const auto seconds = static_cast<time_t>(milliseconds / 1000);
  std::tm utc{};
  char text[32]{};
  if (!gmtime_r(&seconds, &utc) || !std::strftime(text, sizeof(text), "%F %T UTC", &utc)) return "unavailable";
  return text;
}

constexpr std::string_view kPageHead = R"HTML(<!doctype html><html lang="en"><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>Firewall · FortisNet</title><style>
body{background:#121923;color:#ecf1f8;margin:0;font:16px/1.55 system-ui,sans-serif}
main{max-width:800px;margin:auto;padding:32px 20px}a{color:#9adaf4}
section{background:#1c2635;border:1px solid #364458;padding:20px;margin:20px 0;border-radius:8px}
h1,h2{line-height:1.2}h1{font-size:2rem}h2{font-size:1.25rem}p{margin:.65em 0}small{color:#b6c6d8}
table{width:100%;border-collapse:collapse}th,td{text-align:left;padding:8px;border-bottom:1px solid #364458}
th:last-child,td:last-child{text-align:right}code{overflow-wrap:anywhere}
</style><main><nav aria-label="Firewall navigation"><a href="/">FortisNet node</a> · <a href="/firewall">Refresh</a> ·
<a href="/firewall.json">Traffic report JSON</a> ·
<a href="/firewall-kernel.json">Kernel counters JSON</a></nav><h1>Firewall</h1>
<section><h2>Observed HTTP traffic</h2>
<p>Counts describe requests received by the node audit channel. Kernel connection counters are reported separately.</p>
)HTML";

}  // namespace

void PublishKernelFirewall(const fs::path& directory, bool host_firewall, uint64_t now) {
  const auto path = directory / "firewall-kernel.json";
  const auto previous = ReadKernel(path);
  if (previous.observed_ms && now >= previous.observed_ms && now - previous.observed_ms < 15000) return;
  const auto unavailable = [&](const char* reason) {
    AtomicFile(path, "{\"schemaVersion\":1,\"observedAtMs\":" + std::to_string(now) +
                     ",\"available\":false,\"reason\":" + Quote(reason) + "}\n", 0644, false);
  };
  if (!host_firewall) return unavailable("docker_host_managed");
  const auto result = Command({"/usr/sbin/nft", "-j", "list", "counters", "table", "inet", "fortis"}, 2, 128 * 1024);
  codec::BoundedJsonDocument document;
  codec::BoundedJsonError error{};
  std::vector<codec::BoundedJsonToken> tokens(8192);
  if (result.exit || !document.Parse(reinterpret_cast<const unsigned char*>(result.output.data()), result.output.size(),
                                     tokens.data(), tokens.size(), &error))
    return unavailable("kernel_counters_unavailable");
  const auto* list = document.token(document.FindObjectValue(document.root(), "nftables"));
  if (!list || list->type != codec::BoundedJsonType::kArray) return unavailable("kernel_counters_unavailable");
  std::map<std::string, uint64_t> counts;
  for (auto item = list->first_child; item != codec::kBoundedJsonNoToken; item = document.token(item)->next_sibling) {
    const auto counter = document.FindObjectValue(item, "counter");
    const auto name = document.FindObjectValue(counter, "name");
    char value[32];
    size_t length = 0;
    if (!document.DecodeString(name, value, sizeof(value), &length)) continue;
    const std::string_view key(value, length);
    if (key == "web_new" || key == "web_source_over" || key == "web_global_over" ||
        key == "web_dropped" || key == "web_mode_enforce")
      counts[std::string(key)] = Number(document, counter, "packets");
  }
  if (!counts.contains("web_new") || !counts.contains("web_source_over") || !counts.contains("web_global_over"))
    return unavailable("firewall_policy_unavailable");
  const auto mode = counts.contains("web_mode_enforce") ? "enforce" : "observe";
  AtomicFile(path, "{\"schemaVersion\":1,\"observedAtMs\":" + std::to_string(now) +
                   ",\"available\":true,\"mode\":" + Quote(mode) +
                   ",\"newConnectionAttempts\":" + std::to_string(counts["web_new"]) +
                   ",\"sourceOverThreshold\":" + std::to_string(counts["web_source_over"]) +
                   ",\"globalOverThreshold\":" + std::to_string(counts["web_global_over"]) +
                   ",\"droppedConnections\":" + std::to_string(counts["web_dropped"]) + "}\n", 0644, false);
}

void FirewallAudit::AdvanceWindow(uint64_t now) {
  const uint64_t epoch = now / kWindowMs;
  if (epoch == window_epoch_) return;
  window_epoch_ = epoch;
  observed_ = refused_ = untracked_ = 0;
  sources_.clear();
}

void FirewallAudit::NewSender() {
  sender_watermark_ = {};
  sender_reported_ = false;
  sender_observed_ms_ = 0;
}

bool FirewallAudit::AcceptSenderCounters(std::string_view drops, std::string_view early429, std::string_view early503) {
  SenderCounters next;
  if (!Decimal(drops, next.drops) || !Decimal(early429, next.early429) || !Decimal(early503, next.early503) ||
      next.drops < sender_watermark_.drops || next.early429 < sender_watermark_.early429 ||
      next.early503 < sender_watermark_.early503)
    return false;
  AddDelta(sender_watermark_.drops, next.drops, sender_totals_.drops);
  AddDelta(sender_watermark_.early429, next.early429, sender_totals_.early429);
  AddDelta(sender_watermark_.early503, next.early503, sender_totals_.early503);
  sender_watermark_ = next;
  sender_reported_ = true;
  return true;
}

void FirewallAudit::Prune(uint64_t now) {
  if (!requests_.empty() && now < requests_.back().observed_ms) requests_.clear();
  while (!requests_.empty() && now - requests_.front().observed_ms >= kWindowMs) requests_.pop_front();
}

void FirewallAudit::Drain(int descriptor, uint64_t now) {
  Prune(now);
  AdvanceWindow(now);
  constexpr size_t kBatch = 16;
  char buffers[kBatch][256];
  iovec vectors[kBatch]{};
  mmsghdr messages[kBatch]{};
  for (size_t i = 0; i < kBatch; ++i) {
    vectors[i] = {buffers[i], sizeof(buffers[i])};
    messages[i].msg_hdr.msg_iov = &vectors[i];
    messages[i].msg_hdr.msg_iovlen = 1;
  }
  // Bound each pass so a full audit socket cannot starve control requests.
  for (size_t batch = 0; batch < 512 / kBatch; ++batch) {
    const int count = recvmmsg(descriptor, messages, kBatch, MSG_DONTWAIT, nullptr);
    if (count < 0 && errno == EINTR) continue;
    if (count <= 0) break;
    for (int i = 0; i < count; ++i) {
      const auto size = messages[i].msg_len;
      if (!size || size >= sizeof(buffers[i]) || (messages[i].msg_hdr.msg_flags & MSG_TRUNC)) ++rejected_;
      else Record({buffers[i], size}, now);
    }
    if (count < static_cast<int>(kBatch)) break;
  }
}

void FirewallAudit::Record(std::string_view message, uint64_t now) {
  Fields fields(message);
  const auto peer = fields.Next(), method = fields.Next(), status = fields.Next(), route = fields.Next();
  if (peer == "@stats") {
    if (!fields.Next().empty() || !AcceptSenderCounters(method, status, route)) {
      ++rejected_;
    } else {
      sender_observed_ms_ = now;
    }
    return;
  }
  auto address = Address(peer);
  unsigned code = 0;
  if (!fields.Next().empty() || address.empty() || !Route(route) || !Decimal(status, code) ||
      code < 100 || code > 599 ||
      (method != "GET" && method != "HEAD" && method != "POST" && method != "PUT" &&
       method != "PATCH" && method != "DELETE" && method != "OPTIONS" && method != "UNKNOWN")) {
    ++rejected_;
    return;
  }
  if (address != "::1" && !address.starts_with("127.")) {
    ++observed_;
    if (code == 429 || code == 503) ++refused_;
    const auto source = sources_.find(address);
    if (source != sources_.end()) ++source->second;
    else if (sources_.size() < kMaxWindowSources) sources_.emplace(address, 1);
    else ++untracked_;
  }
  if (requests_.size() == kMaxRequests) {
    requests_.pop_front();
    ++evicted_;
  }
  requests_.push_back({now, ++sequence_, std::move(address), std::string(method), std::string(route), code});
}

std::optional<FirewallSnapshot> FirewallAudit::Snapshot(uint64_t now) {
  if (now < next_publish_ && next_publish_ - now <= kPublishIntervalMs) return std::nullopt;
  next_publish_ = now + kPublishIntervalMs;
  Prune(now);
  AdvanceWindow(now);
  const uint64_t epoch = window_epoch_;
  if (epoch != key_epoch_) {
    Seed(key_);
    key_epoch_ = epoch;
  }
  const auto observed = std::to_string(now), window = std::to_string(epoch * kWindowMs);
  std::string json = "{\"schemaVersion\":1,\"observedAtMs\":" + observed + ",\"windowStartMs\":" + window +
                     ",\"requestsObserved\":" + std::to_string(observed_) + ",\"http429Or503\":" +
                     std::to_string(refused_) + ",\"historyEvictionsSinceKeeperStart\":" +
                     std::to_string(evicted_) +
                     ",\"sourceEventsUnattributed\":" + std::to_string(untracked_) +
                     ",\"nodeCountersAvailable\":" + (sender_reported_ ? "true" : "false") +
                     ",\"nodeCountersObservedAtMs\":" +
                     (sender_reported_ ? std::to_string(sender_observed_ms_) : "null") +
                     ",\"auditDropsSinceKeeperStart\":" + std::to_string(sender_totals_.drops) +
                     ",\"early429SinceKeeperStart\":" + std::to_string(sender_totals_.early429) +
                     ",\"early503SinceKeeperStart\":" + std::to_string(sender_totals_.early503) + ",\"sources\":[";
  std::string html(kPageHead);
  html += "<p>Requests observed this window <strong>" + std::to_string(observed_) +
          "</strong> · HTTP 429 or 503 <strong>" + std::to_string(refused_) +
          "</strong></p><p><small>Snapshot " + SnapshotTime(now) +
          "</small></p></section><section><h2>Active sources</h2><p>Source hashes change every 15 minutes. "
          "Only sources with at least 20 observed requests appear. Counts are rounded down to multiples of five.</p>"
          "<table><thead><tr><th scope=\"col\">Source hash</th><th scope=\"col\">Requests</th></tr></thead><tbody>";
  bool any = false;
  for (const auto& [address, count] : Ranked(sources_, kMaxPublicRows, kPublicMinimum)) {
    const auto hash = Tag(key_, address), rounded = std::to_string(count - count % 5);
    if (any) json += ',';
    any = true;
    json += "{\"sourceHash\":\"" + hash + "\",\"requestsRoundedDown\":" + rounded + "}";
    html += "<tr><td><code>" + hash + "</code></td><td>" + rounded + "</td></tr>";
  }
  if (!any) html += "<tr><td colspan=\"2\">No source has reached the publication threshold.</td></tr>";
  html += "</tbody></table></section><section><h2>Audit completeness</h2><p>";
  if (sender_reported_) {
    html += "Since keeper start · audit events dropped <strong>" + std::to_string(sender_totals_.drops) +
            "</strong> · early HTTP 429 <strong>" + std::to_string(sender_totals_.early429) +
            "</strong> · early HTTP 503 <strong>" + std::to_string(sender_totals_.early503) + "</strong>";
  } else {
    html += "The current node has not reported audit loss or early refusals.";
  }
  html += "</p><p>Unattributed source events this window <strong>" + std::to_string(untracked_) +
          "</strong></p></section>";
  json += "]}\n";
  return FirewallSnapshot{std::move(json), std::move(html)};
}

void WriteFirewallSnapshot(const fs::path& directory, uint64_t now, std::string_view json, std::string_view markup) {
  std::string html(markup);
  html += "<section><h2>Kernel thresholds</h2>";
  const auto kernel = ReadKernel(directory / "firewall-kernel.json");
  if (kernel.available && now >= kernel.observed_ms && now - kernel.observed_ms <= 60000) {
    html += kernel.enforcing ? "<p>Enforce mode" : "<p>Observe mode";
    html += " · new web connection attempts <strong>" + std::to_string(kernel.connections) +
            "</strong> · over per-source threshold <strong>" + std::to_string(kernel.source_over) +
            "</strong> · over host threshold <strong>" + std::to_string(kernel.global_over) +
            "</strong> · dropped <strong>" + std::to_string(kernel.dropped) +
            "</strong></p><p><small>Totals start when the firewall rules are loaded.</small></p>";
  } else {
    html += "<p>Current kernel counters are unavailable. On Docker the publishing host owns its firewall.</p>";
  }
  html += "</section><p><small>Collection is best effort and history is bounded."
          " Older node releases may have no request observations.</small></p></main></html>";
  AtomicFile(directory / "firewall.json", json, 0644, false);
  AtomicFile(directory / "firewall.html", html, 0644, false);
}

std::string FirewallAudit::PrivateReport(std::string_view input, uint64_t before, uint64_t now) {
  Prune(now);
  if (!input.empty()) {
    const auto address = Address(input);
    Require(!address.empty(), "invalid IP address");
    std::string out = "{\"address\":" + Quote(address) + ",\"observedAtMs\":" + std::to_string(now) +
                      ",\"historyEvictionsSinceKeeperStart\":" + std::to_string(evicted_) + ",\"requests\":[";
    size_t count = 0;
    uint64_t last = 0, next = 0;
    for (auto item = requests_.rbegin(); item != requests_.rend(); ++item) {
      if (item->address != address || (before && item->sequence >= before)) continue;
      if (count == kDetailRows) {
        next = last;
        break;
      }
      if (count++) out += ',';
      last = item->sequence;
      out += "{\"atMs\":" + std::to_string(item->observed_ms) + ",\"method\":" + Quote(item->method) +
             ",\"status\":" + std::to_string(item->status) + ",\"route\":" + Quote(item->route) + "}";
    }
    return out + "],\"nextBefore\":" + std::to_string(next) + "}";
  }
  std::map<std::string, uint64_t> counts;
  for (const auto& request : requests_) ++counts[request.address];
  std::string out = "{\"retained\":" + std::to_string(requests_.size()) +
                    ",\"historyEvictionsSinceKeeperStart\":" + std::to_string(evicted_) +
                    ",\"rejectedAuditEvents\":" + std::to_string(rejected_) + ",\"sources\":[";
  bool any = false;
  for (const auto& [address, count] : Ranked(counts, 100)) {
    if (any) out += ',';
    any = true;
    out += "{\"address\":" + Quote(address) + ",\"requests\":" + std::to_string(count) + "}";
  }
  return out + "]}";
}

}  // namespace fortis::host::updates
