#include "wireguard_stats.h"

#include <algorithm>
#include <array>
#include <cctype>
#include <charconv>
#include <vector>
#include <limits>
#include <sstream>

namespace fortis::host::wireguard {
namespace {
constexpr std::array fields = {&Traffic::rx,      &Traffic::tx,      &Traffic::udp,
                               &Traffic::peer,    &Traffic::total,   &Traffic::approved,
                               &Traffic::refused, &Traffic::expired, &Traffic::revoked};
constexpr std::array names = {"rxBytes",  "txBytes", "udpDrops", "peerDrops", "aggregateDrops",
                              "approved", "refused", "expired",  "revoked"};
}  // namespace

void Traffic::Add(const Traffic& other) {
  for (const auto field : fields) this->*field += std::min(other.*field, UINT64_MAX - this->*field);
}

Traffic Delta(const Traffic& previous, const Traffic& current) {
  Traffic result;
  for (const auto field : fields)
    if (current.*field >= previous.*field) result.*field = current.*field - previous.*field;
  return result;
}

void History::Record(uint64_t now, const Traffic& delta, unsigned configured, unsigned recent, unsigned reserved,
                     bool sampled) {
  const uint64_t start = now / kBucketMs * kBucketMs;
  if (!buckets_.empty() && start < buckets_.back().start) return;
  while (!buckets_.empty() && start - buckets_.front().start >= kHistoryBuckets * kBucketMs) buckets_.pop_front();
  if (buckets_.empty() || buckets_.back().start != start) buckets_.push_back(Bucket{.start = start, .traffic = {}});
  auto& bucket = buckets_.back();
  bucket.traffic.Add(delta);
  if (sampled) {
    bucket.configured = configured;
    bucket.recent = recent;
    bucket.reserved = reserved;
    bucket.sampled = true;
  }
}

std::string History::Json(uint64_t now, unsigned offset, unsigned limit, unsigned min_peers) const {
  const uint64_t current = now / kBucketMs;
  std::string result = "[";
  for (const auto& bucket : buckets_) {
    const uint64_t epoch = bucket.start / kBucketMs;
    if (epoch > current || current - epoch < offset || current - epoch >= std::min(kHistoryBuckets, offset + limit))
      continue;
    if (result.size() > 1) result += ',';
    const bool withheld = bucket.sampled && bucket.configured && bucket.configured < min_peers;
    result += "{\"startMs\":" + std::to_string(bucket.start);
    // The first two fields are the bytes received and sent.
    for (size_t i = withheld ? 2 : 0; i < names.size(); ++i)
      result.append(",\"").append(names[i]).append("\":").append(std::to_string(bucket.traffic.*fields[i]));
    if (withheld) result += ",\"trafficWithheld\":true";
    if (bucket.sampled) {
      result += ",\"configuredPeers\":" + std::to_string(bucket.configured);
      if (!withheld) result += ",\"recentPeers\":" + std::to_string(bucket.recent);
      result += ",\"reservedSlots\":" + std::to_string(bucket.reserved);
    }
    result += '}';
  }
  return result + ']';
}

std::string History::Save() const {
  std::ostringstream out;
  for (const auto& row : buckets_) {
    out << row.start << ' ' << row.configured << ' ' << row.recent << ' ' << row.reserved << ' ' << row.sampled;
    for (const auto field : fields) out << ' ' << row.traffic.*field;
    out << '\n';
  }
  return out.str();
}

void History::Restore(uint64_t now, const std::string& data) {
  std::istringstream input(data);
  const auto current = now / kBucketMs * kBucketMs;
  for (unsigned i = 0; i < kHistoryBuckets; ++i) {
    Bucket row;
    if (!(input >> row.start >> row.configured >> row.recent >> row.reserved >> row.sampled)) break;
    for (const auto field : fields)
      if (!(input >> row.traffic.*field)) return;
    if (row.start <= current && row.start % kBucketMs == 0 && current - row.start < kHistoryBuckets * kBucketMs)
      Record(row.start, row.traffic, row.configured, row.recent, row.reserved, row.sampled);
  }
}

std::map<std::string, uint64_t> ParseCounters(std::string_view table) {
  std::vector<std::string_view> tokens;
  for (size_t at = 0; at < table.size();) {
    const auto begin = table.find_first_not_of(" \t\r\n", at);
    if (begin == std::string_view::npos) break;
    const auto end = std::min(table.find_first_of(" \t\r\n", begin), table.size());
    tokens.push_back(table.substr(begin, end - begin));
    at = end;
  }
  // A definition reads `counter NAME { packets N bytes M }`. A rule that
  // uses the counter reads `counter name "NAME"` and does not match.
  std::map<std::string, uint64_t> result;
  for (size_t i = 0; i + 4 < tokens.size(); ++i) {
    if (tokens[i] != "counter" || tokens[i + 2] != "{" || tokens[i + 3] != "packets") continue;
    uint64_t packets = 0;
    const auto number = tokens[i + 4];
    const auto parsed = std::from_chars(number.data(), number.data() + number.size(), packets);
    if (parsed.ec == std::errc{} && parsed.ptr == number.data() + number.size())
      result.emplace(std::string(tokens[i + 1]), packets);
  }
  return result;
}

bool InputGuardIntact(std::string_view chain) {
  const auto map = chain.find("tcp dport");
  const auto lookup = chain.find("ip saddr vmap @peer_in");
  if (chain.find("hook input") == std::string_view::npos || map == std::string_view::npos ||
      lookup == std::string_view::npos || lookup < map)
    return false;
  // The catch-all drop must follow the lookup, or it would never be reached.
  return chain.find("iifname \"fortis-wg0\" drop", lookup) != std::string_view::npos;
}

namespace {
std::vector<std::string_view> Tokens(std::string_view text) {
  std::vector<std::string_view> tokens;
  for (size_t at = 0; at < text.size();) {
    const auto begin = text.find_first_not_of(" \t\r\n,", at);
    if (begin == std::string_view::npos) break;
    const auto end = std::min(text.find_first_of(" \t\r\n,", begin), text.size());
    tokens.push_back(text.substr(begin, end - begin));
    at = end;
  }
  return tokens;
}

uint64_t Unsigned(std::string_view text, int base = 10) {
  uint64_t value = 0;
  const auto parsed = std::from_chars(text.data(), text.data() + text.size(), value, base);
  return parsed.ec == std::errc{} && parsed.ptr == text.data() + text.size() ? value : 0;
}
}  // namespace

PolicyIndex IndexPolicy(std::string_view text) {
  PolicyIndex index;
  const auto tokens = Tokens(text);
  for (size_t i = 0; i + 3 < tokens.size(); ++i) {
    // A map element: `10.0.0.2 : jump lease_in_2`.
    if (tokens[i + 1] == ":" && tokens[i + 2] == "jump") {
      std::string entry(tokens[i]);
      entry.append(">").append(tokens[i + 3]);
      index.entries.insert(std::move(entry));
    }
    // A chain: `chain NAME { ... }`. A lease chain counts only with its
    // deadline rule, a drop and an accept.
    if (tokens[i] == "chain" && tokens[i + 2] == "{") {
      bool deadline = false, drop = false, accept = false;
      size_t end = i + 3;
      for (; end < tokens.size() && tokens[end] != "}"; ++end) {
        deadline = deadline || (tokens[end] == "meta" && end + 1 < tokens.size() && tokens[end + 1] == "time");
        drop = drop || tokens[end] == "drop";
        accept = accept || tokens[end] == "accept";
      }
      if (deadline && drop && accept) index.chains.insert(std::string(tokens[i + 1]));
      i = end;
    }
  }
  return index;
}

bool LeaseIndexed(const PolicyIndex& index, std::string_view ip, unsigned address, bool chains) {
  for (const std::string_view direction : {"in", "out"}) {
    std::string chain = "lease_";
    chain.append(direction).append("_").append(std::to_string(address));
    std::string entry(ip);
    entry.append(">").append(chain);
    if (!index.entries.contains(entry) || (chains && !index.chains.contains(chain))) return false;
  }
  return true;
}

bool LeasePolicyIntact(std::string_view table, std::string_view ip, unsigned address) {
  return LeaseIndexed(IndexPolicy(table), ip, address, true);
}

void ParseProcStat(std::string_view text, HostReading* reading) {
  // cpu  user nice system idle iowait irq softirq steal ...
  const auto tokens = Tokens(text.substr(0, text.find('\n')));
  if (tokens.size() < 9 || tokens[0] != "cpu") return;
  reading->cpu_total = 0;
  for (size_t i = 1; i <= 8; ++i) reading->cpu_total += Unsigned(tokens[i]);
  reading->cpu_system = Unsigned(tokens[3]);
  reading->cpu_softirq = Unsigned(tokens[7]);
}

void ParseSnmpUdp(std::string_view text, HostReading* reading) {
  // Two lines start with "Udp:": the column names, then the values.
  std::vector<std::string_view> names, values;
  for (size_t at = 0; at < text.size();) {
    const auto end = std::min(text.find('\n', at), text.size());
    const auto line = text.substr(at, end - at);
    if (line.starts_with("Udp:")) (names.empty() ? names : values) = Tokens(line);
    at = end + 1;
  }
  for (size_t i = 0; i < names.size() && i < values.size(); ++i) {
    if (names[i] == "InErrors") reading->udp_in_errors = Unsigned(values[i]);
    if (names[i] == "RcvbufErrors") reading->udp_rcvbuf_errors = Unsigned(values[i]);
  }
}

void ParseSoftnet(std::string_view text, HostReading* reading) {
  // One line per processor, in hexadecimal: processed, dropped, time_squeeze, ...
  reading->softnet_dropped = reading->softnet_squeezed = 0;
  for (size_t at = 0; at < text.size();) {
    const auto end = std::min(text.find('\n', at), text.size());
    const auto tokens = Tokens(text.substr(at, end - at));
    if (tokens.size() >= 3) {
      reading->softnet_dropped += Unsigned(tokens[1], 16);
      reading->softnet_squeezed += Unsigned(tokens[2], 16);
    }
    at = end + 1;
  }
}

std::string HostJson(const HostReading& r) {
  const auto field = [](const char* name, uint64_t value) {
    return std::string("\"") + name + "\":" + std::to_string(value);
  };
  return "{" + field("cpuTicks", r.cpu_total) + "," + field("cpuSystemTicks", r.cpu_system) + "," +
         field("cpuSoftirqTicks", r.cpu_softirq) + "," + field("udpInErrors", r.udp_in_errors) + "," +
         field("udpReceiveBufferErrors", r.udp_rcvbuf_errors) + "," + field("softnetDropped", r.softnet_dropped) + "," +
         field("softnetSqueezed", r.softnet_squeezed) + "," + field("rxPackets", r.rx_packets) + "," +
         field("txPackets", r.tx_packets) + "," + field("rxDropped", r.rx_dropped) + "," +
         field("txDropped", r.tx_dropped) + "," + field("rxErrors", r.rx_errors) + "," +
         field("txErrors", r.tx_errors) + "}";
}

unsigned UdpBurst(unsigned packets_per_second) { return std::max(64u, packets_per_second / 2); }

LinkFailure ClassifyLinkFailure(std::string_view output) {
  // The wording and its capitals depend on the tool and the C library:
  // BusyBox on musl prints "RTNETLINK answers: Not supported", iproute2
  // prints "Error: Unknown device type." and glibc "Operation not supported".
  std::string text(output);
  std::transform(text.begin(), text.end(), text.begin(), [](unsigned char c) { return std::tolower(c); });
  const auto has = [&](const char* words) { return text.find(words) != std::string::npos; };
  if (has("not supported") || has("unknown device type")) return LinkFailure::kUnsupported;
  if (has("not permitted") || has("permission denied")) return LinkFailure::kPermission;
  return LinkFailure::kOther;
}

std::string RenderWireGuardPage() {
  return R"WG(<!doctype html><html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>WireGuard | FortisNet Node</title>
<style>
.api-service-page{margin:0;color-scheme:dark;font:16px/1.6 system-ui,sans-serif;background:#0b1020;color:#e9edf7}
.api-service-page a{color:#9ebfff}.api-service-grid{padding:clamp(.75rem,3vw,1.5rem)}
.traffic-table{max-width:100%;overflow:auto}
</style>
<link rel="stylesheet" href="/assets/api-explorer.css">
<link rel="stylesheet" href="/assets/service-traffic.css">
<style>
#plot{display:block;width:100%;height:175px;background:#101829;border-radius:7px}
#history-panel thead{position:sticky;top:0;background:#151d2f}
.wireguard-api-links{margin:.3rem 0;padding:0;list-style:none}
.wireguard-api-links a{display:block;padding:.45rem .35rem;overflow-wrap:anywhere}
</style></head>
<body class="api-service-page"><div class="api-service-grid">
<main class="api-service-content"><a href="/">&larr; FortisNet Node</a><h1>WireGuard</h1>
<p id="state" role="status">Loading tunnel statistics…</p>
<section id="history-panel" data-service-traffic aria-labelledby="traffic-heading">
<h2 id="traffic-heading">Traffic per five minutes</h2>
<div class="traffic-controls"><label>History
<select id="range"><option value="864">72 hours</option>
<option value="288">24 hours</option><option value="96" selected>8 hours</option>
<option value="12">1 hour</option><option value="3">15 minutes</option></select></label></div>
<dl id="summary" class="traffic-totals"></dl>
<div class="traffic-legend"><span style="--series-color:#92aeeb">Received</span>
<span style="--series-color:#65dcb3">Sent</span></div>
<svg id="plot" viewBox="0 0 600 135" role="img" aria-label="WireGuard received and sent bytes over time"></svg>
<p class="traffic-note">Times are UTC. Unobserved intervals are left blank. The current interval is partial.</p>
<noscript>Enable JavaScript to view traffic history.</noscript>
<div class="traffic-table" tabindex="0" role="region" aria-label="WireGuard traffic history">
<table><thead><tr><th scope="col">Start (UTC)</th><th scope="col">Received</th>
<th scope="col">Sent</th><th scope="col">Recent peers</th><th scope="col">UDP drops</th>
<th scope="col">Peer drops</th><th scope="col">Aggregate drops</th><th scope="col">Approvals</th>
<th scope="col">Refusals</th><th scope="col">Expiries</th><th scope="col">Revocations</th></tr></thead>
<tbody id="history"></tbody></table></div></section></main>
<aside class="api-service-panel" aria-label="Available API">
<details class="api-service-menu" open><summary>Available API</summary><div>
<ul class="wireguard-api-links">
<li><a href="/docs#tag-WireGuard">WireGuard API documentation</a></li>
<li><a href="/wireguard.json">Current statistics (JSON)</a></li>
<li><a href="/wireguard-history.json">Traffic history (JSON)</a></li>
</ul></div></details></aside></div>
<script>
const byId=id=>document.getElementById(id), number=new Intl.NumberFormat(), fm=n=>number.format(n);
let report, history={buckets:[]}, historyBucket=-1;
function draw(){
  const span=Number(byId('range').value), step=report.bucketMs;
  const end=Math.floor(report.observedAtMs/step)*step, start=end-(span-1)*step;
  const rows=report.buckets.filter(row=>row.startMs>=start);
  const max=Math.max(1,...rows.flatMap(r=>[r.rxBytes,r.txBytes]).filter(v=>v!==undefined));
  const chart=byId('plot'); chart.replaceChildren();
  for(const [metric,color] of [['rxBytes','#92aeeb'],['txBytes','#65dcb3']]){
    const path=document.createElementNS('http://www.w3.org/2000/svg','path'); let points='', last=-1;
    for(const row of rows){
      if(row[metric]===undefined){last=-1;continue;}
      const x=12+576*(row.startMs-start)/(step*(span-1)), y=124-112*row[metric]/max;
      points += (last+step===row.startMs?' L':' M')+x+' '+y+' l .5 0';
      last=row.startMs;
    }
    path.setAttribute('d',points); path.setAttribute('stroke',color);
    path.setAttribute('stroke-width','2'); path.setAttribute('fill','none'); chart.append(path);
  }
  const body=byId('history'); body.replaceChildren();
  for(const row of rows.reverse()){
    const tr=body.insertRow();
    tr.insertCell().textContent=new Date(row.startMs).toISOString().slice(0,16).replace('T',' ');
    for(const key of ['rxBytes','txBytes','recentPeers','udpDrops','peerDrops','aggregateDrops',
      'approved','refused','expired','revoked'])
      tr.insertCell().textContent=row[key]===undefined?'—':fm(row[key]);
  }
}
async function refresh(){
  try {
    const response=await fetch('/wireguard.json',{cache:'no-store'});
    if(!response.ok) throw Error();
    report=await response.json();
    // Closed intervals change once per interval, so they are fetched once per interval.
    const bucket=Math.floor(report.observedAtMs/report.bucketMs);
    if(report.historyPath && bucket!==historyBucket){
      const older=await fetch(report.historyPath,{cache:'no-store'});
      if(older.ok){history=await older.json();historyBucket=bucket;}
    }
    const current=new Set(report.buckets.map(row=>row.startMs));
    report.buckets=history.buckets.filter(row=>!current.has(row.startMs)).concat(report.buckets);
    const stale=Date.now()-report.observedAtMs>20000;
    byId('state').textContent= report.kernelAvailable===false?'WireGuard support is unavailable in the Linux kernel.':
      !report.enabled?'WireGuard is disabled.':
      (stale || !report.available?'Current statistics unavailable. ':'')+
      'Last sampled '+new Date(report.observedAtMs).toISOString().slice(0,19).replace('T',' ')+' UTC.'+
      (report.trafficWithheld?' Traffic figures are withheld while fewer than '+report.publicMinPeers+
        ' peers are configured.':'');
    const summary=byId('summary'); summary.replaceChildren();
    for(const [label,key] of [['Configured peers','configuredPeers'],['Peers with a recent handshake','recentPeers'],
      ['Reserved slots','reservedSlots'],['Slot limit','peerLimit'],['Received by node (bytes)','rxBytes'],
      ['Sent by node (bytes)','txBytes'],['UDP drops','udpDrops'],['Peer drops','peerDrops'],
      ['Aggregate drops','aggregateDrops']]){
      if(report[key]===undefined) continue;
      const card=document.createElement('div'), title=document.createElement('dt'), value=document.createElement('dd');
      title.textContent=label; value.textContent=fm(report[key]); card.append(title,value); summary.append(card);
    }
    draw();
  } catch { byId('state').textContent='WireGuard statistics are unavailable.'; }
}
byId('range').addEventListener('change',()=>{if(report)draw();}); refresh(); setInterval(refresh,10000);
</script></body></html>)WG";
}

}  // namespace fortis::host::wireguard
