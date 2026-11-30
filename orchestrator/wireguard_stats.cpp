#include "wireguard_stats.h"

#include <algorithm>
#include <array>
#include <cctype>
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

std::string History::Json(uint64_t now, unsigned offset, unsigned limit) const {
  const uint64_t current = now / kBucketMs;
  std::string result = "[";
  for (const auto& bucket : buckets_) {
    const uint64_t epoch = bucket.start / kBucketMs;
    if (epoch > current || current - epoch < offset || current - epoch >= std::min(kHistoryBuckets, offset + limit))
      continue;
    if (result.size() > 1) result += ',';
    result += "{\"startMs\":" + std::to_string(bucket.start);
    for (size_t i = 0; i < names.size(); ++i)
      result.append(",\"").append(names[i]).append("\":").append(std::to_string(bucket.traffic.*fields[i]));
    if (bucket.sampled) {
      result += ",\"configuredPeers\":" + std::to_string(bucket.configured) +
                ",\"recentPeers\":" + std::to_string(bucket.recent) +
                ",\"reservedSlots\":" + std::to_string(bucket.reserved);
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
  return R"WG(<!doctype html><html lang="en"><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>WireGuard · FortisNet Node OS</title>
<style>
:root{color-scheme:light dark;font:1rem system-ui}body{margin:0}main{margin:auto;padding:1.25rem;max-width:66rem}
nav a{color:inherit}fieldset{border:0;padding:0;margin:1.25rem 0}select{font:inherit}
dl{display:grid;grid-template-columns:repeat(auto-fit,minmax(10rem,1fr));gap:.8rem}
dl div{border:1px solid #71809c;border-radius:.55rem;padding:.85rem}dd{margin:.4rem 0 0;font-weight:650}
svg{display:block;width:100%;height:auto;border:1px solid #71809c;border-radius:.5rem}
.chart{color:#367cf1}.secondary{color:#c06120}.scroll{overflow:auto;max-height:27rem}
table{width:100%;border-collapse:collapse;text-align:right}td,th{padding:.35rem .6rem;white-space:nowrap}
th:first-child,td:first-child{text-align:left}thead{position:sticky;top:0;background:Canvas}
</style><main><nav><a href="/">FortisNet node</a></nav><h1>WireGuard</h1>
<p id="state" role="status">Loading tunnel statistics…</p><dl id="summary"></dl>
<label for="range">History</label> <select id="range"><option value="864">72 hours</option>
<option value="288">24 hours</option><option value="96" selected>8 hours</option>
<option value="12">1 hour</option><option value="3">15 minutes</option></select>
<a href="/wireguard.json">JSON report</a>
<h2>Traffic per five minutes</h2><p><span class="chart">Received</span> · <span class="secondary">Sent</span></p>
<svg id="plot" viewBox="0 0 600 135" role="img" aria-label="WireGuard received and sent bytes over time"></svg>
<p>Times are UTC. Unobserved intervals are left blank. The current interval is partial.</p>
<div class="scroll"><table><thead><tr><th scope="col">Start (UTC)</th><th scope="col">Received</th>
<th scope="col">Sent</th><th scope="col">Recent peers</th><th scope="col">UDP drops</th>
<th scope="col">Peer drops</th><th scope="col">Aggregate drops</th><th scope="col">Approvals</th>
<th scope="col">Refusals</th><th scope="col">Expiries</th><th scope="col">Revocations</th></tr></thead>
<tbody id="history"></tbody></table></div></main>
<script>
const byId=id=>document.getElementById(id), number=new Intl.NumberFormat(), fm=n=>number.format(n);
let report;
function draw(){
  const span=Number(byId('range').value), step=report.bucketMs;
  const end=Math.floor(report.observedAtMs/step)*step, start=end-(span-1)*step;
  const rows=report.buckets.filter(row=>row.startMs>=start), max=Math.max(1,...rows.flatMap(r=>[r.rxBytes,r.txBytes]));
  const chart=byId('plot'); chart.replaceChildren();
  for(const [metric,color] of [['rxBytes','#367cf1'],['txBytes','#c06120']]){
    const path=document.createElementNS('http://www.w3.org/2000/svg','path'); let points='', last=-1;
    for(const row of rows){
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
    const stale=Date.now()-report.observedAtMs>20000;
    byId('state').textContent= report.kernelAvailable===false?'WireGuard support is unavailable in the Linux kernel.':
      !report.enabled?'WireGuard is disabled.':
      (stale || !report.available?'Current statistics unavailable. ':'')+
      'Last sampled '+new Date(report.observedAtMs).toISOString().slice(0,19).replace('T',' ')+' UTC.';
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
</script></html>)WG";
}

}  // namespace fortis::host::wireguard
