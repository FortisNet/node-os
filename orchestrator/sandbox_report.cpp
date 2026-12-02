#include "sandbox_report.h"

#include "native_control_support.h"

#include <iostream>

namespace fortis::host::updates {
namespace {
constexpr uint64_t kRefreshMs = 10000;

/// The page is fixed text. It reads /sandbox.json and fills in the figures.
constexpr std::string_view kPage = R"SB(<!doctype html><html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Sandbox | FortisNet Node</title>
<style>
body{margin:0;color-scheme:dark;font:16px/1.6 system-ui,sans-serif;background:#0b1020;color:#e9edf7}
main{max-width:920px;margin:auto;padding:clamp(.75rem,3vw,1.5rem)}a{color:#9ebfff}
h1,h2{line-height:1.2}h1{font-size:2rem;margin:.6em 0 .2em}h2{font-size:1.2rem;margin:0 0 .6em}
section{background:#151d2f;border:1px solid #2a3654;border-radius:8px;padding:1.1rem 1.25rem;margin:1.1rem 0}
dl.cards{display:grid;grid-template-columns:repeat(auto-fit,minmax(180px,1fr));gap:.75rem;margin:0}
dl.cards div{background:#101829;border-radius:7px;padding:.7rem .85rem}
dl.cards dt{color:#aab8d4;font-size:.85rem}dl.cards dd{margin:0;font-size:1.2rem;font-weight:600}
dl.cards small{display:block;color:#aab8d4;font-weight:400;font-size:.8rem}
table{width:100%;border-collapse:collapse}th,td{text-align:left;padding:.45rem .5rem;border-bottom:1px solid #2a3654}
th:last-child,td:last-child{text-align:right}
ol.flow{margin:0;padding-left:1.3rem}ol.flow li{margin:.45rem 0}ol.flow strong{color:#65dcb3}
.note{color:#aab8d4;font-size:.9rem}code{overflow-wrap:anywhere}
</style></head>
<body><main><a href="/">&larr; FortisNet Node</a><h1>Sandbox</h1>
<p id="state" role="status">Loading sandbox report…</p>
<section aria-labelledby="capacity-heading"><h2 id="capacity-heading">Capacity in use</h2>
<dl id="capacity" class="cards"></dl>
<p class="note">A job reserves its whole limit when it is admitted, whether it uses it or not.
A request that does not fit is answered <code>busy</code>; nothing is oversold.</p></section>
<section aria-labelledby="limits-heading"><h2 id="limits-heading">What one job may use</h2>
<dl id="limits" class="cards"></dl></section>
<section aria-labelledby="flow-heading"><h2 id="flow-heading">How a job runs</h2>
<ol class="flow">
<li><strong>Request.</strong> The node decides who may run a job. It leaves the caller's program, one file,
in a spool directory and sends the broker a request: image, arguments, limits and the file's SHA-256.</li>
<li><strong>Admission.</strong> The broker serves the node's user only. It checks the request against the
operator's limits and reserves memory, CPU and disk. An identical request with the same job ID returns the
same job.</li>
<li><strong>Preparation.</strong> The manager copies the file while hashing it and refuses one that does not
match. It creates a disk image of the requested size for <code>/work</code>.</li>
<li><strong>Isolation.</strong> The program runs under gVisor with a read-only system image, the file at
<code>/bundle</code>, no network, no host paths and no extra privileges, inside its own resource group.</li>
<li><strong>Output.</strong> Standard output and error are kept on the host. A program that prints faster
than its rate is slowed down, not stopped. The node reads output from a position while the job runs.</li>
<li><strong>Time.</strong> The job stops at its time limit. The node can extend the limit of a running job
up to the operator's maximum.</li>
<li><strong>End.</strong> Processes are killed, the disk and the file are deleted, and the record states
how and why the job ended. The newest finished jobs are kept; older ones are deleted.</li>
</ol></section>
<section aria-labelledby="states-heading"><h2 id="states-heading">Jobs on this host</h2>
<table><thead><tr><th scope="col">State</th><th scope="col">Jobs</th></tr></thead><tbody id="states"></tbody></table>
<p class="note">Job names, arguments and output are not published.</p></section>
<p class="note"><a href="/sandbox.json">Report (JSON)</a> ·
<a href="https://github.com/FortisNet/node-os/blob/main/docs/sandbox.md">Documentation</a></p>
<noscript>Enable JavaScript to view the current figures.</noscript></main>
<script>
const byId=id=>document.getElementById(id), number=new Intl.NumberFormat(), fm=n=>number.format(n);
function cards(target, rows){
  target.replaceChildren();
  for(const [label,value,note] of rows){
    const card=document.createElement('div'), title=document.createElement('dt'), figure=document.createElement('dd');
    title.textContent=label; figure.textContent=value;
    if(note){const small=document.createElement('small'); small.textContent=note; figure.append(small);}
    card.append(title,figure); target.append(card);
  }
}
const mib=n=>n>=1024?(n/1024).toFixed(n%1024?1:0)+' GiB':fm(n)+' MiB';
const duration=s=>s>=3600?(s/3600).toFixed(s%3600?1:0)+' h':s>=60?Math.round(s/60)+' min':s+' s';
async function refresh(){
  try {
    const response=await fetch('/sandbox.json',{cache:'no-store'});
    if(!response.ok) throw Error();
    const published=await response.json(), report=published.report;
    const sampled='Last sampled '+new Date(published.observedAtMs).toISOString().slice(0,19).replace('T',' ')+' UTC.';
    if(!published.installed){byId('state').textContent='The sandbox is not installed on this host.';return;}
    if(!published.available||!report){byId('state').textContent='The sandbox report is unavailable. '+sampled;return;}
    byId('state').textContent=(report.ready?'Accepting jobs. ':'Not accepting jobs: the sandbox supervisor is not running. ')+
      (Date.now()-published.observedAtMs>30000?'This report is old. ':'')+sampled;
    const used=report.used, limits=report.limits;
    cards(byId('capacity'),[
      ['Jobs running',fm(used.jobs)+' of '+fm(limits.maxJobs)],
      ['CPU reserved',(used.cpuMillicores/1000).toFixed(2)+' of '+(limits.cpuBudgetMillicores/1000).toFixed(2)+' cores'],
      ['Memory reserved',mib(used.memoryMiB)+' of '+mib(limits.memoryBudgetMiB)],
      ['Disk reserved',limits.diskBudgetMiB?mib(used.diskMiB)+' of '+mib(limits.diskBudgetMiB):mib(used.diskMiB),
        limits.diskBudgetMiB?'':'No disk budget is set'],
      ['Finished jobs kept',fm(used.finishedJobs)+' of '+fm(limits.retainJobs)]]);
    cards(byId('limits'),[
      ['Isolation',report.isolation==='gvisor'?'gVisor':report.isolation],
      ['Memory',mib(limits.minMemoryMiB)+' to '+mib(limits.memoryBudgetMiB)],
      ['CPU','0.01 to '+(limits.cpuBudgetMillicores/1000).toFixed(2)+' cores'],
      ['Time limit','up to '+duration(limits.maxTimeoutSeconds)],
      ['Work disk',limits.maxWorkMiB?'up to '+mib(limits.maxWorkMiB):'Off'],
      ['Program file',report.bundles?'up to '+mib(limits.maxBundleMiB):'Off','Approved images only when off'],
      ['Kept output','up to '+fm(limits.maxOutputBytes)+' bytes'],
      ['Network','None']]);
    const body=byId('states'); body.replaceChildren();
    const states=Object.entries(report.states||{});
    if(!states.length){const row=body.insertRow(), cell=row.insertCell(); cell.colSpan=2; cell.textContent='No jobs yet.';}
    for(const [state,count] of states){const row=body.insertRow(); row.insertCell().textContent=state.replaceAll('_',' ');
      row.insertCell().textContent=fm(count);}
  } catch { byId('state').textContent='The sandbox report is unavailable.'; }
}
refresh(); setInterval(refresh,10000);
</script></body></html>
)SB";

/// When the published report was written, or zero when there is none to trust.
uint64_t Observed(const fs::path& path) {
  try {
    if (!fs::is_regular_file(path)) return 0;
    const Json json(Read(path, 32 * 1024));
    return json.Unsigned(json.Field(json.Root(), "observedAtMs"));
  } catch (const std::exception&) { return 0; }
}

/// The tool's report, if it ran and printed one JSON object; otherwise empty.
std::string Report(const fs::path& tool, const fs::path& policy) {
  try {
    auto result = Command({tool.string(), policy.string(), "report"}, 5, 16 * 1024);
    while (!result.output.empty() && result.output.back() == '\n') result.output.pop_back();
    if (result.exit != 0) return {};
    const Json json(result.output);
    return json.Is(json.Root(), codec::BoundedJsonType::kObject) ? result.output : std::string();
  } catch (const std::exception&) { return {}; }
}
}  // namespace

void PublishSandbox(const fs::path& directory, const fs::path& tool, const fs::path& policy, uint64_t now) {
  const auto page = directory / "sandbox.html";
  if (!fs::is_regular_file(page) || Read(page, 64 * 1024) != kPage) AtomicFile(page, kPage, 0644, false);
  const auto path = directory / "sandbox.json";
  const auto previous = Observed(path);
  if (previous && now >= previous && now - previous < kRefreshMs) return;
  std::string body = "{\"schemaVersion\":1,\"observedAtMs\":" + std::to_string(now) + ",\"installed\":";
  std::error_code ignored;
  if (!fs::is_regular_file(tool, ignored) || !fs::is_regular_file(policy, ignored))
    body += "false,\"available\":false}";
  else {
    const auto report = Report(tool, policy);
    body += report.empty() ? "true,\"available\":false}" : "true,\"available\":true,\"report\":" + report + "}";
  }
  AtomicFile(path, body + '\n', 0644, false);
}

int SandboxOperator(const fs::path& tool, const fs::path& policy, int argc, char** argv) {
  const std::string_view command = argc >= 1 ? argv[0] : "status";
  const char* usage =
      "usage: fortis sandbox [status|jobs|doctor|recover] | job ID | output ID [POSITION] | "
      "stop ID | remove ID";
  // The operator's word for each command, and the manager's.
  std::vector<std::string> arguments{tool.string(), policy.string()};
  arguments.reserve(5);
  if (command == "status" || command == "jobs" || command == "doctor" || command == "recover") {
    Require(argc <= 1, usage);
    arguments.emplace_back(command == "status" ? "summary" : command == "jobs" ? "list" : std::string(command));
  } else if (command == "job" || command == "stop" || command == "remove" || command == "output") {
    Require(argc == 2 || (command == "output" && argc == 3), usage);
    Require(Token(argv[1], 48), "invalid sandbox job ID");
    arguments.emplace_back(command == "job" ? "status" : std::string(command));
    arguments.emplace_back(argv[1]);
    if (argc == 3) arguments.push_back(std::to_string(Integer(argv[2])));
  } else Require(false, usage);
  Require(geteuid() == 0, "sandbox administration requires root");
  Require(fs::is_regular_file(tool) && fs::is_regular_file(policy), "the sandbox is not installed on this host");
  std::vector<char*> raw;
  raw.reserve(arguments.size() + 1);
  for (auto& argument : arguments) raw.push_back(argument.data());
  raw.push_back(nullptr);
  ::execv(raw.front(), raw.data());
  Check(-1, "run the sandbox manager");
  return 2;
}

}  // namespace fortis::host::updates
