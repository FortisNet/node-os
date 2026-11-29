// The pages of tools/homepage_check.py, rendered by the orchestrator's own
// code (orchestrator/pages.cpp) from placeholder facts: no host, no node,
// no Docker. Never part of a release.
//
//   homepage_check SCENARIO PAGE     print one page: index.html, health.html, health.json or node.json
//   homepage_check --list            print the scenarios, one "name<TAB>what it shows" per line
#include "pages.h"

#include <chrono>
#include <cstdio>
#include <functional>
#include <map>
#include <string>
#include <string_view>

namespace {
using namespace fortis::host::updates;
using State = HealthCheck::State;

uint64_t Now() {
  return static_cast<uint64_t>(
      std::chrono::duration_cast<std::chrono::milliseconds>(std::chrono::system_clock::now().time_since_epoch())
          .count());
}

// What every scenario shares: a real-looking host that has been set up.
HostFacts Base() {
  HostFacts f;
  f.generated_ms = Now();
  f.orchestrator_version = "0.2.0-preview";
  f.architecture = "x86_64";
  f.runs_in = "machine";
  f.processors = 4;
  f.memory_bytes = 8ULL << 30;
  f.disk_bytes = 160ULL << 30;
  f.disk_free_bytes = 121ULL << 30;
  f.address = "203.0.113.10";  // documentation address (RFC 5737), never a real host
  f.domain = "node.example";
  f.channel = "stable";
  f.orchestrator = {{"Orchestrator", "Supervising this host. It runs on a machine of its own.", State::kHealthy},
                    {"Disk", "121 GB free of 160 GB.", State::kHealthy},
                    {"Backups", "The last backup was made an hour ago.", State::kHealthy}};
  // As a node configured for prices, news, wallets and cross-chain quotes:
  // the network catalog is on while a node is installed; AI, stocks and Dash payments are off.
  for (const auto& s : kNodeServices) {
    const std::string_view name = s.name;
    const bool on = name == "Network catalog" || name == "Price discovery" || name == "News & media" ||
                    name == "Wallet & chain data" || name == "Cross-chain quotes";
    f.services.push_back({s.name, s.description, s.link, on});
  }
  f.did = "did:fortis:pq2:5c0e1f7a9b3d" + std::string(116, 'a');
  f.machine_id = "23f0fa94a8128aa4319eec3c910c54e5";
  return f;
}

HostFacts Serving() {
  auto f = Base();
  f.node_state = "serving";
  f.node_version = "node-9ed7c09016ee";
  f.node_sha256 = std::string(64, 'b');
  f.node_since_ms = f.generated_ms - 3 * 3600 * 1000;
  f.node = {{"Node health", "The node answers on its health port.", State::kHealthy},
            {"Certificate", "Valid until 26 February 2027.", State::kHealthy}};
  f.store_configured = true;
  f.store = "https://releases.example/node";
  f.automatic_updates = true;
  f.update.state = "idle";
  f.update.message = "The release store offers nothing newer that this host can run.";
  f.update.last_check_ms = f.generated_ms - 20 * 60 * 1000;
  f.update.next_check_ms = f.generated_ms + 40 * 60 * 1000;
  f.history = {{"node-9ed7c09016ee", std::string(64, 'b'), "installed", "A newer release from the store.",
                f.generated_ms - 2 * 86400 * 1000},
               {"node-dc02739", std::string(64, 'c'), "rolled-back", "It did not answer its health checks.",
                f.generated_ms - 5 * 86400 * 1000}};
  return f;
}

const std::map<std::string, std::pair<std::string, std::function<HostFacts()>>>& Scenarios() {
  static const std::map<std::string, std::pair<std::string, std::function<HostFacts()>>> all = {
      {"setting-up",
       {"A new host waiting for its certificate; no node yet, no identity",
        [] {
          auto f = Base();
          f.node_state = "not-installed";
          f.did.clear();
          f.machine_id.clear();
          f.waiting_for = "It is waiting for a certificate from Let's Encrypt.";
          // A new host: no node installed and no switch set, so every service is off.
          for (auto& service : f.services) service.enabled = false;
          f.orchestrator.push_back({"Setup", f.waiting_for, State::kWaiting});
          f.orchestrator.push_back({"Certificate", "Not issued yet.", State::kWaiting});
          return f;
        }}},
      {"serving", {"Everything healthy: the node runs, automatic updates find nothing newer", Serving}},
      {"update-waiting",
       {"A newer release was found and is installed in a few minutes",
        [] {
          auto f = Serving();
          f.update.state = "waiting";
          f.update.candidate_version = "node-1a2b3c4d5e6f";
          f.update.candidate_interface = 1;
          f.update.candidate_bytes = 9 << 20;
          f.update.install_at_ms = f.generated_ms + 7 * 60 * 1000;
          f.update.skipped = {{"node-ffee00112233", "needs host interface 2", true}};
          return f;
        }}},
      {"downloading",
       {"A newer release is being downloaded",
        [] {
          auto f = Serving();
          f.update.state = "downloading";
          f.update.candidate_version = "node-1a2b3c4d5e6f";
          f.update.candidate_bytes = 9 << 20;
          f.update.downloaded_bytes = 4 << 20;
          return f;
        }}},
      {"stopped",
       {"A release is installed but the node is not running: the host needs attention",
        [] {
          auto f = Serving();
          f.node_state = "stopped";
          f.node_since_ms = 0;
          f.node = {{"Node health", "The node does not answer on its health port.", State::kFailing}};
          return f;
        }}},
      {"manual-updates",
       {"No automatic updates: a newer release is available to install by hand",
        [] {
          auto f = Serving();
          f.automatic_updates = false;
          f.update.state = "off";
          f.newest_release = "node-1a2b3c4d5e6f";
          return f;
        }}},
      {"container",
       {"The same host in a container, on ARM",
        [] {
          auto f = Serving();
          f.runs_in = "container";
          f.architecture = "aarch64";
          f.orchestrator[0].detail = "Supervising this host. It runs in a container.";
          return f;
        }}},
  };
  return all;
}
}  // namespace

int main(int argc, char** argv) {
  if (argc == 2 && std::string_view(argv[1]) == "--list") {
    for (const auto& [name, scenario] : Scenarios()) std::printf("%s\t%s\n", name.c_str(), scenario.first.c_str());
    return 0;
  }
  if (argc != 3) return 2;
  const auto found = Scenarios().find(argv[1]);
  if (found == Scenarios().end()) return 2;
  const auto facts = found->second.second();
  const std::string_view page = argv[2];
  std::string out;
  if (page == kFirstPageFile) {
    out = RenderFirstPage(facts);
  } else if (page == kHealthPageFile) {
    out = RenderHealthPage(facts);
  } else if (page == kHealthJsonFile) {
    out = RenderHealthJson(facts);
  } else if (page == kNodeJsonFile) {
    out = RenderNodeJson(facts);
  } else {
    return 2;
  }
  std::fwrite(out.data(), 1, out.size(), stdout);
  return 0;
}
