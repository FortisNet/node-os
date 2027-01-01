#pragma once
// The operator's console: `fortis` with no arguments, on a host, over SSH.
//
// An ASCII screen with everything the first page shows (the node's state,
// identity, services, releases, the host's health and machine) and the
// operator's commands, a key away. It reads the reports the
// orchestrator publishes every few seconds (health.json and node.json), so
// it never takes the update lock and can stay open beside a running host.
// Each command runs `native-controller CONFIG ACTION` as `fortis ACTION`
// does, in the foreground, and the screen returns when it ends.
#include <cstdint>
#include <filesystem>
#include <string>
#include <vector>

namespace fortis::host::console {
struct Check {
  std::string name, state, detail;  // state: "healthy", "waiting" or "failing"
};
struct Service {
  std::string name, id, description;
  bool enabled = false;
};
struct Event {
  std::string version, result, reason;
  uint64_t at_ms = 0;
};
/** Published reports and local operator diagnostics. */
struct Report {
  bool readable = false;  // both reports were there and well formed
  uint64_t generated_ms = 0;
  int status = 503;
  std::string node_os, architecture, runs_in, channel, store;
  bool automatic_updates = false;
  std::string digitalocean_profile;  // Vendor cloud-config hint for the local console.
  std::string address, additional_ip, name, waiting_for;
  unsigned processors = 0;
  uint64_t memory_bytes = 0, disk_bytes = 0, disk_free_bytes = 0;
  std::string did, machine_id;
  std::string node_state, node_version, node_sha256;
  uint64_t node_since_ms = 0;
  std::vector<Check> orchestrator, node;
  std::vector<std::pair<std::string, uint64_t>> firewall_sources;
  std::vector<std::string> firewall_detail;
  std::string firewall_message;
  std::vector<Service> services;
  std::string update_state, update_message, newest;
  std::vector<std::string> staged;
  std::vector<std::pair<std::string, std::string>> skipped;  // version, reason
  std::vector<Event> history;
};

/** Read health.json and node.json from the folder the orchestrator publishes them in. */
Report Load(const std::filesystem::path& published);

enum class Screen { kOverview, kServices, kReleases, kHealth, kIdentity, kLog, kActions, kFirewall, kIps };
/** One screen as lines of plain ASCII, at most `width` characters each.
 * With `color`, states are coloured with ANSI codes (not counted in width). */
std::vector<std::string> Render(const Report& report, Screen screen, unsigned width, bool color,
                                const std::vector<std::string>& log = {});

/** Every screen one after another, without a terminal: `fortis console snapshot`. */
std::string Snapshot(const Report& report, unsigned width);

/** The interactive console. `self` and `config` run the commands; `log` is the
 * orchestrator's log file, shown when it exists. Returns the exit code. */
int Run(const std::filesystem::path& published, const std::string& self, const std::filesystem::path& config,
        const std::filesystem::path& log);
}  // namespace fortis::host::console
