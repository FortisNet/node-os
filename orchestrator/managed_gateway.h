#pragma once
#include "gateway_bootstrap.h"
#include "native_control_support.h"
#include <fstream>

// Only public role keys. No remote access on boot. An operator explicitly
// opting into the managed VPN authorizes the four forced commands only.
namespace fortis::host::updates {
inline std::string EnrollmentHostKey(const fs::path& etc) {
  if (!fs::exists(etc / "fortis/gateway-request") || fs::exists(etc / "fortis/gateway-bound")) return {};
  std::ifstream host(etc / "ssh/ssh_host_ed25519_key.pub");
  std::string type, key;
  host >> type >> key;
  return type == "ssh-ed25519" && gateway::PublicKey(key) ? key : "";
}

inline void RequestManagedGateway(const fs::path& etc, const std::string& address) {
  const auto state = etc / "fortis";
  if (fs::exists(state / "gateway-ticket") || fs::exists(state / "gateway-bound")) return;
  const std::array<std::string, 4> roles{"AAAAC3NzaC1lZDI1NTE5AAAAIEkix3+AXoQVSvov1U4MVengeaSBwnQj8HxLs7nKD9tt",
                                         "AAAAC3NzaC1lZDI1NTE5AAAAIPlgBKiVwM2A6NoVa6Mmcz5wrz4pHn9MJwJh5HuvaYyJ",
                                         "AAAAC3NzaC1lZDI1NTE5AAAAIIkkd0pAQSxvRd/vmETbuJZMFNZZr5XsGMcnuwZ4T1vv",
                                         "AAAAC3NzaC1lZDI1NTE5AAAAIEUq+6BUvOh0NAtdwbd1Ld/y3MBpK40F0q9k1MD/5mz6"};
  const auto lines = gateway::RoleCommands(roles, address);
  const auto file = etc / "ssh/fortis-alpine";
  Require(!fs::exists(file) || Read(file, 4096) == lines, "existing gateway roles require operator review");
  AtomicFile(file, lines, 0644);
  AtomicFile(state / "gateway-request", address + "\n", 0600);
}

inline void RemoveManagedGateway(const fs::path& etc) {
  const auto state = etc / "fortis";
  if (!fs::exists(state / "gateway-request")) return;
  fs::remove(etc / "ssh/fortis-alpine");
  fs::remove(state / "gateway-accepted");
  fs::remove(state / "gateway-bound");
  fs::remove(state / "gateway-request");
}
}  // namespace fortis::host::updates
