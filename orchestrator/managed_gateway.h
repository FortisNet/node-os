#pragma once
#include "gateway_bootstrap.h"
#include "native_control_support.h"
#include <fstream>

// Production public role keys in RoleCommands order. No remote access on boot. An operator explicitly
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
  const std::array<std::string, 4> roles{"AAAAC3NzaC1lZDI1NTE5AAAAIN56Ep3v6elOMPo4mN1Ve8b4LdqoTQOuWoWPIb6gcgCc",
                                         "AAAAC3NzaC1lZDI1NTE5AAAAIEfnj7d93ZoOE72LALLQNjWgG0OjDREOjWQLdmBouvhI",
                                         "AAAAC3NzaC1lZDI1NTE5AAAAIMByOqbJrBfM6Hhh3wZZYDiBQyGQNGNoqXzvar9bSNeE",
                                         "AAAAC3NzaC1lZDI1NTE5AAAAIL1qH7BDMtejvUvbhOnQDeeso2QgDMZjRwXX3KkZ7gCr"};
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
