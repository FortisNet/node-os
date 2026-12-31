// Exercise the same file operations used by fortis vpn enable on a temporary
// root. Never install test keys in the host's real authorized_keys.
#include "../../orchestrator/managed_gateway.h"
#include <iostream>

int main() {
  using namespace fortis::host::updates;
  char name[] = "/tmp/fortis-managed-XXXXXX";
  Require(mkdtemp(name) != nullptr, "temporary root");
  const fs::path etc(name);
  fs::create_directory(etc / "fortis");
  fs::create_directory(etc / "ssh");
  const auto roles = etc / "ssh/fortis-alpine";
  const std::string ip = "192.0.2.4";
  const std::string key = "AAAAC3NzaC1lZDI1NTE5AAAAIAMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMD";
  AtomicFile(etc / "ssh/ssh_host_ed25519_key.pub", "ssh-ed25519 " + key + " comment\n");
  Require(EnrollmentHostKey(etc).empty(), "opt-in required");
  RequestManagedGateway(etc, ip);
  const auto lines = Read(roles);
  Require(EnrollmentHostKey(etc) == key, "public key missing");
  Require(std::count(lines.begin(), lines.end(), '\n') == 4, "expected four roles");
  std::istringstream input(lines);
  for (std::string line; std::getline(input, line);)
    Require(line.starts_with("restrict,command=\"doas -n /usr/libexec/fortis/"), "role has shell access");
  RequestManagedGateway(etc, ip);
  Require(Read(roles) == lines, "request changed");
  AtomicFile(etc / "fortis/gateway-bound", "");
  Require(EnrollmentHostKey(etc).empty(), "public claim persisted after binding");
  RemoveManagedGateway(etc);
  Require(!fs::exists(roles) && EnrollmentHostKey(etc).empty(), "disable did not remove access");
  AtomicFile(roles, "operator-owned\n");
  bool rejected = false;
  try {
    RequestManagedGateway(etc, ip);
  } catch (...) { rejected = true; }
  Require(rejected && Read(roles) == "operator-owned\n", "unexpected role replacement");
  fs::remove_all(etc);
  std::cout << "PASS local consent, restricted roles, binding, disable and conflict refusal\n";
}
