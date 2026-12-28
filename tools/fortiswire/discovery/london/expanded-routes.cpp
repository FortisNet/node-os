// The London chroots have an older host firewall. Their supervisor removes
// tagged input/forward rules by handle and owns the entire fw_exit table.
// Render one complete transaction for that lifecycle. No incremental allows.
#include "../../../../image/kernel/vpn-firewall.hpp"
#include <iostream>

int main(int argc, char** argv) try {
  using namespace vpn_firewall;
  Check(argc == 2);
  const string local = argv[1];
  Address(local);
  string config = "token-exit " + local;
  for (int i = 0; i < 32; ++i) config += " roam";
  Check(Read("var/lib/fortis/fortiswire/gateway.conf") == config + "\n");
  const auto ceiling = Read("var/lib/fortis/fortiswire/app-channels.v1", "");
  std::cout << Render(config, "eth0 internet", ceiling, Layout::LondonChroot);
  return std::cout.flush() ? 0 : 1;
} catch (const std::exception&) {
  std::cerr << "London VPN firewall configuration rejected\n";
  return 2;
}
