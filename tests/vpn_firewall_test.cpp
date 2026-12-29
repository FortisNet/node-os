// Run in a disposable Linux network namespace with the Node OS base firewall.
#include "../image/kernel/vpn-firewall.hpp"
#include <cassert>
#include <iostream>

using namespace vpn_firewall;

int main(int argc, char** argv) {
  if (argc == 2 && string(argv[1]) == "clear") return Apply(Clear) ? 0 : 1;
  std::string config = "token-exit 10.10.0.1";
  for (int i = 0; i < 32; ++i) config += " roam";
  auto invalid = [](string conf, string policy, string count) {
    try {
      (void)Render(conf, policy, count);
    } catch (const std::exception&) { return; }
    throw std::runtime_error("unexpected acceptance");
  };
  for (auto count : {"0\n", "31\n", "65\n", "256", "0256\n", "257\n", "8192\n", "4294967360\n"})
    invalid(config, "eth0 web", count);
  for (auto profile : {"lo web", "fwpoint0 web", "eth0 all", "eth0 web\nflush ruleset", "eth0; web"})
    invalid(config, profile, "");
  for (auto bad : {"exit 10.0.0.1", "exit 10.0.0.1 10.0.0.1", "exit 10.0.0.1 roam,1.1.1.1",
                   "exit 10.0.0.1 1.1.1.1,1.1.1.1", "exit 10.0.0.1 1.1.1.1,", "exit 10.0.0.1 *"})
    invalid(bad, "eth0 web", "");
  invalid(config + " roam", "eth0 web", "");
  invalid("exit 10.10.0.1 roam", "eth0 web", "64\n");
  assert(Render("private 127.0.0.1 127.0.0.2", "eth0 web", "").empty());
  const auto fixed = Render("exit 10.10.0.1 10.10.0.2,10.10.0.3", "ens5 web", "");
  assert(fixed.find("ip saddr { 10.10.0.2, 10.10.0.3 }") != string::npos);
  assert(fixed.find("!= 53") == string::npos);
  // London keeps an older base table and uses tagged cleanup.
  const auto london = Render(config, "eth0 internet", "256\n", Layout::LondonChroot);
  assert(london.find("vpn_egress") == string::npos);
  assert(london.find("fw-london-test") != string::npos);
  assert(london.find("198.51.100.128") != string::npos);
  if (argc == 2 && string(argv[1]) == "london") assert(Apply(london));
  // Native packet tests use a fresh namespace, without legacy jumps.
  if (argc == 2 && string(argv[1]) == "london") return 0;
  assert(Apply(fixed));
  for (unsigned n = 32; n <= 256; n += 16) {
    auto rules = Render(config, "eth0 internet", std::to_string(n) + "\n");
    assert(rules.find("dport 41233 ") != string::npos && rules.find("dport 41234 ") == string::npos);
    assert(rules.find("fwpoint" + std::to_string(n) + "\"") == string::npos);
    if (n == 256) {
      assert(rules.find("\"fwpoint127\" . 192.0.2.129") != string::npos);
      assert(rules.find("\"fwpoint128\" . 198.51.100.1") != string::npos);
      assert(rules.find("\"fwpoint255\" . 198.51.100.128") != string::npos);
    }
    assert(Apply(rules));
  }
  // PID 1 asks for the accelerator. It is unavailable on the older London layout.
  assert(Render(config, "eth0 web", "").find("tproxy") == string::npos);
  try {
    (void)Render(config, "eth0 web", "", Layout::LondonChroot, true);
    throw std::logic_error("unexpected acceptance");
  } catch (const std::logic_error&) { throw; } catch (const std::runtime_error&) {
  }
  for (auto count : {"", "256\n"}) {
    const auto rules = Render(config, "eth0 web", count, Layout::Native, true);
    assert(rules.find("tproxy ip to 127.0.0.1:19443") != string::npos);
    assert(rules.find("meta skuid 65532 counter drop") != string::npos);
    // Needs nft_socket and nft_tproxy, which some container hosts lack.
    if (argc == 2 && string(argv[1]) == "accelerator") assert(Apply(rules) && Apply(rules));
  }
  assert(Apply(Render(config, "eth0 web", "")));
  // A rejected update must leave the last complete transaction intact.
  assert(!Apply(Clear + "add rule inet fortis missing_chain drop\n"));
  std::cout << "All 15 channel profiles applied. Expected invalid batch rejected.\n";
}
