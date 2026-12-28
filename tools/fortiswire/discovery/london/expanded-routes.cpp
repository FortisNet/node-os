// Offline renderer for the London staged IPv4 exit. It emits an include,
// never installs rules or opens another listener. Append after the existing
// fwpoint input denial and private-destination drop, before terminal drops.
#include <charconv>
#include <iostream>
#include <string>
#include <string_view>

int main(int argc, char** argv) {
  if (argc != 2) return 2;
  std::string_view arg(argv[1]);
  unsigned channels{};
  auto parsed = std::from_chars(arg.data(), arg.data() + arg.size(), channels);
  if (parsed.ec != std::errc{} || std::to_string(channels) != arg ||
      channels < 32 || channels > 256 || channels % 16 != 0)
    return 2;

  // Preserve one source per TUN. Never widen the original listener range
  // or masquerade unrelated traffic. Slot 32 is still the monitor.
  for (unsigned i = 32; i < channels; ++i) {
    const auto tun = "\"fwpoint" + std::to_string(i) + "\"";
    const auto addr = i < 128 ? "192.0.2." + std::to_string(i + 2)
                              : "198.51.100." + std::to_string(i - 127);
    const auto out = "iifname " + tun + " oifname \"eth0\" ip saddr " + addr;
    std::cout << "add rule inet fortis forward " << out << " counter accept\n"
              << "add rule inet fortis forward iifname \"eth0\" oifname " << tun
              << " ip daddr " << addr << " ct state established,related counter accept\n"
              << "add rule ip fw_exit post " << out << " counter masquerade\n";
  }
  return std::cout ? 0 : 1;
}
