// The switch behind `fortis vpn accelerator`. PID 1's reaction to the file is
// tested by tools/fortiswire/accelerator-switch-test.sh.
#include "../orchestrator/vpn_accelerator.h"
#include <cstdlib>
#include <filesystem>
#include <iostream>
#include <iterator>

namespace {
using fortis::host::Accelerator;
void Expect(bool value, const char* what) {
  if (!value) throw std::runtime_error(what);
}
template <class Call>
void Rejects(Call call, const char* what) {
  bool rejected = false;
  try {
    (void)call();
  } catch (const std::exception&) { rejected = true; }
  Expect(rejected, what);
}
void Switch(const std::filesystem::path& folder) {
  const std::string off = folder / "off";
  const std::string sockets = folder / "tcp";
  const std::string head = "  sl  local_address rem_address   st tx_queue rx_queue\n";
  const auto status = [&] { return Accelerator("status", off, sockets); };
  Expect(status().contains("on, not accepting"), "on by default, no socket table");
  // An open connection of the accelerator and another listener do not count.
  std::ofstream(sockets) << head
                         << "   0: 0100007F:4BF3 0201A8C0:C350 01 0:0\n   1: 0100007F:0050 00000000:0000 0A 0:0\n";
  Expect(status().contains("on, not accepting"), "no listener");
  std::ofstream(sockets, std::ios::app) << "   2: 0100007F:4BF3 00000000:0000 0A 0:0\n";
  Expect(status().ends_with("on, accepting connections"), "listener");
  for (int i = 0; i < 2; ++i) {  // Each action may be repeated.
    Expect(Accelerator("off", off, sockets).contains(": off."), "off");
    Expect(std::filesystem::exists(off) && status().ends_with(": off"), "stays off");
  }
  for (int i = 0; i < 2; ++i) {
    Expect(Accelerator("on", off, sockets).contains(": on."), "on");
    Expect(!std::filesystem::exists(off), "stays on");
  }
  Rejects([&] { return Accelerator("stop", off, sockets); }, "unknown action");
  Rejects([&] { return Accelerator("off", folder / "missing" / "off", sockets); }, "no folder");
  std::filesystem::create_directory(off);
  Rejects([&] { return Accelerator("on", off, sockets); }, "cannot remove a folder");
  std::filesystem::remove(off);
  std::filesystem::create_symlink(folder / "target", off);
  Rejects([&] { return Accelerator("off", off, sockets); }, "does not follow a link");
  Expect(!std::filesystem::exists(folder / "target"), "nothing behind the link");
}
void SamePath() {
  std::ifstream file("image/kernel/fortis-init.cpp");
  const std::string source(std::istreambuf_iterator<char>(file), {});
  Expect(source.contains("\"" + std::string(fortis::host::kAcceleratorOff) + "\""), "PID 1 reads the same file");
}
}  // namespace

int main() try {
  std::string name = "/tmp/fortis-vpn-accelerator-XXXXXX";
  Expect(mkdtemp(name.data()) != nullptr, "temporary folder");
  Switch(name);
  SamePath();
  std::filesystem::remove_all(name);
  std::cout << "TCP accelerator switch verified\n";
  return 0;
} catch (const std::exception& error) {
  std::cerr << "FAIL: " << error.what() << '\n';
  return 1;
}
