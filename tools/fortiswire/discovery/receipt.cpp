// Root-owned SSH forced command. Only the measured time, observed IPv4
// and free count arrive on stdin. Any failure lets the old receipt expire.
#include <arpa/inet.h>
#include <fcntl.h>
#include <ifaddrs.h>
#include <net/if.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <unistd.h>

#include <algorithm>
#include <bitset>
#include <charconv>
#include <csignal>
#include <ctime>
#include <fstream>
#include <iostream>
#include <optional>
#include <sstream>
#include <stdexcept>
#include <string>
#include <string_view>

namespace {
using std::string;
void require(bool condition) {
  if (!condition) throw std::runtime_error("invalid gateway evidence");
}
int64_t number(const string& s) {
  require(!s.empty() && (s.size() == 1 || s.front() != '0'));
  int64_t n = 0;
  auto parsed = std::from_chars(s.data(), s.data() + s.size(), n);
  require(parsed.ec == std::errc{} && parsed.ptr == s.data() + s.size() &&
          n >= 0);
  return n;
}
// Shared gateway adapters exist for the lifetime of an admitted slot.
// One interface may have several addresses. Exclude the monitor itself.
std::optional<int> clientCount(const ifaddrs* list, unsigned monitor) {
  std::bitset<256> active;
  for (auto* i = list; i; i = i->ifa_next) {
    if (!i->ifa_name || !(i->ifa_flags & IFF_UP) ||
        !(i->ifa_flags & IFF_POINTOPOINT)) continue;
    std::string_view name(i->ifa_name);
    if (!name.starts_with("fwpoint")) continue;
    name.remove_prefix(7);
    unsigned index = 0;
    auto end = name.data() + name.size();
    auto result = std::from_chars(name.data(), end, index);
    if (result.ec == std::errc{} && result.ptr == end && index < active.size() &&
        (name.size() == 1 || name.front() != '0')) active.set(index);
  }
  if (monitor >= active.size() || !active.test(monitor)) return {};
  return static_cast<int>(active.count()) - 1;
}
std::optional<int> clients(unsigned monitor) {
  ifaddrs* list = nullptr;
  if (getifaddrs(&list) != 0) return {};
  auto count = clientCount(list, monitor);
  freeifaddrs(list);
  return count;
}
string receipt(const string& line, const string& expected, int64_t now,
               std::optional<int> connected = {}, int64_t headroom = 32) {
  std::istringstream input(line);
  string stamp, address, count, extra;
  in_addr ip{};
  require((input >> stamp >> address >> count) && address == expected &&
          inet_pton(AF_INET, expected.c_str(), &ip) == 1);
  string suffix, latency, lost;
  if (input >> latency) {
    require((input >> lost) && !(input >> extra) && number(latency) >= 1 &&
            number(latency) <= 500 && number(lost) <= 3 &&
            (lost != "3" || latency == "500"));
    suffix = R"(,"probeRttMs":)" + latency + R"(,"probeLost":)" + lost;
  }
  if (connected) suffix += R"(,"connectedClients":)" + std::to_string(*connected);
  auto checked = number(stamp);
  require(checked > now - 20 && checked <= now && number(count) <= 32);
  // Issuer inventory and live admission capacity are independent bounds.
  require(headroom >= 0 && headroom <= 256);
  count = std::to_string(std::min(number(count), headroom));
  return "{\"checkedAt\":" + stamp +
         ",\"gateway\":true,\"forwarding\":true,\"dns\":true,\"exit\":true,"
         "\"availableSlots\":" +
         count + suffix + "}\n";
}
bool forwarding(const string& iface) {
  std::ifstream f("/proc/sys/net/ipv4/conf/" + iface + "/forwarding");
  int value = 0;
  return (f >> value) && value == 1;
}
string runProgram(const char* const* args) {
  int pipefd[2];
  require(pipe(pipefd) == 0);
  pid_t child = fork();
  require(child >= 0);
  if (!child) {
    close(pipefd[0]);
    if (dup2(pipefd[1], STDOUT_FILENO) < 0) _exit(1);
    close(pipefd[1]);
    alarm(3);
    char path[] = "PATH=/usr/sbin:/usr/bin:/sbin:/bin";
    char* env[] = {path, nullptr};
    execve(args[0], const_cast<char* const*>(args), env);
    _exit(1);
  }
  close(pipefd[1]);
  string out;
  char buf[4096];
  ssize_t n;
  while ((n = read(pipefd[0], buf, sizeof buf)) > 0 && out.size() <= 65536)
    out.append(buf, n);
  close(pipefd[0]);
  int status = 0;
  require(waitpid(child, &status, 0) == child && WIFEXITED(status) &&
          WEXITSTATUS(status) == 0 && n == 0 && out.size() <= 65536);
  return out;
}
// The native gateway translates addresses in fortis_vpn. The older London
// chroot layout uses fw_exit. A host runs one of them, and nft fails for a
// table that does not exist, so ask for the whole list once.
bool translates(const string& tables) {
  string table;
  std::istringstream lines(tables);
  for (string line; std::getline(lines, line);) {
    if (line.starts_with("table ")) table = line;
    if ((table == "table ip fortis_vpn {" || table == "table ip fw_exit {") &&
        line.contains("oifname") && line.ends_with(" masquerade")) return true;
  }
  return false;
}
int64_t admissionHeadroom() {
  const char* command[] = {"/usr/libexec/fortis/fortiswired", "--capacity",
                           "available", nullptr};
  auto line = runProgram(command);
  require(line.ends_with('\n'));
  line.pop_back();
  return number(line);
}
void publish(const string& data) {
  char temp[] = "/run/fortiswire-health.XXXXXX";
  int fd = mkstemp(temp);
  require(fd >= 0);
  bool ok = write(fd, data.data(), data.size()) ==
                static_cast<ssize_t>(data.size()) &&
            fchmod(fd, 0644) == 0;
  if (close(fd) != 0 || !ok ||
      rename(temp, "/run/fortiswire-health.json") != 0) {
    unlink(temp);
    require(false);
  }
}
void test() {
  ifaddrs entries[8]{};
  char names[][12] = {"fwpoint31", "fwpoint0", "fwpoint0", "fwpoint01",
                      "fwpoint32", "fwpoint2", "fwpoint255", "fwpoint256"};
  for (int i = 0; i < 8; ++i) {
    entries[i].ifa_name = names[i];
    entries[i].ifa_flags = IFF_POINTOPOINT | (i == 5 ? 0 : IFF_UP);
    entries[i].ifa_next = i ? &entries[i - 1] : nullptr;
  }
  require(clientCount(entries, 31) == 0 && clientCount(entries + 5, 31) == 2);
  require(clientCount(entries + 6, 31) == 3 && clientCount(entries + 7, 31) == 3);
  require(!clientCount(entries + 5, 1));
  const string chain = " {\n\tchain post {\n\t\ttype nat hook postrouting priority srcnat; policy accept;\n";
  const string rule = "\t\toifname \"eth0\" iifname . ip saddr { \"fwpoint0\" . 192.0.2.1 } masquerade\n";
  for (const string name : {"fortis_vpn", "fw_exit"}) {
    require(translates("table ip " + name + chain + rule + "\t}\n}\n"));
    require(!translates("table ip " + name + chain + "\t}\n}\n"));
  }
  // The base firewall keeps an empty fortis_vpn next to the old table.
  require(translates("table ip fortis_vpn" + chain + "\t}\n}\ntable ip fw_exit" + chain + rule + "\t}\n}\n"));
  require(!translates("table ip other" + chain + rule + "\t}\n}\n") && !translates(""));
  require(receipt("100 1.1.1.1 5", "1.1.1.1", 119, 2, 0)
              .contains(R"("availableSlots":0,"connectedClients":2)"));
  require(receipt("100 1.1.1.1 5", "1.1.1.1", 119, 2, 3)
              .contains(R"("availableSlots":3)"));
  require(receipt("100 1.1.1.1 1", "1.1.1.1", 119, 2, 3)
              .contains(R"("availableSlots":1)"));
  require(receipt("100 1.1.1.1 2", "1.1.1.1", 119, 0)
              .contains(R"("connectedClients":0)"));
  require(receipt("100 1.1.1.1 0\n", "1.1.1.1", 119)
              .contains("\"availableSlots\":0"));
  require(receipt("100 1.1.1.1 5 23 1", "1.1.1.1", 119)
              .contains(R"("probeRttMs":23,"probeLost":1)"));
  for (auto input :
       {"100 1.1.1.1 5 30 3", "100 1.1.1.1 5 12", "100 1.1.1.1 5 501 0",
        "100 1.1.1.1 5 3 4", "99 1.1.1.1 0", "120 1.1.1.1 1", "100 1.1.1.2 0",
        "100 1.1.1.1 33", "100 1.1.1.1 02", "100 1.1.1.1 3 extra"}) {
    bool rejected = false;
    try {
      receipt(input, "1.1.1.1", 119);
    } catch (...) {
      rejected = true;
    }
    require(rejected);
  }
}
}  // namespace
int main(int argc, char** argv) try {
  if (argc == 2 && string(argv[1]) == "--self-test") {
    test();
    return 0;
  }
  require((argc == 3 || argc == 4) && geteuid() == 0);
  const auto slot = argc == 4 ? number(argv[3]) : 1;
  require(slot >= 1 && slot <= 32);
  const auto tunnel = "fwpoint" + std::to_string(slot - 1);
  alarm(10);
  string iface = argv[2];
  require(iface != "lo" && !iface.starts_with("fwpoint") &&
          iface.size() < IFNAMSIZ &&
          iface.find_first_not_of("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQR"
                                  "STUVWXYZ0123456789_.-") == string::npos &&
          if_nametoindex(iface.c_str()));
  string input(65, 0);
  std::cin.read(input.data(), input.size());
  require(std::cin.eof() && !std::cin.bad());
  input.resize(std::cin.gcount());
  auto data = receipt(input, argv[1], time(nullptr),
                      clients(static_cast<unsigned>(slot - 1)), admissionHeadroom());
  require(access("/etc/fortis/fortiswire.enabled", F_OK) == 0 &&
          forwarding(iface) && forwarding(tunnel));
  const char* daemon[] = {"/bin/busybox", "pidof", "fortiswired", nullptr};
  const char* nft =
      access("/usr/sbin/nft", X_OK) == 0 ? "/usr/sbin/nft" : "/sbin/nft";
  const char* policy[] = {nft,      "list",    "chain", "inet",
                          "fortis", "forward", nullptr};
  const char* nat[] = {nft, "list", "ruleset", "ip", nullptr};
  require(!runProgram(daemon).empty() && runProgram(policy).contains("policy drop") &&
          translates(runProgram(nat)));
  publish(data);
  return 0;
} catch (...) {
  return 1;
}
