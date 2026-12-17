// Root-owned SSH forced command. Only the measured time, observed IPv4
// and free count arrive on stdin. Any failure lets the old receipt expire.
#include <arpa/inet.h>
#include <fcntl.h>
#include <net/if.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <unistd.h>

#include <charconv>
#include <csignal>
#include <ctime>
#include <fstream>
#include <iostream>
#include <sstream>
#include <stdexcept>
#include <string>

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
string receipt(const string& line, const string& expected, int64_t now) {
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
  auto checked = number(stamp);
  require(checked > now - 20 && checked <= now && number(count) <= 32);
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
bool checkProgram(const char* const* args, const string& pattern) {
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
  return waitpid(child, &status, 0) == child && WIFEXITED(status) &&
         WEXITSTATUS(status) == 0 && n == 0 && out.size() <= 65536 &&
         out.contains(pattern);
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
  auto data = receipt(input, argv[1], time(nullptr));
  require(access("/etc/fortis/fortiswire.enabled", F_OK) == 0 &&
          forwarding(iface) && forwarding(tunnel));
  const char* daemon[] = {"/bin/busybox", "pidof", "fortiswired", nullptr};
  const char* nft =
      access("/usr/sbin/nft", X_OK) == 0 ? "/usr/sbin/nft" : "/sbin/nft";
  const char* policy[] = {nft,      "list",    "chain", "inet",
                          "fortis", "forward", nullptr};
  const char* nat[] = {nft, "list", "chain", "ip", "fw_exit", "post", nullptr};
  require(checkProgram(daemon, "") && checkProgram(policy, "policy drop") &&
          checkProgram(nat, "masquerade"));
  publish(data);
  return 0;
} catch (...) {
  return 1;
}
