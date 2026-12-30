// A dedicated, source-restricted SSH key invokes this helper
// via doas. SSH_ORIGINAL_COMMAND is untrusted data. Never run it as a shell.
// The controller may read aggregate counters and request one conditional
// step. Neither a drain nor a limit above the commissioned ceiling is allowed.
#include <sys/wait.h>
#include <unistd.h>

#include <charconv>
#include <cstdlib>
#include <ctime>
#include <fstream>
#include <iostream>
#include <sstream>
#include <string>
#include <string_view>

namespace {
constexpr auto worker = "/usr/libexec/fortis/fortiswired";
constexpr std::string_view prefix = "doas -n /usr/libexec/fortis/fortiswired --capacity resize ";
constexpr std::string_view probe = R"(set -e
doas -n fortis vpn status
cat /proc/sys/kernel/random/boot_id
date +%s
cat /proc/uptime
cat /run/fortiswire-health.json
echo
grep -E '^cpu[0-9]+ ' /proc/stat
grep -E '^(MemTotal|MemAvailable):' /proc/meminfo
cat /proc/net/dev)";

struct Step {
  std::string revision, before, after;
};

// The account controller may move exactly one step in either direction.
// The gateway independently enforces its installed route count and revision.
bool valid_limit(const std::string& field, unsigned& limit) {
  const auto parsed = std::from_chars(field.data(), field.data() + field.size(), limit);
  return parsed.ec == std::errc{} && std::to_string(limit) == field && limit >= 32 && limit <= 256 && limit % 16 == 0;
}

bool parse(std::string_view input, Step& step) {
  if (!input.starts_with(prefix) || input.size() > prefix.size() + 28) return false;
  auto args = std::string(input.substr(prefix.size()));
  std::istringstream fields(args);
  if (!(fields >> step.revision >> step.before >> step.after) ||
      args != step.revision + " " + step.before + " " + step.after)
    return false;
  unsigned long long revision{};
  const auto& r = step.revision;
  auto parsed = std::from_chars(r.data(), r.data() + r.size(), revision);
  if (parsed.ec != std::errc{} || std::to_string(revision) != r) return false;
  unsigned before{}, after{};
  return valid_limit(step.before, before) && valid_limit(step.after, after) &&
         (before + 16 == after || after + 16 == before);
}

int report() {
  pid_t pid = fork();
  if (pid < 0) return 1;
  if (!pid) {
    execl(worker, worker, "--capacity", "status", nullptr);
    _exit(1);
  }
  int status{};
  if (waitpid(pid, &status, 0) != pid || !WIFEXITED(status) || WEXITSTATUS(status)) return 1;
  std::string line;
  if (!std::getline(std::ifstream("/proc/sys/kernel/random/boot_id"), line)) return 1;
  std::cout << line << '\n' << std::time(nullptr) << '\n';
  for (auto path : {"/proc/uptime", "/run/fortiswire-health.json"}) {
    if (!std::getline(std::ifstream(path), line)) return 1;
    std::cout << line << '\n';
  }
  for (auto path : {"/proc/stat", "/proc/meminfo", "/proc/net/dev"}) {
    std::ifstream file(path);
    if (!file) return 1;
    while (std::getline(file, line)) {
      auto start = line.find_first_not_of(" \t");
      if ((line.starts_with("cpu") && line.size() > 3 && line[3] >= '0' && line[3] <= '9') ||
          line.starts_with("MemTotal:") || line.starts_with("MemAvailable:") ||
          (start != line.npos && line.substr(start).starts_with("eth0:")))
        std::cout << line << '\n';
    }
  }
  return std::cout.flush() ? 0 : 1;
}
}  // namespace

int main(int argc, char** argv) {
  Step step;
  if (argc == 2 && std::string_view(argv[1]) == "--self-test") {
    for (unsigned lower = 32; lower < 256; lower += 16) {
      const auto left = std::to_string(lower), right = std::to_string(lower + 16);
      const auto command = std::string(prefix) + "18446744073709551614 ";
      if (!parse(command + left + " " + right, step) || !parse(command + right + " " + left, step)) return 1;
    }
    for (auto args : {"0 32 48", "14 48 64", "99 64 48", "1 48 32"})
      if (!parse(std::string(prefix) + args, step)) return 1;
    for (auto args : {"1 32 64", "1 256 272", "1 16 32", "1 33 49", "1 48 48", "1 32 48\n", "0 32 48 x", "-1 48 32",
                      "01 32 48", "1 32 48;id", "1 48 064", "18446744073709551616 32 48"})
      if (parse(std::string(prefix) + args, step)) return 1;
    return 0;
  }
  auto command = std::getenv("SSH_ORIGINAL_COMMAND");
  if (argc != 1 || geteuid() != 0 || !command) return 2;
  alarm(4);
  if (std::string_view(command) == probe) return report();
  if (!parse(command, step)) return 2;
  // The worker compares the revision and previous limit under the same lock
  // as the manual CLI. A stale read, manual drain or competing write wins.
  execl(worker, worker, "--capacity", "resize", step.revision.c_str(), step.before.c_str(), step.after.c_str(),
        nullptr);
  return 1;
}
