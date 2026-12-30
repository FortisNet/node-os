// SPDX-License-Identifier: Apache-2.0
// VM process 1. Boot setup is a separate one-shot service.
#include "vpn-firewall.hpp"
#include <array>
#include <cerrno>
#include <chrono>
#include <csignal>
#include <cstdio>
#include <cstdlib>
#include <fcntl.h>
#include <fstream>
#include <glob.h>
#include <linux/input.h>
#include <string>
#include <string_view>
#include <sys/ioctl.h>
#include <sys/mount.h>
#include <sys/reboot.h>
#include <sys/wait.h>
#include <unistd.h>
#include <vector>

namespace {
using Clock = std::chrono::steady_clock;
using namespace std::chrono_literals;

enum class StartAfter { Immediate, Mounts, Setup, Sandbox, Gateway, Accelerator, AccessLists, Registration };

// The TCP accelerator is on unless this file exists.
constexpr const char *kAcceleratorOff = "/etc/fortis/fortiswire.accelerator-off";

// Only a gateway that takes signed access lists has the key to check them.
constexpr const char *kAccessListKey = "/var/lib/fortis/fortiswire/lease.pub";

struct Service {
  const char *name;
  const char *log;
  std::array<const char *, 8> args;
  StartAfter after = StartAfter::Immediate;
  pid_t pid = 0;
  Clock::time_point restart{};
};

pid_t Start(const Service &service, const sigset_t &signals) {
  const pid_t pid = fork();
  if (pid != 0) {
    if (pid < 0) std::perror(service.name);
    return pid;
  }
  if (sigprocmask(SIG_UNBLOCK, &signals, nullptr) < 0) _exit(126);
  if (service.log != nullptr) {
    const int fd = open(service.log, O_WRONLY | O_APPEND | O_CREAT | O_NOFOLLOW, 0640);
    if (fd < 0) {
      std::perror(service.log);
      _exit(126);
    }
    if (dup2(fd, STDOUT_FILENO) < 0 || dup2(fd, STDERR_FILENO) < 0) _exit(126);
    if (fd > STDERR_FILENO) close(fd);
  }
  std::array<char *, 8> args{};
  for (std::size_t i = 0; i < args.size(); ++i) args[i] = const_cast<char *>(service.args[i]);
  execv(args[0], args.data());
  std::perror(args[0]);
  _exit(127);
}

void Reap(auto &services, bool &booted) {
  int status = 0;
  while (const pid_t pid = waitpid(-1, &status, WNOHANG)) {
    if (pid < 0) {
      if (errno == EINTR) continue;
      break;
    }
    for (auto &service : services) {
      if (service.pid != pid) continue;
      service.pid = 0;
      // An older gateway package has no accelerator and fails at once. Traffic
      // is forwarded meanwhile, so there is no hurry to try again.
      const bool failed = WIFEXITED(status) && WEXITSTATUS(status) != 0;
      service.restart = Clock::now() + (service.after == StartAfter::Accelerator && failed ? 300s : 5s);
      if (&service == &services.front() && WIFEXITED(status) && WEXITSTATUS(status) == 0) {
        booted = true;
      } else {
        std::fprintf(stderr, "fortis-init: %s exited (status %d)\n", service.name, status);
      }
      break;
    }
  }
}

bool HasChildren(const auto &services) {
  for (const auto &service : services) {
    if (service.pid > 0) return true;
  }
  return false;
}

// ACPI power buttons are Linux input devices. The name comes from the
// built-in ACPI button driver and excludes keyboard power keys.
std::vector<int> OpenPowerButtons() {
  std::vector<int> buttons;
  glob_t devices{};
  if (glob("/dev/input/event*", 0, nullptr, &devices) == 0) {
    for (std::size_t i = 0; i < devices.gl_pathc; ++i) {
      const int fd = open(devices.gl_pathv[i], O_RDONLY | O_NONBLOCK | O_CLOEXEC);
      if (fd < 0) continue;
      std::array<char, 64> name{};
      if (ioctl(fd, static_cast<int>(EVIOCGNAME(name.size() - 1)), name.data()) > 0 &&
          std::string_view{name.data()} == "Power Button") {
        buttons.push_back(fd);
      } else {
        close(fd);
      }
    }
  }
  globfree(&devices);
  return buttons;
}

bool PowerButtonPressed(const std::vector<int> &buttons) {
  for (const int fd : buttons) {
    input_event event{};
    while (read(fd, &event, sizeof(event)) == sizeof(event)) {
      if (event.type == EV_KEY && event.code == KEY_POWER && event.value == 1) return true;
    }
  }
  return false;
}

// An exit gateway routes client traffic, so it needs IPv4 forwarding. Setup
// has already loaded the firewall, which drops forwarded packets by default.
// Forwarding that somebody else turned on is never turned off here.
class Forwarding {
 public:
  bool Prepare() {
    if (installed_ || owned_) return false;  // Previous cleanup must finish.
    try {
      const auto config = vpn_firewall::Read("/var/lib/fortis/fortiswire/gateway.conf");
      const auto profile = vpn_firewall::Read("/etc/fortis/fortiswire.firewall", "eth0 web");
      const auto channels = vpn_firewall::Read("/var/lib/fortis/fortiswire/app-channels.v1", "");
      const auto rules = vpn_firewall::Render(config, profile, channels);
      if (rules.empty()) return true;  // Private links have no exit policy.
      std::ifstream current(kPath);
      char value = 0;
      if (!(current >> value) || (value != '0' && value != '1')) return false;
      // Even a lost reply could follow a successful commit. On failure
      // remove the dedicated rules before trying to start another worker.
      installed_ = true;
      // Load the accelerator's rules even while it is off. Without a listener
      // they match nothing, and it can be turned on without a restart.
      accelerated_ = vpn_firewall::Apply(
          vpn_firewall::Render(config, profile, channels, true));
      // The gateway must also work where these rules do not load.
      if (!accelerated_) {
        std::fputs("fortis-init: starting without the TCP accelerator\n", stderr);
      }
      if ((!accelerated_ && !vpn_firewall::Apply(rules)) || (value == '0' && !Write("1"))) {
        std::fputs("fortis-init: VPN firewall or forwarding failed\n", stderr);
        Release();
        return false;
      }
      owned_ = value == '0';
      return true;
    } catch (const std::exception&) {
      std::fputs("fortis-init: invalid VPN configuration\n", stderr);
      return false;
    }
  }
  bool Accelerated() const { return accelerated_; }
  void Release() {
    accelerated_ = false;
    if (owned_ && Write("0")) owned_ = false;
    if (installed_) {
      installed_ = !vpn_firewall::Apply(vpn_firewall::Clear);
      if (installed_) std::fputs("fortis-init: VPN firewall cleanup pending\n", stderr);
    }
  }

 private:
  bool installed_ = false;
  bool accelerated_ = false;
  static constexpr const char *kPath = "/proc/sys/net/ipv4/ip_forward";
  static bool Write(const char *value) {
    const int fd = open(kPath, O_WRONLY | O_CLOEXEC);
    const bool written = fd >= 0 && write(fd, value, 1) == 1;
    if (!written) std::perror("fortis-init: IPv4 forwarding");
    if (fd >= 0) close(fd);
    return written;
  }
  bool owned_ = false;
};

void Shutdown(auto &services, bool &booted, const sigset_t &signals, int action) {
  for (const auto &service : services) {
    if (service.pid > 0) kill(service.pid, SIGTERM);
  }
  const timespec interval{1, 0};
  const auto deadline = Clock::now() + 215s;
  while (HasChildren(services) && Clock::now() < deadline) {
    Reap(services, booted);
    if (HasChildren(services)) sigtimedwait(&signals, nullptr, &interval);
  }
  // Processes outside these service leaders include login sessions and job
  // descendants. Give them a chance to exit before forcing shutdown.
  kill(-1, SIGTERM);
  sleep(2);
  kill(-1, SIGKILL);
  sync();
  if (umount("/var/lib/fortis") < 0 && errno != EINVAL)
    std::perror("fortis-init: unmount state volume");
  if (umount("/boot") < 0 && errno != EINVAL) std::perror("fortis-init: unmount /boot");
  if (mount(nullptr, "/", nullptr, MS_REMOUNT | MS_RDONLY, nullptr) < 0)
    std::perror("fortis-init: remount root read-only");
  if (reboot(action) < 0) std::perror("fortis-init: reboot");
}
}  // namespace

int main() {
  if (getpid() != 1) {
    std::fputs("fortis-init must run as process 1\n", stderr);
    return 1;
  }
  if (setenv("PATH", "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin", 1) < 0 ||
      setenv("HOME", "/root", 1) < 0) std::perror("fortis-init: environment");

  sigset_t signals{};
  sigemptyset(&signals);
  for (const int signal : {SIGCHLD, SIGINT, SIGTERM, SIGUSR1, SIGUSR2}) sigaddset(&signals, signal);
  // Linux only delivers the shutdown signals to PID 1 if it has handlers.
  struct sigaction action {};
  action.sa_handler = +[](int) {};
  sigemptyset(&action.sa_mask);
  for (const int signal : {SIGINT, SIGTERM, SIGUSR1, SIGUSR2}) sigaction(signal, &action, nullptr);
  if (sigprocmask(SIG_BLOCK, &signals, nullptr) < 0) std::perror("fortis-init: signal mask");

  std::array<Service, 13> services{{
      {"boot", nullptr, {"/usr/libexec/fortis/vm-start.sh"}},
      {"serial login", nullptr, {"/sbin/getty", "-L", "115200", "ttyS0", "vt100"}},
      {"VGA login", nullptr, {"/sbin/getty", "38400", "tty1", "linux"}},
      {"syslog", nullptr, {"/sbin/syslogd", "-n"}, StartAfter::Mounts},
      {"clock", "/var/log/fortis-clock.log", {"/usr/sbin/chronyd", "-n"}, StartAfter::Setup},
      {"SSH", "/var/log/fortis-sshd.log", {"/usr/sbin/sshd", "-D", "-e"}, StartAfter::Setup},
      {"sandbox supervisor", "/var/log/fortis-sandbox.log",
       {"/usr/libexec/fortis/vm-sandbox.sh", "supervisor"}, StartAfter::Sandbox},
      {"sandbox broker", "/var/log/fortis-sandbox-broker.log",
       {"/usr/libexec/fortis/vm-sandbox.sh", "broker"}, StartAfter::Sandbox},
      {"FortisWire", "/var/log/fortiswire.log",
       {"/usr/libexec/fortis/fortiswired", "--gateway"}, StartAfter::Gateway},
      {"TCP accelerator", "/var/log/fortiswire-accelerator.log",
       {"/usr/libexec/fortis/fortiswired", "--accelerate"}, StartAfter::Accelerator},
      {"Access lists", "/var/log/fortis-access-lists.log",
       {"/usr/libexec/fortis/native-controller", "/etc/fortis/orchestrator.conf", "access-lists"},
       StartAfter::AccessLists},
      {"Service registration", "/var/log/fortis-registration.log",
       {"/usr/libexec/fortis/fortis-register"}, StartAfter::Registration},
      {"Node OS", "/var/log/fortis-orchestrator.log",
       {"/usr/libexec/fortis/run-native-service.sh", "/etc/fortis/orchestrator.conf"}, StartAfter::Setup},
  }};
  Forwarding forwarding;
  std::vector<int> power_buttons;
  bool input_ready = false;
  bool booted = false;
  bool shutting_down = false;
  const timespec interval{1, 0};
  for (;;) {
    Reap(services, booted);
    if (!shutting_down) {
      if (!input_ready && access("/run/fortis-mounted", F_OK) == 0) {
        power_buttons = OpenPowerButtons();
        input_ready = true;
      }
      bool gateway_running = false;
      for (std::size_t i = 0; i < services.size(); ++i) {
        auto &service = services[i];
        // Also clean up on an unexpected exit, during the restart backoff.
        if (service.after == StartAfter::Gateway && service.pid == 0) forwarding.Release();
        const bool registration = service.after == StartAfter::Registration;
        const bool accelerator = service.after == StartAfter::Accelerator;
        const bool access_lists = service.after == StartAfter::AccessLists;
        if ((service.after == StartAfter::Gateway || registration || accelerator || access_lists) &&
            (!booted || access("/etc/fortis/fortiswire.enabled", F_OK) != 0 ||
             (accelerator &&
              (!gateway_running || !forwarding.Accelerated() || access(kAcceleratorOff, F_OK) == 0)) ||
             (access_lists && (!gateway_running || access(kAccessListKey, R_OK) != 0)) ||
             (registration &&
              (!gateway_running || access("/etc/fortis/registration.json", R_OK) != 0 ||
               access("/run/fortis-keys/node.sock", F_OK) != 0)) ||
             access(service.args[0], X_OK) != 0)) {
          if (service.pid > 0) kill(service.pid, SIGTERM);
          continue;
        }
        if ((i == 0 && booted) || (service.after == StartAfter::Mounts && !input_ready) ||
            ((service.after == StartAfter::Setup || service.after == StartAfter::Sandbox) && !booted) ||
            (service.after == StartAfter::Sandbox && access("/run/fortis-sandbox/prepared", F_OK) != 0)) continue;
        if (service.pid == 0 && Clock::now() >= service.restart) {
          if (service.after == StartAfter::Gateway && !forwarding.Prepare()) {
            service.restart = Clock::now() + 5s;
            continue;
          }
          service.pid = Start(service, signals);
          if (service.pid < 0) {
            if (service.after == StartAfter::Gateway) forwarding.Release();
            service.pid = 0;
            service.restart = Clock::now() + 5s;
          }
        }
        if (service.after == StartAfter::Gateway) gateway_running = service.pid > 0;
      }
    }
    const int signal = sigtimedwait(&signals, nullptr, &interval);
    const bool power_button = !shutting_down && PowerButtonPressed(power_buttons);
    if (power_button) std::fputs("fortis-init: ACPI power button pressed\n", stderr);
    if (!shutting_down && (power_button || signal == SIGINT || signal == SIGTERM ||
                           signal == SIGUSR1 || signal == SIGUSR2)) {
      shutting_down = true;
      int mode = RB_AUTOBOOT;
      if (signal == SIGUSR1) mode = RB_HALT_SYSTEM;
      if (power_button || signal == SIGUSR2) mode = RB_POWER_OFF;
      Shutdown(services, booted, signals, mode);
    }
  }
}
