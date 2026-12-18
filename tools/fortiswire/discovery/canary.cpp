// Run only as PID 1 inside a dedicated network namespace. This process
// configures its own nonpersistent TUN and never replaces a default route.
#include <linux/if_tun.h>
#include <net/if.h>
#include <sys/ioctl.h>
#include <sys/prctl.h>

#include <iostream>

#include "../service/common.h"

int main(int argc, char** argv) try {
  using namespace fw;
  const bool admission = argc == 3 && string(argv[2]) == "--admission";
  check((argc == 2 || admission) && getpid() == 1);
  publicIP(argv[1]);
  signal(SIGPIPE, SIG_IGN);
  alarm(20);
  string ticket;
  if (admission) {
    ticket = run({"/bin/monitor", "--admission", argv[1]}, "", 8, 768);
    check(!ticket.empty() && ticket.find_first_of("\r\n") == string::npos);
    ticket += '\n';
  }
  FD route(socket(AF_INET, SOCK_DGRAM, 0));
  sockaddr_in endpoint{};
  endpoint.sin_family = AF_INET;
  endpoint.sin_port = htons(41233);
  check(inet_pton(AF_INET, argv[1], &endpoint.sin_addr) == 1);
  socklen_t size = sizeof endpoint;
  check(connect(route.fd, reinterpret_cast<sockaddr*>(&endpoint), size) == 0);
  check(getsockname(route.fd, reinterpret_cast<sockaddr*>(&endpoint), &size) ==
        0);
  char local[INET_ADDRSTRLEN];
  check(inet_ntop(AF_INET, &endpoint.sin_addr, local, sizeof local));
  FD tun(open("/dev/net/tun", O_RDWR | O_NONBLOCK));
  ifreq req{};
  strcpy(req.ifr_name, "fwpoint0");
  req.ifr_flags = IFF_TUN | IFF_NO_PI | IFF_TUN_EXCL;
  check(ioctl(tun.fd, TUNSETIFF, &req) == 0);
  int pair[2];
  check(socketpair(AF_UNIX, SOCK_STREAM, 0, pair) == 0);
  const auto child = fork();
  check(child >= 0);
  if (!child) {
    close(pair[0]);
    close(route.fd);
    if (dup2(pair[1], 0) < 0 || dup2(pair[1], 1) < 0) _exit(2);
    close(pair[1]);
    if (prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0)) _exit(2);
    execl("/bin/fortis-link", "fortis-link", admission ? "ticket-client" : "exit-client", local, "41234",
          argv[1], "41233", to_string(tun.fd).c_str(), nullptr);
    _exit(2);
  }
  close(pair[1]);
  FD control(pair[0]);
  if (admission)
    check(write(control.fd, ticket.data(), ticket.size()) == ssize_t(ticket.size()));
  auto expect = [&](char wanted) {
    char c{};
    check(read(control.fd, &c, 1) == 1 && c == wanted);
  };
  expect('P');
  expect(32);
  run({"/sbin/ip", "addr", "add", "192.0.2.33/32", "peer", "192.0.2.2", "dev",
       "fwpoint0"},
      "", 2);
  run({"/sbin/ip", "link", "set", "fwpoint0", "mtu", "1280", "up"}, "", 2);
  // Only interface-bound sockets use the tunnel. The client UDP endpoint
  // stays on the container's ordinary bridge connection.
  run({"/sbin/ip", "route", "add", "default", "dev", "fwpoint0", "metric",
       "500"},
      "", 2);
  check(write(control.fd, "G", 1) == 1);
  expect('R');
  alarm(300);
  std::cerr << "Monitor authenticated on slot 32\n";
  // The Linux link does not emit the mobile renewal signal. Release
  // before the four-minute deadline, then let Docker start a fresh session.
  pollfd channel{control.fd, POLLIN, 0};
  check(poll(&channel, 1, 210000) == 0);
  check(write(control.fd, "X", 1) == 1);
  check(poll(&channel, 1, 2000) == 1);
  int status = 0;
  check(waitpid(child, &status, 0) == child && WIFEXITED(status) &&
        WEXITSTATUS(status) == 0);
  return 0;
} catch (...) {
  std::cerr << "Monitor channel unavailable\n";
  return 1;
}
