// London test gateways only. The native CLI and receipt program run on
// the host, but the supervisor owns its registry inside /opt/fw-london.
// Never expose the daemon's lease, grant or service commands here.
#include <unistd.h>

#include <algorithm>
#include <array>
#include <cstdio>
#include <string_view>

int main(int argc, char** argv) {
  if (geteuid() != 0 || argc < 2 || argc > 6 || std::string_view(argv[1]) != "--capacity")
    return 2;
  if (argc == 6 && std::string_view(argv[2]) != "resize") return 2;
  if (chroot("/opt/fw-london") != 0 || chdir("/") != 0) {
    std::perror("London gateway root");
    return 1;
  }
  char daemon[] = "/fortiswired";
  char* environment[] = {nullptr};
  std::array<char*, 7> args{daemon};
  std::copy_n(argv + 1, argc - 1, args.begin() + 1);
  execve(daemon, args.data(), environment);
  std::perror("London gateway capacity");
  return 1;
}
