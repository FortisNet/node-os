#pragma once
#include "posix_support.h"
#include <cerrno>
#include <fcntl.h>
#include <fstream>
#include <stdexcept>
#include <string>
#include <string_view>
#include <unistd.h>

namespace fortis::host {
// PID 1 (image/kernel/fortis-init.cpp) runs the TCP accelerator, which sends
// with BBR, unless this file exists. It notices a change within seconds.
inline constexpr char kAcceleratorOff[] = "/etc/fortis/fortiswire.accelerator-off";

/** Whether the accelerator listens on 127.0.0.1:19443, given /proc/net/tcp.
 * It closes its listener while it is full, so false does not mean it stopped. */
inline bool AcceleratorListens(const std::string& sockets) {
  std::ifstream table(sockets);
  std::string line;
  while (std::getline(table, line))
    if (line.contains(" 0100007F:4BF3 00000000:0000 0A ")) return true;
  return false;
}

/** Turn the accelerator on or off, or only describe it, and return one line.
 * @throws std::exception for an unknown action or if the setting cannot be saved. */
inline std::string Accelerator(std::string_view action, const std::string& off = kAcceleratorOff,
                               const std::string& sockets = "/proc/net/tcp") {
  if (action == "off") {
    const FileDescriptor file(
        Check(open(off.c_str(), O_WRONLY | O_CREAT | O_NOFOLLOW | O_CLOEXEC, 0644), "turn the TCP accelerator off"));
    Check(fsync(file.get()), "save the TCP accelerator setting");
    return "TCP accelerator (BBR): off. Open web connections through it end, new ones are forwarded normally.";
  }
  if (action == "on") {
    if (unlink(off.c_str()) != 0 && errno != ENOENT) Check(-1, "turn the TCP accelerator on");
    return "TCP accelerator (BBR): on. A running exit gateway starts it within seconds.";
  }
  if (action != "status") throw std::runtime_error("usage: fortis vpn accelerator [status|on|off]");
  if (access(off.c_str(), F_OK) == 0) return "TCP accelerator (BBR): off";
  return AcceleratorListens(sockets) ? "TCP accelerator (BBR): on, accepting connections"
                                     : "TCP accelerator (BBR): on, not accepting connections. The exit gateway is "
                                       "stopped or still starting, the accelerator is full, or it is not supported.";
}
}  // namespace fortis::host
