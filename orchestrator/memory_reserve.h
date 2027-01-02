#pragma once
#include "memory_linux.h"

namespace fortis::memory {
// A stacked swap device needs memory for the loop request, encryption
// and filesystem I/O. Start background reclaim before those allocations
// compete with foreground work. The saved state lives for one boot.
inline void watermark(const char* name, Size minimum) {
  const std::string path = std::string("/proc/sys/vm/") + name;
  const std::string saved = std::string(runtime) + "/" + name;
  const auto current = readNumber(path);
  auto set = [&](Size value) {
    Handle fd(open(path.c_str(), O_WRONLY | O_CLOEXEC));
    writeAll(fd.fd, std::to_string(value));
    if (readNumber(path) != value) throw std::runtime_error("Kernel refused memory reserve");
  };
  if (minimum) {
    if (current >= minimum) return;
    if (!fs::exists(saved)) atomic(saved, std::to_string(current) + " " + std::to_string(minimum) + "\n");
    set(minimum);
  } else if (fs::exists(saved)) {
    std::istringstream in(field(saved));
    Size original{}, applied{};
    if (!(in >> original >> applied)) throw std::runtime_error("Invalid saved memory reserve");
    // An explicit sysctl edit made since activation belongs to the operator.
    if (current == applied) set(original);
    fs::remove(saved);
  }
}
inline void reserve(Size ramMiB, bool active) {
  if (active && ramMiB < 256) throw std::runtime_error("Disk swap requires 256 MiB of usable RAM");
  watermark("min_free_kbytes", active ? std::min<Size>(24576, ramMiB * 64) : 0);
  watermark("watermark_scale_factor", active ? std::clamp<Size>(256000 / ramMiB, 10, 500) : 0);
}
}  // namespace fortis::memory
