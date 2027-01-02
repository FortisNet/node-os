#pragma once
#include "memory_reserve.h"
#include <iostream>
#include <sched.h>
#include <vector>
#include <ctime>

namespace fortis::memory {
struct Device {
  Size size = 0, usedKiB = 0;
};
struct Swaps {
  Device disk, zram;
  bool other = false;
  Swaps() {
    std::ifstream in("/proc/swaps");
    std::string line;
    if (!std::getline(in, line)) throw std::runtime_error("Swap information unavailable");
    while (std::getline(in, line)) {
      std::istringstream row(line);
      std::string path, type;
      Size capacity{}, used{};
      if (!(row >> path >> type >> capacity >> used)) throw std::runtime_error("Unreadable swap device");
      Device d{(capacity + 4) / 1024, used};
      if (path == ddev) disk = d;
      else if (path == zdev && fs::exists(zowner)) zram = d;
      else other = true;
    }
  }
};
inline Size counter(const char* file, std::string_view name) {
  std::ifstream in(file);
  std::string line;
  while (std::getline(in, line)) {
    std::istringstream row(line);
    std::string key;
    Size value;
    if (row >> key >> value && key == name) return value;
  }
  throw std::runtime_error("No kernel counter " + std::string(name));
}
inline unsigned effectiveCPU() {
  cpu_set_t set;
  check(sched_getaffinity(0, sizeof(set), &set) == 0, "CPU affinity");
  unsigned milli = CPU_COUNT(&set) * 1000U;
  const fs::path root = "/sys/fs/cgroup";
  auto path = root;
  std::ifstream groups("/proc/self/cgroup");
  for (std::string line; std::getline(groups, line);)
    if (line.starts_with("0::/") && line.find("..") == std::string::npos) path /= line.substr(4);
  for (;;) {
    std::ifstream quota(path / "cpu.max");
    std::string limit;
    Size period;
    if (quota >> limit >> period && limit != "max" && period)
      milli = std::min<Size>(milli, std::stoull(limit) * 1000 / period);
    if (path == root || path.parent_path() == path) break;
    path = path.parent_path();
  }
  return milli;
}
inline Resources resources(const Swaps& swaps) {
  struct statvfs disk {};
  check(statvfs("/", &disk) == 0, "Measure disk");
  Size ram = counter("/proc/meminfo", "MemTotal:") / 1024;
  // MemTotal excludes the kernel's reserved pages. Count online physical
  // memory sections to distinguish a 4 GiB VM from a smaller tier.
  Size installed = 0;
  const fs::path blocks = "/sys/devices/system/memory";
  if (ram >= 3584 && ram < 4096 && fs::exists(blocks / "block_size_bytes")) {
    auto bytes = std::stoull(field(blocks / "block_size_bytes"), nullptr, 16);
    for (const auto& item : fs::directory_iterator(blocks))
      if (item.path().filename().string().starts_with("memory") && fs::exists(item.path() / "state") &&
          field(item.path() / "state") == "online")
        installed += bytes;
  }
  return {ram, counter("/proc/meminfo", "MemAvailable:"), disk.f_bavail * Size(disk.f_frsize) + swaps.disk.size * MiB,
          effectiveCPU(), ram < 4096 && installed < 4096 * MiB};
}
inline Settings settings() {
  if (!fs::exists(policy)) return {};
  std::ifstream in(policy);
  return Settings::parse(std::string(std::istreambuf_iterator<char>(in), {}));
}
inline void validateDisk() {
  auto dev = Mapper{}.lookup();
  struct stat st {};
  if (!dev || lstat(ddev, &st) || !S_ISBLK(st.st_mode) || st.st_rdev != dev)
    throw std::runtime_error("Unrecognized swap mapping");
}
inline void configureDisk(Size size) {
  Swaps current;
  if (current.disk.size == size && size) return;
  if (current.disk.size) {
    validateDisk();
    check(swapoff(ddev) == 0, "Cannot disable encrypted swap");
  }
  if (fs::exists("/dev/mapper/control")) Mapper{}.remove();
  if (size) createDisk(size * MiB);
}
inline void configureZram(Size size) {
  Swaps current;
  if (current.zram.size == size && size) return;
  if (current.zram.size) check(swapoff(zdev) == 0, "Cannot disable ZRAM");
  if (fs::exists(zowner)) {
    zwrite("reset", 1);
    fs::remove(zowner);
  }
  if (!size) return;
  if (readNumber("/sys/block/zram0/disksize")) throw std::runtime_error("ZRAM already owned by another service");
  atomic(zowner, "v1\n");
  try {
    zwrite("disksize", size * MiB);
    activate(zdev, size * MiB, 100);
  } catch (...) {
    zwrite("reset", 1);
    fs::remove(zowner);
    throw;
  }
}
struct MemoryLock {
  Handle lock{open("/run/fortis-memory.lock", O_CREAT | O_CLOEXEC | O_NOFOLLOW | O_RDWR, 0600)};
  MemoryLock() { check(flock(lock.fd, LOCK_EX | LOCK_NB) == 0, "Another memory change is pending"); }
};
inline void apply(const MemoryLock&, Settings s, bool save) {
  const Swaps cur;
  if (cur.other) throw std::runtime_error("Unmanaged swap detected. No changes made");
  if (cur.disk.size) validateDisk();
  if (fs::exists(zowner) && field(zowner) != "v1") throw std::runtime_error("ZRAM ownership marker invalid");
  const auto r = resources(cur);
  const auto next = plan(s, r);
  const Size returning =
      (next.disk != cur.disk.size ? cur.disk.usedKiB : 0) + (next.compressed != cur.zram.size ? cur.zram.usedKiB : 0);
  if (returning && returning + std::max<Size>(65536, r.ramMiB * 128) > r.availableKiB)
    throw std::runtime_error("Insufficient RAM for safe swapoff. Retry after reducing load");
  try {
    configureZram(next.compressed);
    if (next.disk) reserve(r.ramMiB, true);
    configureDisk(next.disk);
    if (!next.disk) reserve(r.ramMiB, false);
    if (save) atomic(policy, s.encode());
  } catch (...) {
    try {
      if (cur.disk.size) reserve(r.ramMiB, true);
      configureDisk(cur.disk.size);
      if (!cur.disk.size) reserve(r.ramMiB, false);
      configureZram(cur.zram.size);
    } catch (...) { throw std::runtime_error("Incomplete rollback. Check fortis memory status"); }
    throw;
  }
}
inline std::string mode(int value) {
  if (value == automatic) return "auto";
  if (value == enabled) return "enabled";
  if (!value) return "disabled";
  return std::to_string(value) + " MiB";
}
struct Snapshot {
  Size available = counter("/proc/meminfo", "MemAvailable:"), ram = counter("/proc/meminfo", "MemTotal:");
  Size oom = counter("/proc/vmstat", "oom_kill");
  Size stored = 0, compressed = 0, allocated = 0, readKiB = 0, writtenKiB = 0;
  double psi = -1;
  Swaps swaps;
  Snapshot() {
    std::ifstream pressure("/proc/pressure/memory");
    std::string word;
    if (pressure >> word >> word && word.starts_with("avg10=")) psi = std::stod(word.substr(6));
    if (swaps.zram.size) {
      std::ifstream mm("/sys/block/zram0/mm_stat");
      if (!(mm >> stored >> compressed >> allocated)) throw std::runtime_error("ZRAM statistics unavailable");
    }
    if (swaps.disk.size) {
      struct stat st {};
      check(stat(ddev, &st) == 0, "Swap statistics");
      auto path = "/sys/dev/block/" + std::to_string(major(st.st_rdev)) + ":" + std::to_string(minor(st.st_rdev));
      std::ifstream data(path + "/stat");
      Size skip{};
      if (!(data >> skip >> skip >> readKiB >> skip >> skip >> skip >> writtenKiB))
        throw std::runtime_error("Disk counters unavailable");
      readKiB /= 2;
      writtenKiB /= 2;
    }
  }
};
inline std::string description(const Snapshot& m) {
  std::ostringstream out;
  out << "Available " << m.available / 1024 << " / " << m.ram / 1024 << " MiB RAM" << " | ZRAM "
      << m.swaps.zram.usedKiB / 1024 << " / " << m.swaps.zram.size << " MiB" << " | Disk swap "
      << m.swaps.disk.usedKiB / 1024 << " / " << m.swaps.disk.size << " MiB";
  return out.str();
}
inline void status() {
  const Snapshot m;
  const auto s = settings();
  const auto r = resources(m.swaps);
  if (m.swaps.disk.size) validateDisk();
  std::cout << description(m) << "\nCPU: " << r.cpuMilli << " milli-CPU detected, "
            << (s.cpuMilli ? s.cpuMilli : r.cpuMilli) << " effective\nDisk policy: " << mode(s.disk)
            << " (encrypted when active)\nZRAM policy: " << mode(s.compressed)
            << "\nZRAM stored / compressed / allocated (KiB): " << m.stored / 1024 << " / " << m.compressed / 1024
            << " / " << m.allocated / 1024 << "\nEffective compression: ";
  if (m.allocated) std::cout << (m.stored * 100 / m.allocated) / 100.0 << "x";
  else std::cout << "n/a";
  std::cout << "\nFree disk (MiB): " << (r.diskBytes / MiB - m.swaps.disk.size)
            << "\nRAM saved (KiB): " << (m.stored > m.allocated ? (m.stored - m.allocated) / 1024 : 0)
            << "\nDisk swap read / written (KiB): " << m.readKiB << " / " << m.writtenKiB << "\nPSI some avg10 (%): ";
  if (m.psi < 0) std::cout << "unknown";
  else std::cout << m.psi;
  std::cout << " | OOM kills: " << m.oom << "\n";
  std::cout << "Kernel minimum free (KiB): " << readNumber("/proc/sys/vm/min_free_kbytes")
            << " | Watermark scale: " << readNumber("/proc/sys/vm/watermark_scale_factor") << "\n";
  if (m.swaps.other) std::cout << "Other swap active. Changes blocked.\n";
  if (fs::exists("/run/fortis-memory/level")) {
    std::istringstream event(field("/run/fortis-memory/level"));
    std::string level;
    long long stamp{};
    if (event >> level >> stamp) std::cout << "Last pressure: " << level << " at uptime " << stamp << " s\n";
  }
}
inline void prepare() {
  if (mkdir(runtime, 0700) != 0 && errno != EEXIST) check(false, "Create runtime directory");
  struct stat st {};
  check(lstat(runtime, &st) == 0 && S_ISDIR(st.st_mode) && !st.st_uid && !(st.st_mode & 0077),
        "Unsafe runtime directory");
}
inline int command(const std::vector<std::string>& a) {
  prepare();
  if (a.empty() || a == std::vector<std::string>{"status"}) {
    status();
    return 0;
  }
  if (a[0] == "history" && a.size() == 1) {
    std::cout << "Unix UTC,available KiB,zram used KiB,stored KiB,allocated KiB,disk used KiB,disk read KiB/s,disk "
                 "write KiB/s,PSI %,OOM total,pressure\n";
    std::ifstream in("/run/fortis-memory/history");
    for (std::string line; std::getline(in, line);) std::cout << line << "\n";
    return 0;
  }
  constexpr char usage[] =
      "fortis memory [status|history|auto|apply|cpu MILLICORES|cpu auto|swap|zram {auto|enable|disable|size 512M|size "
      "1G}]";
  if (a.size() == 1 && a[0] == "help") {
    std::cout << usage << "\n";
    return 0;
  }
  MemoryLock lock;
  auto s = a[0] == "auto" ? Settings{} : settings();
  if (a.size() == 1 && (a[0] == "auto" || a[0] == "apply")) { /* Use the resolved policy as-is. */
  } else if (a.size() == 2 && a[0] == "cpu") s.cpuMilli = a[1] == "auto" ? 0 : number(a[1], 1024000);
  else if (a.size() >= 2 && (a[0] == "swap" || a[0] == "zram")) {
    int& target = a[0] == "swap" ? s.disk : s.compressed;
    if (a.size() == 3 && a[1] == "size") target = sizeMiB(a[2]);
    else if (a.size() == 2 && a[1] == "auto") target = automatic;
    else if (a.size() == 2 && a[1] == "enable") target = enabled;
    else if (a.size() == 2 && a[1] == "disable") target = 0;
    else throw std::invalid_argument(usage);
  } else throw std::invalid_argument(usage);
  apply(lock, s, a[0] != "apply");
  status();
  return 0;
}
}  // namespace fortis::memory
