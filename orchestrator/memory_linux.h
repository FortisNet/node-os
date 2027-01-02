#pragma once
#include "memory_policy.h"
#include <array>
#include <cerrno>
#include <cstring>
#include <cstddef>
#include <filesystem>
#include <fstream>
#include <system_error>
#include <fcntl.h>
#include <sys/file.h>
#include <sys/ioctl.h>
#include <sys/random.h>
#include <sys/stat.h>
#include <sys/statvfs.h>
#include <sys/statfs.h>
#include <sys/swap.h>
#include <sys/sysmacros.h>
#include <sys/mman.h>
#include <unistd.h>
#include <linux/dm-ioctl.h>
#include <linux/loop.h>
#include <linux/magic.h>

namespace fortis::memory {
namespace fs = std::filesystem;
inline void check(bool ok, const char* what) {
  if (!ok) throw std::system_error(errno, std::generic_category(), what);
}
struct Handle {
  int fd;
  explicit Handle(int descriptor) : fd(descriptor) { check(fd >= 0, "Open memory resource"); }
  Handle(const Handle&) = delete;
  Handle& operator=(const Handle&) = delete;
  ~Handle() { close(fd); }
};
inline void writeAll(int fd, std::string_view data) {
  while (!data.empty()) {
    auto n = write(fd, data.data(), data.size());
    if (n < 0 && errno == EINTR) continue;
    check(n > 0, "Write memory state");
    data.remove_prefix(n);
  }
}
inline void atomic(const std::string& file, const std::string& value, mode_t mode = 0600) {
  const auto next = file + ".new";
  Handle h(open(next.c_str(), O_WRONLY | O_CREAT | O_CLOEXEC | O_TRUNC | O_NOFOLLOW, mode));
  writeAll(h.fd, value);
  check(fchmod(h.fd, mode) == 0 && fsync(h.fd) == 0 && rename(next.c_str(), file.c_str()) == 0, "Publish memory state");
  Handle dir(open(fs::path(file).parent_path().c_str(), O_RDONLY | O_DIRECTORY | O_CLOEXEC));
  check(fsync(dir.fd) == 0, "Sync memory state");
}
inline Size readNumber(const std::string& path) {
  std::ifstream in(path);
  Size value{};
  if (!(in >> value)) throw std::runtime_error("Cannot read " + path);
  return value;
}
inline std::string field(const std::string& path) {
  std::ifstream in(path);
  std::string line;
  if (!std::getline(in, line)) throw std::runtime_error("Cannot read " + path);
  return line;
}
constexpr char zdev[] = "/dev/zram0";
constexpr char ddev[] = "/dev/fortis-memory";
constexpr char mapping[] = "fortis-memory";
constexpr char uuid[] = "FORTIS-EPHEMERAL-SWAP-1";
constexpr char runtime[] = "/run/fortis-memory";
constexpr char zowner[] = "/run/fortis-memory/zram";
constexpr char policy[] = "/etc/fortis/memory.conf";
inline void zwrite(const char* name, Size n) {
  Handle f(open((std::string("/sys/block/zram0/") + name).c_str(), O_WRONLY | O_CLOEXEC));
  writeAll(f.fd, std::to_string(n));
}
// Only initialize an empty, newly owned device. Linux swap header v1 has
// three native-endian words at byte 1024 and its signature at page end.
inline void activate(const char* dev, Size bytes, int priority) {
  constexpr Size page = 4096;
  if (sysconf(_SC_PAGESIZE) != static_cast<long>(page) || bytes < 16 * MiB)
    throw std::runtime_error("Unsupported swap geometry");
  {
    Handle h(open(dev, O_RDWR | O_CLOEXEC | O_EXCL));
    std::array<char, page> header{};
    const std::uint32_t words[] = {1, static_cast<std::uint32_t>(bytes / page - 1), 0};
    std::memcpy(header.data() + 1024, words, sizeof(words));
    std::memcpy(header.data() + page - 10, "SWAPSPACE2", 10);
    check(pwrite(h.fd, header.data(), page, 0) == static_cast<ssize_t>(page) && fsync(h.fd) == 0, "Initialize swap");
  }
  check(swapon(dev, SWAP_FLAG_PREFER | priority) == 0, "Activate swap");
}
// Fixed-name device mapper operations never put the encryption key in
// argv, environment variables or a file. Only the kernel retains a copy.
class Mapper {
  Handle control{open("/dev/mapper/control", O_RDWR | O_CLOEXEC)};
  // The Linux request is a 32-bit bit pattern. musl declares the
  // argument as signed int, while glibc takes unsigned long.
  int request(unsigned long code, dm_ioctl& data) const {
#ifdef __GLIBC__
    return ioctl(control.fd, code, &data);
#else
    return ioctl(control.fd, static_cast<int>(code), &data);
#endif
  }
  struct Table {
    // Linux expects a header followed by one target and its parameters.
    dm_ioctl io{};
    dm_target_spec target{};
    std::array<char, 4096 - sizeof(dm_ioctl) - sizeof(dm_target_spec)> params{};
    dm_ioctl& init() {
      static_assert(sizeof(Table) == 4096);
      static_assert(offsetof(Table, target) == sizeof(dm_ioctl));
      static_assert(offsetof(Table, params) == sizeof(dm_ioctl) + sizeof(dm_target_spec));
      io.version[0] = DM_VERSION_MAJOR;
      io.data_size = sizeof(Table);
      io.data_start = sizeof(dm_ioctl);
      std::memcpy(io.name, mapping, sizeof(mapping));
      return io;
    }
  };

 public:
  dev_t lookup() {
    Table t;
    auto& io = t.init();
    if (request(DM_DEV_STATUS, io) < 0) {
      if (errno == ENXIO || errno == ENODEV) return 0;
      check(false, "Check swap mapping");
    }
    if (std::strcmp(io.uuid, uuid) != 0) throw std::runtime_error("Foreign device mapper name");
    return io.dev;
  }
  void remove() {
    auto dev = lookup();
    if (!dev) return;
    Table t;
    auto& io = t.init();
    check(request(DM_DEV_REMOVE, io) == 0, "Remove encrypted swap");
    struct stat st {};
    if (lstat(ddev, &st) == 0 && S_ISBLK(st.st_mode) && st.st_rdev == dev) check(unlink(ddev) == 0, "Remove swap node");
  }
  void create(const std::string& loop, Size bytes) {
    Table t;
    auto& io = t.init();
    std::memcpy(io.uuid, uuid, sizeof(uuid));
    check(request(DM_DEV_CREATE, io) == 0, "Create encrypted swap");
    const auto dev = io.dev;
    try {
      load(loop, bytes);
      Table resume;
      check(request(DM_DEV_SUSPEND, resume.init()) == 0, "Start encrypted swap");
      check(mknod(ddev, S_IFBLK | 0600, dev) == 0, "Create private swap node");
      activate(ddev, bytes, 10);
    } catch (...) {
      remove();
      throw;
    }
  }

 private:
  void load(const std::string& loop, Size bytes) {
    struct Secrets {
      Table table;
      std::array<unsigned char, 64> key{};
      Secrets() { check(mlock(this, sizeof(*this)) == 0, "Lock key memory"); }
      ~Secrets() {
        explicit_bzero(this, sizeof(*this));
        munlock(this, sizeof(*this));
      }
    } secrets;
    auto& io = secrets.table.init();
    io.target_count = 1;
    io.flags = DM_SECURE_DATA_FLAG;
    auto* target = &secrets.table.target;
    target->length = bytes / 512;
    std::memcpy(target->target_type, "crypt", 6);
    check(getrandom(secrets.key.data(), secrets.key.size(), 0) == static_cast<ssize_t>(secrets.key.size()),
          "Get swap key");
    auto* params = secrets.table.params.data();
    const std::string prefix = "aes-xts-plain64 ";
    std::memcpy(params, prefix.data(), prefix.size());
    auto* pos = params + prefix.size();
    constexpr char digits[] = "0123456789abcdef";
    for (auto byte : secrets.key) {
      *pos++ = digits[byte >> 4];
      *pos++ = digits[byte & 15];
    }
    const auto suffix = " 0 " + loop + " 0";
    std::memcpy(pos, suffix.c_str(), suffix.size() + 1);
    target->next = (sizeof(dm_target_spec) + prefix.size() + 128 + suffix.size() + 1 + 7) & ~7U;
    check(request(DM_TABLE_LOAD, io) == 0, "Load encrypted swap");
  }
};
inline void createDisk(Size bytes) {
  struct statfs st {};
  check(statfs("/", &st) == 0, "Check disk");
  if (st.f_type != EXT4_SUPER_MAGIC) throw std::runtime_error("Swap requires an ext4 system disk");
  // An anonymous preallocated file cannot be backed up, replaced by a
  // symlink, or stranded after reboot. The loop retains the last reference.
  Handle backing(open("/", O_TMPFILE | O_RDWR | O_DIRECT | O_CLOEXEC, 0600));
  check(fallocate(backing.fd, 0, 0, bytes) == 0, "Reserve swap space");
  Handle ctl(open("/dev/loop-control", O_RDWR | O_CLOEXEC));
  int index = ioctl(ctl.fd, LOOP_CTL_GET_FREE);
  check(index >= 0, "Find unused loop");
  auto path = "/dev/loop" + std::to_string(index);
  Handle loop(open(path.c_str(), O_RDWR | O_CLOEXEC));
  loop_config cfg{};
  cfg.fd = backing.fd;
  // Buffered loop I/O can allocate page-cache pages while reclaim is
  // trying to free them. Require direct I/O or leave disk swap off.
  cfg.info.lo_flags = LO_FLAGS_AUTOCLEAR | LO_FLAGS_DIRECT_IO;
  check(ioctl(loop.fd, LOOP_CONFIGURE, &cfg) == 0, "Attach reserved swap space");
  loop_info64 active{};
  check(ioctl(loop.fd, LOOP_GET_STATUS64, &active) == 0, "Read loop mode");
  if (!(active.lo_flags & LO_FLAGS_DIRECT_IO)) throw std::runtime_error("Direct swap I/O unavailable");
  Mapper{}.create(path, bytes);
}
}  // namespace fortis::memory
