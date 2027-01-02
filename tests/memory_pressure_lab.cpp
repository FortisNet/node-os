// Opt-in integration fixture for an isolated 512 MiB Node OS VM only.
// Keep the allocation bounded. Never run on a production gateway.
#include <sys/mman.h>
#include <unistd.h>
#include <cstdint>
#include <cstdio>
#include <fstream>
#include <string_view>

int main(int argc, char** argv) {
  const bool dense = argc == 3 && std::string_view(argv[2]) == "--dense";
  if ((!dense && argc != 2) || std::string_view(argv[1]) != "--disposable-512m-vm") return 2;
  std::ifstream mem("/proc/meminfo");
  std::string key;
  unsigned long kib{};
  if (!(mem >> key >> kib) || key != "MemTotal:" || kib < 400 * 1024 || kib > 512 * 1024 ||
      access("/run/fortis-mounted", F_OK) || access("/dev/fortis-memory", F_OK) || sysconf(_SC_PAGESIZE) != 4096)
    return 2;
  constexpr std::size_t bytes = 345UL * 1024 * 1024;
  using Word = std::uint64_t;
  void* base = mmap(nullptr, bytes, PROT_WRITE | PROT_READ, MAP_ANONYMOUS | MAP_PRIVATE, -1, 0);
  if (base == MAP_FAILED) return 1;
  auto* data = static_cast<volatile Word*>(base);
  // Sparse pages compress well. Dense pages use reproducible pseudo-random
  // words to check the cost of storing poorly compressible data in ZRAM.
  auto exercise = [&](bool verify) {
    Word state = 17;
    for (std::size_t i = 0; i < bytes / sizeof(Word); i += 4096 / sizeof(Word)) {
      for (std::size_t j = 0; j < (dense ? 4096 / sizeof(Word) : 2); ++j) {
        state ^= state << 13;
        state ^= state >> 7;
        state ^= state << 17;
        const Word value = dense ? state : (j ? 2 * i + 3 : i + 137);
        if (verify) {
          if (data[i + j] != value) return false;
        } else data[i + j] = value;
      }
    }
    return true;
  };
  exercise(false);
  std::puts("loaded");
  std::fflush(stdout);
  sleep(12);
  if (!exercise(true)) return 1;
  if (munmap(base, bytes)) return 1;
  std::puts("verified");
}
