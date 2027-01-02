#pragma once
#include "memory_policy.h"
#include <array>
#include <cassert>

inline void memoryPolicyTests() {
  using namespace fortis::memory;
  Resources r{512, 256 * 1024, 0, 1000, true};
  for (auto [gib, at, above] : {std::array<unsigned, 3>{5, 0, 1024}, {10, 1024, 2048}, {20, 2048, 4096}}) {
    r.diskBytes = gib * 1024 * MiB;
    assert(plan({}, r).disk == at);
    ++r.diskBytes;
    assert(plan({}, r).disk == above);
  }
  for (auto cpu : {500U, 999U, 1000U, 1500U, 1999U, 2000U, 4000U}) {
    r.cpuMilli = cpu;
    for (auto mb : {128U, 435U, 512U, 1024U, 2048U, 3072U, 4095U, 4096U, 8192U, 65536U}) {
      r.ramMiB = mb;
      r.underFourGiB = mb < 4096;
      const auto p = plan({}, r);
      assert((p.disk != 0) == r.underFourGiB);
      assert(p.compressed * 4 < mb && p.compressed <= 2048);
      assert((p.compressed != 0) == (cpu >= 2000));
    }
  }
  r = {435, 0, 9000 * MiB, 1000, true};
  assert(plan({0, enabled}, r).compressed == 108);
  assert(plan({automatic, automatic, 1999}, r).compressed == 0);
  assert(plan({automatic, automatic, 2000}, r).compressed == 108);
  assert(plan({0, 0}, r).disk == 0);
  assert(plan({2048, 64}, r).disk == 2048);
  auto rejects = [](auto f) {
    try {
      f();
      return false;
    } catch (const std::exception&) { return true; }
  };
  assert(rejects([&] { plan({8192, 0}, r); }));
  assert(rejects([&] { plan({0, 218}, r); }));
  assert(sizeMiB("4G") == 4096 && sizeMiB("64M") == 64);
  for (auto bad : {"", "0", "-1", "1Gx", "17G", "2147483648", "999999999999999999999", "1.5G", "4M", "16MB"})
    assert(rejects([&] { sizeMiB(bad); }));
  for (auto bad : {"", "v1 300 -3 0\n", "v1 1 0 0\n", "v1 16 16 1000\nextra"})
    assert(rejects([&] { Settings::parse(bad); }));
  assert(Settings::parse(Settings{4096, 64, 1500}.encode()).cpuMilli == 1500);
  // A four-GiB VM can report less memory after kernel reservation.
  Resources boundary{3893, 0, 8192 * MiB, 2000, false};
  assert(plan({}, boundary).disk == 0);
  assert(plan({enabled}, boundary).disk == 1024);
  boundary.diskBytes = 3072 * MiB;
  assert(plan({enabled}, boundary).disk == 1024);
  --boundary.diskBytes;
  assert(rejects([&] { plan({enabled}, boundary); }));
  assert(Pressure{}.update(20, 0, 0, false) == Level::normal);
  assert(Pressure{}.update(10, 0, 0, false) == Level::moderate);
  assert(Pressure{}.update(5, 0, 0, false) == Level::high);
  assert(Pressure{}.update(60, 1, 0, false) == Level::moderate);
  assert(Pressure{}.update(60, 5, 0, false) == Level::high);
  assert(Pressure{}.update(60, 20, 0, false) == Level::critical);
  Pressure p;
  assert(p.update(50, 0, 0, false) == Level::normal);
  assert(p.update(18, 0, 0, false) == Level::moderate);
  assert(p.update(8, 0, 0, false) == Level::high);
  assert(p.update(4, 0, 0, false) == Level::critical);
  for (int i = 0; i < 11; ++i) assert(p.update(80, 0, 0, false) == Level::critical);
  assert(p.update(80, 0, 0, false) == Level::high);
  for (int i = 0; i < 24; ++i) p.update(80, 0, 0, false);
  assert(p.level == Level::normal);
  for (int i = 0; i < 3; ++i) p.update(60, 0, 1024, false);
  assert(p.level == Level::high);
  assert(p.update(70, 0, 0, true) == Level::critical);
  assert(Pressure{}.update(80, 21, 0, false) == Level::critical);
}
