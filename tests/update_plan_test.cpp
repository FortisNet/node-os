#include "update_plan.h"
#include <cassert>
#include <cstdio>

using namespace fortis::host::updates;

int main() try {
  const auto bounded = ParseNodeOsVersionRange("1.2.3", "1.10.0");
  assert(NodeOsVersionRefusal(bounded, "v1.2.2").starts_with("needs Node OS 1.2.3"));
  assert(NodeOsVersionRefusal(bounded, "v1.2.3").empty());
  assert(NodeOsVersionRefusal(bounded, "1.9.0").empty());
  assert(NodeOsVersionRefusal(bounded, "1.10.0").empty());
  assert(NodeOsVersionRefusal(bounded, "1.10.1").starts_with("supports Node OS up to 1.10.0"));
  assert(!NodeOsVersionRefusal(bounded, "development").empty());
  assert(!NodeOsVersionRefusal(bounded, "v1.2.3-rc.1").empty());
  assert(NodeOsVersionRefusal(ParseNodeOsVersionRange("1.2.3", ""), "v12.0.0").empty());
  assert(NodeOsVersionRefusal(ParseNodeOsVersionRange("", ""), "development").empty());

  ReleaseIndex index;
  index.releases = {
      {"legacy", "", 100, 1},
      {"compatible", "", 100, 2, bounded},
      {"requires-newer", "", 100, 2, ParseNodeOsVersionRange("1.10.1", "")},
      {"above-maximum", "", 100, 2, ParseNodeOsVersionRange("1.0.0", "1.2.2")},
  };
  const auto choice = ChooseRelease(index, "v1.2.3");
  assert(choice.newest && choice.newest->version == "compatible");
  assert(choice.skipped.size() == 2 && choice.skipped[0].version == "above-maximum" &&
         choice.skipped[1].version == "requires-newer");
  const auto development = ChooseRelease(index, "development");
  assert(development.newest && development.newest->version == "legacy" && development.skipped.size() == 3);
} catch (const std::exception& error) {
  std::fprintf(stderr, "update plan test failed: %s\n", error.what());
  return 1;
}
