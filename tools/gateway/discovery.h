#pragma once
#include "provider.h"
#include <map>
#include <vector>

namespace gateway {
// Only the provider selects addresses. Never fetch a server-supplied next URL.
struct Candidate {
  std::string id, region, image, ip;
  std::string alias() const { return "do-" + id; }
  std::string policy() const { return id + " " + alias() + " " + region + " " + image; }
};
inline bool PublicAddress(const std::string& ip) {
  in_addr a{};
  if (ip.find('\0') != std::string::npos || inet_pton(AF_INET, ip.c_str(), &a) != 1) return false;
  const auto n = ntohl(a.s_addr), first = n >> 24;
  return first && first != 10 && first != 127 && first < 224 && (n >> 16) != 0xa9fe && (n >> 16) != 0xc0a8 &&
         (n >> 20) != 0xac1 && (n >> 22) != 0x191 && (n >> 17) != 0x6309 && (n >> 8) != 0xc00000;
}
struct Listing {
  std::map<std::string, Candidate> hosts;
  std::set<std::string> seen;
  int total = -1;
  bool add(const std::string& body, const std::set<std::string>& images) {
    std::array<BoundedJsonToken, 8192> tokens{};
    BoundedJsonDocument d;
    BoundedJsonError err{};
    Check(
        d.Parse(reinterpret_cast<const unsigned char*>(body.data()), body.size(), tokens.data(), tokens.size(), &err));
    auto field = [&](auto obj, const char* name) {
      auto f = d.FindObjectValue(obj, name);
      Check(f != kBoundedJsonNoToken);
      return f;
    };
    auto number = [&](auto i) {
      auto t = d.token(i);
      Check(t && t->type == BoundedJsonType::kNumber && t->length <= 18);
      auto result = body.substr(t->start, t->length);
      Check(result.find_first_not_of("0123456789") == std::string::npos);
      return result;
    };
    auto str = [&](auto i) {
      char buf[64]{};
      size_t n = 0;
      Check(d.DecodeString(i, buf, sizeof(buf), &n));
      return std::string(buf, n);
    };
    auto each = [&](auto i, auto visit) {
      auto t = d.token(i);
      Check(t && t->type == BoundedJsonType::kArray);
      for (auto j = t->first_child; j != kBoundedJsonNoToken; j = d.token(j)->next_sibling) visit(j);
    };
    int count = std::stoi(number(field(field(d.root(), "meta"), "total")));
    Check(count <= 10000 && (total < 0 || total == count));
    total = count;
    auto previous = seen.size();
    each(field(d.root(), "droplets"), [&](auto row) {
      Candidate c;
      c.id = number(field(row, "id"));
      Check(seen.insert(c.id).second);
      if (!d.StringEquals(field(row, "status"), "active")) return;
      c.image = number(field(field(row, "image"), "id"));
      if (!images.contains(c.image)) return;
      c.region = str(field(field(row, "region"), "slug"));
      ExpectedHost valid(c.policy());
      each(field(field(row, "networks"), "v4"), [&](auto v) {
        if (!d.StringEquals(field(v, "type"), "public")) return;
        Check(c.ip.empty());
        c.ip = str(field(v, "ip_address"));
      });
      if (PublicAddress(c.ip)) hosts.emplace(c.id, c);
    });
    Check(seen.size() <= size_t(count) && (seen.size() == size_t(count) || seen.size() > previous));
    return seen.size() == size_t(count);
  }
};
}  // namespace gateway
