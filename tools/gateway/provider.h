#pragma once
#include "../../lib/bounded_json.h"
#include "../../orchestrator/gateway_bootstrap.h"

namespace gateway {
using namespace fortis::codec;
struct ExpectedHost {
  std::string id, name, region, image;
  explicit ExpectedHost(const std::string& policy) {
    std::istringstream input(policy);
    Check(bool(input >> id >> name >> region >> image) && input.eof());
    for (const auto& n : {id, image})
      Check(n.size() <= 18 && n.front() != '0' && n.find_first_not_of("0123456789") == std::string::npos);
    for (const auto& n : {name, region})
      Check(n.size() >= 2 && n.size() <= 32 && n[0] >= 'a' && n[0] <= 'z' &&
            n.find_first_not_of("abcdefghijklmnopqrstuvwxyz0123456789-") == std::string::npos);
  }
  // The provider controls the target. No address is accepted from a claim.
  std::string Address(const std::string& data, bool ticket = true) const {
    std::array<BoundedJsonToken, 4096> tokens{};
    BoundedJsonDocument doc;
    BoundedJsonError err{};
    Check(doc.Parse(reinterpret_cast<const unsigned char*>(data.data()), data.size(), tokens.data(), tokens.size(),
                    &err));
    auto field = [&](uint32_t parent, const char* key) {
      auto n = doc.FindObjectValue(parent, key);
      Check(n != kBoundedJsonNoToken);
      return n;
    };
    auto numeric = [&](uint32_t value, const std::string& expected) {
      auto t = doc.token(value);
      Check(t && t->type == BoundedJsonType::kNumber && data.substr(t->start, t->length) == expected);
    };
    auto d = field(doc.root(), "droplet");
    numeric(field(d, "id"), id);
    numeric(field(field(d, "image"), "id"), image);
    Check((!ticket || doc.StringEquals(field(d, "name"), name.c_str())) &&
          doc.StringEquals(field(d, "status"), "active") &&
          doc.StringEquals(field(field(d, "region"), "slug"), region.c_str()));
    auto list = [&](uint32_t index, auto visit) {
      auto t = doc.token(index);
      Check(t && t->type == BoundedJsonType::kArray);
      for (auto n = t->first_child; n != kBoundedJsonNoToken; n = doc.token(n)->next_sibling) visit(n);
    };
    bool tagged = false;
    list(field(d, "tags"), [&](auto v) { tagged |= doc.StringEquals(v, "vpn"); });
    Check(!ticket || tagged);
    std::string ip;
    list(field(field(d, "networks"), "v4"), [&](auto v) {
      if (!doc.StringEquals(field(v, "type"), "public")) return;
      char out[16]{};
      size_t count{};
      Check(ip.empty() && doc.DecodeString(field(v, "ip_address"), out, sizeof(out), &count));
      ip.assign(out, count);
    });
    in_addr address{};
    Check(ip.find('\0') == std::string::npos && inet_pton(AF_INET, ip.c_str(), &address) == 1);
    return ip;
  }
};
}  // namespace gateway
