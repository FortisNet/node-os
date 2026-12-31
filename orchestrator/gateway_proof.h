#pragma once
#include "gateway_bootstrap.h"
#include <openssl/evp.h>
#include <ctime>

namespace gateway {
// Both sides compute the same proof. Only public data and this MAC cross
// the initial, as yet untrusted, SSH channel.
inline std::string Proof(const std::string& raw, const std::string& address, const std::string& key) {
  auto t = Parse(raw);
  auto now = std::time(nullptr);
  Check(t.expires > now && t.expires <= now + 3600 && PublicKey(key));
  const auto message = "fortis-gateway-v1\n" + address + "\n" + key + "\n" + raw.substr(65);
  unsigned char mac[32]{};
  size_t size{};
  Check(EVP_Q_mac(nullptr, "HMAC", nullptr, "SHA256", nullptr, t.secret.data(), t.secret.size(),
                  reinterpret_cast<const unsigned char*>(message.data()), message.size(), mac, sizeof(mac), &size) &&
        size == 32);
  std::string result;
  constexpr auto digits = "0123456789abcdef";
  for (auto b : mac) {
    result += digits[b >> 4];
    result += digits[b & 15];
  }
  return result;
}
}  // namespace gateway
