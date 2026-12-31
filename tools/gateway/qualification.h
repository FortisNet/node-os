#pragma once
// Qualification uses a separate CA, no publisher and no database credentials.
// A private job can exercise the real guest without admitting customer traffic.
#include "provider.h"
#include <openssl/pem.h>
#include <openssl/sha.h>
#include <memory>
#include <fstream>

namespace qualification {
using gateway::Check;
struct Document {
  std::array<fortis::codec::BoundedJsonToken, 512> tokens{};
  fortis::codec::BoundedJsonDocument doc;
  explicit Document(const std::string& input) {
    fortis::codec::BoundedJsonError err{};
    Check(doc.Parse(reinterpret_cast<const unsigned char*>(input.data()), input.size(), tokens.data(), tokens.size(),
                    &err));
  }
  std::string get(const char* name) const {
    std::array<char, 24576> out{};
    size_t n{};
    auto field = doc.FindObjectValue(doc.root(), name);
    Check(field != fortis::codec::kBoundedJsonNoToken && doc.DecodeString(field, out.data(), out.size(), &n));
    return {out.data(), n};
  }
  bool flag(const char* name) const {
    auto token = doc.token(doc.FindObjectValue(doc.root(), name));
    using T = fortis::codec::BoundedJsonType;
    Check(token && (token->type == T::kTrue || token->type == T::kFalse));
    return token->type == T::kTrue;
  }
};
inline std::string hash(const std::string& text) {
  unsigned char digest[32]{};
  Check(SHA256(reinterpret_cast<const unsigned char*>(text.data()), text.size(), digest));
  std::string hex;
  for (auto b : digest) {
    constexpr auto digits = "0123456789abcdef";
    hex += digits[b >> 4];
    hex += digits[b & 15];
  }
  return hex;
}
inline std::string quote(const std::string& text) {
  std::string output = "\"";
  for (unsigned char c : text) {
    if (c == '\n') output += "\\n";
    else {
      Check(c >= 32 && c <= 126);
      if (c == '"' || c == '\\') output += '\\';
      output += c;
    }
  }
  return output + "\"";
}
inline std::string read(const char* file) {
  std::ifstream in(file);
  Check(in.good());
  std::string data{std::istreambuf_iterator<char>(in), {}};
  Check(!data.empty() && data.size() <= 32768);
  return data;
}
inline std::string verifiedKey(const Document& enrollment, const std::string& region) {
  auto key = enrollment.get("publicKey"), id = enrollment.get("identity");
  Check(enrollment.get("region") == region && hash(id + key) == enrollment.get("fingerprint"));
  Document device(id);
  auto did = device.get("did");
  Check(did.starts_with("did:fortis:pq2:") && did.size() == 143 &&
        did.substr(15).find_first_not_of("0123456789abcdef") == std::string::npos);
  using Bio = std::unique_ptr<BIO, decltype(&BIO_free)>;
  Bio b(BIO_new_mem_buf(key.data(), int(key.size())), BIO_free);
  Check(bool(b));
  std::unique_ptr<EVP_PKEY, decltype(&EVP_PKEY_free)> p(PEM_read_bio_PUBKEY(b.get(), nullptr, nullptr, nullptr),
                                                        EVP_PKEY_free);
  char curve[64]{};
  Check(p && EVP_PKEY_is_a(p.get(), "EC") && EVP_PKEY_get_group_name(p.get(), curve, sizeof(curve), nullptr) == 1 &&
        std::string_view(curve) == "prime256v1");
  Bio out(BIO_new(BIO_s_mem()), BIO_free);
  Check(out && PEM_write_bio_PUBKEY(out.get(), p.get()) == 1);
  char* buf = nullptr;
  auto n = BIO_get_mem_data(out.get(), &buf);
  Check(n > 0 && std::string_view(buf, n) == key);
  return key;
}
}  // namespace qualification
