#pragma once
#include <openssl/pem.h>
#include <openssl/x509v3.h>

#include <filesystem>

#include "common.h"

namespace fw {
template <auto Free, class T>
auto own(T* p) {
  check(p);
  return std::unique_ptr<T, decltype(Free)>(p, Free);
}
inline auto certificate(const string& pem) {
  auto bio = own<BIO_free>(BIO_new_mem_buf(pem.data(), pem.size()));
  return own<X509_free>(
      PEM_read_bio_X509(bio.get(), nullptr, nullptr, nullptr));
}
inline auto privateKey() {
  auto bio = own<BIO_free>(BIO_new_file("ca.key", "r"));
  return own<EVP_PKEY_free>(
      PEM_read_bio_PrivateKey(bio.get(), nullptr, nullptr, nullptr));
}
template <auto Write, class T>
string der(T* p) {
  int n = Write(p, nullptr);
  check(n > 0 && n <= 16384);
  string result(n, 0);
  auto data = reinterpret_cast<unsigned char*>(result.data());
  check(Write(p, &data) == n);
  return result;
}
inline auto deviceKey(const string& raw) {
  check(raw.size() == 91 &&
        hex(raw.substr(0, 27)) ==
            "3059301306072a8648ce3d020106082a8648ce3d03010703420004");
  auto start = bytes(raw);
  auto key = own<EVP_PKEY_free>(d2i_PUBKEY(nullptr, &start, raw.size()));
  auto ctx = own<EVP_PKEY_CTX_free>(EVP_PKEY_CTX_new(key.get(), nullptr));
  check(start == bytes(raw) + raw.size() &&
        EVP_PKEY_public_check(ctx.get()) == 1);
  return key;
}
inline auto prove(const Json& request, const string& challenge) {
  auto raw = decode(request.at("device"), 91);
  auto key = deviceKey(raw);
  auto proof = decode(request.at("proof"), 72);
  auto ctx = own<EVP_MD_CTX_free>(EVP_MD_CTX_new());
  auto data = "FortisWire enrollment v1\n" + challenge + raw;
  check(challenge.size() == 32 &&
        EVP_DigestVerifyInit(ctx.get(), nullptr, EVP_sha256(), nullptr,
                             key.get()) == 1 &&
        EVP_DigestVerify(ctx.get(), bytes(proof), proof.size(), bytes(data),
                         data.size()) == 1);
  return key;
}
inline string signBody(const string& body, EVP_PKEY* key) {
  auto ctx = own<EVP_MD_CTX_free>(EVP_MD_CTX_new());
  string data = "FortisWire iOS profile v1\n" + body;
  size_t n = EVP_PKEY_get_size(key);
  check(n > 0 && n <= 1024);
  string sig(n, 0);
  check(EVP_DigestSignInit(ctx.get(), nullptr, EVP_sha256(), nullptr, key) ==
            1 &&
        EVP_DigestSign(ctx.get(), reinterpret_cast<unsigned char*>(sig.data()),
                       &n, bytes(data), data.size()) == 1);
  sig.resize(n);
  return sig;
}
inline void verify(X509* cert, bool server) {
  auto ca = certificate(readFile("ca.pem"));
  auto store = own<X509_STORE_free>(X509_STORE_new());
  auto ctx = own<X509_STORE_CTX_free>(X509_STORE_CTX_new());
  check(X509_STORE_add_cert(store.get(), ca.get()) == 1 &&
        X509_STORE_CTX_init(ctx.get(), store.get(), cert, nullptr) == 1);
  check(X509_STORE_CTX_set_purpose(
            ctx.get(),
            server ? X509_PURPOSE_SSL_SERVER : X509_PURPOSE_SSL_CLIENT) == 1 &&
        X509_verify_cert(ctx.get()) == 1);
  if (server)
    check(X509_check_host(cert, "server.test", 0, 0, nullptr) == 1 &&
          (X509_get_extension_flags(cert) & EXFLAG_XKUSAGE) &&
          (X509_get_extended_key_usage(cert) & XKU_SSL_SERVER));
}
inline Json pool(const string& primary) {
  Json result = Json::object();
  if (!std::filesystem::exists("failover.json")) return result;
  auto cfg = parse(readFile("failover.json"));
  auto location = cfg.at("location").get<string>();
  auto list = cfg.at("backups");
  check(cfg.at("primary") == primary && !location.empty() &&
        location.size() <= 70 &&
        !isspace(static_cast<unsigned char>(location.front())) &&
        !isspace(static_cast<unsigned char>(location.back())) &&
        list.is_array() && !list.empty() && list.size() <= 3);
  std::set<string> keys{der<i2d_PUBKEY>(
      X509_get0_pubkey(certificate(readFile("server.pem")).get()))};
  result["location"] = location;
  for (auto& p : list) {
    string ip = p.get<string>();
    publicIP(ip);
    check(ip != primary);
    auto cert = certificate(readFile("backups/" + ip + ".pem"));
    verify(cert.get(), true);
    check(keys.insert(der<i2d_PUBKEY>(X509_get0_pubkey(cert.get()))).second);
    result["backups"][ip] = encode(der<i2d_X509>(cert.get()));
  }
  return result;
}
struct Issued {
  string profile, pem, fingerprint;
};
inline Issued issue(int slot, const Json& request, const string& gateway,
                    const string& challenge, int64_t now, const string& next,
                    bool includePool = true) {
  auto device = prove(request, challenge);
  auto server = certificate(readFile("server.pem"));
  verify(server.get(), true);
  auto ca = certificate(readFile("ca.pem"));
  auto key = privateKey();
  check(X509_check_private_key(ca.get(), key.get()) == 1);
  auto cert = own<X509_free>(X509_new());
  auto random = randomBytes(20);
  random[0] &= 0x7f;
  auto serial = own<BN_free>(BN_bin2bn(bytes(random), random.size(), nullptr));
  check(!BN_is_zero(serial.get()) &&
        BN_to_ASN1_INTEGER(serial.get(), X509_get_serialNumber(cert.get())) &&
        X509_set_version(cert.get(), 2) == 1);
  check(X509_set_issuer_name(cert.get(), X509_get_subject_name(ca.get())) ==
            1 &&
        X509_set_pubkey(cert.get(), device.get()) == 1);
  check(X509_NAME_add_entry_by_txt(
            X509_get_subject_name(cert.get()), "CN", MBSTRING_ASC,
            reinterpret_cast<const unsigned char*>("client.test"), -1, -1,
            0) == 1);
  check(X509_gmtime_adj(X509_getm_notBefore(cert.get()), 0) &&
        X509_gmtime_adj(X509_getm_notAfter(cert.get()), 86400));
  auto add = [&](int nid, const char* value) {
    auto ext = own<X509_EXTENSION_free>(
        X509V3_EXT_conf_nid(nullptr, nullptr, nid, value));
    check(X509_add_ext(cert.get(), ext.get(), -1) == 1);
  };
  add(NID_basic_constraints, "critical,CA:FALSE");
  add(NID_key_usage, "critical,digitalSignature");
  add(NID_ext_key_usage, "clientAuth");
  add(NID_subject_alt_name, "DNS:client.test");
  check(X509_sign(cert.get(), key.get(), EVP_sha256()) > 0);
  verify(cert.get(), false);
  auto bio = own<BIO_free>(BIO_new(BIO_s_mem()));
  check(PEM_write_bio_X509(bio.get(), cert.get()) == 1);
  char* raw = nullptr;
  auto len = BIO_get_mem_data(bio.get(), &raw);
  check(len > 0);
  auto client = der<i2d_X509>(cert.get());
  Json doc = {{"challenge", encode(challenge)},
              {"gateway", gateway},
              {"slot", slot},
              {"dual", false},
              {"client", encode(client)},
              {"ca", encode(der<i2d_X509>(ca.get()))},
              {"server", encode(der<i2d_X509>(server.get()))}};
  if (!next.empty()) {
    doc["nextChallenge"] = encode(next);
    doc["renewAfter"] = now + 64800;
  }
  if (includePool) doc.update(pool(gateway));
  auto body = doc.dump();
  check(body.size() <= 36000);
  Json wrapper = {{"body", encode(body)},
                  {"signature", encode(signBody(body, key.get()))}};
  return {wrapper.dump(), string(raw, len), hex(digest(client))};
}
}  // namespace fw
