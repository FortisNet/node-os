// Independent monitoring client and London qualification lease receiver.
// No keys from the node or the issuer are used by either command.
#include <curl/curl.h>
#include <openssl/pem.h>
#include <net/if.h>
#include <sys/ioctl.h>

#include <algorithm>
#include <array>
#include <iostream>
#include <thread>

#include "../service/common.h"
namespace fw {
// Three fixed DNS probes on the monitor TUN, never on the default route.
// Loss counts unanswered queries within the deadline, including resolver drops.
struct Sample {
  int milliseconds, lost;
};
Sample summarize(std::array<int, 3> times) {
  std::sort(times.begin(), times.end());
  int lost = std::count(times.begin(), times.end(), 0);
  return {lost == 3 ? 500 : times[(lost + 2) / 2], lost};
}
Sample measure(const string& iface) {
#ifdef __linux__
  FD socketFd(socket(AF_INET, SOCK_DGRAM | SOCK_CLOEXEC, 0));
  int fd = socketFd.fd;
  check(fd >= 0 && iface.size() < IFNAMSIZ && if_nametoindex(iface.c_str()));
  check(setsockopt(fd, SOL_SOCKET, SO_BINDTODEVICE, iface.c_str(),
                   iface.size() + 1) == 0);
  sockaddr_in dns{};
  dns.sin_family = AF_INET;
  dns.sin_port = htons(53);
  check(inet_pton(AF_INET, "1.1.1.1", &dns.sin_addr) == 1 &&
        connect(fd, reinterpret_cast<sockaddr*>(&dns), sizeof dns) == 0);
  unsigned char query[] = {0, 0,   1,   0,   0,   1,   0,   0,   0,   0,
                           0, 0,   7,   'e', 'x', 'a', 'm', 'p', 'l', 'e',
                           3, 'c', 'o', 'm', 0,   0,   1,   0,   1};
  check(RAND_bytes(query, 2) == 1);
  std::array<int, 3> samples{};
  using namespace std::chrono;
  for (auto& elapsed : samples) {
    ++query[1];
    auto start = steady_clock::now();
    check(send(fd, query, sizeof query, 0) == sizeof query);
    pollfd event{fd, POLLIN, 0};
    for (;;) {
      auto ms =
          duration_cast<milliseconds>(steady_clock::now() - start).count();
      if (ms >= 500 || poll(&event, 1, 500 - int(ms)) <= 0) break;
      unsigned char response[1024];
      auto n = recv(fd, response, sizeof response, MSG_DONTWAIT);
      if (n < 0) break;
      if (n >= static_cast<ssize_t>(sizeof query) && response[0] == query[0] &&
          response[1] == query[1] && (response[2] & 0x80) &&
          !(response[3] & 15) && response[4] == 0 && response[5] == 1 &&
          (response[6] || response[7]) &&
          std::memcmp(response + 12, query + 12, sizeof query - 12) == 0) {
        elapsed = std::clamp(
            int(ceil<milliseconds>(steady_clock::now() - start).count()), 1,
            500);
        break;
      }
    }
  }
  return summarize(samples);
#else
  (void)iface;
  throw std::runtime_error("Linux monitor required");
#endif
}
struct Response {
  string body;
  size_t limit;
  long status = 0;
  static size_t receive(char* ptr, size_t size, size_t n, void* ctx) noexcept {
    auto& r = *static_cast<Response*>(ctx);
    if (!size || n > (r.limit - r.body.size()) / size) return 0;
    try {
      r.body.append(ptr, n * size);
      return n * size;
    } catch (...) {
      return 0;
    }
  }
};
// Use only the reserved slot certificate. The account API matches the exact
// DER fingerprint against the publisher's acknowledged gateway revision.
string monitorProof(const string& gateway) {
  auto load = [](const char* path) {
    return std::unique_ptr<BIO, decltype(&BIO_free)>(BIO_new_file(path, "r"), BIO_free);
  };
  auto certFile = load("client.pem"), keyFile = load("client.key");
  check(certFile && keyFile);
  std::unique_ptr<X509, decltype(&X509_free)> cert(
      PEM_read_bio_X509(certFile.get(), nullptr, nullptr, nullptr), X509_free);
  std::unique_ptr<EVP_PKEY, decltype(&EVP_PKEY_free)> key(
      PEM_read_bio_PrivateKey(keyFile.get(), nullptr,
          [](char*, int, int, void*) { return 0; }, nullptr), EVP_PKEY_free);
  check(cert && key && X509_check_private_key(cert.get(), key.get()) == 1 &&
        EVP_PKEY_is_a(key.get(), "EC") && EVP_PKEY_bits(key.get()) == 256);
  int size = i2d_X509(cert.get(), nullptr);
  check(size > 0 && size <= 4500);
  string der(size, 0);
  auto* ptr = reinterpret_cast<unsigned char*>(der.data());
  check(i2d_X509(cert.get(), &ptr) == size);
  auto stamp = time(nullptr);
  auto nonce = hex(randomBytes(32));
  auto message = "FortisWire monitor v1\n" + gateway + "\n" +
                 hex(digest(der)) + "\n" + to_string(stamp) + "\n" + nonce;
  std::unique_ptr<EVP_MD_CTX, decltype(&EVP_MD_CTX_free)> ctx(
      EVP_MD_CTX_new(), EVP_MD_CTX_free);
  string signature(80, 0);
  size_t n = signature.size();
  check(ctx && EVP_DigestSignInit(ctx.get(), nullptr, EVP_sha256(), nullptr, key.get()) == 1 &&
        EVP_DigestSign(ctx.get(), reinterpret_cast<unsigned char*>(signature.data()),
                       &n, bytes(message), message.size()) == 1);
  signature.resize(n);
  return Json{{"gateway", gateway}, {"certificate", encode(der)}, {"stamp", stamp},
              {"nonce", nonce}, {"signature", encode(signature)}}.dump();
}

Response request(const string& iface, const string& applied, const string& proof = {}) {
  bool probe = !iface.empty();
  Response out{{}, probe ? 131072u : 32776u};
  std::unique_ptr<CURL, decltype(&curl_easy_cleanup)> client(curl_easy_init(),
                                                             curl_easy_cleanup);
  check(bool(client));
  auto set = [&](CURLoption opt, auto value) {
    check(curl_easy_setopt(client.get(), opt, value) == CURLE_OK);
  };
  set(CURLOPT_PROXY, "");
  set(CURLOPT_IPRESOLVE, long(CURL_IPRESOLVE_V4));
  set(CURLOPT_TIMEOUT, probe || !proof.empty() ? 7L : 25L);
  set(CURLOPT_WRITEFUNCTION, &Response::receive);
  set(CURLOPT_WRITEDATA, &out);
  string header =
      probe ? "Cache-Control: no-cache, no-store" : "X-Applied: " + applied;
  if (!proof.empty()) header = "Content-Type: application/json";
  std::unique_ptr<curl_slist, decltype(&curl_slist_free_all)> headers(
      curl_slist_append(nullptr, header.c_str()), curl_slist_free_all);
  check(bool(headers));
  if (probe || !applied.empty() || !proof.empty()) set(CURLOPT_HTTPHEADER, headers.get());
  if (!proof.empty()) {
    set(CURLOPT_URL, "https://account.fortisnet.io/internal/monitor-ticket");
    set(CURLOPT_POSTFIELDS, proof.c_str());
  } else if (probe) {
#ifdef __linux__
    check(iface.size() < IFNAMSIZ && if_nametoindex(iface.c_str()));
    FD fd(socket(AF_INET, SOCK_DGRAM, 0));
    ifreq req{};
    iface.copy(req.ifr_name, IFNAMSIZ - 1);
    check(ioctl(fd.fd, SIOCGIFFLAGS, &req) == 0 && (req.ifr_flags & IFF_UP) &&
          (req.ifr_flags & IFF_POINTOPOINT));
    // c-ares is mandatory. Unsupported binding must fail closed.
    check(curl_version_info(CURLVERSION_NOW)->ares != nullptr);
    set(CURLOPT_DNS_INTERFACE, iface.c_str());
    set(CURLOPT_DNS_SERVERS, "1.1.1.1");
    string device = "if!" + iface;
    set(CURLOPT_INTERFACE, device.c_str());
    set(CURLOPT_URL, "https://vpn.fortisnet.io/api/nodes");
#else
    check(false);
#endif
  } else {
    set(CURLOPT_URL, "https://account.fortisnet.io/internal/grants");
    set(CURLOPT_POSTFIELDS, "");
  }
  check(curl_easy_perform(client.get()) == CURLE_OK &&
        curl_easy_getinfo(client.get(), CURLINFO_RESPONSE_CODE, &out.status) ==
            CURLE_OK);
  return out;
}
bool verified(const Response& r, const string& ip, int64_t now) {
  if (r.status != 200 || r.body.size() > 131072) return false;
  auto doc = parse(r.body);
  auto& stamp = doc.at("serverTime");
  return doc.at("version") == 1 && doc.at("clientIp") == ip &&
         stamp.is_number_integer() && stamp >= now - 10 && stamp <= now + 5;
}
// Bind the broker's capacity to the exact snapshot it accepted. Older
// non-product gateways continue to acknowledge the digest alone.
string receipt(const string& digestValue, const string& result) {
  if (result == "ok leases\n") return digestValue;
  for (unsigned n=0; n<=252; ++n) {
    const auto count=to_string(n);
    if (result=="ok leases "+count+"\n") return digestValue+":"+count;
  }
  throw std::runtime_error("invalid gateway receipt");
}
void leases() {
  string applied;
  for (;;) {
    try {
      auto res = request("", applied);
      if (res.status == 204) {
        std::this_thread::sleep_for(std::chrono::seconds(1));
        continue;
      }
      check(res.status == 200 && res.body.size() >= 130);
      auto next = hex(digest(res.body));
      if (next != applied.substr(0,64)) {
        applied = receipt(next,run({"/usr/sbin/chroot", "/opt/fw-london", "/fortiswired",
                   "--leases"},
                  res.body, 15, 128));
      } else
        std::this_thread::sleep_for(std::chrono::seconds(1));
    } catch (...) {
      std::cerr << "Lease synchronization failed\n";
      std::this_thread::sleep_for(std::chrono::seconds(2));
    }
  }
}
}  // namespace fw
int main(int argc, char** argv) try {
  using namespace fw;
  signal(SIGPIPE, SIG_IGN);
  if (argc == 2 && string(argv[1]) == "--self-test") {
    check(receipt("id", "ok leases 252\n") == "id:252");
    for (const auto* malformed : {"ok leases 253\n", "ok leases 01\n", "ok leases -1\n"}) {
      try { (void)receipt("id", malformed); return 1; }
      catch (const std::runtime_error&) {}
    }
    check(summarize({42, 5, 17}).milliseconds == 17 &&
          summarize({0, 0, 7}).lost == 2 &&
          summarize({0, 0, 0}).milliseconds == 500 &&
          summarize({0, 8, 0}).milliseconds == 8);
    Response ok{R"({"version":1,"clientIp":"1.1.1.1","serverTime":100})",
                131072, 200};
    check(verified(ok, "1.1.1.1", 110) && !verified(ok, "1.1.1.1", 111) &&
          !verified(ok, "8.8.8.8", 100));
    ok.status = 302;
    check(!verified(ok, "1.1.1.1", 100));
    return 0;
  }
  check(curl_global_init(CURL_GLOBAL_DEFAULT) == CURLE_OK);
  if (argc == 2 && string(argv[1]) == "--leases") leases();
  if (argc == 3 && string(argv[1]) == "--admission") {
    struct stat st{};
    check(!fstat(STDOUT_FILENO, &st) && S_ISSOCK(st.st_mode));
    publicIP(argv[2]);
    auto response = request("", "", monitorProof(argv[2]));
    check(response.status == 200);
    auto ticket = parse(response.body).at("admission").get<string>();
    check(!ticket.empty() && ticket.size() <= 768 &&
          ticket.find_first_not_of("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789_.-") == string::npos);
    std::cout << ticket;
    return 0;
  }
  const bool quality = argc == 4 && string(argv[3]) == "--quality";
  check((argc == 3 || quality) && *argv[1]);
  publicIP(argv[2]);
  alarm(7);
  auto start = time(nullptr);
  auto reply = request(argv[1], "");
  check(verified(reply, argv[2], time(nullptr)));
  string suffix;
  if (quality) {
    auto sample = measure(argv[1]);
    suffix =
        " " + to_string(sample.milliseconds) + " " + to_string(sample.lost);
  }
  std::cout << start << " " << argv[2] << suffix << '\n';
  return 0;
} catch (...) {
  return 1;
}
