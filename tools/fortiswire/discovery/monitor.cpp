// Independent monitoring client and London qualification lease receiver.
// No keys from the node or the issuer are used by either command.
#include <curl/curl.h>
#include <net/if.h>
#include <sys/ioctl.h>

#include <iostream>
#include <thread>

#include "../service/common.h"
namespace fw {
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
Response request(const string& iface, const string& applied) {
  bool probe = !iface.empty();
  Response out{{}, probe ? 131072u : 4096u};
  std::unique_ptr<CURL, decltype(&curl_easy_cleanup)> client(curl_easy_init(),
                                                             curl_easy_cleanup);
  check(bool(client));
  auto set = [&](CURLoption opt, auto value) {
    check(curl_easy_setopt(client.get(), opt, value) == CURLE_OK);
  };
  set(CURLOPT_PROXY, "");
  set(CURLOPT_IPRESOLVE, long(CURL_IPRESOLVE_V4));
  set(CURLOPT_TIMEOUT, probe ? 7L : 25L);
  set(CURLOPT_WRITEFUNCTION, &Response::receive);
  set(CURLOPT_WRITEDATA, &out);
  string header =
      probe ? "Cache-Control: no-cache, no-store" : "X-Applied: " + applied;
  std::unique_ptr<curl_slist, decltype(&curl_slist_free_all)> headers(
      curl_slist_append(nullptr, header.c_str()), curl_slist_free_all);
  check(bool(headers));
  if (probe || !applied.empty()) set(CURLOPT_HTTPHEADER, headers.get());
  if (probe) {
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
      if (next != applied) {
        check(run({"/usr/sbin/chroot", "/opt/fw-london", "/fortiswired",
                   "--leases"},
                  res.body, 15, 128) == "ok leases\n");
        applied = next;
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
  check(argc == 3 && *argv[1]);
  publicIP(argv[2]);
  alarm(7);
  auto start = time(nullptr);
  auto reply = request(argv[1], "");
  check(verified(reply, argv[2], time(nullptr)));
  std::cout << start << " " << argv[2] << '\n';
  return 0;
} catch (...) {
  return 1;
}
