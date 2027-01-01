#pragma once
#include "acme_client.h"
#include "managed_gateway.h"
#include "cloud_metadata.h"
#include <arpa/inet.h>
#include <iostream>
#include <sys/file.h>

namespace fortis::host::updates {
// Only the local operator and the pinned management channel may call this.
// The node never contacts an arbitrary issuer and never exports server.key.
inline bool RegionalGateway(std::string_view action) {
  if (action != "enable" && action != "enrollment" && action != "activate" && action != "disable" &&
      action != "quiesce")
    return false;
  const fs::path base = "/var/lib/fortis/fortiswire";
  const fs::path marker = "/etc/fortis/fortiswire.enabled";
  const auto request = base / "regional-request";
  const auto key = base / "server.key";
  const bool enable = action == "enable";
  FileDescriptor lock(
      Check(open("/run/fortis-enrollment.lock", O_CREAT | O_RDWR | O_NOFOLLOW | O_CLOEXEC, 0600), "lock"));
  Check(flock(lock.get(), LOCK_EX | LOCK_NB), "another enrollment is running");
  if (enable && !fs::exists(base)) {
    Check(mkdir(base.c_str(), 0711), "create gateway directory");
    Check(chmod(base.c_str(), 0711), "gateway directory permissions");
  }
  struct stat info {};
  Require(!lstat(base.c_str(), &info) && S_ISDIR(info.st_mode) && !info.st_uid && !(info.st_mode & 0022),
          "expected a trusted gateway directory");
  if (enable && !fs::exists(request)) {
    Require(!fs::exists(marker) &&
                (fs::exists(base / "managed-disabled") || (!fs::exists(key) && !fs::exists(base / "gateway.conf"))),
            "existing gateway requires a separate migration");
    Require(!lstat("/dev/fortiswire-gateway", &info) && S_ISCHR(info.st_mode) &&
                !access("/usr/libexec/fortis/fortiswired", X_OK) && !access("/dev/net/tun", R_OK | W_OK),
            "install the signed gateway disk and enable the driver first");
    AtomicFile(request, "pending\n");
  }
  Require(fs::exists(request), "run fortis vpn enable on a new host first");
  if (action == "quiesce") {
    const auto result = Command({"/usr/libexec/fortis/fortiswired", "--capacity", "status"}, 5, 8192);
    Require(result.exit == 0, "capacity unavailable");
    const Json status(result.output);
    Require(status.Is(status.Field(status.Root(), "drain"), codec::BoundedJsonType::kTrue) &&
                status.Unsigned(status.Field(status.Root(), "connected")) == 0,
            "drain and wait for sessions to finish");
    fs::remove(marker);
    return true;
  }
  if (action == "disable") {
    fs::remove(marker);
    if (fs::exists("/etc/fortis/gateway-request")) AtomicFile(base / "managed-disabled", "disabled\n");
    RemoveManagedGateway("/etc");
    fs::remove(request);
    std::cout << "Enrollment disabled. Preserve keys until retirement is confirmed.\n";
    return true;
  }
  const auto pem = acme::GatewayPublicKey(key, enable);
  if (action != "activate") {
    const auto id = Command({"/usr/libexec/fortis/fortis-register", "identity"}, 10, 32768);
    Require(id.exit == 0, "registration identity unavailable");
    const auto location = DiscoverCloudLocation();
    if (enable && location.provider.empty()) {
      std::ifstream vendor("/sys/class/dmi/id/sys_vendor");
      std::string name;
      std::getline(vendor, name);
      Require(name != "DigitalOcean", "cloud metadata unavailable, retry fortis vpn enable");
    }
    if (enable && location.provider == "digitalocean" && !fs::exists(marker)) {
      // Discovery pins the primary IPv4, never a movable reserved address.
      const auto primary = DigitalOceanPrimaryAddress();
      Require(!primary.empty(), "DigitalOcean primary IPv4 unavailable, retry fortis vpn enable");
      RequestManagedGateway("/etc", primary);
      fs::remove(base / "managed-disabled");
    }
    const auto digest = DigestBytes(id.output + pem);
    std::cout << "{\"identity\":" << Quote(id.output) << ",\"publicKey\":" << Quote(pem)
              << ",\"fingerprint\":" << Quote(digest) << ",\"country\":" << Quote(location.country_code)
              << ",\"region\":" << Quote(location.region) << ",\"enabled\":" << (fs::exists(marker) ? "true" : "false")
              << "}\n";
    return true;
  }
  Require(!fs::exists(marker), "drain and stop the service before installation");
  std::string raw;
  for (char byte; std::cin.get(byte);) {
    Require(raw.size() < 32768, "oversized deployment");
    raw.push_back(byte);
  }
  const Json bundle(std::move(raw));
  const auto field = [&](const char* name) {
    std::array<char, 8192> decoded{};
    size_t length = 0;
    Require(bundle.Get().DecodeString(bundle.Field(bundle.Root(), name), decoded.data(), decoded.size(), &length),
            "invalid deployment field");
    const std::string text(decoded.data(), length);
    Require(!text.empty() && text.find('\0') == std::string::npos, "invalid deployment field");
    return text;
  };
  const auto local = field("gateway"), nic = field("interface");
  in_addr address{};
  Require(inet_pton(AF_INET, local.c_str(), &address) == 1 && !nic.starts_with("lo") && !nic.starts_with("fwpoint") &&
              nic.size() <= 15 &&
              nic.find_first_not_of("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789-._") ==
                  std::string::npos,
          "invalid gateway interface");
  if (fs::exists("/etc/fortis/gateway-request"))
    Require(nic == "eth0" && Read("/etc/fortis/gateway-request", 32) == local + "\n", "management address mismatch");
  const auto id = Command({"/usr/libexec/fortis/fortis-register", "identity"}, 10, 32768);
  Require(id.exit == 0 && DigestBytes(id.output + pem) == field("fingerprint"), "wrong enrollment identity");
  const auto ca = field("ca"), leaf = field("certificate");
  AtomicFile(base / "candidate-ca.pem", ca);
  (void)acme::CheckCertificate(leaf, Read(key), {false, "server.test"}, base / "candidate-ca.pem", 86400);
  std::string config = "token-exit " + local;
  for (unsigned i = 0; i < 32; ++i) config += " roam";
  AtomicFile(base / "gateway.conf", config + "\n", 0644);
  AtomicFile(base / "server.pem", leaf, 0644);
  AtomicFile(base / "ca.pem", ca, 0644);
  AtomicFile(base / "product-ca.pem", field("productCa"), 0644);
  AtomicFile(base / "admission.pub", field("admission"), 0644);
  AtomicFile(base / "lease.pub", field("lease"), 0644);
  AtomicFile(base / "app-channels.v1", "256\n", 0644);
  AtomicFile(base / "dedicated-slots.v1", "8\n", 0644);
  AtomicFile("/etc/fortis/registration.json", field("registration"));
  AtomicFile("/etc/fortis/fortiswire.firewall", nic + " internet\n", 0644);
  // Commit last. PID 1 builds the firewall before starting the gateway.
  AtomicFile(marker, "regional\n");
  return true;
}
}  // namespace fortis::host::updates
