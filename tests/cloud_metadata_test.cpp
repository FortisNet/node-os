#include "cloud_metadata.h"

#include "outbound_https.h"
#include "posix_support.h"
#include <arpa/inet.h>
#include <array>
#include <cassert>
#include <cstdio>
#include <netinet/in.h>
#include <poll.h>
#include <string_view>
#include <sys/socket.h>
#include <thread>

namespace {

using fortis::host::updates::DiscoverCloudPublicAddress;
using fortis::host::updates::DiscoverCloudLocation;
using fortis::http::OutboundMethod;
using fortis::http::OutboundRequest;

void DigitalOceanProfiles() {
  using fortis::host::updates::DigitalOceanVendorProfile;
  const std::string header =
      "Content-Type: multipart/mixed; boundary=demo\r\n\r\n--demo\r\n"
      "Content-Type: text/cloud-config; charset=us-ascii\r\n\r\n#cloud-config\r\n";
  const std::string script =
      "\r\n--demo\r\nContent-Type: text/cloud-boothook\r\n\r\n"
      "system_info:\n    distro: fedora\n--demo--\n";
  assert(DigitalOceanVendorProfile(header + "system_info:\r\n    default_user:\r\n    distro: fedora\r\n" + script) ==
         "Fedora");
  assert(DigitalOceanVendorProfile("#cloud-config\nsystem_info:\n  distro: ubuntu") == "Ubuntu");
  assert(DigitalOceanVendorProfile("#cloud-config\nsystem_info:\n    distro: debian\n") == "Debian");
  assert(DigitalOceanVendorProfile("#cloud-config\nsystem_info:\n    distro: rhel\n") ==
         "RHEL family (possibly CentOS)");
  assert(DigitalOceanVendorProfile(header + "disable_root: false\n" + script) == "Unknown");
  assert(DigitalOceanVendorProfile(header + "system_info:\n  nested:\n    distro: ubuntu") == "Unknown");
  assert(DigitalOceanVendorProfile(header + "system_info:\n  distro: ubuntu\n  distro: fedora") == "Unknown");
  assert(DigitalOceanVendorProfile(header + "system_info:\n  distro: bad\\033") == "Unknown");
  assert(DigitalOceanVendorProfile("unrecognized") == "Unknown");
  assert(DigitalOceanVendorProfile("") == "Unavailable");
}

void Discovery() {
  // An ordinary Droplet has no reserved address. Never fall through to
  // another provider or authorize a movable IP for the SSH receipt role.
  const auto primary = [](std::string reply) {
    return fortis::host::updates::DigitalOceanPrimaryAddress([&](const OutboundRequest& r) {
      assert(std::string_view(r.path) == "/metadata/v1/interfaces/public/0/ipv4/address");
      assert(r.connect_ipv4 == 0xa9fea9fe && r.header_count == 0);
      return reply;
    });
  };
  assert(primary(" 138.68.142.87\n") == "138.68.142.87");
  assert(primary("").empty() && primary("10.1.2.3").empty() && primary("not-an-ip").empty());
  assert(primary(std::string("8.8.8.8") + char(0) + "ignored").empty());
  size_t requests = 0;
  std::string original;
  const auto digital_ocean = DiscoverCloudPublicAddress(
      [&](const OutboundRequest& request) -> std::string {
        assert(request.connect_ipv4 == 0xa9fea9fe && request.plaintext);
        assert(request.allow_address(nullptr, request.connect_ipv4) && !request.allow_address(nullptr, 0x7f000001));
        assert(request.timeout_ms == 750 && request.max_response_bytes == 512 && request.skip_non_2xx_body);
        ++requests;
        assert(request.method == OutboundMethod::kGet);
        const std::string_view path = request.path;
        if (path == "/metadata/v1/reserved_ip/ipv4/active") return "true\n";
        if (path == "/metadata/v1/interfaces/public/0/ipv4/address") return "138.68.142.87";
        assert(path == "/metadata/v1/reserved_ip/ipv4/ip_address");
        return " 209.38.163.83\r\n";
      },
      &original);
  assert(digital_ocean == "209.38.163.83" && original == "138.68.142.87" && requests == 3);

  const auto legacy = DiscoverCloudPublicAddress([](const OutboundRequest& request) -> std::string {
    const std::string_view path = request.path;
    if (path == "/metadata/v1/floating_ip/ipv4/active") return "true";
    if (path == "/metadata/v1/floating_ip/ipv4/ip_address") return "138.68.142.87";
    assert(path == "/metadata/v1/reserved_ip/ipv4/active");
    return {};
  });
  assert(legacy == "138.68.142.87");

  const auto aws = DiscoverCloudPublicAddress([](const OutboundRequest& request) -> std::string {
    const std::string_view path = request.path;
    if (path == "/metadata/v1/reserved_ip/ipv4/active") return "false";
    assert(!path.starts_with("/metadata/v1/floating_ip/"));
    if (path == "/latest/api/token") {
      assert(request.method == OutboundMethod::kPutEmpty && request.body_length == 0 && request.header_count == 1);
      assert(std::string_view(request.headers[0].name) == "X-aws-ec2-metadata-token-ttl-seconds");
      assert(std::string_view(request.headers[0].value) == "60");
      return "fixture-token";
    }
    assert(path == "/latest/meta-data/public-ipv4" && request.method == OutboundMethod::kGet);
    assert(request.header_count == 1 && std::string_view(request.headers[0].name) == "X-aws-ec2-metadata-token");
    assert(std::string_view(request.headers[0].value) == "fixture-token");
    return "18.192.12.34";
  });
  assert(aws == "18.192.12.34");

  const auto google = DiscoverCloudPublicAddress([](const OutboundRequest& request) -> std::string {
    const std::string_view path = request.path;
    if (path == "/latest/api/token") return "bad\r\ntoken";
    assert(path != "/latest/meta-data/public-ipv4");  // Neither a bad token nor IMDSv1 is used.
    if (path.starts_with("/metadata/v1/")) return {};
    assert(path == "/computeMetadata/v1/instance/network-interfaces/0/access-configs/0/external-ip");
    assert(request.header_count == 1 && std::string_view(request.headers[0].name) == "Metadata-Flavor");
    assert(std::string_view(request.headers[0].value) == "Google");
    return "34.72.1.5";
  });
  assert(google == "34.72.1.5");

  const auto azure = DiscoverCloudPublicAddress([](const OutboundRequest& request) -> std::string {
    const std::string_view path = request.path;
    if (path == "/metadata/v1/reserved_ip/ipv4/active") return "true";
    if (path == "/metadata/v1/reserved_ip/ipv4/ip_address") return "100.64.10.1";
    if (path.starts_with("/computeMetadata/")) return std::string("8.8.8.8\0junk", 12);
    if (!path.starts_with("/metadata/instance/")) return {};
    assert(
        path ==
        "/metadata/instance/network/interface/0/ipv4/ipAddress/0/publicIpAddress?api-version=2025-04-07&format=text");
    assert(request.header_count == 1 && std::string_view(request.headers[0].name) == "Metadata");
    assert(std::string_view(request.headers[0].value) == "true");
    return "52.160.10.12";
  });
  assert(azure == "52.160.10.12");

  assert(DiscoverCloudPublicAddress([](const OutboundRequest&) { return "127.0.0.1"; }).empty());
  assert(DiscoverCloudPublicAddress([](const OutboundRequest&) { return std::string{}; }).empty());
}

void Locations() {
  const auto digital_ocean = DiscoverCloudLocation([](const OutboundRequest& request) -> std::string {
    assert(std::string_view(request.path) == "/metadata/v1/region" && request.header_count == 0);
    return " lon1\n";
  });
  assert(digital_ocean.provider == "digitalocean" && digital_ocean.region == "lon1");
  assert(digital_ocean.country_code == "GB" && digital_ocean.zone.empty() && digital_ocean.source == "cloud-metadata");

  const auto aws = [](std::string_view zone) {
    return DiscoverCloudLocation([zone](const OutboundRequest& request) -> std::string {
      const std::string_view path = request.path;
      assert(request.connect_ipv4 == 0xa9fea9fe && request.timeout_ms == 750 && request.max_response_bytes == 512);
      if (path == "/metadata/v1/region") return {};
      assert(request.header_count == 1);
      if (path == "/latest/api/token") {
        assert(request.method == OutboundMethod::kPutEmpty);
        return "fixture-token";
      }
      assert(std::string_view(request.headers[0].name) == "X-aws-ec2-metadata-token");
      assert(std::string_view(request.headers[0].value) == "fixture-token");
      if (path == "/latest/meta-data/placement/region") return "us-east-1";
      assert(path == "/latest/meta-data/placement/availability-zone");
      return std::string(zone);
    });
  };
  const auto ec2 = aws("us-east-1a");
  assert(ec2.provider == "aws" && ec2.region == "us-east-1" && ec2.zone == "us-east-1a" && ec2.country_code == "US");
  assert(aws("us-east-1-bue-1a").country_code.empty());

  const auto google = DiscoverCloudLocation([](const OutboundRequest& request) -> std::string {
    const std::string_view path = request.path;
    if (path == "/latest/api/token") return "bad\r\ntoken";
    assert(!path.starts_with("/latest/meta-data/"));
    if (path != "/computeMetadata/v1/instance/zone") return {};
    assert(std::string_view(request.headers[0].name) == "Metadata-Flavor");
    assert(std::string_view(request.headers[0].value) == "Google");
    return "projects/12345/zones/europe-west1-b";
  });
  assert(google.provider == "google-cloud" && google.region == "europe-west1" && google.zone == "europe-west1-b");
  assert(google.country_code == "BE");

  const auto azure = DiscoverCloudLocation([](const OutboundRequest& request) -> std::string {
    const std::string_view path = request.path;
    if (!path.starts_with("/metadata/instance/compute/")) return {};
    assert(path.ends_with("?api-version=2025-04-07&format=text"));
    assert(std::string_view(request.headers[0].name) == "Metadata");
    assert(std::string_view(request.headers[0].value) == "true");
    return path.starts_with("/metadata/instance/compute/location?") ? "northeurope" : "2";
  });
  assert(azure.provider == "azure" && azure.region == "northeurope" && azure.zone == "2" && azure.country_code == "IE");

  const auto oracle = DiscoverCloudLocation([](const OutboundRequest& request) -> std::string {
    const std::string_view path = request.path;
    if (!path.starts_with("/opc/v2/instance/")) return {};
    assert(std::string_view(request.headers[0].name) == "Authorization");
    assert(std::string_view(request.headers[0].value) == "Bearer Oracle");
    return path.ends_with("/canonicalRegionName") ? "eu-frankfurt-1" : "fra-ad-1";
  });
  assert(oracle.provider == "oracle-cloud" && oracle.region == "eu-frankfurt-1" && oracle.zone == "fra-ad-1");
  assert(oracle.country_code == "DE");

  const auto unknown = DiscoverCloudLocation([](const OutboundRequest&) { return std::string("new9"); });
  assert(unknown.region == "new9" && unknown.country_code.empty());
  assert(DiscoverCloudLocation([](const OutboundRequest&) { return std::string{}; }).source.empty());
  assert(DiscoverCloudLocation([](const OutboundRequest&) { return std::string("lon1\0bad", 8); }).source.empty());
}

void EmptyPutOverHttp() {
  using fortis::host::Check;
  using fortis::host::FileDescriptor;
  using fortis::host::WriteAll;
  FileDescriptor listener(Check(socket(AF_INET, SOCK_STREAM | SOCK_CLOEXEC, 0), "socket"));
  sockaddr_in address{};
  address.sin_family = AF_INET;
  address.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
  Check(bind(listener.get(), reinterpret_cast<sockaddr*>(&address), sizeof(address)), "bind");
  Check(listen(listener.get(), 1), "listen");
  socklen_t address_size = sizeof(address);
  Check(getsockname(listener.get(), reinterpret_cast<sockaddr*>(&address), &address_size), "getsockname");

  std::thread server([&] {
    pollfd ready{listener.get(), POLLIN, 0};
    assert(poll(&ready, 1, 2000) == 1);
    const FileDescriptor connection(Check(accept4(listener.get(), nullptr, nullptr, SOCK_CLOEXEC), "accept"));
    constexpr timeval timeout{2, 0};
    Check(setsockopt(connection.get(), SOL_SOCKET, SO_RCVTIMEO, &timeout, sizeof(timeout)), "read timeout");
    std::string request;
    while (request.find("\r\n\r\n") == std::string::npos && request.size() < 4096) {
      std::array<char, 256> buffer{};
      const auto received = read(connection.get(), buffer.data(), buffer.size());
      assert(received > 0);
      request.append(buffer.data(), static_cast<size_t>(received));
    }
    assert(request.starts_with("PUT /latest/api/token HTTP/1.1\r\n"));
    assert(request.find("\r\nContent-Length: 0\r\n") != std::string::npos);
    assert(request.ends_with("\r\n\r\n"));
    constexpr std::string_view response = "HTTP/1.1 200 OK\r\nContent-Length: 13\r\n\r\nfixture-token";
    WriteAll(connection.get(), response.data(), response.size());
  });

  const auto port = std::to_string(ntohs(address.sin_port));
  OutboundRequest request;
  request.host = "127.0.0.1";
  request.port = port.c_str();
  request.path = "/latest/api/token";
  request.method = OutboundMethod::kPutEmpty;
  request.plaintext = true;
  request.connect_ipv4 = INADDR_LOOPBACK;
  request.allow_address = [](void*, uint32_t ip) { return ip == INADDR_LOOPBACK; };
  request.timeout_ms = 2000;
  request.max_response_bytes = 32;
  std::array<unsigned char, 32> body{};
  const auto response = fortis::http::OutboundHttpsRequest(request, body.data(), body.size());
  server.join();
  assert(response.error == fortis::http::OutboundError::kNone && response.status == 200);
  assert(std::string_view(reinterpret_cast<const char*>(body.data()), response.body_length) == "fixture-token");

  request.body = body.data();
  request.body_length = 1;
  assert(fortis::http::OutboundHttpsRequest(request, body.data(), body.size()).error ==
         fortis::http::OutboundError::kInvalidRequest);
}

}  // namespace

int main() try {
  DigitalOceanProfiles();
  Discovery();
  Locations();
  EmptyPutOverHttp();
} catch (const std::exception& error) {
  std::fprintf(stderr, "cloud metadata test failed: %s\n", error.what());
  return 1;
}
