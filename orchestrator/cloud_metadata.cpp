#include "cloud_metadata.h"

#include "first_boot.h"
#include "outbound_https.h"
#include <mbedtls/platform_util.h>

namespace fortis::host::updates {
namespace {

constexpr uint32_t kMetadataAddress = 0xa9fea9fe;  // 169.254.169.254
constexpr size_t kMetadataBodyBytes = 512;

std::string ExchangeMetadata(const http::OutboundRequest& request) {
  std::array<unsigned char, kMetadataBodyBytes> body{};
  const auto response = http::OutboundHttpsRequest(request, body.data(), body.size());
  std::string text;
  if (response.error == http::OutboundError::kNone && response.status == 200)
    text.assign(reinterpret_cast<const char*>(body.data()), response.body_length);
  mbedtls_platform_zeroize(body.data(), body.size());
  return text;
}

http::OutboundRequest MetadataRequest(const char* path) {
  http::OutboundRequest request;
  request.host = "169.254.169.254";
  request.port = "80";
  request.path = path;
  request.connect_ipv4 = kMetadataAddress;
  request.allow_address = [](void*, uint32_t address) { return address == kMetadataAddress; };
  request.plaintext = true;
  request.timeout_ms = 750;
  request.max_response_bytes = kMetadataBodyBytes;
  request.skip_non_2xx_body = true;
  return request;
}

std::string Trim(const std::string& value) {
  constexpr std::string_view whitespace = " \t\r\n";
  const auto first = value.find_first_not_of(whitespace);
  if (first == std::string::npos) return {};
  return value.substr(first, value.find_last_not_of(whitespace) - first + 1);
}

}  // namespace

std::string DiscoverCloudPublicAddress(const std::function<std::string(const http::OutboundRequest&)>& exchange,
                                       std::string* additional_ip) {
  if (additional_ip) additional_ip->clear();
  const auto public_ip = [&exchange](const http::OutboundRequest& request) {
    auto address = Trim(exchange(request));
    // inet_pton takes a C string, so reject an embedded NUL before validating.
    return address.find('\0') == std::string::npos && PublicAddress(address) ? std::move(address) : std::string{};
  };

  constexpr const char* kDigitalOceanStatus[] = {"/metadata/v1/reserved_ip/ipv4/active",
                                                 "/metadata/v1/floating_ip/ipv4/active"};
  constexpr const char* kDigitalOceanAddress[] = {"/metadata/v1/reserved_ip/ipv4/ip_address",
                                                  "/metadata/v1/floating_ip/ipv4/ip_address"};
  for (size_t i = 0; i < std::size(kDigitalOceanStatus); ++i) {
    const auto active = Trim(exchange(MetadataRequest(kDigitalOceanStatus[i])));
    if (active == "false") break;
    if (active != "true") continue;
    if (auto address = public_ip(MetadataRequest(kDigitalOceanAddress[i])); !address.empty()) {
      if (additional_ip) {
        auto original = public_ip(MetadataRequest("/metadata/v1/interfaces/public/0/ipv4/address"));
        if (original != address) *additional_ip = std::move(original);
      }
      return address;
    }
  }

  // Only IMDSv2 is used. The token is sent solely to the EC2 public address
  // endpoint on this same link-local server.
  auto session = MetadataRequest("/latest/api/token");
  session.method = http::OutboundMethod::kPutEmpty;
  session.header_count = 1;
  session.headers[0] = {"X-aws-ec2-metadata-token-ttl-seconds", "60"};
  auto token = exchange(session);
  auto ec2 = MetadataRequest("/latest/meta-data/public-ipv4");
  if (!token.empty() && token.size() < sizeof(ec2.headers[0].value) &&
      std::all_of(token.begin(), token.end(), [](unsigned char c) { return c > 0x20 && c < 0x7f; })) {
    ec2.header_count = 1;
    ec2.headers[0] = {"X-aws-ec2-metadata-token", {}};
    std::copy(token.begin(), token.end(), ec2.headers[0].value);
  }
  mbedtls_platform_zeroize(token.data(), token.size());
  if (ec2.header_count) {
    auto address = public_ip(ec2);
    mbedtls_platform_zeroize(ec2.headers[0].value, sizeof(ec2.headers[0].value));
    if (!address.empty()) return address;
  }

  auto google = MetadataRequest("/computeMetadata/v1/instance/network-interfaces/0/access-configs/0/external-ip");
  google.header_count = 1;
  google.headers[0] = {"Metadata-Flavor", "Google"};
  if (auto address = public_ip(google); !address.empty()) return address;

  auto azure = MetadataRequest(
      "/metadata/instance/network/interface/0/ipv4/ipAddress/0/publicIpAddress?api-version=2025-04-07&format=text");
  azure.header_count = 1;
  azure.headers[0] = {"Metadata", "true"};
  return public_ip(azure);
}

std::string DiscoverCloudPublicAddress(std::string* additional_ip) {
  return DiscoverCloudPublicAddress(ExchangeMetadata, additional_ip);
}

}  // namespace fortis::host::updates
