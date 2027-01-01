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

http::OutboundRequest Ec2Request(const char* path,
                                 const std::function<std::string(const http::OutboundRequest&)>& exchange) {
  auto session = MetadataRequest("/latest/api/token");
  session.method = http::OutboundMethod::kPutEmpty;
  session.header_count = 1;
  session.headers[0] = {"X-aws-ec2-metadata-token-ttl-seconds", "60"};
  auto token = exchange(session);
  auto request = MetadataRequest(path);
  if (!token.empty() && token.size() < sizeof(request.headers[0].value) &&
      std::all_of(token.begin(), token.end(), [](unsigned char c) { return c > 0x20 && c < 0x7f; })) {
    request.header_count = 1;
    request.headers[0] = {"X-aws-ec2-metadata-token", {}};
    std::copy(token.begin(), token.end(), request.headers[0].value);
  }
  mbedtls_platform_zeroize(token.data(), token.size());
  return request;
}

http::OutboundRequest ProviderRequest(const char* path, const http::OutboundHeader& header) {
  auto request = MetadataRequest(path);
  request.header_count = 1;
  request.headers[0] = header;
  return request;
}

struct RegionCountries {
  std::string_view country, regions;
};

// Match whole region codes from the providers' documented region lists.
// Unknown codes remain visible without assigning a country.
#include "cloud_regions.inc"

template <size_t Count>
std::string CountryFor(std::string_view region, const RegionCountries (&countries)[Count]) {
  for (const auto& [country, list] : countries) {
    auto codes = list;
    while (!codes.empty()) {
      const auto end = codes.find(' ');
      if (codes.substr(0, end) == region) return std::string(country);
      if (end == std::string_view::npos) break;
      codes.remove_prefix(end + 1);
    }
  }
  return {};
}

bool CloudLocationCode(std::string_view value) {
  const auto alnum = [](char c) { return (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9'); };
  return !value.empty() && value.size() <= 64 && alnum(value.front()) && alnum(value.back()) &&
         std::all_of(value.begin(), value.end(), [&](char c) { return alnum(c) || c == '-'; });
}

bool CloudCountryCode(std::string_view value) {
  return value.size() == 2 && std::all_of(value.begin(), value.end(), [](char c) { return c >= 'A' && c <= 'Z'; });
}
}  // namespace

std::string DigitalOceanVendorProfile(std::string_view vendor_data) {
  // Recognize only the first cloud-config document. Ignore later MIME parts
  // (including shell scripts), and never echo arbitrary metadata to the terminal.
  if (vendor_data.empty()) return "Unavailable";
  if (vendor_data.starts_with("Content-Type: multipart/mixed;")) {
    const auto part = vendor_data.find("\nContent-Type: text/cloud-config");
    if (part == std::string_view::npos) return "Unknown";
    vendor_data.remove_prefix(part + 1);
    vendor_data = vendor_data.substr(0, vendor_data.find("\n--"));
    const auto config = vendor_data.find("\n#cloud-config");
    if (config == std::string_view::npos) return "Unknown";
    vendor_data.remove_prefix(config + 1);
  }
  if (!vendor_data.starts_with("#cloud-config\n") && !vendor_data.starts_with("#cloud-config\r\n")) return "Unknown";
  bool system_info = false;
  size_t child_indent = 0;
  std::string_view profile;
  while (!vendor_data.empty()) {
    const auto end = vendor_data.find('\n');
    auto line = vendor_data.substr(0, end);
    vendor_data.remove_prefix(end == std::string_view::npos ? vendor_data.size() : end + 1);
    if (line.ends_with('\r')) line.remove_suffix(1);
    if (line.empty() || line.starts_with('#')) continue;
    const auto indent = line.find_first_not_of(' ');
    if (indent == 0) {
      system_info = line == "system_info:";
      child_indent = 0;
      continue;
    }
    if (!system_info || indent == std::string_view::npos || line[indent] == '#') continue;
    if (!child_indent) child_indent = indent;
    constexpr std::string_view field = "distro: ";
    if (indent != child_indent || !line.substr(indent).starts_with(field)) continue;
    if (!profile.empty()) return "Unknown";
    profile = line.substr(indent + field.size());
  }
  if (profile == "fedora") return "Fedora";
  if (profile == "ubuntu") return "Ubuntu";
  if (profile == "debian") return "Debian";
  if (profile == "rhel") return "RHEL family (possibly CentOS)";
  return "Unknown";
}

std::string DigitalOceanVendorProfile() {
  auto request = MetadataRequest("/metadata/v1/vendor-data");
  std::array<unsigned char, 64 * 1024> body{};
  request.max_response_bytes = body.size();
  const auto response = http::OutboundHttpsRequest(request, body.data(), body.size());
  std::string_view data;
  if (response.error == http::OutboundError::kNone && response.status == 200)
    data = {reinterpret_cast<const char*>(body.data()), response.body_length};
  auto profile = DigitalOceanVendorProfile(data);
  mbedtls_platform_zeroize(body.data(), body.size());
  return profile;
}

bool CloudLocation::Valid() const {
  return (provider.empty() || CloudLocationCode(provider)) && (region.empty() || CloudLocationCode(region)) &&
         (zone.empty() || CloudLocationCode(zone)) && (country_code.empty() || CloudCountryCode(country_code)) &&
         (source.empty() || source == "operator" || source == "cloud-metadata");
}

CloudLocation DiscoverCloudLocation(const std::function<std::string(const http::OutboundRequest&)>& exchange) {
  const auto read_code = [&exchange](const http::OutboundRequest& request) {
    auto code = Trim(exchange(request));
    return CloudLocationCode(code) ? code : std::string{};
  };
  auto region = read_code(MetadataRequest("/metadata/v1/region"));
  if (!region.empty()) return {"digitalocean", region, {}, CountryFor(region, kDigitalOceanRegions), "cloud-metadata"};

  auto ec2 = Ec2Request("/latest/meta-data/placement/region", exchange);
  std::string zone;
  if (ec2.header_count) {
    region = read_code(ec2);
    if (!region.empty()) {
      ec2.path = "/latest/meta-data/placement/availability-zone";
      zone = read_code(ec2);
    }
    mbedtls_platform_zeroize(ec2.headers[0].value, sizeof(ec2.headers[0].value));
  }
  if (!region.empty()) {
    // A Local or Wavelength Zone may be in a different country from its parent region.
    const bool regional = zone.empty() || (zone.starts_with(region) && zone.size() == region.size() + 1 &&
                                           zone.back() >= 'a' && zone.back() <= 'z');
    return {"aws", region, zone, regional ? CountryFor(region, kAwsRegions) : "", "cloud-metadata"};
  }

  constexpr std::string_view projects = "projects/";
  const auto google =
      Trim(exchange(ProviderRequest("/computeMetadata/v1/instance/zone", {"Metadata-Flavor", "Google"})));
  if (google.starts_with(projects)) {
    const auto zones = google.find("/zones/", projects.size());
    const auto project = std::string_view(google).substr(projects.size(), zones - projects.size());
    if (zones != std::string::npos && !project.empty() &&
        std::all_of(project.begin(), project.end(), [](char c) { return c >= '0' && c <= '9'; })) {
      zone = google.substr(zones + 7);
      if (CloudLocationCode(zone) && zone.size() > 2 && zone[zone.size() - 2] == '-' && zone.back() >= 'a' &&
          zone.back() <= 'z') {
        region = zone.substr(0, zone.size() - 2);
        if (CloudLocationCode(region))
          return {"google-cloud", region, zone, CountryFor(region, kGoogleRegions), "cloud-metadata"};
      }
    }
  }

  const auto azure = [](const char* path) { return ProviderRequest(path, {"Metadata", "true"}); };
  region = read_code(azure("/metadata/instance/compute/location?api-version=2025-04-07&format=text"));
  if (!region.empty()) {
    zone = read_code(azure("/metadata/instance/compute/zone?api-version=2025-04-07&format=text"));
    return {"azure", region, zone, CountryFor(region, kAzureRegions), "cloud-metadata"};
  }

  const auto oracle = [](const char* path) { return ProviderRequest(path, {"Authorization", "Bearer Oracle"}); };
  region = read_code(oracle("/opc/v2/instance/canonicalRegionName"));
  if (!region.empty()) {
    zone = read_code(oracle("/opc/v2/instance/ociAdName"));
    return {"oracle-cloud", region, zone, CountryFor(region, kOracleRegions), "cloud-metadata"};
  }
  return {};
}

CloudLocation DiscoverCloudLocation() { return DiscoverCloudLocation(ExchangeMetadata); }

std::string DigitalOceanPrimaryAddress(const std::function<std::string(const http::OutboundRequest&)>& exchange) {
  auto address = Trim(exchange(MetadataRequest("/metadata/v1/interfaces/public/0/ipv4/address")));
  if (address.find('\0') != std::string::npos || !PublicAddress(address)) return {};
  return address;
}

std::string DigitalOceanPrimaryAddress() { return DigitalOceanPrimaryAddress(ExchangeMetadata); }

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
        auto original = DigitalOceanPrimaryAddress(exchange);
        if (original != address) *additional_ip = std::move(original);
      }
      return address;
    }
  }

  auto ec2 = Ec2Request("/latest/meta-data/public-ipv4", exchange);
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
