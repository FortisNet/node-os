#pragma once

#include <functional>
#include <string>
#include <string_view>

namespace fortis::http {
struct OutboundRequest;
}

namespace fortis::host::updates {

/** Advisory cloud-config profile. Multiple import labels share the same profile. */
std::string DigitalOceanVendorProfile();
std::string DigitalOceanVendorProfile(std::string_view vendor_data);

struct CloudLocation {
  std::string provider, region, zone, country_code, source;

  bool Valid() const;
};

CloudLocation DiscoverCloudLocation();
CloudLocation DiscoverCloudLocation(const std::function<std::string(const http::OutboundRequest&)>& exchange);

/** The issuer uses the primary DigitalOcean interface, even when a reserved
 * IP moves between hosts. Call only after detecting DigitalOcean. */
std::string DigitalOceanPrimaryAddress();
std::string DigitalOceanPrimaryAddress(const std::function<std::string(const http::OutboundRequest&)>& exchange);

/** The directly associated cloud IPv4 address, or empty when no supported
 * metadata service reports one. Only first boot uses this to select HTTPS. */
std::string DiscoverCloudPublicAddress(std::string* additional_ip = nullptr);

/** Same discovery policy with an injected metadata exchange for tests. The
 * exchange returns the body of a successful request, or an empty string. */
std::string DiscoverCloudPublicAddress(const std::function<std::string(const http::OutboundRequest&)>& exchange,
                                       std::string* additional_ip = nullptr);

}  // namespace fortis::host::updates
