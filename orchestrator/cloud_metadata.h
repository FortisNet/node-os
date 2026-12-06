#pragma once

#include <functional>
#include <string>

namespace fortis::http {
struct OutboundRequest;
}

namespace fortis::host::updates {

/** The directly associated cloud IPv4 address, or empty when no supported
 * metadata service reports one. Only first boot uses this to select HTTPS. */
std::string DiscoverCloudPublicAddress();

/** Same discovery policy with an injected metadata exchange for tests. The
 * exchange returns the body of a successful request, or an empty string. */
std::string DiscoverCloudPublicAddress(const std::function<std::string(const http::OutboundRequest&)>& exchange);

}  // namespace fortis::host::updates
