#pragma once
#include <arpa/inet.h>
#include <array>
#include <charconv>
#include <set>
#include <sstream>
#include <stdexcept>
#include <string>

namespace gateway {
inline void Check(bool ok) {
  if (!ok) throw std::runtime_error("invalid gateway provisioning data");
}
inline bool PublicKey(const std::string& key) {
  return key.size() == 68 && key.starts_with("AAAAC3NzaC1lZDI1NTE5AAAAI") &&
         key.find_first_not_of("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/") ==
             std::string::npos &&
         std::string_view("ABCDEFGHIJKLMNOP").find(key[25]) != std::string_view::npos;
}
struct Ticket {
  std::string secret;
  long long expires{};
  std::array<std::string, 4> keys;
};
inline Ticket Parse(std::string text) {
  Ticket ticket;
  Check(text.size() < 512 && text.find_first_of(" \r\n\t") == std::string::npos);
  for (auto& c : text)
    if (c == ',') c = ' ';
  std::istringstream input(text);
  input >> ticket.secret >> ticket.expires;
  Check(ticket.secret.size() == 64 && ticket.secret.find_first_not_of("0123456789abcdef") == std::string::npos &&
        ticket.expires > 0);
  std::set<std::string> unique;
  for (auto& key : ticket.keys) {
    input >> key;
    Check(PublicKey(key) && unique.insert(key).second);
  }
  Check(input.eof());
  return ticket;
}
inline std::string RoleCommands(const std::array<std::string, 4>& keys, const std::string& address) {
  in_addr ip{};
  Check(inet_pton(AF_INET, address.c_str(), &ip) == 1);
  std::set<std::string> checked;
  for (const auto& key : keys) Check(PublicKey(key) && checked.insert(key).second);
  const std::string exec = "doas -n /usr/libexec/fortis/";
  const std::array<std::string, 4> commands{exec + "gateway-guard fleet \\\"$SSH_ORIGINAL_COMMAND\\\"",
                                            exec + "gateway-guard certificate \\\"$SSH_ORIGINAL_COMMAND\\\"",
                                            exec + "fortis-receipt " + address + " eth0 32",
                                            exec + "gateway-guard capacity \\\"$SSH_ORIGINAL_COMMAND\\\""};
  std::string out;
  for (size_t i = 0; i < commands.size(); ++i)
    out += "restrict,command=\"" + commands[i] + "\" ssh-ed25519 " + keys[i] + "\n";
  return out;
}
inline std::string AuthorizedKeys(const std::string& text, const std::string& address) {
  return RoleCommands(Parse(text).keys, address);
}
}  // namespace gateway
