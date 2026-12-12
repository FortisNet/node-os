// SPDX-License-Identifier: Apache-2.0
// Decode bounded provider data into a private first-boot staging directory.
#include "bounded_json.h"
#include "file_descriptor.h"

#include <algorithm>
#include <array>
#include <cctype>
#include <charconv>
#include <cerrno>
#include <cstdlib>
#include <fcntl.h>
#include <fstream>
#include <iostream>
#include <string>
#include <string_view>
#include <sys/stat.h>
#include <unistd.h>

namespace {
using namespace fortis::codec;
constexpr std::size_t kMaxMetadata = 64 * 1024;
constexpr std::size_t kMaxSettings = 16 * 1024;

[[noreturn]] void Fail(const char *message) {
  std::cerr << "fortis-provision: " << message << '\n';
  std::exit(1);
}

std::string Read(const char *path, std::size_t limit, bool optional = false) {
  if (optional && std::string_view(path) == "-") return {};
  const fortis::base::FileDescriptor fd(open(path, O_RDONLY | O_NOFOLLOW | O_CLOEXEC | O_NONBLOCK));
  if (optional && fd.get() < 0 && errno == ENOENT) return {};
  struct stat info {};
  if (fd.get() < 0 || fstat(fd.get(), &info) < 0 || !S_ISREG(info.st_mode))
    Fail("metadata input must be a regular file");
  std::string result;
  std::array<char, 4096> buffer{};
  for (;;) {
    const auto count = read(fd.get(), buffer.data(), buffer.size());
    if (count == 0) return result;
    if (count < 0 && errno == EINTR) continue;
    if (count < 0 || result.size() + static_cast<std::size_t>(count) > limit)
      Fail("metadata input exceeds its limit or could not be read");
    result.append(buffer.data(), static_cast<std::size_t>(count));
  }
}

std::string_view TrimLine(std::string_view text) {
  const auto begin = text.find_first_not_of(" \t\r\n");
  if (begin == std::string_view::npos) return {};
  return text.substr(begin, text.find_last_not_of(" \t\r\n") - begin + 1);
}

std::string_view HttpBody(std::string_view response) {
  const auto end = response.find("\r\n\r\n");
  const auto status = response.substr(0, response.find("\r\n"));
  if (end > 8192 || (!status.starts_with("HTTP/1.0 200 ") && !status.starts_with("HTTP/1.1 200 ")))
    Fail("DigitalOcean metadata did not return a direct HTTP 200");
  auto headers = response.substr(0, end);
  std::string normalized(headers);
  std::transform(normalized.begin(), normalized.end(), normalized.begin(),
                 [](unsigned char c) { return static_cast<char>(std::tolower(c)); });
  if (normalized.find("\ntransfer-encoding:") != std::string::npos)
    Fail("DigitalOcean metadata returned unsupported transfer encoding");
  const auto body = response.substr(end + 4);
  constexpr std::string_view length_header = "\ncontent-length:";
  const auto length_offset = normalized.find(length_header);
  if (length_offset != std::string::npos) {
    auto value = headers.substr(length_offset + length_header.size());
    value = TrimLine(value.substr(0, value.find("\r\n")));
    std::size_t length = 0;
    const auto parsed = std::from_chars(value.begin(), value.end(), length);
    if (parsed.ec != std::errc{} || parsed.ptr != value.end() || length != body.size() ||
        normalized.find(length_header, length_offset + length_header.size()) != std::string::npos)
      Fail("DigitalOcean metadata body length does not match its headers");
  }
  return body;
}

std::string Decode(const BoundedJsonDocument &doc, uint32_t index, bool required = true) {
  const auto *token = doc.token(index);
  if (!required && (index == kBoundedJsonNoToken || (token && token->type == BoundedJsonType::kNull))) return {};
  if (!token || token->type != BoundedJsonType::kString) Fail("expected a metadata string");
  std::string value(static_cast<std::size_t>(token->length) + 1, '\0');
  std::size_t decoded = 0;
  if (!doc.DecodeString(index, value.data(), value.size(), &decoded)) Fail("invalid metadata string");
  value.resize(decoded);
  if (value.find('\0') != std::string::npos) Fail("metadata contains a NUL character");
  return value;
}

bool Alnum(char c) {
  return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9');
}

std::string Hostname(const std::string &value) {
  const std::string_view short_name = std::string_view(value).substr(0, value.find('.'));
  if (short_name.empty() || short_name.size() > 63 || !Alnum(short_name.front()) || !Alnum(short_name.back()) ||
      !std::all_of(short_name.begin(), short_name.end(), [](char c) { return Alnum(c) || c == '-'; }))
    Fail("invalid instance hostname");
  return std::string(short_name);
}

std::string Key(std::string_view line) {
  if (line.empty() || line.size() > 8192 ||
      std::any_of(line.begin(), line.end(), [](unsigned char c) { return c < 32 || c == 127; }))
    Fail("invalid characters in an SSH key");
  const auto space = line.find(' ');
  const auto type = line.substr(0, space);
  if (space == std::string_view::npos ||
      (type != "ssh-ed25519" && type != "ssh-rsa" && type != "ecdsa-sha2-nistp256" &&
       type != "ecdsa-sha2-nistp384" && type != "ecdsa-sha2-nistp521" &&
       type != "sk-ssh-ed25519@openssh.com" && type != "sk-ecdsa-sha2-nistp256@openssh.com"))
    Fail("unsupported SSH public key type");
  const auto rest = TrimLine(line.substr(space + 1));
  const auto blob = rest.substr(0, rest.find(' '));
  const auto payload = blob.substr(0, blob.find('='));
  if (payload.empty() || blob.size() - payload.size() > 2 ||
      !std::all_of(payload.begin(), payload.end(), [](char c) { return Alnum(c) || c == '+' || c == '/'; }) ||
      !std::all_of(blob.begin() + static_cast<std::ptrdiff_t>(payload.size()), blob.end(),
                   [](char c) { return c == '='; }))
    Fail("invalid SSH public key encoding");
  return std::string(type) + ' ' + std::string(blob) + '\n';
}

std::string Keys(const BoundedJsonDocument &doc, uint32_t index) {
  const auto *list = doc.token(index);
  if (!list) Fail("no SSH key was supplied");
  if (list->type == BoundedJsonType::kString) return Key(Decode(doc, index));
  if (list->type != BoundedJsonType::kArray && list->type != BoundedJsonType::kObject)
    Fail("expected an SSH public key list");
  std::string result;
  for (auto child = list->first_child; child != kBoundedJsonNoToken;) {
    if (list->type == BoundedJsonType::kObject) child = doc.token(child)->next_sibling;
    result += Key(Decode(doc, child));
    if (result.size() > kMaxSettings) Fail("SSH key list is too large");
    child = doc.token(child)->next_sibling;
  }
  if (result.empty()) Fail("no SSH key was supplied");
  return result;
}

void Write(const std::string &directory, const char *name, std::string_view value) {
  std::ofstream file(directory + "/" + name, std::ios::binary | std::ios::trunc);
  file.write(value.data(), static_cast<std::streamsize>(value.size()));
  file.close();
  if (!file) Fail("could not write provisioning output");
}
}  // namespace

int main(int argc, char **argv) {
  if (argc != 5) Fail("usage: fortis-provision digitalocean|nocloud METADATA USER_DATA STAGING_DIRECTORY");
  const std::string_view provider(argv[1]);
  if (provider != "digitalocean" && provider != "nocloud") Fail("unsupported metadata provider");
  const auto input = Read(argv[2], kMaxMetadata + 8192);
  const auto data = provider == "digitalocean" ? HttpBody(input) : std::string_view(input);
  if (data.size() > kMaxMetadata) Fail("metadata body is too large");

  std::array<BoundedJsonToken, 2048> tokens{};
  BoundedJsonDocument doc;
  BoundedJsonError error{};
  if (!doc.Parse(reinterpret_cast<const unsigned char *>(data.data()), data.size(), tokens.data(), tokens.size(), &error))
    Fail("invalid JSON metadata");
  auto object = doc.root();
  const auto *root = doc.token(object);
  if (provider == "digitalocean" && root->type == BoundedJsonType::kArray) object = root->first_child;
  const auto hostname = Hostname(Decode(doc, doc.FindObjectValue(object, provider == "digitalocean"
                                                                     ? "hostname" : "local-hostname")));
  const auto keys = Keys(doc, doc.FindObjectValue(object, provider == "digitalocean" ? "public_keys" : "public-keys"));
  const auto user = provider == "digitalocean" ? Decode(doc, doc.FindObjectValue(object, "user_data"), false)
                                                : Read(argv[3], kMaxSettings + 32, true);
  const std::string directory(argv[4]);
  Write(directory, "hostname", hostname + '\n');
  Write(directory, "authorized_keys", keys);
  constexpr std::string_view prefix = "#fortis-settings\n";
  if (user.starts_with(prefix)) {
    const auto settings = std::string_view(user).substr(prefix.size());
    if (settings.size() > kMaxSettings || settings.find('\0') != std::string_view::npos)
      Fail("Fortis settings are invalid or too large");
    Write(directory, "first-boot.conf", settings);
  }
}
