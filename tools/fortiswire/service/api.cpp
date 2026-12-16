// Private Unix socket for the TLS proxy. Never expose a TCP listener.
#include <sys/un.h>

#include <charconv>
#include <sstream>

#include "common.h"
namespace fw {
string handle(int fd) {
  string raw;
  auto receive = [&]() {
    char buf[2048];
    auto n = read(fd, buf, sizeof buf);
    check(n > 0);
    raw.append(buf, n);
    check(raw.size() <= 10240);
  };
  while (raw.find("\r\n\r\n") == string::npos) receive();
  auto end = raw.find("\r\n\r\n");
  check(end <= 8192);
  std::istringstream lines(raw.substr(0, end + 2));
  string line;
  std::getline(lines, line);
  check(line == "POST /api/enroll HTTP/1.0\r" ||
        line == "POST /api/enroll HTTP/1.1\r");
  std::map<string, string> headers;
  while (std::getline(lines, line)) {
    check(!line.empty() && line.back() == '\r');
    line.pop_back();
    auto colon = line.find(':');
    check(colon != string::npos && colon);
    string key = line.substr(0, colon);
    for (auto& c : key) {
      check(isalnum(static_cast<unsigned char>(c)) || c == '-');
      c = tolower(static_cast<unsigned char>(c));
    }
    string value = line.substr(colon + 1);
    value.erase(0, value.find_first_not_of(" \t"));
    check(headers.emplace(key, value).second);
  }
  check(!headers.contains("transfer-encoding") &&
        headers["content-type"] == "application/json" &&
        headers["x-forwarded-proto"] == "https" &&
        headers["host"] == "vpn.fortisnet.io");
  const auto& length = headers.at("content-length");
  size_t n = 0;
  auto parsed =
      std::from_chars(length.data(), length.data() + length.size(), n);
  check(parsed.ec == std::errc{} &&
        parsed.ptr == length.data() + length.size() && n && n <= 2048);
  while (raw.size() < end + 4 + n) receive();
  check(raw.size() == end + 4 + n);
  auto request = parse(raw.substr(end + 4));
  bool bootstrap = deviceRequest(request);
  auto response =
      run({"/usr/bin/ssh", "-T", "-F", "/etc/fortis/enrollment_ssh_config",
           "-oBatchMode=yes", "-oStrictHostKeyChecking=yes",
           "-oIdentitiesOnly=yes", "-oConnectTimeout=5", "issuer"},
          request.dump(), 50, bootstrap ? 1024 : 65536);
  auto result = parse(response);
  check(result.is_object());
  if (bootstrap)
    check(result.size() == 4 && result.contains("challenge") &&
          result.contains("host") && result.contains("issuer") &&
          result.contains("slot"));
  else
    check(result.size() == 2 && result.contains("body") &&
          result.contains("signature"));
  return result.dump();
}
void serve(int fd) {
  alarm(54);
  string body = "{}", status = "403 Forbidden";
  try {
    body = handle(fd);
    status = "200 OK";
  } catch (...) {
  }
  string data =
      "HTTP/1.1 " + status +
      "\r\nConnection: close\r\nCache-Control: no-store\r\nContent-Type: "
      "application/json\r\nX-Content-Type-Options: "
      "nosniff\r\nContent-Length: " +
      to_string(body.size()) + "\r\n\r\n" + body;
  size_t pos = 0;
  while (pos < data.size()) {
    auto n = write(fd, data.data() + pos, data.size() - pos);
    if (n <= 0) break;
    pos += n;
  }
}
}  // namespace fw
int main() try {
  using namespace fw;
  signal(SIGPIPE, SIG_IGN);
  umask(0077);
  sockaddr_un addr{};
  addr.sun_family = AF_UNIX;
  std::strcpy(addr.sun_path, "/run/enrollment/web.sock");
  FD listener(socket(AF_UNIX, SOCK_STREAM, 0));
  check(listener.fd >= 0);
  struct stat st{};
  if (lstat(addr.sun_path, &st) == 0)
    check(S_ISSOCK(st.st_mode) && st.st_uid == geteuid() &&
          unlink(addr.sun_path) == 0);
  check(bind(listener.fd, reinterpret_cast<sockaddr*>(&addr), sizeof addr) ==
            0 &&
        listen(listener.fd, 12) == 0);
  int active = 0;
  for (;;) {
    while (active > 0) {
      pid_t p = waitpid(-1, nullptr, active >= 3 ? 0 : WNOHANG);
      if (p > 0)
        --active;
      else if (p == 0)
        break;
      else
        check(errno == EINTR);
    }
    FD client(accept(listener.fd, nullptr, nullptr));
    if (client.fd < 0) {
      check(errno == EINTR);
      continue;
    }
    if (fcntl(client.fd, F_SETFD, FD_CLOEXEC)) continue;
    auto pid = fork();
    if (!pid) {
      close(listener.fd);
      serve(client.fd);
      _exit(0);
    }
    if (pid > 0) ++active;
  }
} catch (...) {
  return 1;
}
