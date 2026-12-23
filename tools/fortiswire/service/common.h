#pragma once
#include <arpa/inet.h>
#include <fcntl.h>
#include <openssl/evp.h>
#include <openssl/rand.h>
#include <poll.h>
#include <spawn.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <unistd.h>

#include <chrono>
#include <csignal>
#include <fstream>
#include <nlohmann/json.hpp>
#include <set>
#include <stdexcept>
#include <string>
#include <vector>

namespace fw {
using namespace std::string_literals;
using std::string, std::vector, std::to_string;
using Json = nlohmann::json;
inline void check(bool ok) {
  if (!ok) throw std::runtime_error("invalid request");
}
inline Json parse(const string& raw) {
  vector<std::set<string>> keys;
  return Json::parse(raw, [&](int depth, Json::parse_event_t e, Json& item) {
    check(depth <= 16);
    if (e == Json::parse_event_t::object_start) keys.emplace_back();
    if (e == Json::parse_event_t::key)
      check(!keys.empty() && keys.back().insert(item.get<string>()).second);
    if (e == Json::parse_event_t::object_end) keys.pop_back();
    return true;
  });
}
inline string readFile(const string& path, size_t limit = 65536) {
  std::ifstream f(path, std::ios::binary);
  check(f.good());
  string data(limit + 1, 0);
  f.read(data.data(), data.size());
  check(f.eof() && !f.bad());
  data.resize(f.gcount());
  return data;
}
inline string randomBytes(int n) {
  string r(n, 0);
  check(RAND_bytes(reinterpret_cast<unsigned char*>(r.data()), n) == 1);
  return r;
}
inline const unsigned char* bytes(const string& s) {
  return reinterpret_cast<const unsigned char*>(s.data());
}
inline string hex(const string& s) {
  constexpr char alphabet[] = "0123456789abcdef";
  string result;
  for (unsigned char c : s) {
    result += alphabet[c >> 4];
    result += alphabet[c & 15];
  }
  return result;
}
inline string digest(const string& s) {
  string out(32, 0);
  unsigned n = 0;
  check(EVP_Digest(s.data(), s.size(),
                   reinterpret_cast<unsigned char*>(out.data()), &n,
                   EVP_sha256(), nullptr) == 1 &&
        n == 32);
  return out;
}
inline string encode(const string& s) {
  string out(4 * ((s.size() + 2) / 3) + 1, 0);
  int n = EVP_EncodeBlock(reinterpret_cast<unsigned char*>(out.data()),
                          bytes(s), s.size());
  check(n >= 0);
  out.resize(n);
  return out;
}
inline string decode(const string& s, size_t max) {
  check(!s.empty() && s.size() % 4 == 0 && s.size() <= 4 * ((max + 2) / 3));
  string raw(s.size(), 0);
  int n = EVP_DecodeBlock(reinterpret_cast<unsigned char*>(raw.data()),
                          bytes(s), s.size());
  n -= (s.back() == '=') + (s[s.size() - 2] == '=');
  check(n > 0 && static_cast<size_t>(n) <= max);
  raw.resize(n);
  check(encode(raw) == s);
  return raw;
}
inline uint32_t ipv4(const string& ip) {
  in_addr addr{};
  check(ip.find('\0') == string::npos &&
        inet_pton(AF_INET, ip.c_str(), &addr) == 1);
  auto x = ntohl(addr.s_addr);
  check(x && x < 0xe0000000);
  return x;
}
inline void publicIP(const string& ip) {
  auto x = ipv4(ip);
  check((x >> 24) != 0 && (x >> 24) != 10 && (x >> 24) != 127 &&
        (x >> 16) != 0xa9fe && (x >> 12) != 0xac1 && (x >> 16) != 0xc0a8 &&
        (x >> 22) != 0x191 && (x >> 8) != 0xc00000 && (x >> 8) != 0xc00002 &&
        (x >> 8) != 0xc63364 && (x >> 8) != 0xcb0071 && (x >> 17) != 0x6309);
}
inline int slotOf(const Json& j) {
  check(j.is_number_unsigned() && j >= 1 && j <= 32);
  return j.get<int>();
}
inline bool deviceRequest(const Json& j) {
  check(j.is_object() && decode(j.at("device").get<string>(), 91).size() == 91);
  if (j.size() == 1) return true;
  if (j.contains("renewal")) {
    const auto& grant = j.at("renewal");
    check(j.size() == 5 && grant.is_object() && grant.size() == 2 &&
          grant.at("expires").is_number_unsigned() &&
          decode(grant.at("signature").get<string>(), 64).size() == 64);
  } else {
    check(j.size() == 4);
  }
  check(slotOf(j.at("slot")) &&
        decode(j.at("challenge").get<string>(), 32).size() == 32 &&
        decode(j.at("proof").get<string>(), 72).size() >= 8);
  return false;
}
struct FD {
  int fd;
  explicit FD(int n) : fd(n) {}
  FD(const FD&) = delete;
  ~FD() {
    if (fd >= 0) close(fd);
  }
};
// No shell expansion. Bound the entire write/read/wait cycle, including
// peers that send a partial response and never close their channel.
inline string run(vector<string> args, const string& input, int seconds,
                  size_t max = 65536) {
  int pair[2];
  check(socketpair(AF_UNIX, SOCK_STREAM, 0, pair) == 0);
  FD local(pair[0]), remote(pair[1]);
  for (auto fd : pair) check(fcntl(fd, F_SETFD, FD_CLOEXEC) == 0);
  posix_spawn_file_actions_t actions;
  check(posix_spawn_file_actions_init(&actions) == 0);
  struct Guard {
    posix_spawn_file_actions_t* actions;
    ~Guard() { posix_spawn_file_actions_destroy(actions); }
  } guard{&actions};
  check(posix_spawn_file_actions_adddup2(&actions, remote.fd, 0) == 0 &&
        posix_spawn_file_actions_adddup2(&actions, remote.fd, 1) == 0);
  vector<char*> argv;
  for (auto& s : args) {
    check(s.find('\0') == string::npos);
    argv.push_back(s.data());
  }
  argv.push_back(nullptr);
  char path[] = "PATH=/usr/bin:/bin:/usr/sbin:/sbin";
  char* env[] = {path, nullptr};
  pid_t pid;
  check(posix_spawn(&pid, argv[0], &actions, nullptr, argv.data(), env) == 0);
  close(remote.fd);
  remote.fd = -1;
  using namespace std::chrono;
  auto limit = steady_clock::now() + std::chrono::seconds(seconds);
  try {
    check(fcntl(local.fd, F_SETFL, O_NONBLOCK) == 0);
    auto wait = [&](short events) {
      auto ms =
          duration_cast<milliseconds>(limit - steady_clock::now()).count();
      check(ms > 0);
      pollfd poller{local.fd, events, 0};
      check(poll(&poller, 1, ms) > 0);
    };
    size_t used = 0;
    while (used < input.size()) {
      wait(POLLOUT);
      auto n = write(local.fd, input.data() + used, input.size() - used);
      check(n > 0);
      used += n;
    }
    shutdown(local.fd, SHUT_WR);
    string output;
    for (;;) {
      wait(POLLIN);
      char b[4096];
      auto n = read(local.fd, b, sizeof b);
      check(n >= 0);
      if (!n) break;
      check(output.size() + n <= max);
      output.append(b, n);
    }
    int status;
    for (;;) {
      auto r = waitpid(pid, &status, WNOHANG);
      if (r == pid) {
        pid = -1;
        break;
      }
      check(r == 0 && steady_clock::now() < limit);
      usleep(10000);
    }
    check(WIFEXITED(status) && WEXITSTATUS(status) == 0);
    return output;
  } catch (...) {
    if (pid > 0) {
      kill(pid, SIGKILL);
      while (waitpid(pid, nullptr, 0) < 0 && errno == EINTR) {
      }
    }
    throw;
  }
}
}  // namespace fw
