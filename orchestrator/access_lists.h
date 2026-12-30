#pragma once
#include "native_control_support.h"
#include "outbound_https.h"
#include "posix_support.h"
#include <array>
#include <cerrno>
#include <chrono>
#include <csignal>
#include <cstdio>
#include <cstring>
#include <fcntl.h>
#include <functional>
#include <grp.h>
#include <iostream>
#include <poll.h>
#include <stdexcept>
#include <string>
#include <string_view>
#include <sys/socket.h>
#include <sys/wait.h>
#include <thread>
#include <unistd.h>
#include <vector>

// The receiver of signed access lists on a FortisWire gateway. The account
// service recognises a gateway by its public address and answers when it has a
// new list. The gateway program checks the signature, age and revision. This
// side only carries the list, and confirms it after the gateway took it.
namespace fortis::host::access_lists {
inline constexpr size_t kLargestList = 32776;
inline constexpr unsigned kNetworkUser = 10009;

struct Reply {
  int status = 0;
  std::string body;
};
/** Asks for the next list. The argument confirms the last accepted one. */
using Fetch = std::function<Reply(const std::string& confirmed)>;
/** Gives a list to the gateway and returns its answer. */
using Accept = std::function<std::string(const std::string& list)>;

/** Run `child` with a pipe or socket and return what it writes, at most
 * `limit` bytes. `input` goes to it first.
 * @throws std::exception if it fails, writes more or is not done in time. */
inline std::string Converse(const std::function<void(int)>& child, std::string_view input, std::chrono::seconds limit,
                            size_t largest) {
  int pair[2];
  Check(socketpair(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0, pair), "helper socket");
  FileDescriptor local(pair[0]), remote(pair[1]);
  const pid_t pid = Check(fork(), "helper");
  if (pid == 0) {
    (void)signal(SIGPIPE, SIG_DFL);
    alarm(static_cast<unsigned>(limit.count()));
    try {
      child(remote.get());
      _exit(0);
    } catch (...) { _exit(1); }
  }
  remote.reset();
  std::string output;
  bool complete = false;
  const auto deadline = std::chrono::steady_clock::now() + limit;
  const auto ready = [&](short events) {
    const auto left =
        std::chrono::duration_cast<std::chrono::milliseconds>(deadline - std::chrono::steady_clock::now());
    pollfd wait{local.get(), events, 0};
    return left.count() > 0 && poll(&wait, 1, static_cast<int>(left.count())) > 0;
  };
  while (!input.empty() && ready(POLLOUT)) {
    const auto sent = send(local.get(), input.data(), input.size(), MSG_NOSIGNAL | MSG_DONTWAIT);
    if (sent <= 0) break;
    input.remove_prefix(static_cast<size_t>(sent));
  }
  if (input.empty() && shutdown(local.get(), SHUT_WR) == 0) {
    std::array<char, 4096> buffer{};
    while (output.size() <= largest && ready(POLLIN)) {
      const auto received = read(local.get(), buffer.data(), buffer.size());
      if (received <= 0) {
        complete = received == 0;
        break;
      }
      output.append(buffer.data(), static_cast<size_t>(received));
    }
  }
  if (!complete) (void)kill(pid, SIGKILL);
  int status = 0;
  while (waitpid(pid, &status, 0) < 0)
    if (errno != EINTR) Check(-1, "wait for helper");
  if (!complete || output.size() > largest || !WIFEXITED(status) || WEXITSTATUS(status) != 0)
    throw std::runtime_error("helper failed");
  return output;
}

/** The confirmation the account service expects: the list's digest, and the
 * number of app places if the gateway reports one. */
inline std::string Confirmation(const std::string& digest, std::string_view answer) {
  constexpr std::string_view prefix = "ok leases";
  if (!answer.starts_with(prefix) || !answer.ends_with('\n')) throw std::runtime_error("the gateway refused the list");
  answer.remove_prefix(prefix.size());
  answer.remove_suffix(1);
  if (answer.empty()) return digest;
  for (unsigned places = 0; places <= 252; ++places)
    if (answer == " " + std::to_string(places)) return digest + ":" + std::to_string(places);
  throw std::runtime_error("the gateway refused the list");
}

/** One request. Returns whether the gateway took a new list. */
inline bool Exchange(std::string& confirmed, const Fetch& fetch, const Accept& accept) {
  const auto reply = fetch(confirmed);
  if (reply.status == 204) return false;
  if (reply.status != 200) throw std::runtime_error("the account service answered " + std::to_string(reply.status));
  if (reply.body.size() < 130) throw std::runtime_error("the list is incomplete");
  const auto digest = updates::DigestBytes(reply.body);
  if (confirmed.starts_with(digest)) return false;
  confirmed = Confirmation(digest, accept(reply.body));
  return true;
}

/** The request itself, in a process without privileges: it reads what comes
 * from the network. */
inline Reply Request(const std::string& confirmed) {
  using namespace fortis::http;
  const auto answer = Converse(
      [&](int out) {
        if (geteuid() == 0) {
          Check(setgroups(0, nullptr), "drop supplementary groups");
          Check(setgid(kNetworkUser), "drop group");
          Check(setuid(kNetworkUser), "drop user");
        }
        OutboundRequest request;
        request.method = OutboundMethod::kPostJson;
        request.host = "account.fortisnet.io";
        request.path = "/internal/grants";
        request.ca_file = "/etc/ssl/certs/ca-certificates.crt";
        request.user_agent = "FortisNet-Gateway/1";
        // The service holds a request for up to 18 seconds.
        request.timeout_ms = 25000;
        request.reuse_connection = false;
        if (!confirmed.empty()) {
          request.header_count = 1;
          (void)std::snprintf(request.headers[0].name, sizeof request.headers[0].name, "X-Applied");
          (void)std::snprintf(request.headers[0].value, sizeof request.headers[0].value, "%s", confirmed.c_str());
        }
        std::vector<unsigned char> body(kLargestList);
        request.max_response_bytes = body.size();
        const auto response = OutboundHttpsRequest(request, body.data(), body.size());
        if (response.error != OutboundError::kNone) throw std::runtime_error("no answer");
        const auto status = std::to_string(response.status) + "\n";
        WriteAll(out, status.data(), status.size());
        WriteAll(out, body.data(), response.body_length);
      },
      {}, std::chrono::seconds(28), kLargestList + 8);
  const auto end = answer.find('\n');
  if (end != 3) throw std::runtime_error("no answer");
  return {std::stoi(answer.substr(0, end)), answer.substr(end + 1)};
}

inline std::string GiveToGateway(const std::string& list,
                                 std::vector<std::string> command = {"/usr/libexec/fortis/fortiswired", "--leases"}) {
  return Converse(
      [&](int socket) {
        Check(dup2(socket, STDIN_FILENO), "gateway input");
        Check(dup2(socket, STDOUT_FILENO), "gateway output");
        Execute(command);
      },
      list, std::chrono::seconds(15), 128);
}

/** Runs until PID 1 stops it. A list is short-lived, so a failure is retried
 * at once. Only a change is logged. */
[[noreturn]] inline void Run() {
  std::string confirmed, logged;
  for (;;) {
    std::string now = "access lists are current";
    auto pause = std::chrono::seconds(0);
    try {
      if (!Exchange(confirmed, Request, [](const std::string& list) { return GiveToGateway(list); }))
        pause = std::chrono::seconds(1);
    } catch (const std::exception& error) {
      now = std::string("access lists: ") + error.what();
      pause = std::chrono::seconds(2);
    }
    if (now != logged) std::cerr << now << '\n';
    logged = std::move(now);
    std::this_thread::sleep_for(pause);
  }
}
}  // namespace fortis::host::access_lists
