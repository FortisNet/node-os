#include <iostream>
#include <sstream>

#include "certificates.h"
#include "store.h"
using namespace fw;
static string ssh(const string& role, string ip, string payload,
                  bool relay = false) {
  ipv4(ip);
  return run({"/usr/bin/ssh", "-T", "-F", "/dev/null", "-oBatchMode=yes",
              "-oIdentitiesOnly=yes", "-oStrictHostKeyChecking=yes",
              "-oUserKnownHostsFile=./health.hosts",
              "-oGlobalKnownHostsFile=/dev/null", "-oConnectTimeout=3",
              "-oClearAllForwardings=yes", "-i", "./" + role + ".identity",
              (relay ? "fortis@" : "monitor@") + ip},
             payload, 11, 64);
}
int main(int argc, char** argv) try {
  signal(SIGPIPE, SIG_IGN);
  check(argc == 4);
  string expected = argv[1];
  publicIP(expected);
  const bool local = string(argv[2]) == "--stdin";
  string response;
  if (local) {
    alarm(15);
    char data[65]{};
    std::cin.read(data, sizeof(data));
    check(std::cin.eof() && !std::cin.bad());
    response.assign(data, std::cin.gcount());
  } else
    response = ssh("canary", argv[2], "");
  std::istringstream evidence(response);
  int64_t stamp = 0;
  string ip, extra;
  check((evidence >> stamp >> ip) && ip == expected);
  string suffix, latency, lost;
  if (evidence >> latency) {
    check((evidence >> lost) && !(evidence >> extra));
    check(latency.size() <= 3 &&
          latency.find_first_not_of("0123456789") == string::npos &&
          latency.front() != '0' && std::stoi(latency) <= 500 &&
          lost.size() == 1 && lost[0] >= '0' && lost[0] <= '3' &&
          (lost != "3" || latency == "500"));
    suffix = " " + latency + " " + lost;
  }
  auto policy = parse(readFile("accounts.json"));
  string primary = policy.at("gateway");
  check(expected == primary || pool(primary).at("backups").contains(expected));
  Store db(true);
  auto slots = automatic(policy);
  std::set<int> free(slots.begin(), slots.end());
  db.query("BEGIN");
  for (int slot : slots)
    if (!db.device(slot).empty()) free.erase(slot);
  db.query("COMMIT");
  auto now = time(nullptr);
  check(stamp > now - 20 && stamp <= now);
  ssh("receipt", argv[3],
      to_string(stamp) + " " + expected + " " + to_string(free.size()) +
          suffix + "\n",
      local);
  return 0;
} catch (...) {
  return 1;
}
