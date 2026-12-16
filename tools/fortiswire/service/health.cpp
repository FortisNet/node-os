#include <sstream>

#include "certificates.h"
#include "store.h"
using namespace fw;
static string ssh(const string& role, string ip, string payload) {
  ipv4(ip);
  return run({"/usr/bin/ssh", "-T", "-F", "/dev/null", "-oBatchMode=yes",
              "-oIdentitiesOnly=yes", "-oStrictHostKeyChecking=yes",
              "-oUserKnownHostsFile=./health.hosts",
              "-oGlobalKnownHostsFile=/dev/null", "-oConnectTimeout=3",
              "-oClearAllForwardings=yes", "-i", "./" + role + ".identity",
              "monitor@" + ip},
             payload, 11, 64);
}
int main(int argc, char** argv) try {
  signal(SIGPIPE, SIG_IGN);
  check(argc == 4);
  string expected = argv[1];
  publicIP(expected);
  auto response = ssh("canary", argv[2], "");
  std::istringstream evidence(response);
  int64_t stamp = 0;
  string ip, extra;
  check((evidence >> stamp >> ip) && ip == expected && !(evidence >> extra));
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
      to_string(stamp) + " " + expected + " " + to_string(free.size()) + "\n");
  return 0;
} catch (...) {
  return 1;
}
