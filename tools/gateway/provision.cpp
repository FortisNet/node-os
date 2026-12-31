// Runs in a private issuer job directory. Needs read-only cloud access,
// no inbound listener and no certificate signing authority.
#include "../../orchestrator/gateway_proof.h"
#include <openssl/rand.h>
#include "provider.h"
#include <fcntl.h>
#include <sys/file.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <unistd.h>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <vector>
using namespace std;
using gateway::Check;
namespace fs = filesystem;
namespace {
string readLine(string file) {
  ifstream in(file);
  string s;
  Check(bool(getline(in, s)) && s.size() < 1024 && in.peek() == EOF);
  return s;
}
// Never replace a ticket, host pin or accepted identity, even after a crash.
void publish(string file, string text) {
  string tmp = file + ".tmp";
  fs::remove(tmp);
  int fd = open(tmp.c_str(), O_CREAT | O_WRONLY | O_EXCL, 0600);
  text += '\n';
  Check(fd >= 0 && write(fd, text.data(), text.size()) == ssize_t(text.size()) && fsync(fd) == 0 && close(fd) == 0);
  Check(link(tmp.c_str(), file.c_str()) == 0 && unlink(tmp.c_str()) == 0);
  fd = open(".", O_RDONLY | O_DIRECTORY);
  Check(fd >= 0 && fsync(fd) == 0 && close(fd) == 0);
}
string execute(vector<string> args) {
  int fds[2];
  Check(pipe(fds) == 0);
  auto pid = fork();
  Check(pid >= 0);
  if (!pid) {
    close(fds[0]);
    if (dup2(fds[1], STDOUT_FILENO) < 0) _exit(1);
    close(fds[1]);
    vector<char*> pointers;
    for (auto& arg : args) pointers.push_back(arg.data());
    pointers.push_back(nullptr);
    alarm(35);
    execvp(pointers.front(), pointers.data());
    _exit(1);
  }
  close(fds[1]);
  string out;
  char buf[4096];
  ssize_t n;
  while ((n = read(fds[0], buf, sizeof(buf))) > 0 && out.size() < 65536) out.append(buf, size_t(n));
  close(fds[0]);
  int status = 0;
  Check(waitpid(pid, &status, 0) == pid && status == 0 && n == 0 && out.size() <= 65536);
  return out;
}
string ssh(const string& ip, bool pinned, bool monitor = false) {
  // An unverified connection carries only a fixed request for a public proof.
  // No password, agent, local command, host configuration or tunnel.
  return execute({"ssh", "-F", "/dev/null", "-nT", "-oBatchMode=yes", "-oIdentitiesOnly=yes", "-oIdentityAgent=none",
                  "-oPreferredAuthentications=publickey", "-oConnectTimeout=5", "-oHostKeyAlgorithms=ssh-ed25519",
                  "-oGlobalKnownHostsFile=/dev/null", "-oUpdateHostKeys=no",
                  pinned ? "-oStrictHostKeyChecking=yes" : "-oStrictHostKeyChecking=no",
                  pinned ? "-oUserKnownHostsFile=known_hosts" : "-oUserKnownHostsFile=/dev/null", "-i",
                  monitor ? "certificate" : "fleet", "alpine@" + ip,
                  monitor  ? "lifecycle"
                  : pinned ? "fortis vpn accept"
                           : "fortis vpn claim"});
}
void mint() {
  Check(!fs::exists("known_hosts") && !fs::exists("identity") && !fs::exists("complete") && !isatty(1));
  unsigned char bytes[32]{};
  Check(RAND_bytes(bytes, 32) == 1);
  string raw;
  constexpr auto digits = "0123456789abcdef";
  for (auto b : bytes) {
    raw += digits[b >> 4];
    raw += digits[b & 15];
  }
  raw += "," + to_string(time(nullptr) + 3600);
  for (auto role : {"fleet", "certificate", "receipt", "capacity"}) {
    istringstream pub(readLine(string(role) + ".pub"));
    string type, key;
    Check(bool(pub >> type >> key) && type == "ssh-ed25519");
    raw += "," + key;
  }
  gateway::Parse(raw);
  publish("ticket", raw);
  cout << "#fortis-settings\nFORTIS_VPN_TICKET=" << raw << "\n";
}
void bindHost(const string& ip, const string& raw) {
  auto answer = ssh(ip, false);
  Check(answer.size() == 134 && answer[68] == ' ' && answer.back() == '\n');
  const auto key = answer.substr(0, 68);
  const auto mac = gateway::Proof(raw, ip, key);
  Check(CRYPTO_memcmp(mac.data(), answer.data() + 69, 64) == 0);
  publish("known_hosts", ip + " ssh-ed25519 " + key);
}
void reconcile() {
  const gateway::ExpectedHost host(readLine("droplet"));
  const auto ip = host.Address(execute({"curl", "-q", "--fail", "--silent", "--max-time", "12", "--max-filesize",
                                        "65535", "--proto", "=https", "--header", "@/etc/fortis-fleet/provider.header",
                                        "https://api.digitalocean.com/v2/droplets/" + host.id}));
  if (!fs::exists("address")) publish("address", ip);
  Check(readLine("address") == ip);
  in_addr addr{};
  Check(inet_pton(AF_INET, ip.c_str(), &addr) == 1);
  if (fs::exists("complete")) {
    // A completed job becomes a read-only monitor. It must never enroll again.
    fs::remove("ticket");
    Check(readLine("known_hosts").starts_with(ip + " ssh-ed25519 "));
    auto health = ssh(ip, true, true);
    constexpr string_view prefix = "{\"managed\":true,\"enabled\":true,\"daysRemaining\":";
    Check(health.starts_with(prefix));
    int days{};
    const auto end = health.data() + health.size();
    const auto [last, error] = from_chars(health.data() + prefix.size(), end, days);
    Check(error == errc{} && days >= 0 &&
          string_view(last, end) == (days < 45 ? ",\"state\":\"renewal_due\"}\n" : ",\"state\":\"current\"}\n"));
    cout << "Gateway certificate days remaining " << days << '\n';
    Check(days >= 14);
    return;
  }
  auto raw = readLine("ticket");
  Check(gateway::Parse(raw).expires > time(nullptr));
  if (!fs::exists("known_hosts")) bindHost(ip, raw);
  auto pin = readLine("known_hosts");
  Check(pin.starts_with(ip + " ssh-ed25519 ") && gateway::PublicKey(pin.substr(ip.size() + 13)));
  // The fleet reconciler includes this file only from its own private directory.
  // Do not let operator-selected SSH defaults override the pin.
  const auto dir = fs::current_path().string();
  Check(dir.find_first_not_of("/abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789._-") == string::npos);
  const string config = "Host " + host.name + "\n  HostName " + ip + "\n  User alpine\n  IdentityFile " + dir +
                        "/fleet\n  IdentitiesOnly yes\n  IdentityAgent none\n  HostKeyAlgorithms ssh-ed25519\n  "
                        "StrictHostKeyChecking yes\n  GlobalKnownHostsFile /dev/null\n  UserKnownHostsFile " +
                        dir + "/known_hosts\n  UpdateHostKeys no";
  const auto reply = ssh(ip, true);
  fortis::codec::BoundedJsonDocument enrollment;
  fortis::codec::BoundedJsonError error{};
  array<fortis::codec::BoundedJsonToken, 256> tokens{};
  Check(enrollment.Parse(reinterpret_cast<const unsigned char*>(reply.data()), reply.size(), tokens.data(),
                         tokens.size(), &error));
  const auto field = enrollment.FindObjectValue(enrollment.root(), "fingerprint");
  array<char, 65> decoded{};
  size_t length{};
  Check(field != fortis::codec::kBoundedJsonNoToken &&
        enrollment.DecodeString(field, decoded.data(), decoded.size(), &length) && length == 64);
  const string hash(decoded.data(), length);
  Check(hash.find_first_not_of("0123456789abcdef") == string::npos);
  if (!fs::exists("identity")) publish("identity", hash);
  Check(readLine("identity") == hash);
  if (!fs::exists("ssh.conf")) publish("ssh.conf", config);
  // The ordinary reconciler inserts pending only after validating the full
  // enrollment. A different host, later revision or retirement never qualifies.
  auto result = execute(
      {"psql", "-XAtqw", "-v", "ON_ERROR_STOP=1", "-c",
       "WITH target AS (SELECT * FROM vpn_fleet WHERE gateway='" + ip + "' AND identity_hash='" + hash +
           "'), "
           "approved AS (UPDATE vpn_fleet v SET state='approved' FROM target t WHERE v.gateway=t.gateway AND "
           "v.identity_hash=t.identity_hash AND v.state='pending' AND v.revision=1 RETURNING v.revision) "
           "SELECT revision FROM approved UNION ALL SELECT 2 FROM target WHERE state IN ('approved','active')"});
  Check(result == "2\n");
  publish("complete", hash);
  fs::remove("ticket");
}
}  // namespace
int main(int argc, char** argv) try {
  umask(0077);
  struct stat st {};
  Check(argc == 2 && stat(".", &st) == 0 && st.st_uid == geteuid() && (st.st_mode & 077) == 0);
  int fd = open("lock", O_CREAT | O_RDWR | O_CLOEXEC | O_NOFOLLOW, 0600);
  Check(fd >= 0 && flock(fd, LOCK_EX | LOCK_NB) == 0);
  if (string_view(argv[1]) == "mint") mint();
  else {
    Check(string_view(argv[1]) == "reconcile");
    reconcile();
  }
  return 0;
} catch (...) {
  cerr << "Gateway provisioning incomplete. Check job, clock, pinned SSH and pending fleet identity.\n";
  return 1;
}
