// Runs in a private issuer job directory. Needs read-only cloud access,
// no inbound listener. Qualification uses only its own isolated test CA.
#include "../../orchestrator/gateway_proof.h"
#include <openssl/rand.h>
#include "provider.h"
#include "qualification.h"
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
void publish(string file, string text, bool newline = true) {
  string tmp = file + ".tmp";
  fs::remove(tmp);
  int fd = open(tmp.c_str(), O_CREAT | O_WRONLY | O_EXCL, 0600);
  if (newline) text += '\n';
  Check(fd >= 0 && write(fd, text.data(), text.size()) == ssize_t(text.size()) && fsync(fd) == 0 && close(fd) == 0);
  Check(link(tmp.c_str(), file.c_str()) == 0 && unlink(tmp.c_str()) == 0);
  fd = open(".", O_RDONLY | O_DIRECTORY);
  Check(fd >= 0 && fsync(fd) == 0 && close(fd) == 0);
}
string execute(vector<string> args, const string& input = {}) {
  int fds[2];
  Check(pipe(fds) == 0);
  auto pid = fork();
  Check(pid >= 0);
  if (!pid) {
    if (!input.empty()) {
      int file = open(input.c_str(), O_RDONLY | O_NOFOLLOW | O_CLOEXEC);
      if (file < 0 || dup2(file, STDIN_FILENO) < 0) _exit(1);
    }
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
string ssh(const string& ip, bool pinned, bool monitor = false, const string& op = {}, const string& input = {}) {
  Check(pinned || (op.empty() && input.empty() && !monitor));
  // An unverified connection carries only a fixed request for a public proof.
  // No password, agent, local command, host configuration or tunnel.
  return execute({"ssh", "-F", "/dev/null", input.empty() ? "-nT" : "-T", "-oBatchMode=yes", "-oIdentitiesOnly=yes",
                  "-oIdentityAgent=none", "-oPreferredAuthentications=publickey", "-oConnectTimeout=5",
                  "-oHostKeyAlgorithms=ssh-ed25519", "-oGlobalKnownHostsFile=/dev/null", "-oUpdateHostKeys=no",
                  pinned ? "-oStrictHostKeyChecking=yes" : "-oStrictHostKeyChecking=no",
                  pinned ? "-oUserKnownHostsFile=known_hosts" : "-oUserKnownHostsFile=/dev/null", "-i",
                  monitor ? "certificate" : "fleet", "alpine@" + ip,
                  !op.empty() ? op
                  : monitor   ? "lifecycle"
                  : pinned    ? "fortis vpn accept"
                              : "fortis vpn claim"},
                 input);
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
void qualify(const gateway::ExpectedHost& host, const string& ip, const string& reply) {
  namespace q = qualification;
  q::Document node(reply);
  const auto key = q::verifiedKey(node, host.region);
  const auto fingerprint = node.get("fingerprint");
  const auto country = node.get("country");
  Check(country.size() == 2 && country.find_first_not_of("ABCDEFGHIJKLMNOPQRSTUVWXYZ") == string::npos);
  const auto initial = readLine("identity");
  if (!fs::exists("original")) {
    Check(!node.flag("enabled") && initial == fingerprint);
    publish("original", reply);
  }
  auto original = q::read("original");
  q::Document before(original);
  Check(q::verifiedKey(before, host.region) == key && before.get("country") == country &&
        before.get("fingerprint") == initial);
  // The machine statement can change on reboot. Reuse the registration
  // verifier and accept only fresh evidence for the original machine.
  if (!fs::exists("bound") || initial != fingerprint) {
    string pair, did;
    for (auto* record : {&before, &node}) {
      const auto id = record->get("identity");
      q::Document identity(id);
      if (did.empty()) did = identity.get("did");
      Check(did == identity.get("did"));
      const auto encoded = identity.get("publicIdentity");
      Check(encoded.size() >= 4 && encoded.size() <= 20000 && encoded.size() % 4 == 0);
      string data(encoded.size(), '\0');
      int n = EVP_DecodeBlock(reinterpret_cast<unsigned char*>(data.data()),
                              reinterpret_cast<const unsigned char*>(encoded.data()), int(encoded.size()));
      n -= encoded.ends_with("==") ? 2 : encoded.ends_with("=") ? 1 : 0;
      Check(n >= 10000 && n <= 15000);
      pair += char(n >> 8);
      pair += char(n & 255);
      pair.append(data, 0, n);
    }
    fs::remove("proof.input");
    publish("proof.input", pair, false);
    execute({"fortis-proof", "verify-reboot", did}, "proof.input");
    fs::remove("proof.input");
  }
  if (!fs::exists("gateway.pub")) publish("gateway.pub", key.substr(0, key.size() - 1));
  Check(key == q::read("gateway.pub"));
  if (!fs::exists("bound")) publish("bound", ip + " " + initial);
  Check(readLine("bound") == ip + " " + initial);
  fs::remove("ticket");
  if (node.flag("enabled")) {
    Check(fs::exists("issued.pem"));
    const auto health = ssh(ip, true, true);
    const q::Document state(health);
    Check(state.flag("managed") && state.flag("enabled"));
    const auto phase = state.get("state");
    Check(phase == "current" || phase == "renewal_due");
    const auto status = ssh(ip, true, true, "status");
    q::Document capacity(status);
    const auto draining = capacity.flag("drain");
    if (fs::exists("installing")) {
      Check(phase == "current" && !draining);
      fs::remove("renew-once");
      fs::remove("installing");
    }
    if (!fs::exists("complete")) publish("complete", fingerprint);
    if (phase == "current" && !fs::exists("renew-once") && !fs::exists("rotating")) {
      Check(!draining);
      cout << "Qualification only. Gateway running, certificate current. No traffic probe asserted.\n";
      return;
    }
    if (!fs::exists("rotating")) {
      Check(!draining);
      publish("rotating", fingerprint);
    }
    if (!draining) ssh(ip, true, false, "fortis vpn drain");
    // The guest independently requires a drain and zero connected clients.
    ssh(ip, true, false, "fortis vpn quiesce");
    cout << "Drained. Waiting one tick before replacing certificate.\n";
    return;
  }
  Check(!fs::exists("complete") || fs::exists("rotating") || fs::exists("installing"));
  if (!fs::exists("installing")) {
    if (!fs::exists("server.ext"))
      publish("server.ext",
              "basicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature\nextendedKeyUsage="
              "serverAuth\nsubjectAltName=DNS:server.test");
    execute({"openssl",
             "x509",
             "-new",
             "-force_pubkey",
             "gateway.pub",
             "-subj",
             "/CN=server.test",
             "-CA",
             "ca.pem",
             "-CAkey",
             "ca.key",
             "-set_serial",
             "0x" + execute({"openssl", "rand", "-hex", "16"}).substr(0, 32),
             "-days",
             "120",
             "-sha256",
             "-extfile",
             "server.ext",
             "-out",
             "next.pem"});
    execute({"openssl", "verify", "-CAfile", "ca.pem", "-purpose", "sslserver", "-verify_hostname", "server.test",
             "next.pem"});
    Check(execute({"openssl", "x509", "-in", "next.pem", "-pubkey", "-noout"}) == key);
    fs::rename("next.pem", "issued.pem");
    publish("installing", fingerprint);
  }
  const auto ca = q::read("ca.pem");
  const auto registration = "{\"id\":" + q::quote(host.name) + ",\"city\":" + q::quote(readLine("city")) +
                            ",\"region\":" + q::quote(host.region) + ",\"country\":" + q::quote(country) + "}";
  // Deliberately isolated trust anchors. No production grants or app credentials.
  const auto bundle =
      "{\"gateway\":" + q::quote(ip) + ",\"interface\":\"eth0\",\"registration\":" + q::quote(registration) +
      ",\"fingerprint\":" + q::quote(fingerprint) + ",\"certificate\":" + q::quote(q::read("issued.pem")) +
      ",\"ca\":" + q::quote(ca) + ",\"productCa\":" + q::quote(ca) + ",\"admission\":\"dual-v1 " +
      q::hash("admission" + ca) + "\",\"lease\":\"fortisauth-v1 " + q::hash("lease" + ca) + "\"}";
  fs::remove("activation");
  publish("activation", bundle);
  fs::remove("rotating");
  ssh(ip, true, false, "fortis vpn activate", "activation");
  cout << "Activation submitted. Checking live state on next tick.\n";
}

void reconcile(bool isolated) {
  const gateway::ExpectedHost host(readLine("droplet"));
  const auto ip = host.Address(
      execute({"curl", "-q", "--fail", "--silent", "--max-time", "12", "--max-filesize", "65535", "--proto", "=https",
               "--header", isolated ? "@/etc/fortis-provision/provider.header" : "@/etc/fortis-fleet/provider.header",
               "https://api.digitalocean.com/v2/droplets/" + host.id}));
  if (!fs::exists("address")) publish("address", ip);
  Check(readLine("address") == ip);
  in_addr addr{};
  Check(inet_pton(AF_INET, ip.c_str(), &addr) == 1);
  if (isolated && fs::exists("bound")) {
    Check(fs::exists("known_hosts") && fs::exists("identity"));
    qualify(host, ip, ssh(ip, true, false, "fortis vpn enrollment"));
    return;
  }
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
  if (isolated) {
    qualify(host, ip, reply);
    return;
  }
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
    const bool isolated = string_view(argv[1]) == "qualify";
    Check(isolated || string_view(argv[1]) == "reconcile");
    reconcile(isolated);
  }
  return 0;
} catch (...) {
  cerr << "Gateway provisioning incomplete. Check job, clock, pinned SSH and pending fleet identity.\n";
  return 1;
}
