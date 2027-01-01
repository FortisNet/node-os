// Runs in a private issuer job directory. Needs read-only cloud access,
// no inbound listener. Qualification uses only its own isolated test CA.
#include "../../orchestrator/gateway_proof.h"
#include <openssl/rand.h>
#include <openssl/x509v3.h>
#include "provider.h"
#include "discovery.h"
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
void verifyBinding(const gateway::ExpectedHost& host, const string& ip, const string& reply) {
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
}
void qualify(const gateway::ExpectedHost& host, const string& ip, const string& reply) {
  namespace q = qualification;
  verifyBinding(host, ip, reply);
  q::Document node(reply);
  const auto key = node.get("publicKey"), fingerprint = node.get("fingerprint"), country = node.get("country");
  // Certificate-only jobs have no usable signing key. An optional, isolated
  // pair lets a lab publisher exercise the real monitor protocol. Validate
  // both pins before draining an existing gateway or issuing a new leaf.
  const auto ca = q::read("ca.pem");
  auto admission = q::hash("admission" + ca), lease = q::hash("lease" + ca);
  if (fs::exists("lab-monitor.pub")) {
    const auto pair = readLine("lab-monitor.pub");
    Check(pair.size() == 129 && pair[64] == ' ' && pair.find_first_not_of("0123456789abcdef ") == string::npos &&
          pair.find(' ') == 64 && pair.rfind(' ') == 64);
    admission = pair.substr(0, 64);
    lease = pair.substr(65);
    Check(admission != lease && admission != string(64, '0') && lease != string(64, '0'));
  }
  if (node.flag("enabled")) {
    Check(fs::exists("issued.pem"));
    const auto health = ssh(ip, true, true);
    const q::Document state(health);
    Check(state.flag("managed") && state.flag("enabled"));
    const auto phase = state.get("state");
    Check(phase == "current" || phase == "renewal_due");
    const auto status = ssh(ip, true, true, "status");
    q::Document capacity(status);
    auto draining = capacity.flag("drain");
    if (fs::exists("installing")) {
      Check(phase == "current");
      if (draining) {
        // Only the certificate guard can resume a drain it owns. A manual
        // maintenance drain or a first installation must stay untouched.
        Check(fs::exists("complete"));
        ssh(ip, true, true, "resume");
        Check(!q::Document(ssh(ip, true, true, "status")).flag("drain"));
        draining = false;
      }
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
    if (!draining) ssh(ip, true, true, "drain");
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
  const auto registration = "{\"id\":" + q::quote(host.name) + ",\"city\":" + q::quote(readLine("city")) +
                            ",\"region\":" + q::quote(host.region) + ",\"country\":" + q::quote(country) + "}";
  // Deliberately isolated trust anchors. No production grants or app credentials.
  const auto bundle =
      "{\"gateway\":" + q::quote(ip) + ",\"interface\":\"eth0\",\"registration\":" + q::quote(registration) +
      ",\"fingerprint\":" + q::quote(fingerprint) + ",\"certificate\":" + q::quote(q::read("issued.pem")) +
      ",\"ca\":" + q::quote(ca) + ",\"productCa\":" + q::quote(ca) + ",\"admission\":\"dual-v1 " + admission +
      "\",\"lease\":\"fortisauth-v1 " + lease + "\"}";
  fs::remove("activation");
  publish("activation", bundle);
  fs::remove("rotating");
  ssh(ip, true, false, "fortis vpn activate", "activation");
  cout << "Activation submitted. Checking live state on next tick.\n";
}

string sshConfig(const gateway::ExpectedHost& host, const string& ip) {
  // The fleet reconciler includes this file only from its own private directory.
  // Do not let operator-selected SSH defaults override the pin.
  const auto dir = fs::current_path().string();
  Check(dir.find_first_not_of("/abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789._-") == string::npos);
  const string config = "Host " + host.name + "\n  HostName " + ip + "\n  User alpine\n  IdentityFile " + dir +
                        "/fleet\n  IdentitiesOnly yes\n  IdentityAgent none\n  HostKeyAlgorithms ssh-ed25519\n  "
                        "StrictHostKeyChecking yes\n  GlobalKnownHostsFile /dev/null\n  UserKnownHostsFile " +
                        dir + "/known_hosts\n  UpdateHostKeys no";
  return config;
}
// Poll only provider-owned records. The health document is fetched over
// certificate-validated HTTPS at the provider address, before any SSH login.
string provider(const string& suffix) {
  return execute({"curl", "-q", "--silent", "--fail", "--noproxy", "*", "--max-time", "12", "--proto", "=https",
                  "--max-filesize", "65535", "--header", "@/etc/fortis-provision/provider.header",
                  "https://api.digitalocean.com/v2/droplets" + suffix});
}
string optIn(const string& ip) {
  auto response = execute({"curl", "-q", "--silent", "--fail", "--noproxy", "*", "--proto", "=https", "--max-time", "8",
                           "--max-filesize", "65535", "https://" + ip + "/health.json"});
  qualification::Document report(response);
  auto& doc = report.doc;
  if (doc.FindObjectValue(doc.root(), "vpnEnrollment") == fortis::codec::kBoundedJsonNoToken) return {};
  auto key = report.get("vpnEnrollment");
  double stamp{};
  Check(report.flag("healthy") && gateway::PublicKey(key) &&
        doc.Number(doc.FindObjectValue(doc.root(), "generatedMs"), &stamp) && abs(stamp / 1000.0 - time(nullptr)) < 90);
  return key;
}
string database(const string& query) { return execute({"psql", "-XAtqw", "-v", "ON_ERROR_STOP=1", "-c", query}); }
void saveCurrent(const string& file, const string& value) {
  fs::remove(file + ".new");
  publish(file + ".new", value);
  fs::rename(file + ".new", file);
}
// Independent monitors are prepared in batches. A slot contains a public
// client certificate digest and its expiry. Never recycle a slot automatically.
// A crash after assignment resumes the same binding on the next poll.
struct MonitorSlot {
  string number, digest;
  long long until;
};
string clientDigest(const string& path, time_t until) {
  auto pem = qualification::read(path.c_str());
  Check(pem.size() <= 3072);
  unique_ptr<BIO, decltype(&BIO_free)> input(BIO_new_mem_buf(pem.data(), int(pem.size())), BIO_free);
  Check(bool(input));
  unique_ptr<X509, decltype(&X509_free)> cert(PEM_read_bio_X509(input.get(), nullptr, nullptr, nullptr), X509_free);
  Check(cert && X509_cmp_current_time(X509_get0_notBefore(cert.get())) < 0 &&
        X509_cmp_time(X509_get0_notAfter(cert.get()), &until) > 0 && X509_check_ca(cert.get()) == 0 &&
        X509_check_purpose(cert.get(), X509_PURPOSE_SSL_CLIENT, 0) == 1 &&
        X509_check_host(cert.get(), "client.test", 0,
                        X509_CHECK_FLAG_NO_WILDCARDS | X509_CHECK_FLAG_NEVER_CHECK_SUBJECT, nullptr) == 1);
  unsigned char* bytes = nullptr;
  int size = i2d_X509(cert.get(), &bytes);
  Check(size > 0);
  const auto digest = qualification::hash(string(reinterpret_cast<const char*>(bytes), size_t(size)));
  OPENSSL_free(bytes);
  return digest;
}
MonitorSlot reserveMonitor(const gateway::Candidate& c) {
  const auto root = fs::path("../monitors");
  fs::create_directory("../assigned");
  string available, selected;
  set<string> digests;
  for (const auto& file : fs::directory_iterator(root)) {
    string n = file.path().filename().string();
    Check(!n.empty() && n.size() <= 6 && n.find_first_not_of("0123456789") == string::npos);
    const string value = readLine(file.path().string());
    Check(digests.insert(value.substr(0, 64)).second);
    const auto binding = "../assigned/" + n;
    if (fs::exists(binding)) {
      if (readLine(binding) == c.id) {
        Check(selected.empty());
        selected = n;
      }
    } else if (available.empty() || n < available) available = n;
  }
  if (selected.empty()) {
    Check(!available.empty() && !fs::exists("monitor"));
    selected = available;
  }
  MonitorSlot slot{selected, {}, 0};
  istringstream line(readLine("../monitors/" + selected));
  Check(bool(line >> slot.digest >> slot.until) && line.eof() && slot.digest.size() == 64 &&
        slot.digest.find_first_not_of("0123456789abcdef") == string::npos && slot.until > time(nullptr) + 3600 &&
        slot.until < 9007199254740991LL);
  Check(clientDigest("../clients/" + selected + ".pem", slot.until - 1) == slot.digest);
  if (!fs::exists("../assigned/" + selected)) publish("../assigned/" + selected, c.id);
  if (!fs::exists("monitor")) publish("monitor", selected);
  Check(readLine("monitor") == selected);
  return slot;
}

// Templates and executable paths are issuer configuration. Only validated
// IPv4, numeric slot and provider ID can be substituted. The probe always
// runs independently of the gateway being checked.
string renderTemplate(const char* file, const string& marker, const string& entries) {
  auto source = qualification::read(file);
  const auto pos = source.find(marker);
  Check(pos != string::npos && pos == source.rfind(marker));
  const auto before = source.find_last_not_of(" \n\r\t", pos - 1);
  Check(before != string::npos && (source[before] == '[' || source[before] == '{' || source[before] == '}'));
  source.replace(pos, marker.size(), (source[before] == '}' && !entries.empty() ? "," : "") + entries);
  // A malformed template must not replace a working inventory.
  array<fortis::codec::BoundedJsonToken, 32768> tokens{};
  fortis::codec::BoundedJsonDocument document;
  fortis::codec::BoundedJsonError err{};
  Check(document.Parse(reinterpret_cast<const unsigned char*>(source.data()), source.size(), tokens.data(),
                       tokens.size(), &err));
  return source;
}
void siteFiles() {
  string machines, commands;
  auto rows = database("SELECT droplet||' '||gateway||' '||prepared::int FROM vpn_gateway_management ORDER BY droplet");
  istringstream bindings(rows);
  string id, ip, prepared;
  while (bindings >> id >> ip >> prepared) {
    Check(id.size() <= 18 && id.find_first_not_of("0123456789") == string::npos && gateway::PublicAddress(ip));
    Check(readLine(id + "/address") == ip);
    if (prepared == "0" && !fs::exists(id + "/machine.json")) continue;
    const auto n = readLine(id + "/monitor");
    Check(n.size() <= 6 && n.find_first_not_of("0123456789") == string::npos && readLine("assigned/" + n) == id);
    const auto machine = qualification::read((id + "/machine.json").c_str());
    if (!machines.empty()) {
      machines += ",";
      commands += ",";
    }
    machines += machine;
    auto actions = qualification::read("actions.template");
    for (auto [marker, value] : array<pair<string, string>, 3>{{{"@SLOT@", n}, {"@ID@", id}, {"@IP@", ip}}}) {
      for (auto pos = actions.find(marker); pos != string::npos; pos = actions.find(marker))
        actions.replace(pos, marker.size(), value);
    }
    commands += qualification::quote(ip) + ":" + actions;
  }
  auto site = renderTemplate("site.template", "@MANAGED_MACHINES@", machines);
  auto rollout = renderTemplate("rollout.template", "@MANAGED_ACTIONS@", commands);
  saveCurrent("rollout.json", rollout);
  saveCurrent("site.json", site);
}

// Membership and activation stay with the existing reconciler. This worker
// can request approval, but cannot generate a healthy receipt or publish a peer.
void fleetJob(const gateway::Candidate& c, const string& mode, const string& reply) {
  namespace q = qualification;
  const gateway::ExpectedHost host(c.policy());
  verifyBinding(host, c.ip, reply);
  // Seed the existing reconciler's reference even if the machine reboots
  // between discovery and the first approval.
  const auto reference = "../state/" + c.alias() + ".enrollment";
  const auto original = q::read("original");
  if (!fs::exists(reference)) publish(reference, original, false);
  Check(q::read(reference.c_str()) == original);
  q::Document node(reply);
  auto country = node.get("country"), initial = readLine("identity");
  auto city = readLine("city");
  Check(city.size() <= 60 && !city.empty() &&
        city.find_first_not_of("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz .-") == string::npos);
  string days = "NULL";
  if (node.flag("enabled")) {
    const auto body = ssh(c.ip, true, true);
    q::Document life(body);
    double left{};
    Check(life.flag("managed") && life.flag("enabled") &&
          life.doc.Number(life.doc.FindObjectValue(life.doc.root(), "daysRemaining"), &left) && left >= -10000 &&
          left <= 10000);
    days = to_string(int(left));
  }
  const auto match = "gateway='" + c.ip + "' AND identity_hash='" + initial + "'";
  const auto pool = c.alias();
  const auto result = database(
      "BEGIN; DO $$ BEGIN PERFORM fleet_prepare_address('" + c.ip + "'," + c.id + ",'" + initial +
      "'); END $$; "
      "INSERT INTO vpn_fleet(gateway,pool,member,identity_hash,city,country) SELECT '" +
      c.ip + "','" + pool + "',1,'" + initial + "','" + city + "', '" + country +
      "' WHERE NOT EXISTS(SELECT FROM vpn_fleet WHERE gateway='" + c.ip +
      "'); "
      "INSERT INTO vpn_gateway_management(gateway,droplet,image,region,policy,days_left,observed) SELECT gateway," +
      c.id + "," + c.image + ",'" + c.region + "','" + mode + "'," + days + ",now() FROM vpn_fleet WHERE " + match +
      " AND pool='" + pool +
      "' "
      "ON CONFLICT(gateway) DO UPDATE SET observed=now(),days_left=excluded.days_left, policy=excluded.policy, "
      "prepared=vpn_gateway_management.prepared AND NOT EXISTS (SELECT FROM vpn_fleet f "
      "WHERE f.gateway=excluded.gateway AND f.state='pending') "
      "WHERE vpn_gateway_management.droplet=excluded.droplet AND vpn_gateway_management.image=excluded.image RETURNING "
      "gateway; COMMIT;");
  // Keep pending approvals closed until this pass validates the monitor and publishes all site files.
  Check(result == c.ip + "\n");
  const auto monitor = reserveMonitor(c);
  const auto suffix = c.id;
  const auto machine = "{\"id\":\"" + c.alias() + "\",\"probe\":\"probe-" + monitor.number +
                       "\",\"receipt\":\"receipt-" + suffix + "\",\"monitor\":{\"certificate\":\"" + monitor.digest +
                       "\",\"gateway\":\"" + c.ip + "\",\"until\":" + to_string(monitor.until) + "}}";
  saveCurrent("machine.json", machine);
  auto receipt = sshConfig(host, c.ip);
  receipt.replace(5, host.name.size(), "receipt-" + suffix);
  receipt.replace(receipt.rfind("/fleet\n"), 6, "/receipt");
  if (!fs::exists("receipt")) fs::create_symlink("../receipt", "receipt");
  saveCurrent("receipt.conf", receipt);
}
// Reusing an address must not transfer the previous installation's keys.
// The archived job directories are retained even when the database advances.
void checkReplacement(const string& ip, const string& reply) {
  namespace q = qualification;
  const q::Document node(reply);
  const auto identity = node.get("identity");
  const auto did = q::Document(identity).get("did");
  for (const auto& job : fs::directory_iterator("..")) {
    const auto id = job.path().filename().string();
    if (id.empty() || id.size() > 18 || id.find_first_not_of("0123456789") != string::npos ||
        !fs::exists(job.path() / "bound") || readLine((job.path() / "address").string()) != ip)
      continue;
    const auto raw = q::read((job.path() / "original").c_str());
    const q::Document prior(raw);
    Check(node.get("publicKey") != prior.get("publicKey") && did != q::Document(prior.get("identity")).get("did") &&
          readLine("known_hosts") != readLine((job.path() / "known_hosts").string()));
  }
}
void retireMissing(const gateway::Listing& listing, bool lab) {
  // A wrong team token or an empty account cannot retire the whole fleet.
  bool witness = false;
  for (const auto& [id, candidate] : listing.hosts)
    if (fs::exists(fs::path(id) / "bound") && readLine(id + "/address") == candidate.ip) witness = true;
  // An independent provider ID (normally the issuer itself) can witness
  // removal of the final managed gateway without trusting an empty list.
  if (fs::exists("provider-anchor")) {
    const auto anchor = readLine("provider-anchor");
    witness = listing.seen.contains(anchor) && !fs::exists(fs::path(anchor) / "bound");
  }
  if (!witness) return;
  for (const auto& item : fs::directory_iterator(".")) {
    const auto id = item.path().filename().string();
    if (id.empty() || id.size() > 18 || id.find_first_not_of("0123456789") != string::npos ||
        !fs::exists(item.path() / "bound"))
      continue;
    if (fs::exists(item.path() / "retired")) continue;
    auto tomb = item.path() / "missing";
    if (listing.seen.contains(id)) {
      fs::remove(tomb);
      continue;
    }
    if (!fs::exists(tomb)) {
      publish(tomb.string(), to_string(time(nullptr)));
      continue;
    }
    if (time(nullptr) - stoll(readLine(tomb.string())) < 3600) continue;
    // A list omission, API outage, or a stopped VM is never enough to retire.
    auto status = execute({"curl", "-q", "--silent", "--noproxy", "*", "--max-time", "10", "--proto", "=https", "-o",
                           "/dev/null", "-w", "%{http_code}", "--header", "@/etc/fortis-provision/provider.header",
                           "https://api.digitalocean.com/v2/droplets/" + id});
    if (status != "404") continue;
    if (lab) {
      // No production database or grant credentials in this sandbox.
      publish((item.path() / "retired").string(), to_string(time(nullptr)));
      cout << "Archived qualification " << id << '\n';
      continue;
    }
    const auto retired = database(
        "UPDATE vpn_fleet f SET state=CASE WHEN f.state='active' THEN 'draining' ELSE 'retired' END "
        "FROM vpn_gateway_management m WHERE f.gateway=m.gateway AND m.droplet=" +
        id +
        " AND f.state!='retired' AND m.observed<now()-interval '1 hour' AND NOT EXISTS(SELECT FROM vpn_app_receipts r "
        "WHERE r.gateway=f.gateway AND r.received>now()-interval '1 hour') RETURNING f.state");
    if (retired == "retired\n") publish((item.path() / "retired").string(), to_string(time(nullptr)));
  }
}
void discover(bool lab) {
  const auto base = fs::current_path();
  const auto mode = readLine("policy");
  Check(lab ? mode == "qualification" : mode == "manual" || mode == "auto");
  auto image = readLine("image-id");
  Check(!image.empty() && image.size() <= 18 && image.front() != '0' &&
        image.find_first_not_of("0123456789") == string::npos);
  if (!lab) fs::create_directory("state");
  gateway::Listing listing;
  for (int page = 1;; ++page) {
    Check(page <= 2000);
    if (listing.add(provider("?per_page=5&page=" + to_string(page)), {image})) break;
  }
  int failures = 0;
  vector<string> verified;
  for (auto& [id, c] : listing.hosts) {
    try {
      auto job = base / id;
      Check(!fs::exists(job / "retired"));
      auto rules = base / "regions" / c.region;
      if (!fs::is_regular_file(rules)) continue;
      if (!fs::exists(job / "known_hosts")) {
        const auto key = optIn(c.ip);
        if (key.empty()) continue;
        const gateway::ExpectedHost expected(c.policy());
        Check(expected.Address(provider("/" + id), false) == c.ip);
        fs::create_directory(job);
        fs::current_path(job);
        for (auto role : {"fleet", "certificate"})
          if (!fs::exists(role)) fs::create_symlink(base / role, role);
        if (lab)
          for (auto file : {"ca.pem", "ca.key"})
            if (!fs::exists(file)) fs::create_symlink(base / file, file);
        if (!fs::exists("address")) publish("address", c.ip);
        if (!fs::exists("droplet")) publish("droplet", c.policy());
        if (!fs::exists("city")) publish("city", readLine(rules.string()));
        publish("known_hosts", c.ip + " ssh-ed25519 " + key);
      }
      fs::current_path(job);
      Check(readLine("address") == c.ip && readLine("droplet") == c.policy());
      const auto reply = ssh(c.ip, true, false, fs::exists("bound") ? "fortis vpn enrollment" : "fortis vpn accept");
      qualification::Document node(reply);
      const auto fingerprint = node.get("fingerprint");
      Check(fingerprint.size() == 64 && fingerprint.find_first_not_of("0123456789abcdef") == string::npos);
      if (!fs::exists("identity")) publish("identity", fingerprint);
      const gateway::ExpectedHost host(c.policy());
      if (!fs::exists("ssh.conf")) publish("ssh.conf", sshConfig(host, c.ip));
      if (!fs::exists("bound")) checkReplacement(c.ip, reply);
      if (lab) qualify(host, c.ip, reply);
      else fleetJob(c, mode, reply);
      verified.push_back(id);
      cout << "Verified " << c.alias() << '\n';
    } catch (...) {
      ++failures;
      cerr << "Incomplete " << c.alias() << '\n';
    }
    fs::current_path(base);
  }
  retireMissing(listing, lab);
  if (!lab) {
    // Rebuild from durable membership, never just the hosts that answered
    // this poll. Retain existing and draining sites through transient failures.
    const auto managed = database(
        "SELECT coalesce(json_agg(json_build_object('id',f.pool,'gateway',f.gateway,'interface','eth0',"
        "'pool',f.pool,'member',f.member,'city',f.city,'country',f.country,'region',m.region) ORDER BY m.droplet),"
        "'[]'::json) FROM vpn_gateway_management m JOIN vpn_fleet f USING(gateway)");
    Check(managed.starts_with("[") && managed.ends_with("]\n"));
    string entries = managed.substr(1, managed.size() - 3);
    auto inventory = renderTemplate("inventory.template", "@MANAGED_HOSTS@", entries);
    siteFiles();
    saveCurrent("inventory.json", inventory);
    for (const auto& id : verified) {
      database("BEGIN; UPDATE vpn_gateway_management SET prepared=true WHERE droplet=" + id + "; " +
               (mode == "auto" ? "UPDATE vpn_fleet f SET state='approved' FROM vpn_gateway_management m "
                                 "WHERE m.gateway=f.gateway AND m.droplet=" +
                                     id + " AND m.prepared AND m.policy='auto' AND f.state='pending'; "
                               : "") +
               "COMMIT;");
    }
  }
  Check(!failures);
}

// Invoked by the trusted rollout adapter with an absolute job directory.
// Ignore the adapter's stdin entirely. It cannot supply a target or a key.
void installMonitor() {
  string n = readLine("monitor");
  Check(n.size() <= 6 && !n.empty() && n.find_first_not_of("0123456789") == string::npos);
  gateway::ExpectedHost host(readLine("droplet"));
  Check(readLine("../assigned/" + n) == host.id);
  const auto ip = readLine("address");
  Check(gateway::PublicAddress(ip));
  string path = "../clients/" + n + ".pem";
  auto slot = reserveMonitor({host.id, host.region, host.image, ip});
  const auto& digest = slot.digest;
  Check(readLine("../monitors/" + n).starts_with(digest + " "));
  Check(ssh(ip, true, false, "fortis vpn monitor", path) == "ok grant 32 " + digest + "\n");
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
  const auto config = sshConfig(host, ip);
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
  const bool install = argc == 3 && string_view(argv[1]) == "install-monitor";
  if (install) {
    Check(fs::path(argv[2]).is_absolute());
    fs::current_path(argv[2]);
  }
  Check((argc == 2 || install) && stat(".", &st) == 0 && st.st_uid == geteuid() && (st.st_mode & 077) == 0);
  int fd = open("lock", O_CREAT | O_RDWR | O_CLOEXEC | O_NOFOLLOW, 0600);
  Check(fd >= 0 && flock(fd, LOCK_EX | LOCK_NB) == 0);
  if (install) installMonitor();
  else if (string_view(argv[1]) == "discover") discover(false);
  else if (string_view(argv[1]) == "discover-lab") discover(true);
  else if (string_view(argv[1]) == "mint") mint();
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
