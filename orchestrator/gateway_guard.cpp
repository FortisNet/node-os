#include "gateway_proof.h"
#include "../tools/fortiswire/discovery/certificate-guard.h"

// Read the leaf actually installed on this node. No identity, PEM, address
// or private key is returned to the lifecycle monitor.
int GatewayLifecycle() try {
  const bool bound = access("/etc/fortis/gateway-bound", F_OK) == 0;
  const bool enabled = access("/etc/fortis/fortiswire.enabled", F_OK) == 0;
  cout << "{\"managed\":" << (bound ? "true" : "false") << ",\"enabled\":" << (enabled ? "true" : "false");
  if (!enabled) {
    cout << ",\"state\":\"" << (access("/etc/fortis/gateway-ticket", F_OK) == 0 ? "pending" : "offline") << "\"}\n";
    return 0;
  }
  auto leaf = parse(readFile("/var/lib/fortis/fortiswire/server.pem"));
  auto ca = parse(readFile("/var/lib/fortis/fortiswire/ca.pem"));
  int remaining = 2147483647;
  for (auto* cert : {leaf.get(), ca.get()}) {
    int days = 0, seconds = 0;
    gateway::Check(X509_cmp_current_time(X509_get0_notBefore(cert)) < 0 &&
                   ASN1_TIME_diff(&days, &seconds, nullptr, X509_get0_notAfter(cert)) == 1);
    remaining = min(remaining, days + (seconds < 0 ? -1 : 0));
  }
  gateway::Check(X509_check_ca(ca.get()) > 0 && X509_check_ca(leaf.get()) == 0 &&
                 X509_check_host(leaf.get(), "server.test", 0, 0, nullptr) == 1 &&
                 X509_verify(leaf.get(), X509_get0_pubkey(ca.get())) == 1);
  cout << ",\"daysRemaining\":" << remaining << ",\"state\":\""
       << (remaining < 0    ? "expired"
           : remaining < 45 ? "renewal_due"
                            : "current")
       << "\"}\n";
  return 0;
} catch (...) {
  cout << ",\"state\":\"invalid\"}\n";
  return 1;
}

// Only the initial independent monitor may be granted through this route.
// Build the fixed slot-32 instruction locally. The gateway's registry also
// checks its CA, client purpose, client.test name and existing occupancy.
int InstallGatewayMonitor() {
  gateway::Check(access("/etc/fortis/gateway-request", F_OK) == 0 &&
                 access("/etc/fortis/fortiswire.enabled", F_OK) == 0);
  string pem;
  for (char byte; cin.get(byte);) {
    gateway::Check(pem.size() < 3072);
    pem += byte;
  }
  gateway::Check(cin.eof());
  auto x = parse(pem);
  gateway::Check(encode(x.get()) == pem && X509_check_ca(x.get()) == 0 &&
                 X509_check_purpose(x.get(), X509_PURPOSE_SSL_CLIENT, 0) == 1 &&
                 X509_check_host(x.get(), "client.test", 0,
                                 X509_CHECK_FLAG_NO_WILDCARDS | X509_CHECK_FLAG_NEVER_CHECK_SUBJECT, nullptr) == 1);
  auto command = "grant 32 " + fingerprint(x.get()) + "\n" + pem;
  int fds[2];
  gateway::Check(pipe(fds) == 0 && write(fds[1], command.data(), command.size()) == ssize_t(command.size()) &&
                 close(fds[1]) == 0 && dup2(fds[0], STDIN_FILENO) == STDIN_FILENO && close(fds[0]) == 0);
  execl("/usr/libexec/fortis/fortiswired", "fortiswired", "--manage", nullptr);
  return 1;
}

// Forced SSH commands pass the original text as a single quoted argument.
// Never evaluate that text as a shell command, even for administrator keys.
int GatewayGuard(int argc, char** argv) try {
  gateway::Check(argc == 3 && geteuid() == 0 && clearenv() == 0 &&
                 setenv("PATH", "/usr/sbin:/usr/bin:/sbin:/bin", 1) == 0);
  umask(0077);
  alarm(45);
  const string role = argv[1], command = argv[2];
  constexpr auto bound = "/etc/fortis/gateway-bound";
  if (role != "fleet") gateway::Check(access(bound, F_OK) == 0);
  if (role == "certificate" || role == "capacity") {
    gateway::Check(setenv("SSH_ORIGINAL_COMMAND", argv[2], 1) == 0);
    if (role == "certificate") {
      if (command == "lifecycle") return GatewayLifecycle();
      return CertificateGuard();
    }
    execl("/usr/libexec/fortis/channel-guard", "channel-guard", nullptr);
    return 1;
  }
  gateway::Check(role == "fleet");
  constexpr auto ticket = "/etc/fortis/gateway-ticket";
  if (command == "fortis vpn accept" && access("/etc/fortis/gateway-request", F_OK) == 0) {
    // The issuer has just proved possession of the fleet key over a
    // host-pinned connection. Do not run enable remotely on this path.
    gateway::Check(access("/var/lib/fortis/fortiswire/regional-request", F_OK) == 0);
    // Record local consent first. Even if disable races this operation,
    // this role must never reach the legacy ticket's remote enable path.
    int accepted = open("/etc/fortis/gateway-accepted", O_CREAT | O_WRONLY | O_NOFOLLOW, 0600);
    gateway::Check(accepted >= 0 && close(accepted) == 0);
    int fd = open(bound, O_CREAT | O_WRONLY | O_NOFOLLOW, 0600);
    gateway::Check(fd >= 0 && close(fd) == 0);
    execl("/usr/sbin/fortis", "fortis", "vpn", "enrollment", nullptr);
    return 1;
  }
  if (command == "fortis vpn claim" || command == "fortis vpn accept") {
    if (access(bound, F_OK) != 0) {
      string raw, address, type, key;
      ifstream seed(ticket), host("/etc/ssh/ssh_host_ed25519_key.pub");
      gateway::Check(bool(seed >> raw >> address) && bool(host >> type >> key) && type == "ssh-ed25519");
      const auto proof = gateway::Proof(raw, address, key);
      if (command == "fortis vpn claim") {
        cout << key << " " << proof << '\n';
        return 0;
      }
      // The issuer calls accept only over the newly pinned connection.
      // Commit before deleting the ticket so a lost reply is retryable.
      int fd = open(bound, O_CREAT | O_EXCL | O_NOFOLLOW | O_WRONLY, 0600);
      gateway::Check(fd >= 0 && close(fd) == 0);
      gateway::Check(unlink(ticket) == 0);
    }
    gateway::Check(command == "fortis vpn accept");
    constexpr auto accepted = "/etc/fortis/gateway-accepted";
    // Never recreate a request after the operator has retired the host.
    if (access(accepted, F_OK) != 0) {
      run("/usr/sbin/fortis vpn enable >/dev/null");
      gateway::Check(link(bound, accepted) == 0);
    }
    execl("/usr/sbin/fortis", "fortis", "vpn", "enrollment", nullptr);
    return 1;
  }
  gateway::Check(access(bound, F_OK) == 0);
  if (command == "fortis vpn monitor") return InstallGatewayMonitor();
  for (auto op : {"enrollment", "activate", "drain", "quiesce", "disable"}) {
    if (command == string("fortis vpn ") + op) execl("/usr/sbin/fortis", "fortis", "vpn", op, nullptr);
  }
  return 1;
} catch (...) {
  cerr << "gateway guard refused request\n";
  return 1;
}
