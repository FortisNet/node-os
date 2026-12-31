#pragma once
// Fixed-command SSH receiver for enrolled gateways. The issuer can
// renew dates, but cannot select a shell command, path, key or channel limit.
#include <fcntl.h>
#include <openssl/pem.h>
#include <openssl/x509v3.h>
#include <sys/file.h>
#include <sys/stat.h>
#include <unistd.h>
#include <array>
#include <fstream>
#include <iostream>
#include <memory>
#include <string>
#include <stdexcept>
#include <cstdlib>
using namespace std;
namespace {
using Cert = unique_ptr<X509, decltype(&X509_free)>;
void check(bool ok) {
  if (!ok) throw runtime_error("certificate guard rejected operation");
}
string readFile(const string& path) {
  ifstream file(path);
  check(file.good());
  return {istreambuf_iterator<char>(file), {}};
}
Cert parse(const string& pem) {
  unique_ptr<BIO, decltype(&BIO_free)> b(BIO_new_mem_buf(pem.data(), int(pem.size())), BIO_free);
  check(bool(b));
  Cert x(PEM_read_bio_X509(b.get(), nullptr, nullptr, nullptr), X509_free);
  check(bool(x));
  return x;
}
string fingerprint(X509* x) {
  unsigned char md[32];
  unsigned n = 0;
  check(X509_digest(x, EVP_sha256(), md, &n) == 1 && n == 32);
  string out;
  for (auto byte : md) {
    constexpr auto digits = "0123456789abcdef";
    out += digits[byte >> 4];
    out += digits[byte & 15];
  }
  return out;
}
string encode(X509* x) {
  unique_ptr<BIO, decltype(&BIO_free)> b(BIO_new(BIO_s_mem()), BIO_free);
  check(b && PEM_write_bio_X509(b.get(), x) == 1);
  char* data = nullptr;
  auto n = BIO_get_mem_data(b.get(), &data);
  check(n > 0);
  return {data, size_t(n)};
}
void replaceFile(const string& name, const string& data, mode_t mode) {
  string temp = name + ".renew";
  ofstream file(temp);
  file << data;
  file.close();
  check(file.good() && chmod(temp.c_str(), mode) == 0 && rename(temp.c_str(), name.c_str()) == 0);
}
string slot() {
  string s = readFile("slot-32");
  if (s.ends_with('\n')) s.pop_back();
  check(s.size() == 64 && s.find_first_not_of("0123456789abcdef") == string::npos);
  return s;
}
void validate(const array<Cert, 3>& x) {
  auto pin = slot();
  array<string, 3> files = {"ca.pem", "server.pem", "pin-" + pin + ".pem"};
  for (size_t i = 0; i < x.size(); ++i) {
    auto old = parse(readFile(files[i]));
    check(EVP_PKEY_eq(X509_get0_pubkey(old.get()), X509_get0_pubkey(x[i].get())) == 1);
    check(X509_NAME_cmp(X509_get_subject_name(old.get()), X509_get_subject_name(x[i].get())) == 0);
    check(X509_verify(x[i].get(), X509_get0_pubkey(x[0].get())) == 1);
    check(X509_cmp_current_time(X509_get0_notBefore(x[i].get())) < 0 &&
          X509_cmp_current_time(X509_get0_notAfter(x[i].get())) > 0);
    check((X509_check_ca(x[i].get()) > 0) == (i == 0));
    if (i) check(X509_check_purpose(x[i].get(), i == 1 ? X509_PURPOSE_SSL_SERVER : X509_PURPOSE_SSL_CLIENT, 0) == 1);
  }
}
void run(const char* fixed) { check(system(fixed) == 0); }
void drained(bool idle) {
  run(idle ? R"(s=$(fortis vpn status) && echo "$s"|grep -q '"drain":true' && echo "$s"|grep -q '"connected":0,')"
           : R"(fortis vpn status |grep -q '"drain":true')");
}
// PID 1 owns the worker, accelerator and firewall. Never launch a parallel
// worker or toggle forwarding behind the supervisor's back.
constexpr auto enabled = "/etc/fortis/fortiswire.enabled";
constexpr auto paused = "/etc/fortis/fortiswire.renewing";
bool running() { return system("pidof fortiswired >/dev/null") == 0; }
void preflight(bool requireRunning) {
  check(readFile("/proc/1/comm") == "fortis-init\n");
  check(access(enabled, F_OK) == 0 && access(paused, F_OK) != 0);
  run("command -v pidof >/dev/null && nft list chain inet fortis forward | grep -q 'policy drop'");
  if (requireRunning) {
    check(running());
    run(R"(nft list chain inet fortis forward | grep -q 'jump vpn_forward')");
  }
}
void waitFor(bool expected) {
  for (int n = 0; n < 75; ++n) {
    if (running() == expected) return;
    usleep(200000);
  }
  check(false);
}
void install(const array<Cert, 3>& x) {
  preflight(false);
  if (running()) drained(true);
  auto id = fingerprint(x[2].get());
  replaceFile("pin-" + id + ".pem", encode(x[2].get()), 0644);
  check(rename(enabled, paused) == 0);
  try {
    waitFor(false);
    replaceFile("slot-32", id, 0644);
    replaceFile("ca.pem", encode(x[0].get()), 0600);
    replaceFile("server.pem", encode(x[1].get()), 0600);
  } catch (...) {
    // Re-enable the existing supervised profile even on a write failure.
    // The issuer still owns the drain and can reinstall the previous set.
    check(rename(paused, enabled) == 0);
    throw;
  }
  check(rename(paused, enabled) == 0);
  waitFor(true);
}
}  // namespace
int CertificateGuard() try {
  const char* original = getenv("SSH_ORIGINAL_COMMAND");
  const string op = original ? original : "";
  check(clearenv() == 0 && setenv("PATH", "/usr/sbin:/usr/bin:/sbin:/bin", 1) == 0);
  umask(0077);
  alarm(45);
#ifdef GUARD_FIXTURE
  check(op == "validate");
#else
  check(geteuid() == 0 && chdir("/var/lib/fortis/fortiswire") == 0);
#endif
  auto lock = open(".certificate.lock", O_CLOEXEC | O_CREAT | O_RDWR, 0600);
  check(lock >= 0 && flock(lock, LOCK_EX | LOCK_NB) == 0);
  constexpr auto marker = ".certificate-drain";
  if (op == "inventory") cout << readFile("server.pem") << readFile("ca.pem") << slot() << '\n';
  else if (op == "health") cout << readFile("/run/fortiswire-health.json");
  else if (op == "status") run("fortis vpn status");
  else if (op == "drain") {
    run(R"(fortis vpn status |grep -q '"drain":false')");
    replaceFile(marker, "owned", 0600);
    run("fortis vpn drain");
    drained(false);
  } else if (op == "resume") {
    check(readFile(marker) == "owned");
    drained(false);
    run("fortis vpn resume");
    check(unlink(marker) == 0);
  } else {
    check(op == "validate" || op == "install");
    array<char, 16384> data{};
    cin.read(data.data(), data.size());
    check(cin.eof());
    string input(data.data(), cin.gcount());
    auto next = [&]() {
      auto end = input.find("-----END CERTIFICATE-----\n");
      check(end != string::npos);
      auto part = input.substr(0, end + 26);
      input.erase(0, part.size());
      auto x = parse(part);
      check(encode(x.get()) == part);
      return x;
    };
    array<Cert, 3> x{next(), next(), next()};
    check(input.empty());
    validate(x);
#ifndef GUARD_FIXTURE
    if (op == "validate") preflight(true);
#endif
    if (op == "install") {
      check(readFile(marker) == "owned");
      install(x);
    }
  }
  return 0;
} catch (...) {
  cerr << "certificate guard refused request\n";
  return 1;
}
