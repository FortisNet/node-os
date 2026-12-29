// The gateway's firewall rules without nft or privileges. The linker wraps the
// system calls named in the Makefile, so each failure can be provoked. The
// rules are applied to a real firewall by vpn_firewall_test.cpp.
#include "../image/kernel/vpn-firewall.hpp"
#include <algorithm>
#include <cstdarg>
#include <cstdlib>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <iterator>

using namespace vpn_firewall;

#ifdef FORTIS_COVERAGE
extern "C" void __gcov_dump();
#endif
namespace {
std::string failing;                 // the call that fails, once
std::string nft = "cat >/dev/null";  // stands in for nft
uid_t owner = 0;
bool Fails(const char* call, int error) {
  if (failing != call) return false;
  failing.clear();
  errno = error;
  return true;
}
}  // namespace
extern "C" {
int __real_fstat(int fd, struct stat* status);
int __wrap_fstat(int fd, struct stat* status);
int __wrap_fstat(int fd, struct stat* status) {
  const int result = __real_fstat(fd, status);
  status->st_uid = owner;
  return result;
}
int __real_memfd_create(const char* name, unsigned flags);
int __wrap_memfd_create(const char* name, unsigned flags);
int __wrap_memfd_create(const char* name, unsigned flags) {
  return Fails("memfd_create", EMFILE) ? -1 : __real_memfd_create(name, flags);
}
off_t __real_lseek(int fd, off_t offset, int whence);
off_t __wrap_lseek(int fd, off_t offset, int whence);
off_t __wrap_lseek(int fd, off_t offset, int whence) {
  return Fails("lseek", EIO) ? -1 : __real_lseek(fd, offset, whence);
}
int __real_dup2(int from, int to);
int __wrap_dup2(int from, int to);
int __wrap_dup2(int from, int to) { return Fails("dup2", EBADF) ? -1 : __real_dup2(from, to); }
pid_t __real_waitpid(pid_t pid, int* status, int options);
pid_t __wrap_waitpid(pid_t pid, int* status, int options);
pid_t __wrap_waitpid(pid_t pid, int* status, int options) {
  if (Fails("waitpid", EINTR)) return -1;
  if (failing == "waitpid lost") {
    (void)__real_waitpid(pid, status, options);
    (void)Fails("waitpid lost", ECHILD);
    return -1;
  }
  return __real_waitpid(pid, status, options);
}
int __real_execl(const char* path, const char* argument, ...);
int __wrap_execl(const char* path, const char* argument, ...);
int __wrap_execl(const char* path, const char* argument, ...) {
  va_list rest;
  va_start(rest, argument);
  const char* option = va_arg(rest, const char*);
  const char* input = va_arg(rest, const char*);
  const char* end = va_arg(rest, const char*);
  va_end(rest);
  if (strcmp(path, "/usr/sbin/nft") != 0 || strcmp(argument, "nft") != 0 || strcmp(option, "-f") != 0 ||
      strcmp(input, "-") != 0 || end != nullptr || Fails("execl", ENOENT))
    return -1;
  return __real_execl("/bin/sh", "sh", "-c", nft.c_str(), nullptr);
}
[[noreturn]] void __real__exit(int status);
[[noreturn]] void __wrap__exit(int status);
[[noreturn]] void __wrap__exit(int status) {
#ifdef FORTIS_COVERAGE
  __gcov_dump();
#endif
  __real__exit(status);
}
}

namespace {
void Expect(bool ok, const char* what) {
  if (ok) return;
  std::cerr << "FAIL: " << what << '\n';
  std::exit(1);
}
template <class F>
void Rejects(F&& action, const char* what) {
  bool rejected = false;
  try {
    action();
  } catch (const std::exception&) { rejected = true; }
  Expect(rejected, what);
}
size_t Count(const string& text, const string& part) {
  size_t found = 0;
  for (auto at = text.find(part); at != string::npos; at = text.find(part, at + 1)) ++found;
  return found;
}

const string kSlots = [] {
  string text = "token-exit 10.10.0.1";
  for (int i = 0; i < 32; ++i) text += " roam";
  return text;
}();

// The complete rules, word for word. The port 19443, the mark and the user are
// fixed in FortisWire's accelerator.hpp as well: change both together.
void AcceleratorRules() {
  const string plain = Render("exit 10.10.0.1 10.10.0.2", "eth0 web", "");
  const string fast = Render("exit 10.10.0.1 10.10.0.2", "eth0 web", "", Layout::Native, true);
  Expect(fast.starts_with(plain), "the accelerator only adds rules");
  const string denied =
      "{ 0.0.0.0/8,10.0.0.0/8,100.64.0.0/10,127.0.0.0/8,169.254.0.0/16,"
      "172.16.0.0/12,192.0.0.0/24,192.0.2.0/24,192.88.99.0/24,192.168.0.0/16,"
      "198.18.0.0/15,198.51.100.0/24,203.0.113.0/24,224.0.0.0/3 }";
  Expect(denied == Deny, "private and special addresses");
  const string tunnel = "iifname . ip saddr { \"fwpoint0\" . 192.0.2.1 } ip daddr != " + denied +
                        " ip daddr != 10.10.0.1 tcp dport { 80, 443 } ";
  const string fresh = tunnel + "tcp flags & (fin | syn | rst | ack) == syn ct state new ";
  const string divert = "add rule inet fortis vpn_divert ";
  const string own = "add rule inet fortis vpn_accelerator_out meta skuid 65532 ";
  Expect(fast.substr(plain.size()) ==
             divert + tunnel + "socket transparent 1 meta mark set 0x46574143 accept\n" + divert + fresh +
                 "add @vpn_accelerated { ip saddr ct count over 128 } counter accept\n" + divert + fresh +
                 "tproxy ip to 127.0.0.1:19443 meta mark set 0x46574143 counter accept\n" +
                 "add rule inet fortis vpn_accelerator_in " + tunnel + "meta mark 0x46574143 accept\n" + own +
                 "oifname . ip daddr { \"fwpoint0\" . 192.0.2.1 } tcp sport { 80, 443 } accept\n" + own +
                 "oifname \"eth0\" ip daddr != " + denied +
                 " ip daddr != 10.10.0.1 tcp dport { 80, 443 } counter accept\n" + own + "counter drop\n",
         "the accelerator's rules");
  const string most = Render(kSlots, "eth0 internet", "256\n", Layout::Native, true);
  Expect(Count(most, "\"fwpoint255\" . 198.51.100.128") == 8, "every rule covers the last slot");
  Rejects([] { (void)Render(kSlots, "eth0 web", "", Layout::LondonChroot, true); }, "none on the older layout");
}
void Profiles() {
  Expect(Render("private 127.0.0.1 127.0.0.2", "eth0 web", "", Layout::Native, true).empty(), "private links");
  Expect(Render("paid-private 10.0.0.1 10.0.0.2", "eth0 web", "").empty(), "paid private links");
  const string web = Render("paid-exit 10.10.0.1 10.10.0.2,10.10.0.3", "ens5 web", "");
  Expect(web.starts_with(Clear) && Count(web, "ip saddr { 10.10.0.2, 10.10.0.3 }") == 1, "a list of peers");
  Expect(Count(web, "dport != 53") == 0, "web only");
  const string london = Render(kSlots, "eth0 internet", "32\n", Layout::LondonChroot);
  Expect(Count(london, "fw-london-test") == 39 && Count(london, "vpn_egress") == 0, "older layout");
  for (const char* profile : {"lo web", "fwpoint0 web", "eth0 all", "eth0 web extra", "eth0; web", ""})
    Rejects([&] { (void)Render(kSlots, profile, ""); }, profile);
  for (const char* config : {"", "other 10.0.0.1 10.0.0.2", "exit 10.0.0.1", "exit 127.0.0.1 10.0.0.2",
                             "exit 10.0.0.1 10.0.0.1", "exit 10.0.0.1 10.0.0.2,", "exit 10.0.0.1 10.0.0.2,10.0.0.2"})
    Rejects([&] { (void)Render(config, "eth0 web", ""); }, config);
  Rejects([] { (void)Render(kSlots + " roam", "eth0 web", ""); }, "33 listeners");
  for (const char* channels : {"0\n", "33\n", "272\n", "64", "00064\n"})
    Rejects([&] { (void)Render(kSlots, "eth0 web", channels); }, channels);
}
void Files(const std::filesystem::path& folder) {
  const string path = folder / "profile";
  const auto write = [&](const string& text) {
    std::filesystem::remove(path);
    std::ofstream(path) << text;
    Expect(chmod(path.c_str(), 0644) == 0, "chmod");
  };
  Expect(Read(path.c_str(), "eth0 web") == "eth0 web", "a missing file has a default");
  Rejects([&] { (void)Read(path.c_str()); }, "a missing file without one");
  write("eth0 internet");
  Expect(Read(path.c_str()) == "eth0 internet", "a safe file");
  owner = 1000;
  Rejects([&] { (void)Read(path.c_str()); }, "another owner");
  owner = 0;
  Expect(chmod(path.c_str(), 0664) == 0, "chmod");
  Rejects([&] { (void)Read(path.c_str()); }, "writable by a group");
  for (const string& text : {string(), string(4097, 'x'), string("a\0b", 3)}) {
    write(text);
    Rejects([&] { (void)Read(path.c_str()); }, "unsafe contents");
  }
}
void Applying(const std::filesystem::path& folder) {
  const string seen = folder / "seen";
  const string rules = Render(kSlots, "eth0 web", "", Layout::Native, true);
  nft = "cat >'" + seen + "'";
  Expect(Apply(rules), "nft accepts the rules");
  std::ifstream file(seen);
  Expect(string(std::istreambuf_iterator<char>(file), {}) == rules, "nft reads every rule");
  nft = "exit 1";
  Expect(!Apply(rules), "nft rejects the rules");
  nft = "kill -9 $$";
  Expect(!Apply(rules), "nft is killed");
  nft = "cat >/dev/null";
  for (const char* call : {"memfd_create", "lseek", "dup2", "execl", "waitpid lost"}) {
    failing = call;
    Expect(!Apply(rules), call);
    failing.clear();  // dup2 and execl fail in the child, which has its own copy
  }
  failing = "waitpid";
  Expect(Apply(rules), "an interrupted wait goes on");
}
}  // namespace

int main() try {
  string name = "/tmp/fortis-vpn-rules-XXXXXX";
  Expect(mkdtemp(name.data()) != nullptr, "temporary folder");
  AcceleratorRules();
  Profiles();
  Files(name);
  Applying(name);
  std::filesystem::remove_all(name);
  std::cout << "VPN firewall rules and TCP accelerator rules verified\n";
  return 0;
} catch (const std::exception& error) {
  std::cerr << "FAIL: " << error.what() << '\n';
  return 1;
}
