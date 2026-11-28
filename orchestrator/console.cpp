#include "console.h"

#include "bounded_json.h"
#include "pages.h"

#include <algorithm>
#include <array>
#include <cerrno>
#include <csignal>
#include <cstdio>
#include <cstdlib>
#include <iterator>
#include <fstream>
#include <iostream>
#include <sstream>
#include <string_view>
#include <sys/ioctl.h>
#include <sys/wait.h>
#include <termios.h>
#include <unistd.h>

namespace fortis::host::console {
namespace {
using codec::BoundedJsonDocument;
using codec::BoundedJsonError;
using codec::BoundedJsonToken;
using codec::BoundedJsonType;
using codec::kBoundedJsonNoToken;
constexpr uint32_t kNone = kBoundedJsonNoToken;

// ---- reading the published reports -------------------------------------------------------------

/** A parsed report and small typed readers over it; missing or mistyped values read as empty. */
class Json {
 public:
  bool Load(const std::filesystem::path& path) {
    std::ifstream in(path, std::ios::binary);
    if (!in) return false;
    std::ostringstream text;
    text << in.rdbuf();
    text_ = text.str();
    if (text_.empty() || text_.size() > 256 * 1024) return false;
    tokens_.resize(8192);
    BoundedJsonError error = BoundedJsonError::kNone;
    ok_ = document_.Parse(reinterpret_cast<const unsigned char*>(text_.data()), text_.size(), tokens_.data(),
                          tokens_.size(), &error);
    return ok_;
  }
  uint32_t Root() const { return ok_ ? document_.root() : kNone; }
  uint32_t Get(uint32_t object, const char* key) const {
    if (!Is(object, BoundedJsonType::kObject)) return kNone;
    return document_.FindObjectValue(object, key);
  }
  std::string Text(uint32_t index) const {
    if (!Is(index, BoundedJsonType::kString)) return {};
    std::string out(document_.token(index)->length + 1, '\0');
    size_t length = 0;
    if (!document_.DecodeString(index, out.data(), out.size(), &length)) return {};
    out.resize(length);
    return out;
  }
  uint64_t Number(uint32_t index) const {
    double value = 0;
    if (!Is(index, BoundedJsonType::kNumber) || !document_.Number(index, &value) || value < 0) return 0;
    return static_cast<uint64_t>(value);
  }
  bool True(uint32_t index) const { return Is(index, BoundedJsonType::kTrue); }
  std::vector<uint32_t> Items(uint32_t array) const {
    std::vector<uint32_t> out;
    if (!Is(array, BoundedJsonType::kArray)) return out;
    for (uint32_t child = document_.token(array)->first_child; child != kNone;
         child = document_.token(child)->next_sibling)
      out.push_back(child);
    return out;
  }

 private:
  bool Is(uint32_t index, BoundedJsonType type) const {
    if (!ok_ || index == kNone) return false;
    const auto* token = document_.token(index);
    return token && token->type == type;
  }
  std::string text_;
  std::vector<BoundedJsonToken> tokens_;
  BoundedJsonDocument document_;
  bool ok_ = false;
};

std::vector<Check> Checks(const Json& json, uint32_t array) {
  std::vector<Check> out;
  for (const auto item : json.Items(array))
    out.push_back(
        {json.Text(json.Get(item, "name")), json.Text(json.Get(item, "state")), json.Text(json.Get(item, "detail"))});
  return out;
}

// ---- words and formatting ----------------------------------------------------------------------

/** The node's state in the words of the first page. */
std::string Headline(const std::string& state) {
  if (state == "serving") return "The node is running";
  if (state == "updating") return "The node is being updated";
  if (state == "recovering") return "The node is recovering";
  if (state == "stopped") return "The node is stopped";
  return "This host is being set up";
}

std::string Size(uint64_t bytes) {
  std::array<char, 32> text{};
  const double gigabytes = static_cast<double>(bytes) / (1024.0 * 1024.0 * 1024.0);
  if (gigabytes >= 1) {
    std::snprintf(text.data(), text.size(), "%.1f GB", gigabytes);
  } else {
    std::snprintf(text.data(), text.size(), "%.0f MB", static_cast<double>(bytes) / (1024.0 * 1024.0));
  }
  return text.data();
}

/** ANSI colour around a word, when colour is on. Only whole words are coloured, so width stays countable. */
std::string Paint(std::string_view text, const char* code, bool color) {
  if (!color) return std::string(text);
  return std::string("\x1b[") + code + "m" + std::string(text) + "\x1b[0m";
}
const char* StateColor(std::string_view state) {
  if (state == "healthy" || state == "ok") return "36";  // cyan, as on the page
  if (state == "waiting") return "33";
  return "31";
}
/** The dot of the first page, in ASCII. */
std::string Dot(std::string_view state, bool color) { return Paint("*", StateColor(state), color); }
std::string Mark(std::string_view state, bool color) {
  const char* word = state == "healthy" ? "[ OK ]" : state == "waiting" ? "[WAIT]" : "[FAIL]";
  return Paint(word, StateColor(state), color);
}

/** Characters a terminal shows: ANSI sequences take none. */
size_t Visible(std::string_view line) {
  size_t count = 0;
  for (size_t i = 0; i < line.size(); ++i) {
    if (line[i] == '\x1b') {
      while (i < line.size() && line[i] != 'm') ++i;
      continue;
    }
    ++count;
  }
  return count;
}
/** At most `width` visible characters, keeping colour codes whole and closing an open one. */
std::string Clip(std::string_view line, size_t width) {
  std::string out;
  size_t count = 0;
  bool open = false;
  for (size_t i = 0; i < line.size(); ++i) {
    if (line[i] == '\x1b') {
      const size_t end = line.find('m', i);
      if (end == std::string_view::npos) break;
      const auto code = line.substr(i, end - i + 1);
      out.append(code);
      open = code != "\x1b[0m";
      i = end;
      continue;
    }
    if (count == width) break;
    out.push_back(line[i]);
    ++count;
  }
  if (open) out += "\x1b[0m";
  return out;
}

void Paragraph(std::vector<std::string>& out, std::string_view text, unsigned width, std::string_view indent = {});
/** "LABEL          value", the value wrapped under itself when it is longer than the line. */
void Attribute(std::vector<std::string>& out, std::string_view label, std::string_view value, unsigned width) {
  constexpr size_t kLabel = 16;
  std::string head(label);
  head.resize(kLabel, ' ');
  const size_t room = width > kLabel + 10 ? width - kLabel : 10;
  if (Visible(value) <= room || value.find('\x1b') != std::string_view::npos) {
    out.push_back(head + std::string(value));
    return;
  }
  // A sentence wraps at its spaces; a long single word (a DID, a hash) is cut into lines.
  if (value.find(' ') != std::string_view::npos) {
    std::vector<std::string> lines;
    Paragraph(lines, value, static_cast<unsigned>(room));
    for (size_t i = 0; i < lines.size(); ++i) out.push_back((i == 0 ? head : std::string(kLabel, ' ')) + lines[i]);
    return;
  }
  for (size_t at = 0; at < value.size(); at += room) {
    out.push_back((at == 0 ? head : std::string(kLabel, ' ')) + std::string(value.substr(at, room)));
  }
}

/** A paragraph wrapped at word boundaries. */
void Paragraph(std::vector<std::string>& out, std::string_view text, unsigned width, std::string_view indent) {
  std::string line(indent);
  std::istringstream words{std::string(text)};
  for (std::string word; words >> word;) {
    if (line.size() > indent.size() && line.size() + 1 + word.size() > width) {
      out.push_back(line);
      line = std::string(indent);
    }
    if (line.size() > indent.size()) line += ' ';
    line += word;
  }
  if (line.size() > indent.size()) out.push_back(line);
}

std::string Description(const std::string& name) {
  for (const auto& service : updates::kNodeServices)
    if (name == service.name) return service.description;
  return {};
}

// ---- the screens -------------------------------------------------------------------------------

void Overview(std::vector<std::string>& out, const Report& r, unsigned width, bool color) {
  const bool serving = r.node_state == "serving";
  Attribute(out, "STATUS",
            Dot(serving                     ? "ok"
                : r.node_state == "stopped" ? "failing"
                                            : "waiting",
                color) +
                " " + Headline(r.node_state),
            width);
  if (!r.waiting_for.empty()) Paragraph(out, r.waiting_for, width, std::string(16, ' '));
  Attribute(out, "HEALTH",
            r.status == 200 ? Paint("Healthy", "36", color) : Paint("Needs attention (see 4 Health)", "31", color),
            width);
  Attribute(out, "NODE OS", r.node_os + " (" + r.architecture + ", " + r.runs_in + ")", width);
  Attribute(out, "NODE RELEASE", r.node_version.empty() ? "None installed" : r.node_version, width);
  if (!r.name.empty()) Attribute(out, "NAME", r.name, width);
  if (!r.address.empty()) Attribute(out, "ADDRESS", r.address, width);
  Attribute(out, "RUNNING SINCE", r.node_since_ms ? updates::PageDate(r.node_since_ms) : "Not running", width);
  Attribute(out, "MACHINE",
            std::to_string(r.processors) + " processors, " + Size(r.memory_bytes) + " memory, " + Size(r.disk_bytes) +
                " disk (" + Size(r.disk_free_bytes) + " free)",
            width);
  out.emplace_back();
  Attribute(out, "DID", r.did.empty() ? "Not created yet" : r.did, width);
  if (!r.machine_id.empty()) Attribute(out, "MACHINE ID", r.machine_id, width);
  out.emplace_back();
  size_t on = 0;
  for (const auto& service : r.services) on += service.enabled ? 1 : 0;
  Attribute(out, "SERVICES", std::to_string(on) + " of " + std::to_string(r.services.size()) + " enabled", width);
  Attribute(out, "RELEASES", r.update_message.empty() ? "-" : r.update_message, width);
}

void Services(std::vector<std::string>& out, const Report& r, unsigned width, bool color) {
  const bool serving = r.node_state == "serving";
  for (const auto& service : r.services) {
    const std::string mark =
        !service.enabled ? "[off]" : Paint(serving ? "[on ]" : "[set]", serving ? "36" : "33", color);
    std::string name = service.name;
    name.resize(std::max<size_t>(name.size(), 22), ' ');
    std::string line = mark;
    line += ' ';
    line += name;
    line += ' ';
    line += service.enabled ? Description(service.name) : "Not enabled";
    out.push_back(Clip(line, width));
  }
  out.emplace_back();
  Paragraph(out,
            serving ? "On: the node provides it now. Off: its startup switch is not set in the node's environment."
                    : "Set: switched on in the node's environment; the node provides it once it runs.",
            width);
}

void Releases(std::vector<std::string>& out, const Report& r, unsigned width, bool color) {
  Attribute(out, "NODE", Headline(r.node_state), width);
  Attribute(out, "RELEASE", r.node_version.empty() ? "None installed" : r.node_version, width);
  if (!r.node_sha256.empty()) Attribute(out, "SHA-256", r.node_sha256, width);
  for (const auto& check : r.node)
    out.push_back(Clip(Mark(check.state, color) + " " + check.name + ": " + check.detail, width));
  out.emplace_back();
  Attribute(out, "UPDATES", r.automatic_updates ? "Automatic, channel " + r.channel : "By the operator", width);
  Attribute(out, "STORE", r.store.empty() ? "None set" : r.store, width);
  if (!r.update_message.empty()) Attribute(out, "NOW", r.update_message, width);
  for (const auto& version : r.staged) Attribute(out, "WAITING", version + "  -> 7 Actions, U update", width);
  if (!r.newest.empty() && r.newest != r.node_version && r.staged.empty() && !r.automatic_updates)
    Attribute(out, "AVAILABLE", r.newest + "  -> 7 Actions, F fetch", width);
  for (const auto& [version, reason] : r.skipped) {
    std::string line = version;
    line += ": ";
    line += reason;
    Attribute(out, "SKIPPED", line, width);
  }
  if (!r.history.empty()) {
    out.emplace_back();
    out.emplace_back("HISTORY");
    for (const auto& event : r.history)
      out.push_back(Clip("  " + (event.at_ms ? updates::PageDate(event.at_ms) : std::string("-")) + "  " +
                             event.version + "  " + event.result + (event.reason.empty() ? "" : ": " + event.reason),
                         width));
  }
}

void Health(std::vector<std::string>& out, const Report& r, unsigned width, bool color) {
  Attribute(out, "VERDICT",
            r.status == 200 ? Paint("Healthy (200)", "36", color) : Paint("Needs attention (503)", "31", color), width);
  out.emplace_back();
  out.emplace_back("THIS HOST");
  for (const auto& check : r.orchestrator)
    out.push_back(Clip(Mark(check.state, color) + " " + check.name + ": " + check.detail, width));
  out.emplace_back();
  out.emplace_back("THE NODE");
  if (r.node.empty()) out.emplace_back("  No checks: no node runs.");
  for (const auto& check : r.node)
    out.push_back(Clip(Mark(check.state, color) + " " + check.name + ": " + check.detail, width));
  out.emplace_back();
  Paragraph(out, "The same report is at /health.json, for monitoring tools.", width);
}

void Identity(std::vector<std::string>& out, const Report& r, unsigned width) {
  Attribute(out, "DID", r.did.empty() ? "Not created yet" : r.did, width);
  Attribute(out, "MACHINE ID", r.machine_id.empty() ? "-" : r.machine_id, width);
  out.emplace_back();
  Paragraph(out,
            "The node's post-quantum identity: ML-DSA-87, SQIsign-V and secp256k1 keys, kept by the key service "
            "(fortis-keyd), never by the node. See docs/fortis-did.md.",
            width);
  out.emplace_back();
  Paragraph(out,
            "The key service is not part of this image yet. These commands arrive with it: fortis identity status, "
            "backup, receive, export, import and retire.",
            width);
}

void Log(std::vector<std::string>& out, const std::vector<std::string>& log, unsigned width) {
  if (log.empty()) {
    Paragraph(out,
              "No log file here. On a machine it is /var/log/fortis-orchestrator.log; in a container, read it "
              "with docker logs.",
              width);
    return;
  }
  for (const auto& line : log) out.push_back(Clip(line, width));
}

void Actions(std::vector<std::string>& out, unsigned width) {
  const std::pair<const char*, const char*> actions[] = {
      {"R", "releases      List the releases the store offers"},
      {"F", "fetch         Download and verify a release (asks for its version)"},
      {"U", "update        Install a downloaded release (asks for its version)"},
      {"B", "backup        Back up the node's database"},
      {"S", "stop          Stop the node (asks first)"},
      {"T", "start         Start the node"},
      {"C", "certificates  Renew the HTTPS certificate if it is due"},
      {"J", "status        The full report, as JSON"},
  };
  for (const auto& [key, what] : actions) out.push_back(Clip(std::string("  ") + key + "  " + what, width));
  out.emplace_back();
  Paragraph(out, "Each runs as `fortis COMMAND` would, in this terminal; the console returns when it ends.", width);
}

const std::pair<Screen, const char*> kScreens[] = {
    {Screen::kOverview, "Overview"}, {Screen::kServices, "Services"}, {Screen::kReleases, "Releases"},
    {Screen::kHealth, "Health"},     {Screen::kIdentity, "Identity"}, {Screen::kLog, "Log"},
    {Screen::kActions, "Actions"},
};

// ---- the terminal ------------------------------------------------------------------------------

volatile std::sig_atomic_t g_stop = 0;
void OnStop(int) { g_stop = 1; }

/** Raw keys and the alternate screen while it lives; the terminal as it was afterwards, whatever happens. */
class Terminal {
 public:
  Terminal() {
    if (::tcgetattr(STDIN_FILENO, &saved_) != 0) return;
    active_ = true;
    Raw();
  }
  ~Terminal() { Cooked(); }
  Terminal(const Terminal&) = delete;
  Terminal& operator=(const Terminal&) = delete;
  bool Active() const { return active_; }
  void Raw() {
    if (!active_) return;
    termios raw = saved_;
    raw.c_lflag &= static_cast<tcflag_t>(~(ICANON | ECHO));
    raw.c_cc[VMIN] = 0;
    raw.c_cc[VTIME] = 10;  // a key, or a second, whichever comes first
    (void)::tcsetattr(STDIN_FILENO, TCSANOW, &raw);
    std::cout << "\x1b[?1049h\x1b[?25l" << std::flush;
  }
  void Cooked() {
    if (!active_) return;
    std::cout << "\x1b[?25h\x1b[?1049l" << std::flush;
    (void)::tcsetattr(STDIN_FILENO, TCSANOW, &saved_);
  }

 private:
  termios saved_{};
  bool active_ = false;
};

std::pair<unsigned, unsigned> TerminalSize() {
  winsize size{};
  if (::ioctl(STDOUT_FILENO, TIOCGWINSZ, &size) != 0 || size.ws_col == 0) return {80, 24};
  return {size.ws_col, size.ws_row};
}

std::vector<std::string> Tail(const std::filesystem::path& path, size_t lines) {
  std::ifstream in(path);
  std::vector<std::string> all;
  for (std::string line; std::getline(in, line);) {
    all.push_back(line);
    if (all.size() > 4 * lines) all.erase(all.begin(), all.begin() + static_cast<std::ptrdiff_t>(2 * lines));
  }
  if (all.size() > lines) all.erase(all.begin(), all.end() - static_cast<std::ptrdiff_t>(lines));
  return all;
}

/** One frame: title, tabs, the screen's lines, and a footer, all inside an ASCII box. */
std::string Frame(const Report& report, Screen screen, unsigned cols, unsigned rows, bool color,
                  const std::vector<std::string>& log, const std::string& notice) {
  const unsigned width = std::clamp(cols, 60U, 120U);
  const unsigned inner = width - 4;
  const std::string rule = "+" + std::string(width - 2, '-') + "+";
  const auto boxed = [&](std::string_view line) {
    const auto clipped = Clip(line, inner);
    return "| " + clipped + std::string(inner - Visible(clipped), ' ') + " |";
  };
  std::string title = Paint("FORTISNET NODE", "1;36", color) + "  " + Headline(report.node_state);
  std::string tabs;
  for (size_t i = 0; i < std::size(kScreens); ++i) {
    const auto& [id, name] = kScreens[i];
    const std::string tab = std::to_string(i + 1) + " " + name;
    tabs += id == screen ? Paint("[" + tab + "]", "7", color) : " " + tab + " ";
    tabs += ' ';
  }
  std::vector<std::string> lines = report.readable ? Render(report, screen, inner, color, log)
                                                   : std::vector<std::string>{
                                                         "The orchestrator has not published its reports yet, or "
                                                         "they cannot be read.",
                                                         "They are written every few seconds while it runs."};
  const size_t room = rows > 7 ? rows - 7 : 1;
  if (lines.size() > room) {
    lines.resize(room - 1);
    lines.emplace_back("... a taller terminal shows the rest");
  }
  std::string out = "\x1b[H\x1b[2J" + rule + "\r\n" + boxed(title) + "\r\n" + boxed(tabs) + "\r\n" + rule + "\r\n";
  for (const auto& line : lines) out += boxed(line) + "\r\n";
  const std::string foot = notice.empty() ? "Updated " + updates::PageDate(report.generated_ms) +
                                                "  -  refreshes by itself  -  1-7 screens, q quit"
                                          : notice;
  out += boxed(foot) + "\r\n" + rule;
  return out;
}

/** A version as the operator typed it: what a release name may hold, or empty to cancel. */
std::string AskVersion(const char* what) {
  std::cout << what << " which version? (empty to cancel) " << std::flush;
  std::string line;
  std::getline(std::cin, line);
  const bool safe = !line.empty() && line.size() <= 64 && std::all_of(line.begin(), line.end(), [](char c) {
    return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '.' || c == '_' ||
           c == '-';
  });
  return safe ? line : std::string();
}

bool Confirm(const char* question) {
  std::cout << question << " Type yes to go on: " << std::flush;
  std::string line;
  std::getline(std::cin, line);
  return line == "yes";
}

/** `native-controller CONFIG ACTION [ARGUMENT]` in the foreground, as `fortis ACTION` runs it. */
int RunAction(const std::string& self, const std::filesystem::path& config, const std::string& action,
              const std::string& argument) {
  std::cout << "\n$ fortis " << action << (argument.empty() ? "" : " " + argument) << "\n" << std::flush;
  const pid_t child = ::fork();
  if (child < 0) return 1;
  if (child == 0) {
    // Wait for a supervisor's tick rather than fail: the console is beside a running host.
    (void)::setenv("FORTIS_NATIVE_WAIT_LOCK", "1", 1);
    std::string config_text = config.string(), action_text = action, argument_text = argument;
    char* argv[] = {const_cast<char*>(self.c_str()), config_text.data(), action_text.data(),
                    argument.empty() ? nullptr : argument_text.data(), nullptr};
    ::execv(self.c_str(), argv);
    _exit(127);
  }
  int status = 0;
  while (::waitpid(child, &status, 0) < 0 && errno == EINTR) {}
  return WIFEXITED(status) ? WEXITSTATUS(status) : 1;
}
}  // namespace

Report Load(const std::filesystem::path& published) {
  Report r;
  Json health, node;
  if (!health.Load(published / updates::kHealthJsonFile) || !node.Load(published / updates::kNodeJsonFile)) return r;
  r.readable = true;
  const auto h = health.Root(), n = node.Root();
  r.generated_ms = node.Number(node.Get(n, "generatedMs"));
  r.status = static_cast<int>(health.Number(health.Get(h, "status")));
  r.orchestrator = Checks(health, health.Get(health.Get(h, "orchestrator"), "checks"));
  const auto health_node = health.Get(h, "node");
  r.node = Checks(health, health.Get(health_node, "checks"));
  r.node_state = health.Text(health.Get(health_node, "state"));
  r.node_version = health.Text(health.Get(health_node, "version"));
  r.node_sha256 = health.Text(health.Get(health_node, "sha256"));
  const auto host = node.Get(n, "host");
  r.node_os = node.Text(node.Get(host, "nodeOsVersion"));
  r.architecture = node.Text(node.Get(host, "architecture"));
  r.runs_in = node.Text(node.Get(host, "runsIn"));
  r.channel = node.Text(node.Get(host, "channel"));
  r.store = node.Text(node.Get(host, "store"));
  r.automatic_updates = node.True(node.Get(host, "automaticUpdates"));
  r.address = node.Text(node.Get(host, "address"));
  r.name = node.Text(node.Get(host, "name"));
  r.waiting_for = node.Text(node.Get(n, "waitingFor"));
  const auto machine = node.Get(n, "machine");
  r.processors = static_cast<unsigned>(node.Number(node.Get(machine, "processors")));
  r.memory_bytes = node.Number(node.Get(machine, "memoryBytes"));
  r.disk_bytes = node.Number(node.Get(machine, "diskBytes"));
  r.disk_free_bytes = node.Number(node.Get(machine, "diskFreeBytes"));
  const auto identity = node.Get(n, "identity");
  r.did = node.Text(node.Get(identity, "did"));
  r.machine_id = node.Text(node.Get(identity, "machine"));
  r.node_since_ms = node.Number(node.Get(node.Get(n, "running"), "sinceMs"));
  for (const auto item : node.Items(node.Get(n, "services")))
    r.services.push_back({node.Text(node.Get(item, "name")), node.True(node.Get(item, "enabled"))});
  const auto update = node.Get(n, "update");
  r.update_state = node.Text(node.Get(update, "state"));
  r.update_message = node.Text(node.Get(update, "message"));
  r.newest = node.Text(node.Get(update, "newest"));
  for (const auto item : node.Items(node.Get(update, "staged"))) r.staged.push_back(node.Text(item));
  for (const auto item : node.Items(node.Get(n, "skipped")))
    r.skipped.emplace_back(node.Text(node.Get(item, "version")), node.Text(node.Get(item, "reason")));
  for (const auto item : node.Items(node.Get(n, "history")))
    r.history.push_back({node.Text(node.Get(item, "version")), node.Text(node.Get(item, "result")),
                         node.Text(node.Get(item, "reason")), node.Number(node.Get(item, "atMs"))});
  return r;
}

std::vector<std::string> Render(const Report& report, Screen screen, unsigned width, bool color,
                                const std::vector<std::string>& log) {
  std::vector<std::string> out;
  switch (screen) {
    case Screen::kOverview: Overview(out, report, width, color); break;
    case Screen::kServices: Services(out, report, width, color); break;
    case Screen::kReleases: Releases(out, report, width, color); break;
    case Screen::kHealth: Health(out, report, width, color); break;
    case Screen::kIdentity: Identity(out, report, width); break;
    case Screen::kLog: Log(out, log, width); break;
    case Screen::kActions: Actions(out, width); break;
  }
  return out;
}

std::string Snapshot(const Report& report, unsigned width) {
  if (!report.readable) return "The orchestrator's reports are not published yet, or cannot be read.\n";
  std::string out;
  for (const auto& [screen, name] : kScreens) {
    if (screen == Screen::kLog || screen == Screen::kActions) continue;
    out += "== " + std::string(name) + " ==\n";
    for (const auto& line : Render(report, screen, width, false)) out += line + "\n";
    out += "\n";
  }
  return out;
}

int Run(const std::filesystem::path& published, const std::string& self, const std::filesystem::path& config,
        const std::filesystem::path& log) {
  if (!::isatty(STDIN_FILENO) || !::isatty(STDOUT_FILENO)) {
    std::cout << Snapshot(Load(published), 100);
    return 0;
  }
  const char* term = std::getenv("TERM");
  const bool color = !std::getenv("NO_COLOR") && term && std::string_view(term) != "dumb";
  struct sigaction stop {};
  stop.sa_handler = OnStop;
  for (const int signal : {SIGINT, SIGTERM, SIGHUP}) (void)::sigaction(signal, &stop, nullptr);
  Terminal terminal;
  Screen screen = Screen::kOverview;
  std::string notice;
  while (!g_stop) {
    const auto [cols, rows] = TerminalSize();
    const auto report = Load(published);
    const auto tail = screen == Screen::kLog ? Tail(log, rows > 8 ? rows - 8 : 1) : std::vector<std::string>{};
    std::cout << Frame(report, screen, cols, rows, color, tail, notice) << std::flush;
    notice.clear();
    char key = 0;
    // A second without a key redraws, so the screen follows the host.
    for (int waited = 0; waited < 2 && !g_stop; ++waited) {
      const ssize_t got = ::read(STDIN_FILENO, &key, 1);
      if (got == 1) break;
      if (got < 0 && errno != EINTR) g_stop = 1;
    }
    if (key == 'q' || key == 'Q') break;
    if (key >= '1' && key <= '7') {
      screen = kScreens[static_cast<size_t>(key - '1')].first;
      continue;
    }
    if (screen != Screen::kActions || key == 0) continue;
    std::string action, argument;
    switch (key) {
      case 'r':
      case 'R': action = "releases"; break;
      case 'f':
      case 'F': action = "fetch"; break;
      case 'u':
      case 'U': action = "update"; break;
      case 'b':
      case 'B': action = "backup"; break;
      case 's':
      case 'S': action = "stop"; break;
      case 't':
      case 'T': action = "start"; break;
      case 'c':
      case 'C': action = "certificates"; break;
      case 'j':
      case 'J': action = "status"; break;
      default: continue;
    }
    terminal.Cooked();
    bool go = true;
    if (action == "fetch" || action == "update") {
      argument = AskVersion(action == "fetch" ? "Fetch:" : "Update to");
      go = !argument.empty() && (action == "fetch" || Confirm(("Install " + argument + " now?").c_str()));
    } else if (action == "stop") {
      go = Confirm("Stop the node? It stays stopped until it is started again.");
    }
    if (go) {
      const int code = RunAction(self, config, action, argument);
      std::cout << "\n"
                << (code == 0 ? "Done." : "It failed, exit code " + std::to_string(code) + ".")
                << " Press Enter to return to the console." << std::flush;
      std::string line;
      std::getline(std::cin, line);
      notice = "fortis " + action + (argument.empty() ? "" : " " + argument) +
               (code == 0 ? ": done" : ": failed, exit code " + std::to_string(code));
    } else {
      notice = "fortis " + action + ": cancelled";
    }
    std::cin.clear();
    terminal.Raw();
  }
  return 0;
}
}  // namespace fortis::host::console
