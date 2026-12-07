#include "console.h"

#include "bounded_json.h"
#include "pages.h"
#include "firewall.h"
#include "node_keeper.h"
#include "wireguard.h"

#include <algorithm>
#include <array>
#include <cerrno>
#include <csignal>
#include <cstdio>
#include <cstdlib>
#include <iterator>
#include <fstream>
#include <iostream>
#include <poll.h>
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
    return LoadText(text.str(), 256 * 1024, 8192);
  }
  bool LoadText(std::string text, size_t limit, size_t token_limit) {
    text_ = std::move(text);
    if (text_.empty() || text_.size() > limit) return false;
    tokens_.resize(token_limit);
    BoundedJsonError error = BoundedJsonError::kNone;
    ok_ = document_.ParseWithLimits(reinterpret_cast<const unsigned char*>(text_.data()), text_.size(), tokens_.data(),
                                    tokens_.size(), token_limit, limit, &error);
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
  if (r.services.empty()) {
    Paragraph(out, "Service report unavailable.", width);
    return;
  }
  const bool serving = r.node_state == "serving";
  for (const auto& service : r.services) {
    const std::string mark =
        !service.enabled ? "[off]" : Paint(serving ? "[on ]" : "[set]", serving ? "36" : "33", color);
    std::string name = service.name;
    if (!service.id.empty()) name.append(" (").append(service.id).append(")");
    name.resize(std::max<size_t>(name.size(), 22), ' ');
    std::string line = mark;
    line += ' ';
    line += name;
    line += ' ';
    line += service.enabled ? service.description : "Not enabled";
    out.push_back(Clip(line, width));
  }
  out.emplace_back();
  Paragraph(out, "The running node reports which services are enabled.", width);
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
            "The orchestrator starts the key service on boot. It reopens its stored keys after each restart. "
            "Identity backup, transfer and retirement commands are planned.",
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

enum class Prompt { kNone, kVersion, kUpdate, kFolder, kEnvName };

struct ActionItem {
  char key;
  const char* command;
  const char* label;
  Prompt prompt = Prompt::kNone;
  bool confirm = false;
  const char* env_mode = nullptr;
};

constexpr ActionItem kActions[] = {
    {'r', "releases", "List releases"},
    {'f', "fetch", "Fetch a signed release", Prompt::kVersion},
    {'u', "update", "Install a version, commit or local release", Prompt::kUpdate, true},
    {'b', "data_backup", "Back up the running node database"},
    {'k', "node_backup", "Back up the database directory with the node stopped", Prompt::kNone, true},
    {'s', "stop", "Stop the node", Prompt::kNone, true},
    {'t', "start", "Start the node"},
    {'c', "certificates", "Check and renew HTTPS certificates"},
    {'j', "status", "Show the full status report"},
    {'x', "retry", "Retry a refused release folder", Prompt::kFolder, true},
    {'d', "restore", "Restore a database backup folder", Prompt::kFolder, true},
    {'e', "recover", "Recover an interrupted update", Prompt::kNone, true},
    {'a', "adopt", "Adopt the running node"},
    {'v', "env", "List node environment names", Prompt::kNone, false, "list"},
    {'g', "env", "Read one node environment value", Prompt::kEnvName, false, "get"},
    {'n', "env", "Set one node environment value", Prompt::kEnvName, false, "set"},
    {'m', "env", "Remove one node environment override", Prompt::kEnvName, true, "unset"},
    {'i', "auto-update", "Enable automatic updates", Prompt::kNone, false, "on"},
    {'o', "auto-update", "Disable automatic updates", Prompt::kNone, false, "off"},
};

void Actions(std::vector<std::string>& out, unsigned width) {
  for (const auto& action : kActions)
    out.push_back(Clip(std::string(1, static_cast<char>(action.key - 'a' + 'A')) + "  " + action.label, width));
  out.emplace_back();
  Paragraph(out, "Enter runs the selected command. Commands open a prompt as needed.", width);
}

const std::pair<Screen, const char*> kScreens[] = {
    {Screen::kOverview, "Overview"}, {Screen::kServices, "Services"}, {Screen::kReleases, "Releases"},
    {Screen::kHealth, "Health"},     {Screen::kIdentity, "Identity"}, {Screen::kLog, "Log"},
    {Screen::kActions, "Actions"},   {Screen::kFirewall, "Firewall"}, {Screen::kWireGuard, "WireGuard"},
    {Screen::kIps, "IPs"},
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
  bool Active() const { return raw_; }
  void Raw() {
    if (!active_ || raw_) return;
    termios raw = saved_;
    raw.c_lflag &= static_cast<tcflag_t>(~(ICANON | ECHO));
    raw.c_cc[VMIN] = 0;
    raw.c_cc[VTIME] = 0;
    if (::tcsetattr(STDIN_FILENO, TCSANOW, &raw) != 0) return;
    raw_ = true;
    std::cout << "\x1b[?1049h\x1b[?25l" << std::flush;
  }
  void Cooked() {
    if (!raw_) return;
    std::cout << "\x1b[?25h\x1b[?1049l" << std::flush;
    (void)::tcsetattr(STDIN_FILENO, TCSANOW, &saved_);
    raw_ = false;
  }

 private:
  termios saved_{};
  bool active_ = false;
  bool raw_ = false;
};

enum : int { kUp = 256, kDown, kRight, kLeft };

int ReadByte(int timeout) {
  pollfd input{STDIN_FILENO, POLLIN, 0};
  const int ready = ::poll(&input, 1, timeout);
  if (ready == 0 || (ready < 0 && errno == EINTR)) return 0;
  unsigned char byte = 0;
  if (ready > 0 && (input.revents & POLLIN)) {
    const auto count = ::read(STDIN_FILENO, &byte, 1);
    if (count == 1) return byte;
    if (count < 0 && errno == EINTR) return 0;
  }
  g_stop = 1;
  return 0;
}

int ReadKey() {
  const int key = ReadByte(1000);
  if (key != '\x1b') return key;
  const int prefix = ReadByte(80);
  if (prefix != '[' && prefix != 'O') return 0;
  // Both CSI and application-cursor sequences can arrive in separate reads over SSH.
  for (unsigned byte = 0; byte < 8; ++byte) {
    const int code = ReadByte(80);
    if (code >= 'A' && code <= 'D') return kUp + code - 'A';
    if (code < 0x20 || code >= 0x40) break;
  }
  return 0;
}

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

struct View {
  size_t selection = 0;
  size_t offset = 0;
};

size_t MenuSize(const Report& report, Screen screen) {
  if (screen == Screen::kActions) return std::size(kActions);
  if (screen == Screen::kFirewall && report.firewall_detail.empty()) return report.firewall_sources.size();
  return screen == Screen::kServices ? report.services.size() : 0;
}

/** One frame: title, tabs, a viewport into the screen, and keyboard help. */
std::string Frame(const Report& report, Screen screen, unsigned cols, unsigned rows, bool color,
                  const std::vector<std::string>& log, const std::string& notice, View& view) {
  const unsigned width = std::clamp(cols, 38U, 120U);
  const unsigned inner = width - 4;
  const std::string rule = "+" + std::string(width - 2, '-') + "+";
  const auto boxed = [&](std::string_view line) {
    const auto clipped = Clip(line, inner);
    return "| " + clipped + std::string(inner - Visible(clipped), ' ') + " |";
  };
  std::string title = Paint("FORTISNET NODE", "1;36", color) + "  " + Headline(report.node_state);
  if (report.generated_ms) {
    const auto timestamp = "  Updated " + updates::PageDate(report.generated_ms);
    if (Visible(title) + timestamp.size() <= inner) title += timestamp;
  }
  std::vector<std::string> tabs;
  size_t selected_tab = 0, through_selected = 0;
  for (size_t i = 0; i < std::size(kScreens); ++i) {
    const auto& [id, name] = kScreens[i];
    const std::string tab = std::to_string((i + 1) % 10) + " " + name;
    tabs.push_back(id == screen ? Paint("[" + tab + "]", "7", color) : " " + tab + " ");
    if (id == screen) selected_tab = i;
  }
  for (size_t i = 0; i <= selected_tab; ++i) through_selected += Visible(tabs[i]);
  size_t first = 0;
  while (through_selected > inner) through_selected -= Visible(tabs[first++]);
  std::string tab_bar;
  for (size_t i = first; i < tabs.size() && Visible(tab_bar) + Visible(tabs[i]) <= inner; ++i) tab_bar += tabs[i];
  std::vector<std::string> lines =
      report.readable || screen == Screen::kActions || screen == Screen::kFirewall || screen == Screen::kWireGuard
          ? Render(report, screen, inner, color, log)
          : std::vector<std::string>{
                "The orchestrator has not published its reports yet, or "
                "they cannot be read.",
                "They are written every few seconds while it runs."};
  const size_t room = rows > 7 ? rows - 7 : 1;
  const auto menu = MenuSize(report, screen);
  if (menu) {
    view.selection = std::min(view.selection, menu - 1);
    if (view.selection < view.offset) view.offset = view.selection;
    if (view.selection - view.offset >= room) view.offset = view.selection - room + 1;
    for (size_t i = 0; i < menu; ++i) lines[i] = (i == view.selection ? "> " : "  ") + lines[i];
  }
  const size_t end = lines.size() > room ? lines.size() - room : 0;
  view.offset = std::min(view.offset, end);
  const size_t start = screen == Screen::kLog ? end - view.offset : view.offset;
  std::string out = "\x1b[H\x1b[2J" + rule + "\r\n" + boxed(title) + "\r\n" + boxed(tab_bar) + "\r\n" + rule + "\r\n";
  for (size_t i = start; i < lines.size() && i - start < room; ++i) out += boxed(lines[i]) + "\r\n";
  const std::string foot =
      notice.empty()
          ? (screen == Screen::kActions                                      ? "< > tabs  ^ v pick  Enter run  q"
             : screen == Screen::kFirewall && report.firewall_detail.empty() ? "< > tabs  ^ v pick  Enter open  q"
             : screen == Screen::kFirewall                                   ? "^ v scroll  n/p pages  b back"
             : screen == Screen::kWireGuard || screen == Screen::kIps        ? "< > tabs  ^ v scroll  Enter command  q"
             : screen == Screen::kServices                                   ? "< > tabs  ^ v pick  Space toggle"
                                                                             : "< > tabs  ^ v scroll  q quit")
          : notice;
  out += boxed(foot) + "\r\n" + rule;
  return out;
}

/** Read the argument the action needs, with an empty line to cancel. */
std::string AskArgument(Prompt prompt) {
  std::cout << (prompt == Prompt::kUpdate    ? "Enter a version, commit:SHA or absolute release folder"
                : prompt == Prompt::kFolder  ? "Enter an absolute folder path"
                : prompt == Prompt::kEnvName ? "Enter an environment name"
                                             : "Enter a release version")
            << " (empty to cancel): " << std::flush;
  std::string line;
  std::getline(std::cin, line);
  const std::string_view input(line);
  if (prompt == Prompt::kEnvName) {
    return line.size() <= 100 &&
                   std::all_of(line.begin(), line.end(),
                               [](char c) { return (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '_'; })
               ? line
               : std::string{};
  }
  if ((prompt == Prompt::kFolder || prompt == Prompt::kUpdate) && input.starts_with('/'))
    return input.size() <= 512 && std::all_of(input.begin(), input.end(), [](char c) { return c >= ' ' && c <= '~'; })
               ? line
               : std::string();
  if (prompt == Prompt::kFolder) return {};
  const auto token = prompt == Prompt::kUpdate && input.starts_with("commit:") ? input.substr(7) : input;
  const bool safe = !token.empty() && token.size() <= 64 && std::all_of(token.begin(), token.end(), [](char c) {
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

/** Run the controller in the foreground, as `fortis ACTION` does. */
int RunInvocation(const std::string& self, const std::filesystem::path& config, std::vector<std::string> arguments) {
  std::cout << "\n$ fortis";
  for (const auto& part : arguments) std::cout << ' ' << part;
  std::cout << '\n' << std::flush;
  const pid_t child = ::fork();
  if (child < 0) return 1;
  if (child == 0) {
    // Wait for a supervisor's tick rather than fail: the console is beside a running host.
    (void)::setenv("FORTIS_NATIVE_WAIT_LOCK", "1", 1);
    std::string config_text = config.string();
    std::vector<char*> argv{const_cast<char*>(self.c_str()), config_text.data()};
    for (auto& argument : arguments) argv.push_back(argument.data());
    argv.push_back(nullptr);
    ::execv(self.c_str(), argv.data());
    _exit(127);
  }
  int status = 0;
  pid_t waited = 0;
  do { waited = ::waitpid(child, &status, 0); } while (waited < 0 && errno == EINTR);
  return waited == child && WIFEXITED(status) ? WEXITSTATUS(status) : 1;
}
int RunAction(const std::string& self, const std::filesystem::path& config, const std::string& action,
              const std::string& argument, const std::string& second = {}) {
  std::vector<std::string> arguments{action};
  if (!argument.empty()) arguments.push_back(argument);
  if (!second.empty()) arguments.push_back(second);
  return RunInvocation(self, config, std::move(arguments));
}

void LoadWireGuard(const std::filesystem::path& published, Report& report) {
  auto& lines = report.wireguard;
  std::ifstream source(published / "wireguard.json", std::ios::binary);
  if (source) {
    std::array<char, 128> prefix{};
    source.read(prefix.data(), prefix.size());
    const std::string_view state(prefix.data(), static_cast<size_t>(source.gcount()));
    if (state.find("\"kernelAvailable\":false") != std::string_view::npos)
      lines.emplace_back("Linux WireGuard support is unavailable.");
    else if (state.starts_with("{\"enabled\":false")) lines.emplace_back("WireGuard Protocol is off.");
    else if (state.find("\"available\":true") != std::string_view::npos)
      lines.emplace_back("WireGuard Protocol is on.");
    else lines.emplace_back("WireGuard statistics are unavailable.");
  }
  if (geteuid() != 0) {
    lines.emplace_back("Peer details and commands require a host administrator.");
    return;
  }
  lines.emplace_back("Commands: on, off, status, counters, peers, peer DEVICE [PAGE], show FIELD, reload");
  lines.emplace_back("approve DEVICE KEY, revoke DEVICE, block DEVICE, unblock DEVICE, blocked");
  lines.emplace_back("keepalive DEVICE SECONDS, set OPTION VALUE");
  lines.emplace_back("peer-endpoint DEVICE IP:PORT, preshared-key DEVICE FILE|off, set-server-key [FILE]");
  try {
    Json peers;
    if (!peers.LoadText(wireguard::Request("peers-cached"), 96 * 1024, 8192)) return;
    for (const auto row : peers.Items(peers.Root()))
      lines.push_back(peers.Text(peers.Get(row, "deviceId")) + "  " + peers.Text(peers.Get(row, "address")) + "  RX " +
                      std::to_string(peers.Number(peers.Get(row, "rxBytes"))) + " · TX " +
                      std::to_string(peers.Number(peers.Get(row, "txBytes"))) + " · last handshake " +
                      std::to_string(peers.Number(peers.Get(row, "lastHandshake"))));
  } catch (const std::exception&) { lines.emplace_back("Peer details are unavailable."); }
}
void LoadFirewall(const std::filesystem::path& root, Report& report) {
  if (::geteuid() != 0) {
    report.firewall_message = "Firewall details require a host administrator.";
    return;
  }
  try {
    Json report_json;
    if (!report_json.LoadText(updates::KeeperRequest(root, "firewall", 2), 64 * 1024, 1024))
      throw std::runtime_error("invalid keeper firewall report");
    for (const auto item : report_json.Items(report_json.Get(report_json.Root(), "sources"))) {
      report.firewall_sources.emplace_back(report_json.Text(report_json.Get(item, "address")),
                                           report_json.Number(report_json.Get(item, "requests")));
    }
    report.firewall_message =
        "Retained requests  " + std::to_string(report_json.Number(report_json.Get(report_json.Root(), "retained")));
  } catch (const std::exception&) { report.firewall_message = "Firewall observations are unavailable."; }
}

std::string FirewallTime(uint64_t timestamp) {
  const uint64_t seconds = timestamp / 1000 % 86400;
  char text[16]{};
  std::snprintf(text, sizeof(text), "%02u:%02u:%02u UTC", static_cast<unsigned>(seconds / 3600),
                static_cast<unsigned>(seconds / 60 % 60), static_cast<unsigned>(seconds % 60));
  return text;
}

std::vector<std::string> FirewallDetail(const std::filesystem::path& root, const std::string& address, uint64_t before,
                                        uint64_t* next) {
  *next = 0;
  std::vector<std::string> lines{"Requests from " + address};
  try {
    Json json;
    std::string command = "firewall " + address;
    if (before) command += " " + std::to_string(before);
    if (!json.LoadText(updates::KeeperRequest(root, command, 3), updates::kFirewallReplyLimit, 8192))
      throw std::runtime_error("invalid keeper firewall detail");
    *next = json.Number(json.Get(json.Root(), "nextBefore"));
    for (const auto item : json.Items(json.Get(json.Root(), "requests"))) {
      lines.push_back(FirewallTime(json.Number(json.Get(item, "atMs"))) + "  " +
                      std::to_string(json.Number(json.Get(item, "status"))) + "  " +
                      json.Text(json.Get(item, "method")) + "  " + json.Text(json.Get(item, "route")));
    }
    if (lines.size() == 1) lines.push_back("No requests retained for this address.");
    if (*next) lines.push_back("Press n for older requests.");
  } catch (const std::exception&) { lines.push_back("Firewall observations are unavailable."); }
  return lines;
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
  r.additional_ip = node.Text(node.Get(host, "additionalIp"));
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
    r.services.push_back({node.Text(node.Get(item, "name")), node.Text(node.Get(item, "id")),
                          node.Text(node.Get(item, "description")), node.True(node.Get(item, "enabled"))});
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
    case Screen::kIps:
      Attribute(out, "Primary", report.address.empty() ? "Not configured" : report.address, width);
      Attribute(out, "Additional", report.additional_ip.empty() ? "Not configured" : report.additional_ip, width);
      out.emplace_back();
      Paragraph(out, "Commands: list, add ADDRESS, remove ADDRESS. Changes may restart the node.", width);
      break;
    case Screen::kWireGuard:
      for (const auto& line : report.wireguard) out.push_back(Clip(line, width));
      break;
    case Screen::kFirewall:
      if (!report.firewall_detail.empty()) return report.firewall_detail;
      for (const auto& [address, count] : report.firewall_sources)
        out.push_back(Clip(address + "  " + std::to_string(count) + " requests", width));
      out.emplace_back();
      Paragraph(out, report.firewall_message, width);
      break;
  }
  return out;
}

std::string Snapshot(const Report& report, unsigned width) {
  if (!report.readable) return "The orchestrator's reports are not published yet, or cannot be read.\n";
  std::string out;
  for (const auto& [screen, name] : kScreens) {
    if (screen == Screen::kLog || screen == Screen::kActions || screen == Screen::kFirewall ||
        screen == Screen::kWireGuard)
      continue;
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
  if (!terminal.Active()) {
    std::cout << Snapshot(Load(published), 100);
    return 0;
  }
  constexpr size_t kLogLines = 200;
  std::array<View, std::size(kScreens)> views{};
  size_t tab = 0;
  std::string notice;
  const auto keeper_root = published.parent_path().parent_path();
  std::vector<std::string> firewall_detail;
  std::string firewall_address;
  uint64_t firewall_next = 0;
  std::vector<uint64_t> firewall_cursors;
  const auto load_detail = [&](View& view) {
    firewall_detail = FirewallDetail(keeper_root, firewall_address, firewall_cursors.back(), &firewall_next);
    view.offset = 0;
  };
  while (!g_stop) {
    const auto screen = kScreens[tab].first;
    auto& view = views[tab];
    const auto [cols, rows] = TerminalSize();
    auto report = Load(published);
    if (screen == Screen::kWireGuard) LoadWireGuard(published, report);
    if (screen == Screen::kFirewall) {
      if (firewall_detail.empty()) LoadFirewall(keeper_root, report);
      else report.firewall_detail = firewall_detail;
    }
    const auto tail = screen == Screen::kLog ? Tail(log, kLogLines) : std::vector<std::string>{};
    std::cout << Frame(report, screen, cols, rows, color, tail, notice, view) << std::flush;
    notice.clear();
    const int key = ReadKey();
    if (key == 'q' || key == 'Q') break;
    if (key == kLeft || key == kRight) {
      tab = (tab + (key == kLeft ? std::size(kScreens) - 1 : 1)) % std::size(kScreens);
      continue;
    }
    if (key >= '1' && key <= '9') {
      tab = static_cast<size_t>(key - '1');
      continue;
    }
    if (key == '0') {
      tab = std::size(kScreens) - 1;
      continue;
    }
    if (key == kUp || key == kDown) {
      const auto menu = MenuSize(report, screen);
      auto& position = menu ? view.selection : view.offset;
      const bool advance = key == (screen == Screen::kLog ? kUp : kDown);
      if (advance && (!menu || position + 1 < menu)) ++position;
      if (!advance && position) --position;
      continue;
    }

    if ((screen == Screen::kWireGuard || screen == Screen::kIps) && (key == '\r' || key == '\n') && geteuid() == 0) {
      const char* command = screen == Screen::kIps ? "ip" : "wireguard";
      terminal.Cooked();
      std::cout << "\nfortis " << command << ' ' << std::flush;
      std::string line;
      std::getline(std::cin, line);
      std::istringstream input(line);
      std::vector<std::string> arguments{command};
      for (std::string part; input >> part;) arguments.push_back(std::move(part));
      if (arguments.size() > 1 && line.size() <= 256) {
        const int status = RunInvocation(self, config, std::move(arguments));
        std::cout << "\nExit " << status << ". Press Enter to return." << std::flush;
        std::getline(std::cin, line);
      }
      terminal.Raw();
      continue;
    }

    if (screen == Screen::kFirewall) {
      if ((key == 'b' || key == 'B' || key == 27) && !firewall_detail.empty()) {
        firewall_detail.clear();
        view.offset = 0;
      } else if ((key == '\r' || key == '\n') && firewall_detail.empty() && !report.firewall_sources.empty()) {
        firewall_address = report.firewall_sources[view.selection].first;
        firewall_cursors.assign(1, 0);
        load_detail(view);
      } else if ((key == 'n' || key == 'N') && !firewall_detail.empty() && firewall_next) {
        firewall_cursors.push_back(firewall_next);
        load_detail(view);
      } else if ((key == 'p' || key == 'P') && !firewall_detail.empty() && firewall_cursors.size() > 1) {
        firewall_cursors.pop_back();
        load_detail(view);
      }
      continue;
    }

    std::string action, argument, second;
    const ActionItem* item = nullptr;
    if (screen == Screen::kServices && key == ' ' && !report.services.empty()) {
      const auto& selected = report.services[view.selection];
      if (selected.id == "wireguard") {
        terminal.Cooked();
        const int status = RunAction(self, config, "wireguard", selected.enabled ? "off" : "on");
        terminal.Raw();
        notice = status == 0 ? "WireGuard preference saved" : "WireGuard setting refused";
        continue;
      }
      if (selected.id.empty()) {
        notice = "No operator switch for " + selected.name;
        continue;
      }
      action = "service";
      argument = selected.enabled ? "off" : "on";
      second = selected.id;
    } else if (screen == Screen::kActions) {
      const int lower = key >= 'A' && key <= 'Z' ? key - 'A' + 'a' : key;
      item = key == '\r' || key == '\n' ? &kActions[view.selection]
                                        : std::find_if(std::begin(kActions), std::end(kActions),
                                                       [&](const auto& entry) { return entry.key == lower; });
      if (item == std::end(kActions)) continue;
      view.selection = static_cast<size_t>(item - std::begin(kActions));
      action = item->command;
    } else continue;

    terminal.Cooked();
    bool go = true;
    if (item && item->prompt != Prompt::kNone) {
      argument = AskArgument(item->prompt);
      go = !argument.empty();
    }
    if (item && item->env_mode) {
      second = std::move(argument);
      argument = item->env_mode;
    }
    if (go && item && item->confirm)
      go = Confirm(("Run fortis " + action + (argument.empty() ? "" : " " + argument) +
                    (second.empty() ? "" : " " + second) + "?")
                       .c_str());
    if (go) {
      const int code = RunAction(self, config, action, argument, second);
      if (!g_stop && (item || code != 0)) {
        std::cout << "\n"
                  << (code == 0 ? "Done." : "It failed, exit code " + std::to_string(code) + ".")
                  << " Press Enter to return to the console." << std::flush;
        std::string line;
        std::getline(std::cin, line);
      }
      notice = "fortis " + action + (argument.empty() ? "" : " " + argument) + (second.empty() ? "" : " " + second) +
               (code == 0 ? ": done" : ": failed, exit code " + std::to_string(code));
    } else {
      notice = "fortis " + action + ": cancelled";
    }
    if (std::cin.eof()) break;
    std::cin.clear();
    if (!g_stop) terminal.Raw();
  }
  return 0;
}
}  // namespace fortis::host::console
