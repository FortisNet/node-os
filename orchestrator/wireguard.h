#pragma once

#include <chrono>
#include <filesystem>
#include <map>
#include <string>
#include <sys/types.h>

namespace fortis::host::wireguard {

inline constexpr char kSocketDirectory[] = "/run/fortis-wireguard";
inline constexpr char kSocketPath[] = "/run/fortis-wireguard/control.sock";
void PrepareSocketDirectory();

// Keep Linux networking ownership outside the node worker and the update lock.
class Service {
 public:
  Service() = default;
  Service(const Service&) = delete;
  Service& operator=(const Service&) = delete;
  ~Service();
  void Tick(bool enabled, const std::string& executable, const std::filesystem::path& config, std::string profile);

 private:
  void Stop();
  pid_t pid_ = 0;
  std::chrono::steady_clock::time_point retry_{};
  std::string profile_;
};

int Serve(const std::filesystem::path& state, const std::filesystem::path& published,
          const std::map<std::string, std::string>& settings, unsigned https_port, bool machine);
std::string Profile(const std::map<std::string, std::string>& settings);
void PublishDashboard(const std::filesystem::path& state, const std::filesystem::path& published, bool enabled);
void SetOptions(const std::filesystem::path& config, int argc, char** argv, unsigned https_port);
void ReplaceServerKey(const std::filesystem::path& state, const char* source);
// Why the helper last stopped by itself, or empty. Cleared by an orderly stop.
std::string LastFailure(const std::filesystem::path& state);
std::string Request(const std::string& request);
int Operator(int argc, char** argv);
// The commands that work on the saved leases while the service is off.
int OfflineOperator(const std::filesystem::path& state, int argc, char** argv);

}  // namespace fortis::host::wireguard
