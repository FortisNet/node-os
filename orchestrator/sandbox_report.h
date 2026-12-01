#pragma once

#include <cstdint>
#include <filesystem>

namespace fortis::host::updates {

/** Where the sandbox manager and its policy are installed on a host. Both are
 * optional: a host without them publishes that the sandbox is not installed.
 */
inline constexpr char kSandboxTool[] = "/opt/fortis-sandboxes/fortis-sandbox";
inline constexpr char kSandboxPolicy[] = "/etc/fortis-sandbox.json";

/** Write `sandbox.html` and, at most every ten seconds, `sandbox.json` into
 * the published directory. The report is what `fortis-sandbox POLICY report`
 * prints: limits, reservations and the number of jobs in each state. It names
 * no job, because the page is public. Never throws for a missing or failing
 * tool; the JSON then says so.
 */
void PublishSandbox(const std::filesystem::path& directory, const std::filesystem::path& tool,
                    const std::filesystem::path& policy, uint64_t now);

/** `fortis sandbox ...`: the operator's commands, passed to the sandbox
 * manager. `argv` begins after the word `sandbox`. Replaces this process on
 * success; throws when the command is unknown or the sandbox is not installed.
 */
int SandboxOperator(const std::filesystem::path& tool, const std::filesystem::path& policy, int argc, char** argv);

}  // namespace fortis::host::updates
