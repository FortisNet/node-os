// The receiver of signed access lists. Shell commands stand in for the gateway.
#include "../orchestrator/access_lists.h"

namespace {
using namespace fortis::host::access_lists;
using namespace std::chrono_literals;
void Expect(bool value, const char* what) {
  if (!value) throw std::runtime_error(what);
}
template <class Call>
void Rejects(Call call, const char* what) {
  bool rejected = false;
  try {
    (void)call();
  } catch (const std::exception&) { rejected = true; }
  Expect(rejected, what);
}
std::string Shell(const std::string& script, const std::string& input) {
  return GiveToGateway(input, {"/bin/sh", "-c", script});
}
void Confirmations() {
  Expect(Confirmation("id", "ok leases\n") == "id", "a gateway without app places");
  Expect(Confirmation("id", "ok leases 0\n") == "id:0" && Confirmation("id", "ok leases 252\n") == "id:252", "places");
  for (const char* answer : {"", "ok leases", "ok leases 253\n", "ok leases 01\n", "ok leases -1\n", "ok leases 5 \n",
                             "ok leases 5\n\n", "refused\n"})
    Rejects([&] { return Confirmation("id", answer); }, answer);
}
void Exchanges() {
  const std::string list(200, 'a'), other(200, 'b');
  std::string confirmed, asked;
  Reply reply{200, list};
  unsigned given = 0;
  std::string answer = "ok leases 23\n";
  const auto step = [&] {
    return Exchange(
        confirmed,
        [&](const std::string& value) {
          asked = value;
          return reply;
        },
        [&](const std::string& value) {
          Expect(value == reply.body, "the list is not changed");
          ++given;
          return answer;
        });
  };
  const auto first = fortis::host::updates::DigestBytes(list) + ":23";
  Expect(step() && asked.empty() && confirmed == first && given == 1, "the first list");
  Expect(!step() && asked == first && given == 1, "the same list is confirmed and not given again");
  reply = {204, ""};
  Expect(!step() && confirmed == first, "nothing new");
  // A list the gateway refuses must not be confirmed.
  reply = {200, other};
  answer = "stale\n";
  Rejects(step, "refused by the gateway");
  Expect(confirmed == first && given == 2, "the last good list stays confirmed");
  answer = "ok leases 24\n";
  Expect(step() && confirmed == fortis::host::updates::DigestBytes(other) + ":24", "tried again");
  for (const Reply& bad : {Reply{403, ""}, Reply{302, list}, Reply{500, list}, Reply{200, "short"}}) {
    reply = bad;
    Rejects(step, "a bad answer");
  }
  Expect(given == 3, "bad answers do not reach the gateway");
}
void Gateway() {
  const std::string largest(kLargestList, 'x');
  Expect(Shell("wc -c | tr -d ' '", largest) == std::to_string(kLargestList) + "\n", "the largest list arrives");
  Rejects([] { return Shell("cat >/dev/null; echo ok leases; exit 1", "x"); }, "a failed gateway");
  Rejects([] { return Shell("cat >/dev/null; head -c 200 /dev/zero", "x"); }, "a long answer");
  Rejects([&] { return Shell("exit 0", std::string(4 * 1024 * 1024, 'x')); }, "input that is not read");
  Rejects([] { return GiveToGateway("x", {"/nonexistent"}); }, "no gateway program");
  const auto start = std::chrono::steady_clock::now();
  Rejects([] { return Converse([](int) { pause(); }, {}, 1s, 8); }, "a gateway that hangs");
  Expect(std::chrono::steady_clock::now() - start < 5s, "stopped in time");
}
}  // namespace

int main() try {
  Confirmations();
  Exchanges();
  Gateway();
  std::cout << "Access list receiver verified\n";
} catch (const std::exception& error) {
  std::cerr << "FAIL " << error.what() << '\n';
  return 1;
}
