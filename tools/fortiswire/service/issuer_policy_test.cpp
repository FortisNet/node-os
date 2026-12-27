// Run only from an empty, disposable working directory.
#define FORTIS_ISSUER_UNIT_TEST
#include "issuer.cpp"

namespace {
bool confirmed = false;
int sends = 0;
bool deliver(const fw::Row&, const std::string& message) {
  fw::check(message == "grant 1 fingerprint\ncertificate");
  ++sends;
  return confirmed;
}
}  // namespace

int main() {
  using namespace fw;
  check(!std::filesystem::exists("registry.sqlite3"));
  Store store;
  Authority issuer{store, Json{{"gateway", "192.0.2.1"}},
                   []() -> int64_t { return 12345; }, deliver};
  store.query("INSERT INTO devices VALUES(1,'owner',?,1,'grant',"
              "'fingerprint','certificate','{}')", {Blob{"challenge"}});
  // A lost acknowledgement leaves the durable grant available for retry.
  bool failed = false;
  try {
    issuer.sync(1, "owner", "challenge", false);
  } catch (const std::exception&) {
    failed = true;
  }
  check(failed && sends == 1 && store.device(1).at("state") == "grant");
  check(store.query("SELECT * FROM events").empty());
  confirmed = true;
  issuer.sync(1, "owner", "challenge", false);
  issuer.sync(1, "owner", "challenge", false);
  check(sends == 2 && store.device(1).at("state") == "active");
  const auto event = store.query("SELECT at,operation,count(*) AS n FROM events");
  check(event.at("n") == "1" && event.at("at") == "12345" &&
        event.at("operation") == "active");
  std::cout << "Issuer retry, idempotence and timestamp passed\n";
}
