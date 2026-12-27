#include <openssl/hmac.h>

#include <csignal>
#include <future>
#include <iostream>

#include "certificates.h"
#include "store.h"
namespace fw {
#ifdef FORTIS_TEST_SSH
constexpr auto sshPath = FORTIS_TEST_SSH;
#else
constexpr auto sshPath = "/usr/bin/ssh";
#endif
string ticket(const string& device, int slot, uint64_t now, string generation) {
  auto key = readFile("automatic.key", 32);
  check(key.size() == 32);
  string stamp;
  for (int i = 7; i >= 0; --i)
    stamp.push_back(static_cast<char>(now >> (8 * i)));
  auto input =
      "FortisWire automatic v1\n" + stamp + char(slot) + device + generation;
  unsigned char mac[32];
  unsigned len = 0;
  check(HMAC(EVP_sha256(), key.data(), 32, bytes(input), input.size(), mac,
             &len) &&
        len == 32);
  return stamp + string(reinterpret_cast<char*>(mac), 24);
}
Json profile(const Row& row) {
  return parse(decode(parse(row.at("profile")).at("body"), 49152));
}
bool distribute(const Row& row, const string& message) {
  vector<string> targets{"admin.ip"};
  auto doc = profile(row);
  if (doc.contains("backups")) {
    const auto& list = doc.at("backups");
    check(list.is_object() && list.size() <= 3);
    for (auto& item : list.items()) {
      publicIP(item.key());
      targets.push_back("backups/" + item.key() + ".ip");
    }
  }
  vector<std::future<bool>> pending;
  for (auto file : targets)
    pending.push_back(std::async(std::launch::async, [&, file]() {
      try {
        auto ip = readFile(file, 64);
        while (!ip.empty() && isspace(static_cast<unsigned char>(ip.back())))
          ip.pop_back();
        ipv4(ip);
        auto reply =
            run({sshPath, "-F", "/dev/null", "-T", "-oBatchMode=yes",
                 "-oIdentitiesOnly=yes", "-oStrictHostKeyChecking=yes",
                 "-oUserKnownHostsFile=./gateway.hosts",
                 "-oGlobalKnownHostsFile=/dev/null", "-oConnectTimeout=5", "-i",
                 "./gateway.identity", "fortis@" + ip, "doas", "-n",
                 "/usr/libexec/fortis/fortiswired", "--manage"},
                message, 15, 256);
        return reply == "ok " + message.substr(0, message.find('\n') + 1);
      } catch (...) {
        return false;
      }
    }));
  bool all = true;
  for (auto& reply : pending) all = reply.get() && all;
  return all;
}
// The account authorizes one certificate generation. The device still
// proves possession of the original P-256 key over the successor challenge.
void verifyRenewal(const Json& policy, const Json& req, const string& fingerprint,
                   int slot, int64_t now) {
  const auto& grant = req.at("renewal");
  const auto expires = grant.at("expires").get<uint64_t>();
  check(expires > uint64_t(now) && expires <= uint64_t(now + 60));
  const auto raw = decode(policy.at("renewalPublicKey"), 32);
  check(raw.size() == 32);
  auto key = own<EVP_PKEY_free>(EVP_PKEY_new_raw_public_key(
      EVP_PKEY_ED25519, nullptr, bytes(raw), raw.size()));
  const auto message = "FortisWire account renewal v1\n" + to_string(slot) +
      "\n" + fingerprint + "\n" + req.at("device").get<string>() + "\n" +
      req.at("challenge").get<string>() + "\n" + req.at("proof").get<string>() +
      "\n" + to_string(expires);
  const auto signature = decode(grant.at("signature"), 64);
  auto ctx = own<EVP_MD_CTX_free>(EVP_MD_CTX_new());
  check(EVP_DigestVerifyInit(ctx.get(), nullptr, nullptr, nullptr, key.get()) == 1 &&
        EVP_DigestVerify(ctx.get(), bytes(signature), signature.size(),
                         bytes(message), message.size()) == 1);
}
struct Authority {
  // The command owns the database. Tests can supply a fixed clock and
  // local transport without changing the system time or SSH configuration.
  Store& db;
  Json policy;
  int64_t (*seconds)();
  bool (*deliver)(const Row&, const string&);
  string gateway = policy.at("gateway").get<string>();
  string account(int slot) {
    return policy.at("slots").at(to_string(slot)).get<string>();
  }
  bool allowed(int slot) {
    auto slots = automatic(policy);
    return std::ranges::find(slots, slot) != slots.end();
  }
  Json sync(int slot, string owner, string challenge, bool deviceOnly) {
    auto row = db.device(slot);
    check(row.at("account") == owner && row.at("challenge") == challenge);
    auto verb = row.at("state");
    if (verb == "active") return parse(row.at("profile"));
    check(verb == "grant" || (!deviceOnly && verb == "revoke"));
    auto mobile = db.mobile(slot);
    bool retired = true;
    if (mobile["challenge"] == challenge && !mobile["previous"].empty()) {
      retired = deliver(
          row, "revoke " + to_string(slot) + " " + mobile["previous"] + "\n");
      check(retired || verb == "revoke");
      if (retired)
        db.query("UPDATE mobile SET previous=NULL WHERE slot=? AND challenge=?",
                 {slot, Blob{challenge}});
    }
    auto current = db.device(slot);
    check(current.at("challenge") == challenge && current.at("state") == verb);
    string line =
        verb + " " + to_string(slot) + " " + row.at("fingerprint") + "\n";
    check(deliver(row, line + (verb == "grant" ? row.at("pem") : "")) &&
          retired);
    string state = verb == "grant" ? "active" : "revoked";
    Transaction tx(db);
    current = db.device(slot);
    check(current.at("challenge") == challenge &&
          current.at("account") == owner &&
          (current.at("state") == verb || current.at("state") == state));
    if (current.at("state") == verb) {
      db.query("UPDATE devices SET state=? WHERE slot=?", {state, slot});
      db.event(slot, state, seconds());
    }
    tx.commit();
    return state == "active" ? parse(row.at("profile"))
                             : Json{{"state", state}};
  }
  string issuer() {
    auto key = privateKey();
    auto pub = der<i2d_PUBKEY>(key.get());
    check(pub.size() == 91);
    return encode(pub);
  }
  Json admin(string owner, const Json& req, string expected = {}) {
    check(!owner.empty() && owner.size() <= 48 && owner[0] != '-' &&
          owner.find_first_not_of("abcdefghijklmnopqrstuvwxyz0123456789-") ==
              string::npos);
    int slot = slotOf(req.at("slot"));
    auto action = req.at("action").get<string>();
    check(account(slot) == owner);
    ipv4(gateway);
    check(req.size() == (action == "issue"    ? 4u
                         : action == "revoke" ? 3u
                                              : 2u));
    Transaction tx(db);
    auto row = db.device(slot);
    int64_t now = seconds();
    if (action == "invite" || action == "app-invite") {
      check(owner != "automatic");
      check(row.empty() || row.at("state") == "revoked" ||
            (row.at("account") == owner &&
             (row.at("state") == "pending" || row.at("state") == "issuing") &&
             now >= std::stoll(row.at("created")) + 600));
      auto challenge = randomBytes(32);
      db.query("DELETE FROM mobile WHERE slot=?", {slot});
      db.query("DELETE FROM devices WHERE slot=?", {slot});
      db.query(
          "INSERT INTO devices(slot,account,challenge,created,state) "
          "VALUES(?,?,?,?,'pending')",
          {slot, owner, Blob{challenge}, now});
      db.event(slot, "invite", seconds());
      Json out = {{"issuer", issuer()}, {"challenge", encode(challenge)}};
      if (action == "app-invite") {
        check(policy.at("enrollmentHost") == "vpn.fortisnet.io");
        db.query("INSERT INTO mobile VALUES(?,?,?,NULL)",
                 {slot, Blob{challenge}, Blob{randomBytes(32)}});
        out["host"] = policy.at("enrollmentHost");
        out["slot"] = slot;
      }
      tx.commit();
      return out;
    }
    check(row.at("account") == owner);
    auto challenge = row.at("challenge"), state = row.at("state");
    if (action == "status")
      return Json{{"state", state},
                  {"fingerprint", row.at("fingerprint").empty()
                                      ? Json(nullptr)
                                      : Json(row.at("fingerprint"))}};
    if (action == "issue") {
      check(req.contains("device") && req.contains("proof"));
      auto m = db.mobile(slot);
      check((expected.empty() && m.empty()) ||
            (!expected.empty() && expected == challenge &&
             m.at("challenge") == challenge));
      int64_t created = std::stoll(row.at("created"));
      check(state == "pending" && created <= now && now - created < 600);
      db.query("UPDATE devices SET state='issuing' WHERE slot=?", {slot});
      db.event(slot, "claim", seconds());
      tx.commit();
      auto result =
          issue(slot, req, gateway, challenge, created, m["successor"]);
      Transaction publish(db);
      db.query(
          "UPDATE devices SET state='grant',profile=?,pem=?,fingerprint=? "
          "WHERE slot=? AND challenge=? AND state='issuing'",
          {result.profile, Blob{result.pem}, result.fingerprint, slot,
           Blob{challenge}});
      check(db.changes() == 1);
      db.event(slot, "signed", seconds());
      publish.commit();
    } else {
      if (action == "revoke") {
        check(!row.at("fingerprint").empty() &&
              req.at("fingerprint") == row.at("fingerprint"));
        if (state == "revoked") return Json{{"state", state}};
        db.query("UPDATE devices SET state='revoke' WHERE slot=?", {slot});
        db.event(slot, "revoke-requested", seconds());
      } else
        check(action == "retry" &&
              (state == "active" || state == "revoke" || state == "grant"));
      tx.commit();
    }
    return sync(slot, owner, challenge, !expected.empty());
  }
  // Run under BEGIN IMMEDIATE. Only sync() records "revoked", after
  // all gateways acknowledged the fingerprint-specific tombstone.
  void recycle(const vector<int>& slots, int64_t now) {
    if (!policy.value("recycleRevoked", false)) return;
    for (int n : slots) {
      auto row = db.device(n);
      if (row["state"] != "revoked" || row["account"] != "automatic") continue;
      auto link = db.query("SELECT digest FROM automatic WHERE slot=?", {n});
      auto event = db.query(
          "SELECT operation,fingerprint FROM events WHERE slot=? "
          "ORDER BY rowid DESC LIMIT 1",
          {n});
      if (link["digest"].size() != 32 || event["operation"] != "revoked" ||
          row["fingerprint"].size() != 64 ||
          event["fingerprint"] != row["fingerprint"] ||
          !db.mobile(n)["previous"].empty())
        continue;
      db.query(
          "INSERT INTO retired(digest,slot,fingerprint,retired_at) "
          "VALUES(?,?,?,?)",
          {Blob{link.at("digest")}, n, row.at("fingerprint"), now});
      db.event(n, "recycled", seconds());
      db.query("DELETE FROM mobile WHERE slot=?", {n});
      db.query("DELETE FROM automatic WHERE slot=?", {n});
      db.query("DELETE FROM devices WHERE slot=? AND state='revoked'", {n});
      check(db.changes() == 1);
    }
  }
  void rejectRetired(const string& key) {
    check(
        db.query("SELECT slot FROM retired WHERE digest=?", {Blob{digest(key)}})
            .empty());
  }
  Json exchange(const Json& req) {
    bool bootstrap = deviceRequest(req);
    auto key = decode(req.at("device"), 91);
    deviceKey(key);
    ipv4(gateway);
    int64_t now = seconds();
    if (bootstrap) {
      auto slots = automatic(policy);
      Transaction tx(db);
      recycle(slots, now);
      rejectRetired(key);
      int slot = 0;
      string challenge;
      auto known = db.query("SELECT slot FROM automatic WHERE digest=?",
                            {Blob{digest(key)}});
      if (!known.empty()) {
        slot = std::stoi(known.at("slot"));
        auto row = db.device(slot);
        check(allowed(slot) && row.at("account") == "automatic" &&
              (row.at("state") == "grant" || row.at("state") == "active"));
        challenge = row.at("challenge");
      } else {
        for (int n : slots)
          if (db.device(n).empty()) {
            slot = n;
            break;
          }
        check(slot > 0);
        auto last = db.query(
            "SELECT max(id) AS stamp FROM retired WHERE slot=?", {slot});
        challenge = ticket(key, slot, now, last["stamp"]);
      }
      tx.commit();
      return Json{{"slot", slot},
                  {"issuer", issuer()},
                  {"host", policy.at("enrollmentHost")},
                  {"challenge", encode(challenge)}};
    }
    int slot = slotOf(req.at("slot"));
    auto challenge = decode(req.at("challenge"), 32);
    auto row = db.device(slot);
    if (row.empty()) {
      check(allowed(slot));
      uint64_t stamp = 0;
      for (int i = 0; i < 8; ++i)
        stamp = (stamp << 8) | static_cast<unsigned char>(challenge[i]);
      check(stamp <= uint64_t(now) && uint64_t(now) - stamp < 600);
      auto next = randomBytes(32);
      Transaction tx(db);
      check(db.device(slot).empty());
      rejectRetired(key);
      // A ticket issued before recycling must not win the replacement race.
      auto last =
          db.query("SELECT max(id) AS stamp FROM retired WHERE slot=?", {slot});
      check(CRYPTO_memcmp(ticket(key, slot, stamp, last["stamp"]).data(),
                          challenge.data(), 32) == 0);
      db.query("INSERT INTO automatic VALUES(?,?)", {Blob{digest(key)}, slot});
      auto result = issue(slot, req, gateway, challenge, now, next);
      db.query("INSERT INTO devices VALUES(?,'automatic',?,?,'grant',?,?,?)",
               {slot, Blob{challenge}, now, result.fingerprint,
                Blob{result.pem}, result.profile});
      db.query("INSERT INTO mobile VALUES(?,?,?,NULL)",
               {slot, Blob{challenge}, Blob{next}});
      db.event(slot, "signed", seconds());
      tx.commit();
      return sync(slot, "automatic", challenge, true);
    }
    auto m = db.mobile(slot);
    auto owner = account(slot);
    check(m.at("challenge") == row.at("challenge") &&
          row.at("account") == owner);
    auto state = row.at("state");
    if (state == "pending") {
      Json request = req;
      request.erase("challenge");
      request["action"] = "issue";
      return admin(owner, request, challenge);
    }
    check((state == "grant" || state == "active") &&
          (challenge == row.at("challenge") || challenge == m.at("successor")));
    auto cert = certificate(row.at("pem"));
    check(der<i2d_PUBKEY>(X509_get0_pubkey(cert.get())) == key);
    if (challenge == row.at("challenge")) {
      prove(req, challenge);
      // Opt-in per existing certificate. The original device proves its
      // key again. Preserve its slot, certificate and renewal transcript.
      if (owner == "automatic" && state == "active" && allowed(slot) &&
          !profile(row).contains("backups") &&
          std::filesystem::exists("pool-upgrades.json") &&
          parse(readFile("pool-upgrades.json"))
                  .value(to_string(slot), string{}) == row.at("fingerprint")) {
        verify(cert.get(), false);
        auto doc = profile(row);
        check(doc.at("gateway") == gateway &&
              doc.at("server") ==
                  encode(der<i2d_X509>(
                      certificate(readFile("server.pem")).get())));
        doc.update(pool(gateway));
        check(doc.contains("backups"));
        auto body = doc.dump();
        check(body.size() <= 36000);
        Json envelope = {
            {"body", encode(body)},
            {"signature", encode(signBody(body, privateKey().get()))}};
        Transaction tx(db);
        db.query(
            "UPDATE devices SET profile=?,state='grant' WHERE slot=? "
            "AND state='active' AND fingerprint=? AND challenge=? AND "
            "profile=?",
            {envelope.dump(), slot, row.at("fingerprint"), Blob{challenge},
             row.at("profile")});
        check(db.changes() == 1);
        db.event(slot, "pool-upgrade", seconds());
        tx.commit();
      }
      return sync(slot, owner, challenge, true);
    }
    auto age = now - std::stoll(row.at("created"));
    check(state == "active" && age >= 64800);
    if (age >= 86400) {
      check(owner == "automatic" && allowed(slot) &&
            hex(digest(der<i2d_X509>(cert.get()))) == row.at("fingerprint"));
      if (policy.contains("renewalPublicKey")) {
        check(db.query("SELECT slot FROM automatic WHERE digest=? AND slot=?",
                       {Blob{digest(key)}, slot}).size() == 1);
        verifyRenewal(policy, req, row.at("fingerprint"), slot, now);
      } else {
        check(age < 7 * 86400 &&
              policy.at("recoveryFingerprints").at(to_string(slot)) ==
                  row.at("fingerprint"));
      }
    } else
      verify(cert.get(), false);
    auto old = profile(row);
    check(old.at("gateway") == gateway &&
          old.at("server") ==
              encode(der<i2d_X509>(certificate(readFile("server.pem")).get())));
    auto next = randomBytes(32);
    auto result = issue(slot, req, gateway, challenge, now, next,
                        old.contains("backups"));
    auto fresh = profile({{"profile", result.profile}});
    for (auto k : {"location", "backups"}) check(old[k] == fresh[k]);
    Transaction tx(db);
    db.query(
        "UPDATE devices SET "
        "challenge=?,created=?,state='grant',profile=?,pem=?,fingerprint=? "
        "WHERE slot=? AND state='active' AND fingerprint=? AND challenge=?",
        {Blob{challenge}, now, result.profile, Blob{result.pem},
         result.fingerprint, slot, row.at("fingerprint"),
         Blob{row.at("challenge")}});
    check(db.changes() == 1);
    db.query(
        "UPDATE mobile SET challenge=?,successor=?,previous=? WHERE slot=? AND "
        "successor=?",
        {Blob{challenge}, Blob{next}, row.at("fingerprint"), slot,
         Blob{challenge}});
    check(db.changes() == 1);
    db.event(slot, "renew", seconds());
    tx.commit();
    return sync(slot, owner, challenge, true);
  }
};
Authority configured(Store& store) {
  return {store, parse(readFile("accounts.json")),
          []() -> int64_t { return time(nullptr); }, distribute};
}
}  // namespace fw
#ifndef FORTIS_ISSUER_UNIT_TEST
int main(int argc, char** argv) try {
  using namespace fw;
  signal(SIGPIPE, SIG_IGN);
  alarm(45);
  umask(0077);
  check(argc == 3 && chdir(argv[1]) == 0);
  struct stat st{};
  check(stat(".", &st) == 0 && st.st_uid == geteuid() && !(st.st_mode & 0077));
  string role = argv[2];
  if (role == "--recycle") {
    check(std::filesystem::is_regular_file("registry.sqlite3"));
    Store store;
    auto auth = configured(store);
    Transaction tx(auth.db);
    auth.recycle(automatic(auth.policy), auth.seconds());
    tx.commit();
    return 0;
  }
  if (role == "--retry-revocations") {
    alarm(600);
    check(std::filesystem::is_regular_file("registry.sqlite3"));
    Store store;
    auto auth = configured(store);
    bool failed = false;
    for (int slot = 1; slot <= 32; ++slot) {
      auto r = auth.db.device(slot);
      if (r["state"] == "revoke") try {
          auth.sync(slot, r.at("account"), r.at("challenge"), false);
        } catch (...) {
          failed = true;
        }
    }
    return failed ? 1 : 0;
  }
  string data(2049, 0);
  std::cin.read(data.data(), data.size());
  check(std::cin.eof() && !std::cin.bad());
  data.resize(std::cin.gcount());
  auto req = parse(data);
  Store store;
  auto auth = configured(store);
  auto result = role == "--device" ? auth.exchange(req) : auth.admin(role, req);
  std::cout << result.dump() << '\n';
  return 0;
} catch (...) {
  std::cerr << "Enrollment failed. Check status before retrying.\n";
  return 1;
}
#endif
