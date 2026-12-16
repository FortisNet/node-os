#pragma once
#include <sqlite3.h>

#include <variant>

#include "common.h"
namespace fw {
struct Blob {
  string value;
};
using Value = std::variant<int64_t, string, Blob>;
using Row = std::map<string, string>;
class Store {
  sqlite3* db = nullptr;

 public:
  Store(const Store&) = delete;
  explicit Store(bool readOnly = false) {
    check(sqlite3_open_v2("registry.sqlite3", &db,
                          readOnly ? SQLITE_OPEN_READONLY
                                   : SQLITE_OPEN_READWRITE | SQLITE_OPEN_CREATE,
                          nullptr) == SQLITE_OK);
    check(sqlite3_busy_timeout(db, 5000) == SQLITE_OK);
    if (readOnly) return;
    check(sqlite3_exec(db, R"(PRAGMA synchronous=FULL;
 CREATE TABLE IF NOT EXISTS devices(slot INTEGER PRIMARY KEY CHECK(slot BETWEEN 1 AND 32),account TEXT NOT NULL,challenge BLOB UNIQUE NOT NULL,created INTEGER NOT NULL,state TEXT NOT NULL CHECK(state IN ('pending','issuing','grant','active','revoke','revoked')),fingerprint TEXT UNIQUE,pem BLOB,profile TEXT);
 CREATE TABLE IF NOT EXISTS mobile(slot INTEGER PRIMARY KEY,challenge BLOB UNIQUE NOT NULL,successor BLOB UNIQUE NOT NULL,previous TEXT);
 CREATE TABLE IF NOT EXISTS events(at INTEGER NOT NULL,account TEXT NOT NULL,slot INTEGER NOT NULL,operation TEXT NOT NULL,fingerprint TEXT);
 CREATE TABLE IF NOT EXISTS retired(id INTEGER PRIMARY KEY AUTOINCREMENT,digest BLOB UNIQUE NOT NULL,slot INTEGER NOT NULL,fingerprint TEXT UNIQUE NOT NULL,retired_at INTEGER NOT NULL);
 CREATE TABLE IF NOT EXISTS automatic(digest BLOB PRIMARY KEY,slot INTEGER UNIQUE NOT NULL);)",
                       nullptr, nullptr, nullptr) == SQLITE_OK);
  }
  ~Store() { sqlite3_close(db); }
  int changes() { return sqlite3_changes(db); }
  Row query(const string& sql, std::initializer_list<Value> args = {}) {
    sqlite3_stmt* raw = nullptr;
    check(sqlite3_prepare_v2(db, sql.c_str(), -1, &raw, nullptr) == SQLITE_OK);
    std::unique_ptr<sqlite3_stmt, decltype(&sqlite3_finalize)> stmt(
        raw, sqlite3_finalize);
    int i = 0;
    for (const auto& arg : args) {
      ++i;
      int rc = std::visit(
          [&](const auto& v) {
            using T = std::decay_t<decltype(v)>;
            if constexpr (std::is_same_v<T, int64_t>)
              return sqlite3_bind_int64(raw, i, v);
            else if constexpr (std::is_same_v<T, Blob>)
              return sqlite3_bind_blob(raw, i, v.value.data(), v.value.size(),
                                       SQLITE_TRANSIENT);
            else
              return sqlite3_bind_text(raw, i, v.data(), v.size(),
                                       SQLITE_TRANSIENT);
          },
          arg);
      check(rc == SQLITE_OK);
    }
    check(i == sqlite3_bind_parameter_count(raw));
    auto result = sqlite3_step(raw);
    Row row;
    if (result == SQLITE_ROW) {
      for (int j = 0; j < sqlite3_column_count(raw); ++j) {
        auto ptr = static_cast<const char*>(sqlite3_column_blob(raw, j));
        row[sqlite3_column_name(raw, j)] =
            ptr ? string(ptr, sqlite3_column_bytes(raw, j)) : "";
      }
      result = sqlite3_step(raw);
    }
    check(result == SQLITE_DONE);
    return row;
  }
  Row device(int slot) {
    return query("SELECT * FROM devices WHERE slot=?", {slot});
  }
  Row mobile(int slot) {
    return query("SELECT * FROM mobile WHERE slot=?", {slot});
  }
  void event(int slot, string op) {
    query(
        "INSERT INTO events SELECT ?,account,slot,?,fingerprint FROM devices "
        "WHERE slot=?",
        {int64_t(time(nullptr)), op, slot});
  }
};
struct Transaction {
  Store& db;
  bool active = true;
  explicit Transaction(Store& store) : db(store) {
    db.query("BEGIN IMMEDIATE");
  }
  void commit() {
    db.query("COMMIT");
    active = false;
  }
  ~Transaction() {
    if (active) try {
        db.query("ROLLBACK");
      } catch (...) {
      }
  }
};
inline vector<int> automatic(const Json& policy) {
  const auto& slots = policy.at("automaticSlots");
  check(policy.at("enrollmentHost") == "vpn.fortisnet.io" && slots.is_array() &&
        !slots.empty() && slots.size() <= 32);
  vector<int> result;
  const int reserved =
      policy.contains("monitorSlot") ? slotOf(policy.at("monitorSlot")) : 0;
  for (const auto& item : slots) {
    int n = slotOf(item);
    check(policy.at("slots").at(to_string(n)) == "automatic");
    check(n != reserved && std::ranges::find(result, n) == result.end());
    result.push_back(n);
  }
  return result;
}
}  // namespace fw
