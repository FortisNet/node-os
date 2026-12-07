#include "cache_https.h"

#include <cstdlib>
#include <memory>
#include <mbedtls/ssl.h>
#include <psa/crypto.h>
#include <strings.h>
#include <sys/socket.h>
#include <sys/mman.h>

namespace fortis::host::updates {
namespace {
using namespace std::chrono_literals;
constexpr size_t kHeaderBytes = 8192, kAcceptBatch = 64;
constexpr auto kStageTime = 750ms;
constexpr auto kConnectionTime = 2s;
constexpr std::string_view kUnavailable = "{\"error\":\"maintenance\"}\n";

uint64_t Milliseconds(SteadyClock::time_point point) {
  return std::chrono::duration_cast<std::chrono::milliseconds>(point.time_since_epoch()).count();
}

int Random(void*, unsigned char* output, size_t size) {
  return psa_generate_random(output, size) == PSA_SUCCESS ? 0 : -1;
}

struct Certificate {
  mbedtls_x509_crt chain;
  mbedtls_pk_context key;
  Certificate() {
    mbedtls_x509_crt_init(&chain);
    mbedtls_pk_init(&key);
  }
  ~Certificate() {
    mbedtls_x509_crt_free(&chain);
    mbedtls_pk_free(&key);
  }
  void Load(const fs::path& directory, std::string_view kind) {
    const auto base = directory / kind;
    const auto pem = Read(base.string() + ".pem", 64 * 1024);
    auto secret = Read(base.string() + ".key", 16 * 1024);
    const int parsed = mbedtls_pk_parse_key(&key, reinterpret_cast<const unsigned char*>(secret.c_str()),
                                            secret.size() + 1, nullptr, 0, Random, nullptr);
    mbedtls_platform_zeroize(secret.data(), secret.size());
    Require(
        parsed == 0 &&
            mbedtls_x509_crt_parse(&chain, reinterpret_cast<const unsigned char*>(pem.c_str()), pem.size() + 1) == 0 &&
            mbedtls_pk_check_pair(&chain.pk, &key, Random, nullptr) == 0,
        "invalid maintenance TLS certificate");
  }
};

struct Tls {
  Certificate ip, domain;
  std::string ip_name, domain_name, additional_ip;
  mbedtls_ssl_config config;
  Tls() { mbedtls_ssl_config_init(&config); }
  ~Tls() { mbedtls_ssl_config_free(&config); }

  static int Select(void* context, mbedtls_ssl_context* ssl, const unsigned char* name, size_t size) {
    auto& tls = *static_cast<Tls*>(context);
    const auto matches = [&](const std::string& candidate) {
      return candidate.size() == size && size > 0 &&
             strncasecmp(reinterpret_cast<const char*>(name), candidate.data(), size) == 0;
    };
    const auto cert = matches(tls.domain_name)                               ? &tls.domain
                      : (matches(tls.ip_name) || matches(tls.additional_ip)) ? &tls.ip
                                                                             : nullptr;
    return cert ? mbedtls_ssl_set_hs_own_cert(ssl, &cert->chain, &cert->key) : -1;
  }

  void Load(const fs::path& directory) {
    Require(psa_crypto_init() == PSA_SUCCESS, "maintenance TLS crypto initialization failed");
    if (const auto* ip_value = std::getenv("FORTIS_CACHE_IP")) ip_name = ip_value;
    if (const auto* ip_value = std::getenv("FORTIS_CACHE_ADDITIONAL_IP")) additional_ip = ip_value;
    if (const auto* domain_value = std::getenv("FORTIS_CACHE_DOMAIN")) domain_name = domain_value;
    ip.Load(directory, "ip");
    if (!domain_name.empty()) domain.Load(directory, "domain");
    Require(mbedtls_ssl_config_defaults(&config, MBEDTLS_SSL_IS_SERVER, MBEDTLS_SSL_TRANSPORT_STREAM,
                                        MBEDTLS_SSL_PRESET_DEFAULT) == 0,
            "maintenance TLS initialization failed");
    mbedtls_ssl_conf_rng(&config, Random, nullptr);
    mbedtls_ssl_conf_min_tls_version(&config, MBEDTLS_SSL_VERSION_TLS1_2);
    static const int suites[] = {MBEDTLS_TLS1_3_AES_128_GCM_SHA256,
                                 MBEDTLS_TLS1_3_AES_256_GCM_SHA384,
                                 MBEDTLS_TLS1_3_CHACHA20_POLY1305_SHA256,
                                 MBEDTLS_TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256,
                                 MBEDTLS_TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256,
                                 MBEDTLS_TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384,
                                 MBEDTLS_TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384,
                                 MBEDTLS_TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256,
                                 MBEDTLS_TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256,
                                 0};
    mbedtls_ssl_conf_ciphersuites(&config, suites);
    mbedtls_ssl_conf_session_tickets(&config, MBEDTLS_SSL_SESSION_TICKETS_DISABLED);
    static const char* protocols[] = {"http/1.1", nullptr};
    Require(mbedtls_ssl_conf_alpn_protocols(&config, protocols) == 0 &&
                mbedtls_ssl_conf_own_cert(&config, &ip.chain, &ip.key) == 0,
            "maintenance TLS configuration failed");
    mbedtls_ssl_conf_sni(&config, Select, this);
  }
};

struct Connection {
  FileDescriptor socket;
  mbedtls_ssl_context ssl;
  std::string request, response;
  std::shared_ptr<const MaintenanceCache::Snapshot> held;
  std::string_view body;
  const SteadyClock::time_point accepted = SteadyClock::now();
  SteadyClock::time_point deadline = accepted + kStageTime;
  short events = POLLIN;
  size_t written = 0;
  bool received_tls_input = false, handshake = false;

  explicit Connection(int descriptor) : socket(descriptor) { mbedtls_ssl_init(&ssl); }
  ~Connection() { mbedtls_ssl_free(&ssl); }

  void BeginTls() {
    received_tls_input = true;
    deadline = accepted + kConnectionTime;
  }

  bool Expire(SteadyClock::time_point now, CacheTelemetry& metrics) {
    if (now < deadline) return false;
    if (!received_tls_input && now < accepted + kConnectionTime) {
      // A ready ClientHello can wait in the kernel while the reactor
      // advances other handshakes. The short deadline is for silent peers.
      unsigned char first_byte;
      if (recv(socket.get(), &first_byte, 1, MSG_DONTWAIT | MSG_PEEK) > 0) {
        BeginTls();
        return false;
      }
    }
    auto& count = !handshake         ? metrics.tls_timeouts
                  : response.empty() ? metrics.header_timeouts
                                     : metrics.write_timeouts;
    count.fetch_add(1, std::memory_order_relaxed);
    return true;
  }

  static int Receive(void* pointer, unsigned char* bytes, size_t size) {
    auto& connection = *static_cast<Connection*>(pointer);
    const int result = static_cast<int>(recv(connection.socket.get(), bytes, size, MSG_DONTWAIT));
    if (result > 0 && !connection.received_tls_input) connection.BeginTls();
    return result >= 0 ? result : (errno == EAGAIN || errno == EINTR ? MBEDTLS_ERR_SSL_WANT_READ : -1);
  }
  static int Send(void* pointer, const unsigned char* bytes, size_t size) {
    const int result = static_cast<int>(
        send(static_cast<Connection*>(pointer)->socket.get(), bytes, size, MSG_DONTWAIT | MSG_NOSIGNAL));
    return result >= 0 ? result : (errno == EAGAIN || errno == EINTR ? MBEDTLS_ERR_SSL_WANT_WRITE : -1);
  }
  void BeginHttpStage(SteadyClock::time_point now) {
    deadline = std::min(now + kStageTime, accepted + kConnectionTime);
  }
  bool Wait(int result) {
    if (result == MBEDTLS_ERR_SSL_WANT_READ) events = POLLIN;
    else if (result == MBEDTLS_ERR_SSL_WANT_WRITE) events = POLLOUT;
    else return false;
    return true;
  }
  bool Step(const std::shared_ptr<const MaintenanceCache::Snapshot>& snapshot, std::string_view authority,
            CacheTelemetry& metrics) {
    if (!handshake) {
      const auto result = mbedtls_ssl_handshake(&ssl);
      if (result != 0) return Wait(result);
      const auto now = SteadyClock::now();
      if (Expire(now, metrics)) return false;
      handshake = true;
      BeginHttpStage(now);
    }
    while (response.empty()) {
      std::array<unsigned char, 2048> bytes{};
      const auto result = mbedtls_ssl_read(&ssl, bytes.data(), bytes.size());
      if (result <= 0) return Wait(result);
      request.append(reinterpret_cast<const char*>(bytes.data()), static_cast<size_t>(result));
      if (request.size() > kHeaderBytes) return false;
      if (request.find("\r\n\r\n") == std::string::npos) continue;
      const auto now = SteadyClock::now();
      if (Expire(now, metrics)) return false;
      BeginHttpStage(now);
      const auto outcome = MaintenanceCache::Lookup(snapshot.get(), request, authority, now);
      metrics.Record(outcome);
      const bool hit = outcome == MaintenanceCache::Outcome::kHit;
      if (hit) held = snapshot;
      body = hit ? std::string_view(held->body) : kUnavailable;
      response =
          hit ? "HTTP/1.1 200 OK\r\nX-Fortis-Cache: HIT\r\nAge: " +
                    std::to_string(std::chrono::duration_cast<std::chrono::seconds>(now - held->stored).count()) +
                    "\r\n"
              : "HTTP/1.1 503 Service Unavailable\r\nRetry-After: 1\r\n";
      response +=
          "Content-Type: application/json; charset=utf-8\r\nX-Content-Type-Options: nosniff\r\n"
          "Cache-Control: no-store\r\nConnection: close\r\nContent-Length: " +
          std::to_string(body.size()) + "\r\n\r\n";
      if (request.starts_with("HEAD ")) {
        body = {};
      } else if (!hit) {
        // A bypass may carry an upload. Send the small 503 in one TLS record
        // before closing the connection with its request body unread.
        response += body;
        body = {};
      }
      std::string().swap(request);
    }
    while (written < response.size() + body.size()) {
      if (Expire(SteadyClock::now(), metrics)) return false;
      auto remaining = written < response.size() ? std::string_view(response).substr(written)
                                                 : body.substr(written - response.size());
      const auto result = mbedtls_ssl_write(&ssl, reinterpret_cast<const unsigned char*>(remaining.data()),
                                            std::min<size_t>(4096, remaining.size()));
      if (result <= 0) return Wait(result);
      written += static_cast<size_t>(result);
    }
    (void)mbedtls_ssl_close_notify(&ssl);
    return false;
  }
};

std::optional<MaintenanceCache::Snapshot> InheritedSnapshot() {
  const auto* value = std::getenv("FORTIS_CACHE_SNAPSHOT_FD");
  if (!value) return std::nullopt;
  FileDescriptor file(static_cast<int>(Integer(value, 255)));
  std::string encoded;
  std::array<char, 4096> bytes{};
  for (;;) {
    const auto count = read(file.get(), bytes.data(), bytes.size());
    if (count < 0 && errno == EINTR) continue;
    if (count < 0 || static_cast<size_t>(count) > kCacheSeedLimit - encoded.size()) return std::nullopt;
    if (count == 0) return DecodeCacheSeed(encoded);
    encoded.append(bytes.data(), static_cast<size_t>(count));
  }
}
}  // namespace

std::string EncodeCacheSeed(const MaintenanceCache::Snapshot& snapshot) {
  std::string result = snapshot.authority + " " + std::to_string(Milliseconds(snapshot.stored)) + " " +
                       std::to_string(Milliseconds(snapshot.expires)) + " ";
  result.reserve(result.size() + snapshot.body.size() * 2);
  constexpr char hex[] = "0123456789abcdef";
  for (unsigned char byte : snapshot.body) {
    result += hex[byte >> 4];
    result += hex[byte & 15];
  }
  return result;
}

std::optional<MaintenanceCache::Snapshot> DecodeCacheSeed(std::string_view seed) {
  const auto end_authority = seed.find(' ');
  if (end_authority == std::string_view::npos || end_authority == 0 || end_authority > 260) return std::nullopt;
  const auto authority = seed.substr(0, end_authority);
  seed.remove_prefix(end_authority + 1);
  const auto space = seed.find(' ');
  if (space == std::string_view::npos) return std::nullopt;
  const auto stored_ms = Integer(seed.substr(0, space));
  seed.remove_prefix(space + 1);
  const auto separator = seed.find(' ');
  if (separator == std::string_view::npos) return std::nullopt;
  const auto expires_ms = Integer(seed.substr(0, separator));
  const auto now = Milliseconds(SteadyClock::now());
  seed.remove_prefix(separator + 1);
  if (stored_ms > now || expires_ms <= now || expires_ms - stored_ms > MaintenanceCache::kLifetimeSeconds * 1000ULL ||
      seed.empty() || seed.size() % 2 || seed.size() > MaintenanceCache::kMaxBodyBytes * 2 || !Hex(seed, seed.size()))
    return std::nullopt;
  std::string body(seed.size() / 2, '\0');
  for (size_t i = 0; i < body.size(); ++i) {
    const auto digit = [](char value) { return value <= '9' ? value - '0' : value - 'a' + 10; };
    body[i] = static_cast<char>((digit(seed[2 * i]) << 4) | digit(seed[2 * i + 1]));
  }
  return MaintenanceCache::Snapshot{std::string(authority), std::move(body),
                                    SteadyClock::time_point(std::chrono::milliseconds(stored_ms)),
                                    SteadyClock::time_point(std::chrono::milliseconds(expires_ms))};
}

int RunCacheHttps(const fs::path& certificates, std::string_view authority) {
  const auto* listener_value = std::getenv("FORTIS_LISTEN_FDS");
  Require(listener_value && std::string_view(listener_value).starts_with("8080="),
          "missing maintenance HTTPS listener");
  const int listener = static_cast<int>(Integer(std::string_view(listener_value).substr(5), 255));
  const int flags = Check(fcntl(listener, F_GETFL), "inspect maintenance listener");
  Check(fcntl(listener, F_SETFL, flags | O_NONBLOCK), "make maintenance listener nonblocking");
  const auto* limit_value = std::getenv("FORTIS_CACHE_CONNECTIONS");
  const auto limit =
      limit_value ? Integer(limit_value, MaintenanceCache::kMaxConnections) : MaintenanceCache::kDefaultConnections;
  Require(limit > 0, "maintenance HTTPS connection limit must be positive");
  const auto* metrics_fd = std::getenv("FORTIS_CACHE_METRICS_FD");
  Require(metrics_fd, "missing maintenance metrics descriptor");
  FileDescriptor metrics_file(static_cast<int>(Integer(metrics_fd, 255)));
  auto* mapped = mmap(nullptr, sizeof(CacheTelemetry), PROT_READ | PROT_WRITE, MAP_SHARED, metrics_file.get(), 0);
  Require(mapped != MAP_FAILED, "map maintenance metrics");
  auto unmap = [](CacheTelemetry* data) { (void)munmap(data, sizeof(CacheTelemetry)); };
  std::unique_ptr<CacheTelemetry, decltype(unmap)> metrics(static_cast<CacheTelemetry*>(mapped), unmap);
  metrics_file.reset();
  auto inherited = InheritedSnapshot();
  std::shared_ptr<const MaintenanceCache::Snapshot> snapshot;
  if (inherited) {
    snapshot = {new MaintenanceCache::Snapshot(std::move(*inherited)), [stats = metrics.get()](const auto* data) {
                  delete data;
                  stats->responder_bytes.store(0, std::memory_order_relaxed);
                }};
    metrics->responder_bytes.store(snapshot->body.size(), std::memory_order_relaxed);
  }
  Tls tls;
  tls.Load(certificates);
  // The normal node resets its own backlog when it adopts this socket.
  (void)listen(listener, static_cast<int>(limit));
  std::vector<std::unique_ptr<Connection>> clients;
  std::vector<pollfd> events;
  clients.reserve(limit);
  events.reserve(limit + 1);
  const auto deadline = SteadyClock::now() + 120s;
  while (!interrupted && SteadyClock::now() < deadline) {
    const auto now = SteadyClock::now();
    if (snapshot && MaintenanceCache::Expired(*snapshot, now)) {
      snapshot.reset();
      metrics->response_expirations.fetch_add(1, std::memory_order_relaxed);
    }
    std::erase_if(clients, [now, &metrics](const auto& client) { return client->Expire(now, *metrics); });
    metrics->Connections(clients.size());
    events.clear();
    events.push_back({clients.size() < limit ? listener : -1, POLLIN, 0});
    for (const auto& client : clients) events.push_back({client->socket.get(), client->events, 0});
    if (poll(events.data(), events.size(), 30) <= 0 || interrupted) continue;
    for (size_t i = 0; i < clients.size(); ++i)
      if (events[i + 1].revents &&
          (clients[i]->Expire(SteadyClock::now(), *metrics) || !clients[i]->Step(snapshot, authority, *metrics)))
        clients[i].reset();
    std::erase_if(clients, [](const auto& client) { return !client; });
    for (size_t i = 0; (events[0].revents & POLLIN) && clients.size() < limit && i < kAcceptBatch; ++i) {
      const int accepted = accept4(listener, nullptr, nullptr, SOCK_NONBLOCK | SOCK_CLOEXEC);
      if (accepted < 0) break;
      auto client = std::make_unique<Connection>(accepted);
      const int socket_bytes = 16 * 1024;
      (void)setsockopt(accepted, SOL_SOCKET, SO_RCVBUF, &socket_bytes, sizeof(socket_bytes));
      (void)setsockopt(accepted, SOL_SOCKET, SO_SNDBUF, &socket_bytes, sizeof(socket_bytes));
      // One reactor thread advances all TLS sessions in bounded batches.
      if (mbedtls_ssl_setup(&client->ssl, &tls.config) == 0) {
        mbedtls_ssl_set_bio(&client->ssl, client.get(), Connection::Send, Connection::Receive, nullptr);
        clients.push_back(std::move(client));
      }
    }
    metrics->Connections(clients.size());
  }
  metrics->Connections(0);
  // The node selects its own flags when it adopts this socket again.
  return 0;
}
}  // namespace fortis::host::updates
