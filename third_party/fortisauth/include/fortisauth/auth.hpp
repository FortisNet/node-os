#pragma once
#include "key_log.h"
#include <atomic>

namespace fortis::auth {
using keys::Bytes;
using keys::View;
using MachineId = std::array<uint8_t, 16>;
using Digest = std::array<uint8_t, 32>;
inline constexpr std::string_view kChallengeLabel = "fortisauth.challenge.v1";

// FDM2 public data only. The caller owns key generation and storage.
std::optional<Bytes> Manifest(const keys::ManifestKeys& roots);
std::optional<std::string> Did(View manifest);

// Runtime PQ keys are independently pinned during provisioning. The FDM2
// roots alone do not authenticate arbitrary runtime keys.
struct Peer {
  std::string did;
  MachineId machine;
  Bytes ml_dsa87, sqisign_v, secp256k1;
};

// Ordered as in FortisNet's service.registration.v1. Caller supplies the
// expected label, record, keys and clock window independently of the proof.
struct Proof {
  Bytes ml_dsa87, sqisign_v, secp256k1;
};
[[nodiscard]] bool VerifyAll(const Peer& trusted, std::string_view label, View record,
                             const Proof& proof, uint64_t earliest, uint64_t latest) noexcept;

// Validate against local identity and transport state before signing.
[[nodiscard]] bool MatchesChallenge(View wire, const Peer& local, std::string_view audience,
                                    Digest channel_binding, uint64_t now);

// The signer supplies the Node OS Client::Sign interface. Refusals propagate.
template<class Signer>
[[nodiscard]] std::optional<Proof> Respond(Signer& signer, View wire, const Peer& local,
                                           std::string_view audience, Digest binding, uint64_t now) {
  if (!MatchesChallenge(wire, local, audience, binding, now)) return std::nullopt;
  const auto sign = [&](keys::Algorithm algorithm) {
    return keys::EncodeStamped(signer.Sign(algorithm, kChallengeLabel, wire));
  };
  return Proof{sign(keys::Algorithm::MlDsa87), sign(keys::Algorithm::SqiSignV),
               sign(keys::Algorithm::Secp256k1)};
}

// Exactly one successful completion per outstanding challenge. Keep this
// object on the verifier. Never reconstruct it from peer-controlled fields.
class Challenge final {
 public:
  Challenge(Peer trusted, std::string_view audience, Digest channel_binding, uint64_t issued);
  View message() const noexcept { return transcript_; }
  [[nodiscard]] bool Accept(const Proof& proof, uint64_t now) noexcept;
 private:
  Peer trusted_;
  Bytes transcript_;
  uint64_t issued_;
  std::atomic_flag consumed_ = ATOMIC_FLAG_INIT;
};
}  // namespace fortis::auth
