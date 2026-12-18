#include <fortisauth/auth.hpp>
#include <algorithm>
#include <limits>
#include <stdexcept>

namespace fortis::auth {
namespace {
void Number(Bytes& out, uint64_t value, int bytes) {
  for (int i = bytes - 1; i >= 0; --i) out.push_back(static_cast<uint8_t>(value >> (8 * i)));
}
void Field(Bytes& out, const auto& data) {
  Number(out, data.size(), 4);
  out.insert(out.end(), data.begin(), data.end());
}
bool ValidDid(std::string_view did) {
  constexpr std::string_view prefix = "did:fortis:pq2:";
  return did.starts_with(prefix) && did.size() == prefix.size() + 128 &&
         did.find_first_not_of("0123456789abcdef", prefix.size()) == std::string_view::npos;
}
Bytes Prefix(const Peer& peer, std::string_view audience, Digest binding) {
  Bytes out;
  Field(out, kChallengeLabel);
  Field(out, audience);
  Field(out, peer.did);
  Field(out, peer.machine);
  Field(out, binding);
  return out;
}
}  // namespace

bool MatchesChallenge(View wire, const Peer& local, std::string_view audience,
                      Digest binding, uint64_t now) {
  if (!ValidDid(local.did) || !keys::ValidLabel(audience) || binding == Digest{}) return false;
  auto prefix = Prefix(local, audience, binding);
  Number(prefix, 32, 4);
  if (wire.size() != prefix.size() + 40 ||
      !std::equal(prefix.begin(), prefix.end(), wire.begin())) return false;
  uint64_t issued = 0;
  for (auto byte : wire.last(8)) issued = (issued << 8) | byte;
  return issued && issued <= now && now - issued < 60;
}

std::optional<Bytes> Manifest(const keys::ManifestKeys& roots) {
  if (roots.account.size() != keys::kSecp256k1Sizes.public_key || roots.account[0] != 4 ||
      roots.network_root.size() != keys::kSqiSignVSizes.public_key ||
      roots.update_root.size() != keys::kMlDsa87Sizes.public_key) return std::nullopt;
  Bytes out{'F','D','M','2'};
  auto role = [&](std::string_view name, keys::Algorithm algorithm, View key) {
    Field(out, name);
    Field(out, keys::Name(algorithm));
    Field(out, key);
  };
  role("evm-account", keys::Algorithm::Secp256k1, roots.account);
  role("fortisnet-network", keys::Algorithm::SqiSignV, roots.network_root);
  role("did-update", keys::Algorithm::MlDsa87, roots.update_root);
  return out;
}

std::optional<std::string> Did(View manifest) {
  if (!keys::ParseManifest(manifest)) return std::nullopt;
  return keys::DidOf(manifest);
}

bool VerifyAll(const Peer& trusted, std::string_view label, View record, const Proof& proof,
               uint64_t earliest, uint64_t latest) noexcept {
  if (!ValidDid(trusted.did) || !keys::ValidLabel(label) || record.size() > keys::kMessageMax ||
      !earliest || latest < earliest) return false;
  const std::array<View,3> pub{trusted.ml_dsa87, trusted.sqisign_v, trusted.secp256k1};
  const std::array<View,3> sig{proof.ml_dsa87, proof.sqisign_v, proof.secp256k1};
  uint64_t previous = 0;
  for (size_t i=0; i<sig.size(); ++i) {
    const auto sizes = keys::SizesOf(keys::kAlgorithms[i]);
    if (pub[i].size()!=sizes.public_key || sig[i].size() <= keys::kStampSize ||
        sig[i].size()>keys::kStampSize+sizes.signature) return false;
    const auto stamp = keys::DecodeStamp(sig[i].first(keys::kStampSize));
    if (!stamp || stamp->machine != trusted.machine || stamp->sequence <= previous ||
        stamp->time < earliest || stamp->time > latest) return false;
    previous = stamp->sequence;
  }
  for (size_t i=0; i<sig.size(); ++i)
    if (!keys::Verify(keys::kAlgorithms[i],pub[i],label,record,sig[i])) return false;
  return true;
}

Challenge::Challenge(Peer trusted, std::string_view audience, Digest channel_binding, uint64_t issued)
    : trusted_(std::move(trusted)), issued_(issued) {
  if (!ValidDid(trusted_.did) || !keys::ValidLabel(audience) || !issued ||
      issued > std::numeric_limits<uint64_t>::max()-60 || channel_binding == Digest{})
    throw std::invalid_argument("invalid FortisAuth challenge context");
  Digest nonce{};
  keys::primitives::FillRandom(nonce);
  transcript_ = Prefix(trusted_, audience, channel_binding);
  Field(transcript_, nonce);
  Number(transcript_, issued, 8);
}

bool Challenge::Accept(const Proof& proof, uint64_t now) noexcept {
  if (now < issued_ || now - issued_ >= 60 || consumed_.test() ||
      !VerifyAll(trusted_, kChallengeLabel, transcript_, proof, issued_, now)) return false;
  return !consumed_.test_and_set();
}
}  // namespace fortis::auth
