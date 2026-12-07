# Inbound HTTPS policy

The Node release handles public HTTPS during normal service. The Node OS
maintenance responder can take over the same socket during an update or
rollback. Roll out a Node OS release and a signed Node release that both
include this policy. Check the Node version bundled in the image and the
version actually serving requests. Updating either component alone changes
the policy only for the listener it owns.

Both listeners use TLS 1.3 as the minimum and prefer `X25519MLKEM768`.
That group combines the X25519 elliptic-curve exchange with ML-KEM-768.
TLS 1.3 clients that only offer a classical group can still connect.
This applies to the certified DNS hostname and to each certified public
IPv4 address, including a Reserved IP or another configured public address
covered by the certificate. Certificates continue to be validated and
renewed through the current ACME flow. The HTTP-01 certificate challenge
continues to use port 80.

## Verify a staged endpoint

Use OpenSSL 3.5 or newer. Set `ip` to one of the node's public addresses
and `domain` to its registered hostname. The DNS probes connect to that
specific address and send the hostname as SNI. For a private CA, add
`-CAfile /path/to/test-ca.pem` to the probe functions.

```sh
ip=192.0.2.1
domain=node.example.com

probe_dns() {
  openssl s_client -connect "$ip:443" -servername "$domain" \
    -verify_hostname "$domain" -verify_return_error -brief "$@" </dev/null
}

probe_ip() {
  openssl s_client -connect "$ip:443" -noservername \
    -verify_ip "$ip" -verify_return_error -brief "$@" </dev/null
}

probe_dns -tls1_2
probe_dns -tls1_3 -groups X25519MLKEM768
probe_dns -tls1_3 -groups '*X25519:X25519MLKEM768'
probe_dns -tls1_3 -groups X25519

# Run each version and group check against the IP certificate as well.
probe_ip -tls1_2
probe_ip -tls1_3 -groups X25519MLKEM768
probe_ip -tls1_3 -groups '*X25519:X25519MLKEM768'
probe_ip -tls1_3 -groups X25519
```

| Client offer | Expected result |
| --- | --- |
| TLS 1.2 only | Handshake fails with a `protocol_version` alert |
| TLS 1.3 with only `X25519MLKEM768` | Verified certificate and `X25519MLKEM768` |
| TLS 1.3 with both groups and an initial X25519 key share | Verified certificate and `X25519MLKEM768` |
| TLS 1.3 with only `X25519` | Verified certificate and `X25519` while fallback is enabled |

Repeat for each certified public IPv4 address. On an IP-only node, run
the IP probes. Use the same checks during normal service and while the
maintenance responder owns port 443 in a staged update or rollback.
The [maintenance cache smoke test](maintenance-cache.md#repeat-the-docker-test)
exercises the TLS version checks during the handover. An HTTP status such
as `421` or `503` arrives after a successful TLS handshake and needs
separate HTTP-level diagnosis.

## Before requiring hybrid key exchange

Before enforcing hybrid-only key exchange, record the negotiated group
from the real browsers, Fortis apps and CLI across their supported platforms.
Use fresh connections and cover DNS and IP access, representative network
paths, and maintenance handover. Include health probes and monitoring.
The orchestrator's HTTPS readiness client still uses Mbed TLS and must
gain hybrid support before enforcement. It verifies the candidate during
startup, updates, and recovery.

Local verification covered hybrid negotiation on both listeners in OpenSSL
and Chrome 158. The macOS Dart SDK also passed a separate hybrid-only
test. Record the client and platform, endpoint, serving component, negotiated
group, and certificate verification result for each remaining supported
client before removing fallback.

## Post-quantum certificate authentication

Hybrid key exchange protects the session's key agreement. Post-quantum
server authentication is a separate step. Chrome's public Web PKI plan
uses ML-DSA with Merkle Tree Certificates (MTCs). The issuing CA commits
the certificate to a Merkle tree, distributes proofs and supports
automated issuance and renewal. Clients validate those proofs using
trusted CA and cosigner information. A locally generated ML-DSA key
alone cannot provide browser-trusted MTC authentication.

MTC authentication is a future rollout phase. Let's Encrypt, Node OS's
default issuer, is targeting early February 2027 for general availability.
Node OS needs ACME support to select the issuing profile, create ML-DSA
credentials, and obtain landmark-relative certificates. Both listeners need
to load and serve those credentials. Validate issuance, renewal, and rollback
against a compatible CA's staging service. Confirm that Chrome verifies
landmark-relative MTC authentication using the CA's published test trust
material. [Let's Encrypt rollout](https://letsencrypt.org/2026/12/03/crypto-algorithms.html) ·
[Chrome MTC testing instructions](https://googlechrome.github.io/chromerootprogram/cqrp/testing/)

Confirm separately whether the issuer supports IP identifiers before
using MTCs for IP access. Deploy public MTCs when the issuer provides a
production profile, supported clients trust it, and both listeners can
load and serve the issued credentials during normal and maintenance
operation.

Chrome's planned March 15, 2027 distrust applies to ECDSA P-256 CA keys in
certificate chains. Google separately encourages operators to migrate their
server certificate keys away from P-256. Review the certificate chain
independently of TLS key exchange and the MTC rollout.
[Chrome rollout announcement](https://blog.google/security/keeping-https-connections-safe-in-chrome/)
