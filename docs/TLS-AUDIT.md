# External audit of the built-in TLS engine: preparation (#55)

**Status: prepared, not commissioned.** No third party has audited stdnet's TLS code. This
document is the brief for the review that #55 asks for: what to review, against which threats, with
what evidence already in place, and what is known not to be done. The audit itself (a security
firm, OSTIF, an academic group), its findings and its report are still to come; docs/TLS.md keeps
its warning until then.

## What is under review

stdnet's built-in TLS 1.3 engine: a header-only, sans-I/O implementation (no allocation in the
handshake and record paths, errors as values), used by the TAPS layer (`net::initiate`,
`net::listen`) and by `tls::stream`. Its profile (docs/TLS.md, "Supported profile"):

* TLS 1.3 only, both roles; `TLS_CHACHA20_POLY1305_SHA256` and `TLS_AES_128_GCM_SHA256`;
* x25519 and secp256r1 key exchange; ECDSA P-256 signatures (signs and verifies), RSA-PSS and
  PKCS#1 v1.5 verification (2048 to 4096 bits);
* HelloRetryRequest, KeyUpdate, close_notify, ALPN, SNI with identities by name, record size limit
  (RFC 8449), session tickets and external PSKs (psk_dhe_ke only, no 0-RTT), client certificates
  in both roles;
* trust by pinning (SubjectPublicKeyInfo) or by an application callback; **no Web PKI path
  validation** in this engine (the OpenSSL and mbedTLS engines provide it).

### Scope, by component (sizes in lines, comments included)

| Component | Files | Lines | Priority |
|---|---|---|---|
| Field arithmetic, X25519, P-256 (scalar multiplication, ECDH, ECDSA signing and verification) | `tls/detail/field.hpp`, `tls/detail/crypto.hpp` | 840 | high |
| AES-128 (bitsliced) and GCM (GHASH with masks) | `tls/detail/aes_gcm.hpp` | 320 | high |
| ChaCha20-Poly1305, SHA-256, HMAC, HKDF-Expand-Label | `tls/detail/crypto.hpp` | (above) | high |
| RSA verification (Montgomery exponentiation, PSS, PKCS#1 v1.5) | `tls/detail/rsa.hpp` | 224 | high |
| Record layer (protection, padding scan, limits, KeyUpdate thresholds) | `tls/detail/wire.hpp` (`traffic`) | 470 | high |
| ClientHello and record header parsing | `tls/detail/wire.hpp` | (above) | high |
| Handshake state machine, both roles; tickets (format, binding, key rotation) | `tls/engine.hpp`, `tls/session.hpp` | 2195 | high |
| Credentials: PEM/DER, PKCS#8, SEC 1, PKCS#1, certificate structure; hardware signer | `tls/credentials.hpp` | 717 | high |
| Adaptors: `tls::stream` (locking, deadlines), the TAPS secure listener (handshake slots, backlog) | `tls/stream.hpp`, `preconnection.hpp` (TLS parts) | ~1200 | medium |
| Trust callbacks and identity challenges (cancellation, lifetimes) | `tls/trust.hpp`, `tls/trust_verifier.hpp`, `tls/identity_challenge.hpp` | 320 | medium |
| Glue to OpenSSL, mbedTLS, Schannel (not the libraries themselves) | `tls/openssl.hpp`, `tls/mbedtls.hpp`, `tls/schannel.hpp`, `tls/system_trust.hpp` | 2990 | low |

Out of scope: the OpenSSL, mbedTLS and Schannel libraries; side channels other than timing
(power, electromagnetic, faults); the application's own use of the API (key storage, the
generator it plugs into `engine_config::random`).

## Threat model

**Assets.** Private keys (identities, ticket keys, external PSKs); traffic and resumption secrets;
plaintext; the authenticity of the peer (pins, trust decisions, client certificates); the
availability of a server (handshake slots, memory).

**Adversaries.**

* A network attacker who reads, drops, reorders, injects and modifies records: the full TLS 1.3
  threat model (RFC 8446 appendix E), including downgrade attempts and malformed messages.
* A malicious peer (client or server) that completes handshakes and sends crafted messages within
  them: parsing, state confusion, resource exhaustion, oracle behaviour (padding, MAC, binder,
  ticket checks).
* A timing observer: remote (network timing) and local (same host, shared caches; same device on
  microcontrollers without caches). The engine aims at no secret-dependent branch or memory
  address, and no variable-time instruction on the Cortex-M targets.
* Resumption across listeners: a client that presents a ticket of another listener, name,
  identity or policy (shared session caches, #46–#49).

**Assumptions.** `engine_config::random` returns cryptographically secure bytes (the TAPS layer
uses the operating system's generator; embedded targets plug their TRNG); the system clock is
monotonic enough for ticket ages; the compiler keeps the constant-time constructions (checked on
the generated code, see below); the application keeps its private keys out of reach.

## Evidence in place

* **Vectors**: RFC 7748 (X25519), RFC 6979 A.2.5 (ECDSA), RFC 5903 §8.1 (P-256 ECDH), FIPS 197
  (AES-128), the GCM specification's test cases 2–4, RFC 8439 (ChaCha20-Poly1305), RFC 5869 and
  the RFC 8448 trace (key schedule), and 733 Project Wycheproof vectors for RSA-PSS and PKCS#1 v1.5
  (`tests/fixtures/tls/wycheproof_rsa.txt`).
* **Differential test of the field arithmetic** (#55): Montgomery multiplication, squaring,
  addition, subtraction and inversion for P-256 (field and order) and Curve25519, against a
  schoolbook reference on edge and pseudo-random values (`tests/test_tls.cpp`).
* **Against machine-checked code** (#55): the same operations, and the conversions to and from
  the Montgomery form, against [fiat-crypto](https://github.com/mit-plv/fiat-crypto)'s generated
  code, whose correctness is proved in Coq (`tests/test_fiat.cpp`, CTest `stdnet_fiat_tests`; the
  CI job `tls` fetches fiat-crypto's files at a pinned commit). See below.
* **Engine tests**: every engine against every engine (built-in, OpenSSL, mbedTLS, Schannel's
  client), through the engine concept: handshakes, data, truncation, pins, trust decisions,
  restrictions, resumption and its bindings, client certificates, SNI, key types.
* **Interoperability** (#53): Go, GnuTLS, BoringSSL, wolfSSL, rustls and NSS in both directions
  for every selectable suite and group; OpenSSL `s_client`/`s_server` in the CTest suite; twenty
  public HTTPS servers nightly.
* **Conformance** (#53): tlsfuzzer's TLS 1.3 scripts, no unexpected failure; the expected ones
  are documented per script (docs/TLS.md, "Conformance and interoperability"). They found five
  defects, fixed.
* **Constant time**: Valgrind (secrets marked undefined) on x86-64 for the scalar
  multiplications, ECDSA signing, record protection with both suites and secret comparisons; QEMU
  instruction traces on Cortex-M0, M3, M4 and M33 (two secrets must take the same path, and no
  variable-time instruction may run). The traces found a GCC-generated `UMULL` in GHASH (#50), fixed.
* **Fuzzing**: libFuzzer on the parsers, the credentials, RSA and ECDH inputs and the whole engine
  in both roles (60 s in CI under ASan and UBSan, one hour nightly); ASan, UBSan and TSan builds
  of the whole suite; GCC 16 at `-O3 -Wall -Wextra -Werror`.

## Known limitations and deliberate deviations

* No Web PKI path validation in the built-in engine (by design; docs/TLS.md).
* RSA and ECDSA *verification* handle public data and are not constant time.
* Repeated change_cipher_spec records before the peer's Finished are dropped (RFC 8446 §5).
* No NewSessionTicket for a client that lists no psk_dhe_ke mode (RFC 8446 §4.2.9).
* Handshake messages are limited to `STDNET_TLS_MAX_HANDSHAKE` (16 KiB by default).
* Secrets are wiped with a non-elidable loop, best effort: copies the compiler makes are not
  tracked.
* The hardware signer (`credentials::from_signer`) is synchronous: it runs on the thread that
  drives the connection.

## Questions for the auditors

1. The bitsliced AES (Boyar–Peralta S-box, BearSSL's structure) and the masked GHASH: correctness
   beyond the vectors, and the constant-time claim on 32-bit targets without caches.
2. P-256 double-and-add-always with masked handling of the exceptional additions (`p256_multiply`):
   completeness for every scalar below the order and every point of the curve.
3. The record layer: the padding scan, the order of the checks (tag before content type), the
   TLSInnerPlaintext limits, the AES-GCM KeyUpdate threshold (2^24 records).
4. The handshake state machine: HelloRetryRequest (group and cookie changes, transcript), PSK
   binders, ticket binding to the name and the listener's credentials, client authentication paths.
5. Parsing: DER (certificates, keys, signatures), PEM (constant-time base64 of keys), ClientHello
   extensions; bounds and resource use under adversarial input.
6. The adaptors: the handshake slots and backlog of the secure listener, deadlines and cancellation
   of trust and identity callbacks, concurrency in `tls::stream`.

## Machine-checked reference

The field arithmetic (`field.hpp`) is compared with fiat-crypto's (`fiat-c/src`: `p256_64.c`,
`p256_scalar_64.c`, `curve25519_64.c`), which fiat-crypto generates together with a Coq proof that
it computes the field operations. P-256's field and order use the same Montgomery form in both
(R = 2^256), so stdnet's results are compared with fiat-crypto's limb for limb: multiplication,
squaring, addition, subtraction, conversion into and out of the Montgomery form. Curve25519's field
is compared on canonical values (stdnet's Montgomery code entered and left around each operation,
fiat-crypto's unsaturated code). Inversion is checked as `a * a^-1 = 1` with fiat-crypto's
multiplication. The inputs are edge values (0, 1, 2, m - 1, m - 2, (m - 1) / 2, 2^255 and
all-ones limbs), then pseudo-random values below the modulus, with whole limbs of zeros or ones
mixed in so that carries and borrows run long. With the default 200 000 random pairs, about
3.2 million results are compared, and all are equal. A seed and a count can be given, for longer
runs. A mutation of the reduction (ignoring its carry) is caught at once.

This is evidence, not a proof about stdnet's code: the inputs are sampled, not exhaustive. Replacing
`field.hpp` with fiat-crypto's code would carry the proof over to the arithmetic. It would also
change the code that the constant-time evidence above covers (the Cortex-M traces, Valgrind), and
fiat-crypto's 32-bit code for ARMv6-M would need the same treatment of the long multiplications.
That decision is left to the audit.

## After the audit

Fix the findings or document them; publish the report or its summary; replace the warning of
docs/TLS.md with the audit's scope and date; update SPEC §11.
