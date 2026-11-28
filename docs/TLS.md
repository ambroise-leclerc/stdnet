# TLS 1.3 in stdnet

stdnet ships a built-in TLS 1.3 engine, client and server, extracted from WebFront's TLS
(WebFront #631, ADR-024) and reworked for stdnet (#33): no exception, no allocation on the record
path, errors as values, and credentials loaded from memory. It is header-only and links no TLS
library.

> **Not audited.** The constant-time behaviour of `x25519` and `p256_base` is checked with
> Valgrind (below); the rest of the engine has not been audited for timing side channels, and no
> audit has been made on other architectures (Thumb-2 in particular). Keep exposed listeners
> behind a rate limiter until that review is done. ECDSA *verification* (client) handles public
> data only and is not constant time.

## Two surfaces

**TAPS (the portable surface).** `security_parameters{}` on a `preconnection` means "secure
transport required" (SPEC D6). A listener with a local identity performs the handshakes and
`async_accept` delivers connections whose handshake is complete:

```cpp
auto id = net::tls::credentials::from_pem(chain_pem, key_pem);          // from memory
net::listener l = net::listen(ctx, net::preconnection(
        net::local_endpoint().with_port(8443), net::transport_properties::reliable_stream(),
        net::security_parameters{}.local_identity(id).alpn({"h2", "http/1.1"})));
net::connection c = co_await net::async_accept(l);                      // handshake done
std::size_t n = co_await net::async_receive(c, net::buffer(buf));       // decrypted; 0 = close_notify
co_await net::async_send(c, net::buffer(reply));                        // encrypted
c.close();                                                              // sends close_notify
```

A client states how it authenticates the server, then `initiate` connects, runs the handshake and
delivers a connection once the server is authenticated:

```cpp
auto pin = net::tls::certificate::from_pem(server_cert_pem);             // the server's certificate
net::preconnection pc(net::remote_endpoint().with_hostname("device.local").with_port(8443),
                      net::transport_properties::reliable_stream(),
                      net::security_parameters{}.pinned_server_certificate({pin}).alpn({"http/1.1"}));
net::connection c = co_await net::initiate(sch, std::move(pc));          // TCP, then TLS 1.3
co_await net::async_send(c, net::buffer(request));
```

or, with the TAPS trust-verification callback, a sender of `bool`:

```cpp
auto sp = net::security_parameters{}.trust_verification([&](const net::tls::trust_request& r) {
    return check_with_my_policy(r.server_name, r.certificates);          // any sender of bool
});
```

This is the forward-compatible surface: the names come from RFC 9622 §6.3, which P3482 builds on.
Code that only uses it moves to `std::net` with the namespace change if the standard ever gets TLS,
or keeps working on stdnet if it does not.

**`tls::stream` (a stdnet extension).** For programs on the socket layer:

```cpp
net::tls::stream<tcp::socket> s(std::move(socket), config);             // config: shared engine_config
co_await net::tls::async_handshake(s, net::tls::role::server, 10s);     // or role::client; deadline
n = co_await net::async_receive(s, net::buffer(buf));
co_await net::async_send(s, net::buffer(reply));
co_await net::tls::async_shutdown(s);
```

Its senders have the names and completion signatures of the socket senders, so code written
against the `byte_stream` concept (`tcp::socket`, `tls::stream`, `connection`) is written once
(see `serve_http` in `examples/https_hello.cpp`). `tls::stream` is not proposed for
standardisation, like `asio::ssl`.

## Semantics

* `async_receive` completing with 0 is an **authenticated** end of stream (close_notify). The end
  of the transport without close_notify is `tls::errc::truncated_stream`, an error.
* `async_send` encrypts and transmits the whole buffer sequence, in records of at most 16 KiB.
* Errors are `std::error_code`s: `tls::errc` has one value per TLS alert (RFC 8446 §6), sent or
  received, plus local conditions (`handshake_timeout`, `truncated_stream`, `invalid_credentials`,
  `no_local_identity`, ...), in `tls_category()`. `| as_expected` works unchanged.
* One handshake, one receive and one send (or shutdown) may be outstanding on a stream at a time;
  they may complete on different threads of the `io_context` (the engine is locked).
* `connection::close()` sends close_notify without blocking (best effort); `abort()` does not.
* The role is fixed by the first `async_handshake` of a stream (`engine::set_role`); another role
  afterwards is `error::not_supported`.
* A peer's `KeyUpdate(update_requested)` is answered before the next application record.

## The listener

Handshakes run inside the listener, several at once, so that a slow client does not hold up the
others: `max_concurrent_handshakes` (default 16) slots, each with `handshake_timeout` (default
10 s) from accept to the client's Finished. When every slot is busy, new TCP connections wait in
the kernel backlog. A failed handshake drops that connection only and is not reported to
`async_accept`. Sixteen idle connections still keep every slot for ten seconds and can be renewed:
the limit bounds the work in progress, it is not a defence against denial of service.

## Supported profile (built-in engine)

Both roles: TLS 1.3 only, `TLS_CHACHA20_POLY1305_SHA256`, x25519, ECDSA P-256 with SHA-256,
HelloRetryRequest, KeyUpdate, close_notify, the middlebox-compatibility change_cipher_spec, ALPN
from `security_parameters::alpn()`. Handshake messages may span records, up to 16 KiB each, and a
record may carry several of them.

**Server.** The server's ALPN order wins; an offer with no common protocol gets
`no_application_protocol`. SNI is ignored. No resumption, no 0-RTT (offered early data is skipped,
up to 64 KiB), no client certificates.

**Client.** It offers only the suite, group and signature scheme above, so it talks to servers
with an ECDSA P-256 certificate that accept ChaCha20-Poly1305 (an RSA-only server fails with
`handshake_failure`). SNI carries `with_hostname` (or `engine_config::server_name`) unless it is an
IP literal. A HelloRetryRequest may only add a cookie (x25519 is always offered with its share).
Session tickets are ignored (no resumption, no 0-RTT). When the server asks for a client
certificate, the client answers with none. The server's chain is accepted up to 16 certificates
in a 16 KiB Certificate message.

**Authenticating the server.** The built-in engine does **no Web PKI path validation**: no trust
store, no chain building, no name or validity-date check. The server proves that it holds the key
of its leaf certificate (CertificateVerify, then Finished), and the client accepts it when:

* its leaf's public key is the one of a **pinned certificate** (`pinned_server_certificate`):
  public-key pinning, which survives a renewal with the same key; a mismatch is `unknown_ca`;
* and, if one is given, the **trust-verification sender** completes with `true`
  (`trust_verification`, `tls::trust_verifier`); it receives the requested server name and the
  chain (DER, leaf first) and can implement any policy (a private CA, a fingerprint list, names
  and dates); `false` or an error is `certificate_unknown`; it is stopped by the handshake
  deadline.

With neither, `initiate` and `async_handshake(role::client)` fail with `tls::errc::no_trust_policy`
before sending anything: secure by default. General-purpose Web PKI clients are meant for the
OpenSSL / platform / mbedTLS engines (phase 3).

Credentials: an ECDSA P-256 certificate chain, leaf first, and its unencrypted private key, as PEM
(`CERTIFICATE` blocks, then one `PRIVATE KEY` or `EC PRIVATE KEY` block) or DER. The loader checks
the DER structure of every certificate and that the leaf matches the key, not the validity dates
or the chain's trust (the client does). `credentials` is an immutable value: to renew, build new
credentials and listen with them; existing connections keep their keys. `from_pem_files` is a
hosted convenience.

## Engines

The adaptors drive any type modelling `tls::engine`: a sans-I/O state machine with caller-visible
buffers (`set_role`, `receive_buffer`/`received`, `send_buffer`/`sent`, `read_buffer`/`consume`,
`write_buffer`/`commit`, `shutdown`, `trust_pending`/`verified`, and the queries
`handshake_complete`, `peer_closed`, `failed`, `error`, `alpn`, `role`, `peer_certificates`,
`wants_input`, `close_sent`): the adaptors use nothing else. When the engine reports
`trust_pending()`, the handshake adaptor runs the trust-verification sender of the
`engine_config` and passes its decision to `verified(bool)`. Other engines (mbedTLS on Cortex-M
and ESP32, OpenSSL on hosted systems, a future standard one) only have to model it. Randomness is
a customisation point (`engine_config::random`, default `getentropy`/`BCryptGenRandom`).

`tls::server_engine` keeps the phase 1 behaviour: a `builtin_engine` whose role is fixed to
server at construction.

The built-in engine (`tls::builtin_engine`, both roles) keeps fixed buffers: about 68 KiB per
connection (16.6 KiB of input, 16.6 KiB of output, 16 KiB for a handshake message, 16 KiB for the
server's Certificate kept by a client), allocated once per connection with the stream; the record
path does not allocate. RFC 8449 (record size limit) would let embedded targets shrink them.

## Configuration and profiles

`STDNET_TLS_ENGINE` (CMake, written to `<stdnet/config_site.hpp>`, #34) selects `builtin`
(default) or `none`. Feature detection: `STDNET_LIB_TLS` (`202612L`) in `<stdnet/version.hpp>`,
`stdnet::lib_tls` and `stdnet::tls::available` in code, also after `import stdnet;`.

| Profile | TLS |
|---|---|
| Hosted (Linux, macOS, Windows) | built-in engine (client and server); OpenSSL engine planned |
| Cortex-M, ESP32 (#5, #6) | built-in engine or mbedTLS (planned); footprint to measure |
| 8-bit AVR (#3, #4) | none: 16 KiB records, the transcript and the certificate do not fit in 2–16 KB of RAM |

With `none`, the TLS names stay declared and fail to compile when used, and
`security_parameters{}` reports `error::not_supported` at run time: never a silent fallback to
cleartext.

## Not implemented yet (#33 phase 3)

* Web PKI validation (trust store, path building, name and date checks): through the OpenSSL /
  platform / mbedTLS engines rather than from scratch. Client certificates.
* The other `security_parameters` of RFC 9622 §6.3 (groups, cipher suites, signature algorithms,
  session cache, PSK, identity challenge).
* OpenSSL and mbedTLS engines, RFC 8449, a footprint report on Cortex-M and ESP32, and the
  constant-time review of the whole engine.

## Tests

* `stdnet_tls_tests`: RFC 5869, 7748, 6979 and 8439 vectors (ECDSA signing and verification), the
  RFC 8448 key schedule, ClientHello and record refusals with their alerts, padding and sequence
  limits, credentials and certificates, the server engine driven without I/O (RFC 8448
  ClientHello, fragmented ClientHello, HelloRetryRequest), a client engine against the server
  engine (pinning, a mismatched pin, the trust decision, SNI, a tampered flight, a TLS 1.2
  ServerHello, a HelloRetryRequest with a cookie), `tls::stream` client handshakes with the
  trust-verification sender (accepted, rejected, stopped by the deadline), and `initiate` against
  a secure listener.
* `stdnet_tls_interop_taps` / `_stream` (Linux, with `openssl` and Python): OpenSSL clients against
  `tests/tls_server.cpp` on four threads: keep-alive, ALPN, 1 MiB download and 300 kB upload,
  HelloRetryRequest, repeated change_cipher_spec, refused ALPN (alert 120), client close_notify,
  truncation, handshake deadline, handshake slots and the backlog. Also run under ASan, UBSan and
  TSan in CI.
* `stdnet_tls_client_interop_taps` / `_stream` (Linux, with `openssl` and Python):
  `tests/tls_client.cpp` against `openssl s_server`: the status page, session tickets, ALPN, a
  1 MiB download, a CertificateRequest, a mismatched pin, a server without the suite
  (`handshake_failure`), a TLS 1.2 server (`protocol_version`), ALPN refused (alert 120).
* `stdnet_tls_constant_time` (Linux, with Valgrind): marks the private inputs of `x25519` and
  `p256_base` undefined; Memcheck fails on any branch or address that depends on them.
* `tests/fuzz/fuzz_tls.cpp` (`-DSTDNET_BUILD_FUZZ=ON`, Clang): libFuzzer on the parsers, ECDSA
  verification and the whole engine in both roles (the corpus holds a real server flight for the
  fuzzer's deterministic client, so that the encrypted client states are reached); CI runs it for
  60 seconds under ASan and UBSan.
