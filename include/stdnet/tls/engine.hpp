// SPDX-License-Identifier: Apache-2.0 WITH LLVM-exception
// [net.tls.engine] -- the TLS engine concept and the built-in TLS 1.3 engine (client and server).
//
// An engine is a sans-I/O state machine: the caller moves bytes between it and the transport
// (receive_buffer/received, send_buffer/sent) and between it and the application
// (read_buffer/consume, write_buffer/commit). It never performs I/O, never blocks, never throws,
// and reports errors as tls::errc values. The adaptors of <stdnet/tls/stream.hpp> and the TAPS
// connection drive any type modelling the concept with async_receive/async_send; another engine
// (mbedTLS, OpenSSL, a future std::net one) only has to model it.
//
// Built-in engine profile (extracted from WebFront, see docs/TLS.md): TLS 1.3 only,
// TLS_CHACHA20_POLY1305_SHA256, x25519, ecdsa_secp256r1_sha256, HelloRetryRequest, KeyUpdate,
// close_notify, middlebox-compatibility change_cipher_spec, ALPN from the configuration, record
// size limit (RFC 8449, the limit set by STDNET_TLS_MAX_RECORD), resumption with tickets and
// external PSKs (psk_dhe_ke, #46). Server: SNI ignored, no 0-RTT (offered early data is skipped),
// no client certificates. Client: SNI from the configuration, the server authenticated by a
// pinned public key and/or the trust-verification sender (no Web PKI path validation), or by a
// PSK; an empty Certificate when the server asks for one. Buffers are fixed and part of the engine: the record
// path does not allocate.
#pragma once

#include "credentials.hpp"
#include "identity_challenge.hpp"
#include "parameters.hpp"
#include "session.hpp"
#include "trust_verifier.hpp"

#include <algorithm>
#include <cstring>
#include <concepts>
#include <cstddef>
#include <memory>
#include <span>
#include <string>
#include <string_view>
#include <system_error>
#include <vector>

#if defined(_WIN32)
#include "../detail/platform.hpp" // <winsock2.h> with NOMINMAX and WIN32_LEAN_AND_MEAN
#include <bcrypt.h>
#if defined(_MSC_VER)
#pragma comment(lib, "bcrypt")
#endif
#elif defined(__unix__) || defined(__APPLE__) || defined(ESP_PLATFORM) // ESP-IDF: getentropy() over esp_fill_random()
#include <unistd.h>
#if defined(__APPLE__)
#include <sys/random.h>
#endif
#define STDNET_DETAIL_GETENTROPY 1
#endif

namespace stdnet::inline STDNET_CONFIG_NAMESPACE::tls {

enum class role { client, server };

// Customisation point for randomness: fills the span, returns false on failure. The default uses
// the operating system (getentropy, BCryptGenRandom). On ESP-IDF it is getentropy() over
// esp_fill_random(), the generator of ESP-IDF's own mbedTLS and ESP-TLS, which is truly random only
// while an entropy source runs: the Wi-Fi or Bluetooth radio, or bootloader_random_enable() in an
// application without them (docs/EMBEDDED.md §11). Other embedded targets provide their own (a
// TRNG, the RP2040's ROSC...): without an operating system the default always fails, and a
// handshake fails with entropy_unavailable.
using random_source = bool (*)(std::span<std::byte>) noexcept;

inline bool system_random(std::span<std::byte> out) noexcept {
#if defined(_WIN32)
    return BCryptGenRandom(nullptr, reinterpret_cast<PUCHAR>(out.data()), static_cast<ULONG>(out.size()),
                           BCRYPT_USE_SYSTEM_PREFERRED_RNG) == 0;
#elif defined(STDNET_DETAIL_GETENTROPY)
    while (!out.empty()) { // getentropy() is limited to 256 bytes per call
        const auto n = out.size() < 256 ? out.size() : 256;
        if (::getentropy(out.data(), n) != 0) return false;
        out = out.subspan(n);
    }
    return true;
#else
    (void)out;
    return false;
#endif
}

// A server identity for the clients that ask for a name (#49): an exact DNS name, or "*.domain"
// for any single label in that domain. Compared without regard to ASCII case.
struct named_identity {
    std::string server_name;
    credentials identity;
};

namespace detail {
// The name a Web PKI validation checks: server_name without its trailing dot. Empty means that
// there is nothing to check, and such a client cannot authenticate a server with the Web PKI.
inline std::string_view web_pki_name(std::string_view name) noexcept {
    if (name.ends_with('.')) name.remove_suffix(1);
    return name;
}
} // namespace detail

// What an engine needs to know about one side of a connection.
struct engine_config {
    credentials identity;                         // server: required (or a PSK); client: presented when asked (#47)
    std::vector<std::string> alpn;                // server: preference order; client: protocols offered
    std::string server_name;                      // client: SNI, and trust_request::server_name
    std::vector<certificate> pinned_certificates; // client: the server's key must be one of theirs
    trust_verifier verify_trust;                  // client: the trust-verification sender
    std::vector<certificate> trust_anchors;       // client: roots for Web PKI validation (OpenSSL, mbedTLS)
    std::vector<named_identity> identities;       // server: chosen by the client's server_name (#49), else `identity`
    random_source random = &system_random;
    // RFC 9622 §6.3.1 restrictions, in order of preference; empty: the engine's defaults (#45).
    std::vector<protocol_version> protocols;
    std::vector<cipher_suite> cipher_suites;
    std::vector<named_group> groups;
    std::vector<signature_scheme> signature_algorithms;
    // Session resumption and an external PSK (RFC 9622 §6.3.1, #46): the cache a client keeps its
    // tickets in and a server issues them from (session_cache::native()), and the PSK.
    std::shared_ptr<detail::session_store> sessions;
    pre_shared_key psk;
    // Client (#47): asked which identity to present when the server requests a certificate; without
    // it, `identity` is presented, if any (RFC 9622 §6.3.2 identity challenge).
    tls::identity_challenge identity_challenge;
    // Server (#48): ask the client for a certificate, authenticated with pinned_certificates, the
    // trust-verification sender, or trust_anchors (OpenSSL, mbedTLS) as for a server.
    client_authentication client_auth = client_authentication::none;
};

namespace detail {
// Whether a restriction list allows a value (an empty list allows everything).
template <class T>
bool allows(const std::vector<T>& list, T value) noexcept {
    return list.empty() || std::ranges::find(list, value) != list.end();
}
} // namespace detail

namespace detail {
inline bool iequal(std::string_view a, std::string_view b) noexcept {
    if (a.size() != b.size()) return false;
    for (std::size_t i = 0; i != a.size(); ++i) {
        const auto lower = [](char c) { return c >= 'A' && c <= 'Z' ? static_cast<char>(c - 'A' + 'a') : c; };
        if (lower(a[i]) != lower(b[i])) return false;
    }
    return true;
}
// The identity a server presents to a client asking for `requested` (#49): an exact name first,
// then a wildcard ("*.domain" for one label), else the default identity; null if none.
// A DNS name without its trailing dot (an absolute name is the same name).
inline std::string_view without_root(std::string_view name) noexcept {
    if (name.ends_with('.')) name.remove_suffix(1);
    return name;
}
// The name a client sends as server_name: without its trailing dot, nothing for an IP literal
// (RFC 6066 §3).
inline std::string_view sni_host(std::string_view name) noexcept {
    name = without_root(name);
    if (name.size() > 255 || (!name.empty() && (name.find(':') != name.npos || name.find_first_not_of("0123456789.") == name.npos)))
        return {};
    return name;
}
inline const credentials* select_identity(const engine_config& c, std::string_view requested) noexcept {
    requested = without_root(requested);
    if (!requested.empty()) {
        for (const auto& n : c.identities)
            if (n.identity && iequal(without_root(n.server_name), requested)) return &n.identity;
        if (const auto dot = requested.find('.'); dot != requested.npos && dot != 0)
            for (const auto& n : c.identities) {
                const auto configured = without_root(n.server_name);
                if (n.identity && configured.starts_with("*.") && iequal(configured.substr(1), requested.substr(dot)))
                    return &n.identity;
            }
    }
    return c.identity ? &c.identity : nullptr;
}
// What a ticket is bound to (#49): SHA-256 of the requested server_name (its length, then the name
// in ASCII lower case without its trailing dot; empty without server_name) and of everything that
// authenticates this listener for it: the leaf certificate of the identity it presents and its
// external PSK (its identity and a digest of its key), whichever it has. Both, when it has both: a
// ticket may come from a handshake authenticated either way, and rotating either credential must
// end the sessions it authenticated. A ticket resumes only under the same name and while those
// credentials are unchanged: another name, a name served by another identity or by none, a
// certificate renewed with listener::renew() or a new PSK get a full handshake. False if nothing
// authenticates the listener (no ticket then).
inline bool ticket_binding(const engine_config& c, std::string_view name, digest& out) noexcept {
    const auto* identity = select_identity(c, name);
    if (!identity && !c.psk) return false;
    name = without_root(name);
    sha256 h;
    const std::array<byte, 2> length{static_cast<byte>(name.size() >> 8), static_cast<byte>(name.size())};
    h.update(length);
    for (const char ch : name) {
        const std::array<byte, 1> b{static_cast<byte>(ch >= 'A' && ch <= 'Z' ? ch - 'A' + 'a' : ch)};
        h.update(b);
    }
    if (identity) {
        const std::array<byte, 1> kind{0}; // a certificate
        h.update(kind);
        const auto leaf = identity->leaf_certificate();
        const std::array<byte, 4> size{static_cast<byte>(leaf.size() >> 24), static_cast<byte>(leaf.size() >> 16),
                                       static_cast<byte>(leaf.size() >> 8), static_cast<byte>(leaf.size())};
        h.update(size);
        h.update(view(reinterpret_cast<const byte*>(leaf.data()), leaf.size()));
    }
    if (c.psk) {
        const std::array<byte, 1> kind{1}; // an external PSK
        h.update(kind);
        const std::array<byte, 2> size{static_cast<byte>(c.psk.identity.size() >> 8), static_cast<byte>(c.psk.identity.size())};
        h.update(size);
        h.update(bytes(c.psk.identity));
        const auto key = std::as_bytes(std::span(c.psk.key));
        h.update(hash(view(reinterpret_cast<const byte*>(key.data()), key.size())));
    }
    out = h.result();
    return true;
}
// Every identity of the configuration (the default one and the named ones) usable by engine E (#52).
template <class E>
bool credentials_usable(const engine_config& c) noexcept {
    return E::supports_credentials(c.identity) &&
           std::ranges::all_of(c.identities, [](const named_identity& n) { return E::supports_credentials(n.identity); });
}
inline bool has_identity(const engine_config& c) noexcept {
    return c.identity || std::ranges::any_of(c.identities, [](const named_identity& n) { return static_cast<bool>(n.identity); });
}
} // namespace detail

// [net.tls.engine.concept]
template <class E>
concept engine = std::constructible_from<E, std::shared_ptr<const engine_config>> &&
                 requires(E& e, const E& ce, const engine_config& config, std::size_t n, role r, bool b, const credentials& id) {
    // whether a client with this configuration can authenticate a server (secure by default: if
    // not, initiate() fails with errc::no_trust_policy before connecting)
    { E::can_authenticate_server(config) } noexcept -> std::same_as<bool>;
    // whether the engine can honour the allowed protocols, cipher suites, groups and signature
    // algorithms of the configuration (if not: unsupported_parameters, and not_supported for the
    // TAPS layer, which checks it before connecting or listening)
    { E::supports(config) } noexcept -> std::same_as<bool>;
    // whether a server with this configuration can authenticate the certificate it asks clients
    // for (#48): if not, listen() fails with errc::no_trust_policy
    { E::can_authenticate_client(config) } noexcept -> std::same_as<bool>;
    // whether the engine can present these credentials (#52: the key type, a hardware signer);
    // empty credentials are always accepted. If not, listen() and initiate() fail with
    // errc::invalid_credentials, and the engine itself when its role is set
    { E::supports_credentials(id) } noexcept -> std::same_as<bool>;
    // role, fixed before the handshake: false if the engine does not support it
    { e.set_role(r) } noexcept -> std::same_as<bool>;
    // transport -> engine
    { e.receive_buffer() } noexcept -> std::same_as<std::span<std::byte>>;
    { e.received(n) } noexcept;
    { e.received_eof() } noexcept;
    // engine -> transport
    { e.send_buffer() } noexcept -> std::same_as<std::span<const std::byte>>;
    { e.sent(n) } noexcept;
    // engine -> application
    { e.read_buffer() } noexcept -> std::same_as<std::span<const std::byte>>;
    { e.consume(n) } noexcept;
    // application -> engine
    { e.write_buffer() } noexcept -> std::same_as<std::span<std::byte>>;
    { e.commit(n) } noexcept;
    { e.shutdown() } noexcept;
    // trust: the handshake waits for the decision of the trust-verification sender
    { ce.trust_pending() } noexcept -> std::same_as<bool>;
    { e.verified(b) } noexcept;
    // identity (client, #47): the handshake waits for the identity-challenge sender
    { ce.identity_pending() } noexcept -> std::same_as<bool>;
    { ce.pending_identity_request() } noexcept -> std::same_as<identity_request>;
    { e.provide_identity(id) } noexcept;
    // state
    { ce.handshake_complete() } noexcept -> std::same_as<bool>;
    { ce.peer_closed() } noexcept -> std::same_as<bool>;
    { ce.failed() } noexcept -> std::same_as<bool>;
    { ce.error() } noexcept -> std::same_as<std::error_code>;
    { ce.alpn() } noexcept -> std::same_as<std::string_view>;
    { ce.role() } noexcept -> std::same_as<role>;
    // the peer's certificates (DER, leaf first), empty if it presented none
    { ce.peer_certificates() } noexcept -> std::same_as<std::span<const std::span<const std::byte>>>;
    // the server name of the handshake (#49): on a server, the one the client asked for (empty if
    // none); on a client, the one it sent
    { ce.requested_server_name() } noexcept -> std::same_as<std::string_view>;
    // more bytes from the peer are needed to make progress, and there is room for them
    { ce.wants_input() } noexcept -> std::same_as<bool>;
    // close_notify has been handed to the transport (send_buffer drained)
    { ce.close_sent() } noexcept -> std::same_as<bool>;
    // what the handshake negotiated (none before it completes, or when the engine cannot tell)
    { ce.negotiated_version() } noexcept -> std::same_as<protocol_version>;
    { ce.negotiated_cipher_suite() } noexcept -> std::same_as<cipher_suite>;
    { ce.negotiated_group() } noexcept -> std::same_as<named_group>;
    // the handshake resumed a session or used an external PSK (#46)
    { ce.resumed() } noexcept -> std::same_as<bool>;
};

// [net.tls.builtin_engine]
// RecordLimit: the largest plaintext of a record this engine receives (advertised to the peer with
// the record_size_limit extension, RFC 8449) and sends. HandshakeLimit: the largest handshake
// message it accepts (a ClientHello, the server's Certificate). Both size the buffers that are part
// of the engine; builtin_engine uses the configured values (STDNET_TLS_MAX_RECORD and
// STDNET_TLS_MAX_HANDSHAKE).
template <std::size_t RecordLimit, std::size_t HandshakeLimit>
class basic_builtin_engine {
    static_assert(RecordLimit >= 512 && RecordLimit <= detail::max_plaintext, "record limit: 512 to 16384 bytes");
    static_assert(HandshakeLimit >= 2048 && HandshakeLimit <= 16384, "handshake message limit: 2048 to 16384 bytes");

public:
    static constexpr std::size_t max_record = RecordLimit;
    // A protected record within the advertised limit; unprotected records (a ClientHello, a
    // ServerHello) are not subject to the limit (RFC 8449 §4): they may carry a whole handshake
    // message up to HandshakeLimit.
    static constexpr std::size_t max_input_record =
        RecordLimit == detail::max_plaintext ? detail::max_ciphertext : std::max(RecordLimit + detail::record_overhead, HandshakeLimit);
    static constexpr std::size_t input_capacity = detail::record_header + max_input_record;
    static constexpr std::size_t output_capacity = detail::record_header + RecordLimit + 256;
    static constexpr std::size_t max_handshake_message = HandshakeLimit; // ClientHello, server Certificate
    static constexpr std::size_t max_early_data = 64 * 1024;            // offered 0-RTT data skipped
    static constexpr std::size_t max_chain = 16;                        // certificates accepted from a server

    explicit basic_builtin_engine(std::shared_ptr<const engine_config> config) noexcept : config_(std::move(config)) {}
    basic_builtin_engine(const basic_builtin_engine&) = delete;
    basic_builtin_engine& operator=(const basic_builtin_engine&) = delete;

    // The built-in engine does no Web PKI validation: a client needs a pinned certificate or a
    // trust-verification sender.
    static bool can_authenticate_server(const engine_config& c) noexcept {
        return !c.pinned_certificates.empty() || static_cast<bool>(c.verify_trust) || static_cast<bool>(c.psk);
    }

    // ECDSA P-256 keys only (#52), in memory or behind a hardware signer.
    static bool supports_credentials(const credentials& c) noexcept { return !c || c.key() == key_type::ecdsa_p256; }

    // Client certificates (#48): pins and/or the trust-verification sender (no path validation).
    static bool can_authenticate_client(const engine_config& c) noexcept {
        return c.client_auth == client_authentication::none || !c.pinned_certificates.empty() || static_cast<bool>(c.verify_trust);
    }

    // Its only protocol, suite, group and signature scheme must be allowed (#45).
    static bool supports(const engine_config& c) noexcept {
        return detail::allows(c.protocols, protocol_version::tls1_3) &&
               (c.cipher_suites.empty() || std::ranges::any_of(c.cipher_suites, [](cipher_suite s) { return supported_suite(s); })) &&
               (c.groups.empty() || std::ranges::any_of(c.groups, [](named_group g) { return supported_group(static_cast<unsigned>(g)); })) &&
               // At least one scheme that signs a TLS 1.3 CertificateVerify (rsa_pkcs1_sha256 alone
               // covers certificates only, RFC 8446 §4.2.3).
               (c.signature_algorithms.empty() || detail::allows(c.signature_algorithms, signature_scheme::ecdsa_secp256r1_sha256) ||
                detail::allows(c.signature_algorithms, signature_scheme::rsa_pss_rsae_sha256)) &&
               // It signs with ECDSA P-256 only: an identity to present needs that scheme allowed.
               (!detail::has_identity(c) || detail::allows(c.signature_algorithms, signature_scheme::ecdsa_secp256r1_sha256));
    }

    // x25519 and secp256r1 (#51).
    static constexpr bool supported_group(unsigned g) noexcept { return g == detail::group || g == detail::group_p256; }
    // ECDSA P-256 (signing and verification), RSA-PSS and PKCS#1 v1.5 with SHA-256 (verification, #51).
    static constexpr bool supported_scheme(unsigned s) noexcept {
        return s == detail::signature_scheme || s == detail::rsa_pss_scheme || s == detail::rsa_pkcs1_scheme;
    }

    // ChaCha20-Poly1305 and AES-128-GCM (#50), both with SHA-256.
    static constexpr bool supported_suite(cipher_suite s) noexcept {
        return s == cipher_suite::chacha20_poly1305_sha256 || s == cipher_suite::aes_128_gcm_sha256;
    }

    // Fixes the role; a client queues its ClientHello. Repeating the same role is accepted.
    bool set_role(tls::role r) noexcept {
        if (role_chosen_) return r == role_;
        role_chosen_ = true;
        role_ = r;
        if (config_ && !supports(*config_)) {
            state_ = state::wait_hello; // a state that can fail
            fail(errc::unsupported_parameters, false);
            return true;
        }
        if (r == tls::role::server) {
            state_ = state::wait_hello;
            if (!config_ || (!detail::has_identity(*config_) && !config_->psk)) fail(errc::no_local_identity, false);
            else if (!detail::credentials_usable<basic_builtin_engine>(*config_)) fail(errc::invalid_credentials, false);
            else if (!can_authenticate_client(*config_)) fail(errc::no_trust_policy, false);
        } else if (config_ && !supports_credentials(config_->identity)) {
            state_ = state::wait_server_hello; // a state that can fail
            fail(errc::invalid_credentials, false);
        } else if (!config_ || !can_authenticate_server(*config_)) {
            // Secure by default: with no way to authenticate the server, no handshake.
            fail(errc::no_trust_policy, false);
        } else {
            send_client_hello();
        }
        return true;
    }

    // ---- transport -> engine
    std::span<std::byte> receive_buffer() noexcept {
        if (state_ == state::idle || state_ == state::failed || eof_) return {};
        return std::as_writable_bytes(std::span(in_).subspan(in_end_));
    }
    void received(std::size_t n) noexcept {
        in_end_ += n;
        process();
    }
    void received_eof() noexcept {
        eof_ = true;
        if (state_ == state::failed) return;
        if (state_ != state::established || !peer_closed_) fail(errc::truncated_stream, false);
    }

    // ---- engine -> transport
    std::span<const std::byte> send_buffer() noexcept {
        fill_output();
        return std::as_bytes(std::span(out_).subspan(out_begin_, out_end_ - out_begin_));
    }
    void sent(std::size_t n) noexcept {
        out_begin_ += n;
        if (out_begin_ == out_end_) out_begin_ = out_end_ = 0;
    }

    // ---- engine -> application: decrypted application data
    std::span<const std::byte> read_buffer() const noexcept {
        return std::as_bytes(std::span(in_).subspan(app_begin_, app_end_ - app_begin_));
    }
    void consume(std::size_t n) noexcept {
        app_begin_ += n;
        if (app_begin_ == app_end_) {
            app_begin_ = app_end_ = 0;
            process(); // records received behind the one just delivered
        }
    }

    // ---- application -> engine: plaintext of one record, sealed in place by commit()
    std::span<std::byte> write_buffer() noexcept {
        if (state_ != state::established || close_queued_ || flight_index_ != flight_count_) return {};
        // Update a key that reached its usage limit (AES-128-GCM, #50) before the next application
        // record; the answer to the peer's request normally left already, from fill_output().
        while (update_requests_ != 0 || write_.needs_update())
            if (!update_key()) return {};
        const auto free = output_capacity - out_end_;
        constexpr auto overhead = detail::record_header + detail::record_overhead;
        if (free <= overhead) return {};
        const auto size = std::min(send_limit(), free - overhead);
        return std::as_writable_bytes(std::span(out_).subspan(out_end_ + detail::record_header, size));
    }
    void commit(std::size_t n) noexcept {
        if (n == 0 || state_ != state::established) return;
        std::size_t size = 0;
        if (auto e = write_.seal(detail::application_data, std::span(out_).subspan(out_end_), n, size); e != detail::no_error)
            return fail(e, false);
        out_end_ += size;
    }

    // Queues close_notify after the data already committed. Data written afterwards is refused.
    void shutdown() noexcept {
        if (state_ == state::failed || close_queued_) return;
        close_queued_ = true;
        flight_count_ = flight_index_ = flight_offset_ = 0; // nothing more of an unfinished handshake
    }

    // ---- trust: the peer is authenticated (the server; on a server, the client's certificate,
    // #48), the trust-verification sender decides
    bool trust_pending() const noexcept { return state_ == state::wait_trust; }
    void verified(bool accepted) noexcept {
        if (state_ != state::wait_trust) return;
        if (!accepted) return fail(errc::certificate_unknown);
        if (role_ == tls::role::server) state_ = state::wait_finished; // the client's Finished
        else finish_client_handshake();
        process(); // records received behind
    }

    // ---- identity (client, #47): the server asked for a certificate, the challenge decides
    bool identity_pending() const noexcept { return state_ == state::wait_identity; }
    identity_request pending_identity_request() const noexcept {
        return {config_ ? std::string_view(config_->server_name) : std::string_view{},
                std::span(request_schemes_.data(), request_scheme_count_), std::span(request_ca_spans_.data(), request_ca_count_)};
    }
    void provide_identity(const credentials& identity) noexcept {
        if (state_ != state::wait_identity) return;
        client_identity_ = identity;
        identity_decided_ = true;
        state_ = state::wait_server_finished; // finish_client_handshake() moves on
        finish_client_handshake();
        process(); // records the server sent after its Finished
    }

    // ---- state
    bool handshake_complete() const noexcept { return state_ == state::established; }
    // close_notify received and every byte before it consumed: read side at its authenticated end.
    bool peer_closed() const noexcept { return peer_closed_ && app_begin_ == app_end_; }
    bool failed() const noexcept { return state_ == state::failed; }
    bool close_sent() const noexcept { return close_written_ && out_begin_ == out_end_; }
    std::error_code error() const noexcept { return state_ == state::failed ? make_error_code(error_) : std::error_code{}; }
    std::string_view alpn() const noexcept {
        return selected_alpn_ < 0 ? std::string_view{} : std::string_view(config_->alpn[static_cast<std::size_t>(selected_alpn_)]);
    }
    tls::role role() const noexcept { return role_; }
    std::span<const std::span<const std::byte>> peer_certificates() const noexcept { return {chain_.data(), chain_count_}; }
    protocol_version negotiated_version() const noexcept {
        return handshake_complete() ? protocol_version::tls1_3 : protocol_version::none;
    }
    cipher_suite negotiated_cipher_suite() const noexcept {
        return handshake_complete() ? static_cast<cipher_suite>(suite_) : cipher_suite::none;
    }
    named_group negotiated_group() const noexcept {
        return handshake_complete() ? static_cast<named_group>(group_) : named_group::none;
    }
    bool resumed() const noexcept { return resumed_ && handshake_complete(); }
    std::string_view requested_server_name() const noexcept {
        if (role_ == tls::role::client) return config_ ? sni_name(config_->server_name) : std::string_view{};
        return {requested_name_.data(), requested_name_size_};
    }
    // The engine needs bytes from the peer to make progress (and has room for them).
    bool wants_input() const noexcept {
        return state_ != state::idle && state_ != state::failed && state_ != state::wait_trust && state_ != state::wait_identity && !eof_ &&
               app_begin_ == app_end_ && !peer_closed_ && in_end_ != input_capacity;
    }

private:
    using byte = detail::byte;
    using view = detail::view;
    enum class state : unsigned char {
        idle, // no role yet
        // server
        wait_hello,
        wait_second_hello,
        wait_finished,
        wait_client_certificate, // #48
        wait_client_verify,
        // client
        wait_server_hello,
        wait_extensions,
        wait_certificate_or_request,
        wait_certificate,
        wait_verify,
        wait_server_finished,
        wait_trust,
        wait_identity, // the identity-challenge sender decides what to present (#47)
        // both
        established,
        failed
    };

    // A handshake message to send, possibly over several records.
    struct segment {
        const byte* data;
        std::size_t size;
        byte type;
        bool encrypted;
        bool install_application_keys; // after its last record: this side's application keys
    };

    void fail(errc e, bool send_alert = true) noexcept {
        if (state_ == state::failed) return;
        state_ = state::failed;
        error_ = e;
        flight_count_ = flight_index_ = flight_offset_ = 0;
        app_begin_ = app_end_ = 0;
        auto value = static_cast<int>(e);
        if (e == errc::entropy_unavailable || e == errc::no_local_identity) value = static_cast<int>(errc::internal_error);
        if (send_alert && value < 256 && !close_written_) pending_alert_ = static_cast<byte>(value);
    }

    // ---- input

    void process() noexcept {
        while (state_ != state::failed && state_ != state::wait_trust && state_ != state::wait_identity && app_begin_ == app_end_) {
            const auto available = in_end_ - in_begin_;
            if (available < detail::record_header) break;
            const view header(in_.data() + in_begin_, detail::record_header);
            const bool encrypted = read_encrypted_ || early_skip_ != 0;
            detail::record_header_info info;
            if (auto e = detail::parse_record_header(header, encrypted, info, max_input_record); e != detail::no_error) return fail(e);
            if (available < detail::record_header + info.size) break;
            const std::span<byte> payload(in_.data() + in_begin_ + detail::record_header, info.size);
            in_begin_ += detail::record_header + info.size;
            on_record(info.type, header, payload);
        }
        compact();
    }

    void compact() noexcept {
        if (app_begin_ != app_end_ || in_begin_ == 0) return;
        const auto n = in_end_ - in_begin_;
        std::copy_n(in_.data() + in_begin_, n, in_.data());
        in_begin_ = 0;
        in_end_ = n;
    }

    void on_record(byte type, view header, std::span<byte> payload) noexcept {
        // RFC 8446 appendix D.4: a peer may send this compatibility record at any time after the
        // first ClientHello and before its Finished; each one is dropped.
        if (type == detail::change_cipher_spec) {
            if (state_ != state::wait_hello && state_ != state::established && payload.size() == 1 && payload[0] == 1) return;
            return fail(errc::unexpected_message);
        }
        if (!read_encrypted_) {
            if (type == detail::application_data && early_skip_ != 0) return skip_early(payload.size());
            early_skip_ = 0; // rejected early data can only precede a ClientHello
            if (type == detail::alert) return on_alert(payload);
            if (type != detail::handshake_record) return fail(errc::unexpected_message);
            return on_handshake_fragment(payload);
        }
        // Protected states. A plaintext alert: the peer failed on our flight.
        if (type == detail::alert && state_ != state::established) return on_alert(payload);
        if (type != detail::application_data) return fail(errc::unexpected_message);
        byte inner = 0;
        std::size_t size = 0;
        if (auto e = read_.open(header, payload, inner, size, RecordLimit); e != detail::no_error) {
            if (e == errc::bad_record_mac && early_skip_ != 0) return skip_early(payload.size());
            return fail(e);
        }
        early_skip_ = 0;
        const auto plaintext = payload.first(size);
        // RFC 8446 §5.4: a protected Handshake or Alert record with empty content is unexpected_message
        // (tlsfuzzer's empty-alert, #53).
        if (plaintext.empty() && (inner == detail::handshake_record || inner == detail::alert)) return fail(errc::unexpected_message);
        if (state_ != state::established) {
            if (inner == detail::handshake_record) return on_handshake_fragment(plaintext);
            if (inner == detail::alert) return on_alert(plaintext);
            return fail(errc::unexpected_message);
        }
        on_established_record(inner, plaintext);
    }

    void skip_early(std::size_t size) noexcept {
        const auto wire = size + detail::record_header;
        if (wire > early_skip_) return fail(errc::unexpected_message);
        early_skip_ -= wire;
    }

    void on_alert(view body) noexcept {
        if (body.size() != 2) return fail(errc::decode_error);
        if (body[1] == static_cast<byte>(errc::user_canceled)) return note_skipped();
        if (body[1] == 0 && state_ == state::established) {
            if (hs_size_ != 0) return fail(errc::unexpected_message);
            peer_closed_ = true;
            return;
        }
        // A fatal alert (or close_notify during the handshake): no reply.
        fail(body[1] == 0 ? errc::truncated_stream : static_cast<errc>(body[1]), false);
    }

    void note_skipped() noexcept {
        // Bounds the work an attacker can cause with empty records, warnings, tickets and key updates.
        if (++skipped_ > 32) fail(errc::unexpected_message);
    }

    void on_established_record(byte inner, std::span<byte> plaintext) noexcept {
        if (peer_closed_) return fail(errc::unexpected_message); // nothing may follow close_notify
        if (inner == detail::alert) {
            if (hs_size_ != 0) return fail(errc::unexpected_message);
            return on_alert(plaintext);
        }
        if (inner == detail::handshake_record) {
            note_skipped();
            return on_handshake_fragment(plaintext); // KeyUpdate, NewSessionTicket
        }
        if (inner != detail::application_data || hs_size_ != 0) return fail(errc::unexpected_message);
        if (plaintext.empty()) return note_skipped();
        skipped_ = 0;
        app_begin_ = static_cast<std::size_t>(plaintext.data() - in_.data());
        app_end_ = app_begin_ + plaintext.size();
    }

    // Handshake messages may span records, and a record may carry several of them; none may span a
    // key change (RFC 8446 §5.1).
    void on_handshake_fragment(view input) noexcept {
        if (input.empty()) return fail(errc::decode_error);
        const auto take = [&](std::size_t wanted) {
            const auto n = std::min(wanted, input.size());
            std::copy_n(input.data(), n, hs_.data() + hs_size_);
            hs_size_ += n;
            input = input.subspan(n);
        };
        while (!input.empty() && state_ != state::failed) {
            if (hs_size_ < 4) {
                take(4 - hs_size_);
                if (hs_size_ < 4) return;
            }
            const auto expected = 4 + (std::size_t{hs_[1]} << 16 | std::size_t{hs_[2]} << 8 | hs_[3]);
            if (expected > hs_.size()) return fail(errc::decode_error);
            take(expected - hs_size_);
            if (hs_size_ < expected) return;
            hs_size_ = 0;
            const bool key_change = on_handshake_message(view(hs_.data(), expected));
            if (key_change && !input.empty() && state_ != state::failed) return fail(errc::unexpected_message);
        }
    }

    // Returns true when the message ends a key epoch (nothing may follow it in the same record).
    bool on_handshake_message(view message) noexcept {
        switch (state_) {
        case state::wait_hello:
        case state::wait_second_hello: on_client_hello(message); return true;
        case state::wait_finished: on_finished(message); return true;
        case state::wait_client_certificate: on_certificate(message); return false;
        case state::wait_client_verify: on_certificate_verify(message); return false;
        case state::established: return on_post_handshake(message);
        case state::wait_server_hello: on_server_hello(message); return true;
        case state::wait_extensions: on_encrypted_extensions(message); return false;
        case state::wait_certificate_or_request:
            if (message[0] == 13) on_certificate_request(message);
            else on_certificate(message);
            return false;
        case state::wait_certificate: on_certificate(message); return false;
        case state::wait_verify: on_certificate_verify(message); return false;
        case state::wait_server_finished: on_server_finished(message); return true;
        default: fail(errc::unexpected_message); return true;
        }
    }

    // The body of a handshake message of the given type, or a failed reader.
    detail::reader body_of(view message, byte type) noexcept {
        detail::reader header{message};
        if (header.number(1) != type) {
            fail(errc::unexpected_message);
            return {{}, true};
        }
        detail::reader body{header.vector(3)};
        if (!header.end()) {
            fail(errc::decode_error);
            return {{}, true};
        }
        return body;
    }

    bool on_post_handshake(view message) noexcept {
        if (message[0] == 4 && role_ == tls::role::client) { // NewSessionTicket
            keep_ticket(message);
            return false;
        }
        auto body = body_of(message, 24);                                  // KeyUpdate
        if (failed()) return true;
        const auto request = body.number(1);
        if (!body.end()) {
            fail(errc::decode_error);
            return true;
        }
        if (request > 1) {
            fail(errc::illegal_parameter);
            return true;
        }
        read_secret_ = {detail::expand_label(read_secret_, "traffic upd")};
        read_.install(read_secret_);
        // One answer per request (tlsfuzzer's keyupdate script expects as many, #53); saturates.
        if (request == 1 && update_requests_ != 0xffff) ++update_requests_;
        return true;
    }

    // ---- server handshake

    void on_client_hello(view message) noexcept {
        const bool retry = state_ == state::wait_second_hello;
        detail::client_hello hello;
        if (auto e = detail::parse_client_hello(message, retry, hello); e != detail::no_error) return fail(e);
        // The suite (#50): this server's order (the configured one, else ChaCha20-Poly1305 first),
        // the first the client offers; a second ClientHello repeats the first one's suites.
        if (!retry) {
            suite_ = 0;
            for (const auto s : suite_preference())
                if (detail::contains(hello.suites, 2, static_cast<unsigned>(s)) == 1) {
                    suite_ = static_cast<unsigned>(s);
                    break;
                }
            if (suite_ == 0) return fail(errc::handshake_failure);
            read_.use_suite(suite_);
            write_.use_suite(suite_);
        }
        if (!retry && hello.early_data) early_skip_ = max_early_data;
        if (!retry) {
            // The group (#51): the first of this server's order the client sent a share for, else
            // a HelloRetryRequest for the first of its order the client supports.
            group_ = 0;
            const auto groups = group_preference();
            for (const auto g : groups)
                if (!share_for(hello, g).empty()) {
                    group_ = g;
                    break;
                }
            if (group_ == 0) {
                for (const auto g : groups)
                    if (detail::contains(hello.groups, 2, g) == 1) {
                        group_ = g;
                        break;
                    }
                if (group_ == 0) return fail(errc::handshake_failure);
                return send_retry(message, hello);
            }
        }
        if (retry) {
            early_skip_ = 0;
            if (hello.invariant != first_invariant_ || share_for(hello, group_).empty() || hello.share_count != 1)
                return fail(errc::illegal_parameter);
        }
        respond(message, hello, retry);
    }

    void send_retry(view message, const detail::client_hello& hello) noexcept {
        first_invariant_ = hello.invariant;
        restart_transcript(message);
        scratch_.clear();
        if (!server_hello(hello.session, detail::retry_random, {})) return fail(errc::internal_error);
        transcript_.update(scratch_.span());
        queue({scratch_.data(), scratch_.size(), detail::handshake_record, false, false});
        if (!hello.session.empty()) queue({compatibility_ccs.data(), 1, detail::change_cipher_spec, false, false});
        state_ = state::wait_second_hello;
    }

    // The transcript restarts with message_hash(ClientHello1) (RFC 8446 §4.4.1).
    void restart_transcript(view first_hello) noexcept {
        const auto first = detail::hash(first_hello);
        std::array<byte, 4 + 32> message_hash{254, 0, 0, 32};
        std::ranges::copy(first, message_hash.begin() + 4);
        transcript_ = {};
        transcript_.update(message_hash);
    }

    void respond(view message, const detail::client_hello& hello, bool retry) noexcept {
        // The identity for the name the client asked for (#49), else the default one. A name longer
        // than any DNS name is refused rather than truncated (two such names would share a ticket).
        if (hello.server_name.size() > requested_name_.size()) return fail(errc::unrecognized_name);
        requested_name_size_ = hello.server_name.size();
        std::copy_n(hello.server_name.data(), requested_name_size_, requested_name_.begin());
        const auto* chosen = detail::select_identity(*config_, requested_server_name());
        const detail::identity* id = chosen ? chosen->native().get() : nullptr;
        // RFC 8449: the client's limit applies to every protected record of this server, from
        // EncryptedExtensions on; this server's own limit is answered only to a client that offered.
        if (hello.record_size_limit != 0) peer_limit_ = std::min<std::size_t>(hello.record_size_limit - 1, detail::max_plaintext);
        if (!hello.alpn.empty() && !config_->alpn.empty()) {
            selected_alpn_ = detail::select_alpn(hello.alpn, config_->alpn);
            if (selected_alpn_ < 0) return fail(errc::no_application_protocol);
        }
        // A pre-shared key (#46): the first identity this server knows, its binder checked over
        // the transcript and the ClientHello truncated before the binders (RFC 8446 §4.2.11.2).
        int psk_index = -1;
        detail::secret<> psk{};
        bool external = false;
        detail::digest binding{};
        const bool bindable = detail::ticket_binding(*config_, requested_server_name(), binding);
        if (hello.psk_count != 0 && hello.psk_dhe) {
            for (unsigned i = 0; i != hello.psk_count && psk_index < 0; ++i) {
                detail::offered_psk offer;
                if (!detail::psk_at(hello, i, offer)) return fail(errc::decode_error);
                if (config_->psk && std::ranges::equal(offer.identity, detail::bytes(config_->psk.identity))) {
                    external = true;
                    psk_index = static_cast<int>(i);
                } else if (config_->sessions && config_->client_auth == client_authentication::none && bindable &&
                           open_ticket(offer.identity, binding, psk)) {
                    // A ticket only under the name it was issued for, and only while this
                    // listener has an identity for that name (#49).
                    // A server asking for client certificates neither issues nor accepts tickets
                    // (#48): every connection authenticates its client, and `peer_certificates()`
                    // always holds it.
                    psk_index = static_cast<int>(i);
                }
                if (psk_index < 0) continue;
                const auto key = external ? std::as_bytes(std::span(config_->psk.key)) : std::as_bytes(std::span(psk));
                const auto early = early_secret({reinterpret_cast<const byte*>(key.data()), key.size()});
                const detail::secret<> binder_key{detail::expand_label(early, external ? "ext binder" : "res binder", detail::hash())};
                const detail::secret<> finished_key{detail::expand_label(binder_key, "finished")};
                auto truncated = transcript_;
                truncated.update(message.first(hello.binders_offset));
                const detail::secret<> expected{detail::hmac(finished_key, {truncated.result()})};
                if (offer.binder.size() != 32 || !detail::equal_secret(expected, offer.binder)) return fail(errc::decrypt_error);
                early_ = early;
            }
        }
        if (psk_index < 0 && !id) // a PSK-only server and no PSK agreed, or a name it has no identity for
            return fail(!config_->identities.empty() ? errc::unrecognized_name : errc::handshake_failure); // a name, or none, not served
        // No PSK agreed: the certificate signs, so the client must have offered its scheme (#53).
        if (psk_index < 0 && !hello.ecdsa) return fail(hello.signature_algorithms ? errc::handshake_failure : errc::missing_extension);
        resumed_ = psk_index >= 0;
        // Tickets only for the modes the client listed (RFC 8446 §4.2.9), and not when client
        // certificates are asked for (#48).
        tickets_allowed_ = hello.psk_dhe && config_->client_auth == client_authentication::none;
        if (!resumed_) early_ = early_secret(detail::zeros);
        transcript_.update(message);
        detail::digest random{};
        std::array<byte, detail::p256_share_size> public_key{};
        std::size_t public_size = 0;
        detail::secret<> scalar{}, shared{};
        if (!config_->random(std::as_writable_bytes(std::span(random))) || !new_key_share(group_, scalar, public_key, public_size))
            return fail(errc::entropy_unavailable);
        const bool agreed = shared_secret(group_, scalar, share_for(hello, group_), shared);
        detail::wipe(scalar.data(), scalar.size());
        if (!agreed) return fail(errc::illegal_parameter);

        scratch_.clear();
        const auto hello_at = scratch_.size();
        if (!server_hello(hello.session, random, view(public_key).first(public_size), psk_index)) return fail(errc::internal_error);
        const auto hello_size = scratch_.size() - hello_at;
        transcript_.update(view(scratch_.data() + hello_at, hello_size));

        const auto handshake_secret = derive_handshake_secret(early_, shared);
        const auto after_hello = transcript_.result();
        const detail::secret<> client_handshake{detail::expand_label(handshake_secret, "c hs traffic", after_hello)};
        const detail::secret<> server_handshake{detail::expand_label(handshake_secret, "s hs traffic", after_hello)};
        read_.install(client_handshake);
        read_encrypted_ = true;
        write_.install(server_handshake);

        // EncryptedExtensions
        const auto extensions_at = scratch_.size();
        {
            const auto protocol = alpn();
            const std::size_t alpn_size = protocol.empty() ? 0 : 2 + 2 + 2 + 1 + protocol.size();
            const std::size_t limit_size = hello.record_size_limit != 0 ? 2 + 2 + 2 : 0;
            scratch_.put(8, 1);
            scratch_.put(2 + alpn_size + limit_size, 3);
            scratch_.put(alpn_size + limit_size, 2);
            if (!protocol.empty()) {
                scratch_.put(16, 2);                   // application_layer_protocol_negotiation
                scratch_.put(2 + 1 + protocol.size(), 2);
                scratch_.put(1 + protocol.size(), 2);  // ProtocolNameList
                scratch_.vector(detail::bytes(protocol), 1);
            }
            if (limit_size != 0) {
                scratch_.put(28, 2); // record_size_limit (RFC 8449): content type included
                scratch_.put(2, 2);
                scratch_.put(RecordLimit + 1, 2);
            }
        }
        const auto extensions_size = scratch_.size() - extensions_at;
        transcript_.update(view(scratch_.data() + extensions_at, extensions_size));

        // CertificateRequest (#48): an empty context, the scheme this engine verifies. Not on a
        // PSK handshake (RFC 8446 §4.3.2).
        const auto request_at = scratch_.size();
        requested_client_certificate_ = !resumed_ && config_->client_auth != client_authentication::none;
        if (requested_client_certificate_) {
            const auto schemes = verify_schemes();
            scratch_.put(13, 1);
            scratch_.put(1 + 2 + 2 + 2 + 2 + 2 * schemes.size(), 3);
            scratch_.put(0, 1);                          // certificate_request_context
            scratch_.put(2 + 2 + 2 + 2 * schemes.size(), 2); // extensions
            scratch_.put(13, 2);                         // signature_algorithms
            scratch_.put(2 + 2 * schemes.size(), 2);
            scratch_.put(2 * schemes.size(), 2);
            for (const auto s : schemes) scratch_.put(s, 2);
            transcript_.update(view(scratch_.data() + request_at, scratch_.size() - request_at));
        }
        const auto request_size = scratch_.size() - request_at;

        // Certificate and CertificateVerify (RFC 8446 §4.4.3), unless a PSK authenticates.
        const auto verify_at = scratch_.size();
        if (!resumed_) {
            transcript_.update(id->certificate_message);
            detail::der_signature signature{};
            if (!detail::sign_with(*id, verify_content(server_context, transcript_.result()), signature)) return fail(errc::internal_error);
            scratch_.put(15, 1);
            scratch_.put(4 + signature.size, 3);
            scratch_.put(detail::signature_scheme, 2);
            scratch_.vector(signature.span(), 2);
        }
        const auto verify_size = scratch_.size() - verify_at;
        if (!resumed_) transcript_.update(view(scratch_.data() + verify_at, verify_size));

        // Finished
        const auto finished_at = scratch_.size();
        {
            const detail::secret<> finished_key{detail::expand_label(server_handshake, "finished")};
            scratch_.put(20, 1);
            scratch_.put(32, 3);
            scratch_.append(detail::hmac(finished_key, {transcript_.result()}));
        }
        transcript_.update(view(scratch_.data() + finished_at, 4 + 32));
        if (!scratch_.ok()) return fail(errc::internal_error);

        master_ = derive_master_secret(handshake_secret);
        const auto after_finished = transcript_.result();
        read_secret_ = {detail::expand_label(master_, "c ap traffic", after_finished)};
        write_secret_ = {detail::expand_label(master_, "s ap traffic", after_finished)};
        // The client's Finished covers its Certificate and CertificateVerify, if any (#48):
        // computed when it arrives.
        client_finished_key_ = {detail::expand_label(client_handshake, "finished")};

        queue({scratch_.data() + hello_at, hello_size, detail::handshake_record, false, false});
        if (!retry && !hello.session.empty()) queue({compatibility_ccs.data(), 1, detail::change_cipher_spec, false, false});
        queue({scratch_.data() + extensions_at, extensions_size, detail::handshake_record, true, false});
        if (request_size != 0) queue({scratch_.data() + request_at, request_size, detail::handshake_record, true, false});
        if (!resumed_) {
            queue({id->certificate_message.data(), id->certificate_message.size(), detail::handshake_record, true, false});
            queue({scratch_.data() + verify_at, verify_size, detail::handshake_record, true, false});
        }
        queue({scratch_.data() + finished_at, 4 + 32, detail::handshake_record, true, true});
        state_ = requested_client_certificate_ ? state::wait_client_certificate : state::wait_finished;
    }

    bool server_hello(view session, view random, view public_key, int psk_index = -1) noexcept {
        // ServerHello, or a HelloRetryRequest when public_key is empty (RFC 8446 §4.1.3, §4.1.4).
        const std::size_t key_share = public_key.empty() ? 2 : 2 + 2 + public_key.size();
        const std::size_t psk = psk_index >= 0 ? 4 + 2 : 0;
        const std::size_t extensions = 4 + 2 + 4 + key_share + psk;
        const std::size_t body = 2 + 32 + 1 + session.size() + 2 + 1 + 2 + extensions;
        scratch_.put(2, 1);
        scratch_.put(body, 3);
        scratch_.put(0x0303, 2);
        scratch_.append(random);
        scratch_.vector(session, 1);
        scratch_.put(suite_, 2);
        scratch_.put(0, 1);
        scratch_.put(extensions, 2);
        scratch_.put(43, 2); // supported_versions: TLS 1.3
        scratch_.put(2, 2);
        scratch_.put(0x0304, 2);
        scratch_.put(51, 2); // key_share
        scratch_.put(key_share, 2);
        scratch_.put(group_, 2);
        if (!public_key.empty()) scratch_.vector(public_key, 2);
        if (psk_index >= 0) { // pre_shared_key: the selected identity
            scratch_.put(41, 2);
            scratch_.put(2, 2);
            scratch_.put(static_cast<std::size_t>(psk_index), 2);
        }
        return scratch_.ok();
    }

    void on_finished(view message) noexcept {
        auto body = body_of(message, 20);
        if (failed()) return;
        const auto verification = body.take(32);
        if (!body.end()) return fail(errc::decode_error);
        const detail::secret<> expected{detail::hmac(client_finished_key_, {transcript_.result()})};
        if (!detail::equal_secret(expected, verification)) return fail(errc::decrypt_error);
        read_.install(read_secret_);
        state_ = state::established;
        // A ticket for the next connection (#46): the resumption secret covers the client's Finished.
        if (config_->sessions && tickets_allowed_) {
            transcript_.update(message);
            const detail::secret<> resumption{detail::expand_label(master_, "res master", transcript_.result())};
            issue_ticket(resumption);
        }
    }

    // ---- tickets (server, #46): name(16) || nonce(12) || ChaCha20-Poly1305(payload) || tag(16), the
    // payload being version(1) || issued_ms(8) || age_add(4) || psk(32) || binding(32: the
    // server_name and the identity, #49). The key is the cache's.

    static constexpr std::size_t ticket_payload = 1 + 8 + 4 + 32 + 32;
    static constexpr byte ticket_version = 2;
    static constexpr std::size_t ticket_size = 16 + 12 + ticket_payload + 16;

    void issue_ticket(view resumption) noexcept {
        detail::session_store::ticket_key key;
        const auto random = [this](auto out) { return config_->random(std::as_writable_bytes(out)); };
        std::array<byte, 4> age_add{};
        detail::nonce iv{};
        if (!config_->sessions->encryption_key(random, key) || !random(std::span(age_add)) || !random(std::span(iv))) return;
        constexpr std::array<byte, 1> ticket_nonce{0};
        const detail::secret<> psk{detail::expand_label(resumption, "resumption", ticket_nonce)};
        std::array<byte, ticket_size> ticket{};
        std::memcpy(ticket.data(), key.name.data(), key.name.size());
        std::ranges::copy(iv, ticket.begin() + 16);
        auto payload = std::span(ticket).subspan(28, ticket_payload);
        payload[0] = ticket_version;
        const auto issued = detail::now_ms();
        for (unsigned i = 0; i != 8; ++i) payload[1 + i] = static_cast<byte>(issued >> (56 - 8 * i));
        std::ranges::copy(age_add, payload.begin() + 9);
        std::ranges::copy(psk, payload.begin() + 13);
        detail::digest binding{};
        if (!detail::ticket_binding(*config_, requested_server_name(), binding)) return; // no identity: no ticket
        std::ranges::copy(binding, payload.begin() + 45);
        detail::digest cipher_key{};
        std::memcpy(cipher_key.data(), key.secret.data(), cipher_key.size());
        detail::chacha_xor(cipher_key, iv, payload);
        const auto t = detail::poly_tag(cipher_key, iv, view(ticket).first(16), payload);
        std::ranges::copy(t, ticket.begin() + 28 + ticket_payload);
        detail::wipe(cipher_key.data(), cipher_key.size());
        // NewSessionTicket (RFC 8446 §4.6.1).
        const auto lifetime = static_cast<std::size_t>(config_->sessions->lifetime.count());
        ticket_message_.clear();
        ticket_message_.put(4, 1);
        ticket_message_.put(4 + 4 + 1 + ticket_nonce.size() + 2 + ticket.size() + 2, 3);
        ticket_message_.put(lifetime, 4);
        ticket_message_.append(age_add);
        ticket_message_.vector(ticket_nonce, 1);
        ticket_message_.vector(ticket, 2);
        ticket_message_.put(0, 2); // no extension (no early data)
        if (!ticket_message_.ok()) return;
        queue({ticket_message_.data(), ticket_message_.size(), detail::handshake_record, true, false});
    }

    // Decrypts and checks a ticket of this cache, issued under `name` (its binding); true with its PSK.
    bool open_ticket(view identity, const detail::digest& name, detail::secret<>& psk) noexcept {
        if (identity.size() != ticket_size) return false;
        detail::session_store::ticket_key key;
        if (!config_->sessions->decryption_key(std::as_bytes(identity.first(16)), key)) return false;
        std::array<byte, ticket_payload> payload{};
        std::ranges::copy(identity.subspan(28, ticket_payload), payload.begin());
        detail::nonce iv{};
        std::ranges::copy(identity.subspan(16, 12), iv.begin());
        detail::digest cipher_key{};
        std::memcpy(cipher_key.data(), key.secret.data(), cipher_key.size());
        const auto expected = detail::poly_tag(cipher_key, iv, identity.first(16), payload);
        bool authentic = detail::equal_secret(expected, identity.subspan(28 + ticket_payload, 16));
        STDNET_TLS_DECLASSIFY(&authentic, sizeof(authentic));
        if (!authentic) {
            detail::wipe(cipher_key.data(), cipher_key.size());
            return false;
        }
        detail::chacha_xor(cipher_key, iv, payload);
        detail::wipe(cipher_key.data(), cipher_key.size());
        std::uint64_t issued = 0;
        for (unsigned i = 0; i != 8; ++i) issued = issued << 8 | payload[1 + i];
        const auto lifetime_ms = static_cast<std::uint64_t>(config_->sessions->lifetime.count()) * 1000;
        const auto now = detail::now_ms();
        bool same_name = detail::equal_secret(view(payload).subspan(45, 32), name);
        STDNET_TLS_DECLASSIFY(&same_name, sizeof(same_name));
        const bool fresh = payload[0] == ticket_version && same_name && issued <= now + 60'000 && now - issued < lifetime_ms;
        if (fresh) std::ranges::copy(view(payload).subspan(13, 32), psk.begin());
        detail::wipe(payload.data(), payload.size());
        return fresh;
    }

    // ---- shared key schedule (RFC 8446 §7.1)

    static detail::secret<> early_secret(view psk) noexcept { return {detail::hmac(detail::zeros, {psk})}; }
    static detail::secret<> derive_handshake_secret(view early, view shared) noexcept {
        const detail::secret<> derived{detail::expand_label(early, "derived", detail::hash())};
        return {detail::hmac(derived, {shared})};
    }
    static detail::secret<> derive_master_secret(view handshake_secret) noexcept {
        const detail::secret<> salt{detail::expand_label(handshake_secret, "derived", detail::hash())};
        return {detail::hmac(salt, {detail::zeros})};
    }

    static constexpr std::string_view server_context = "TLS 1.3, server CertificateVerify";
    static constexpr std::string_view client_context = "TLS 1.3, client CertificateVerify";

    // The digest a CertificateVerify signs (RFC 8446 §4.4.3).
    static detail::digest verify_content(std::string_view context, const detail::digest& transcript) noexcept {
        detail::sha256 content;
        std::array<byte, 64> spaces;
        spaces.fill(0x20);
        content.update(spaces);
        content.update(detail::bytes(context));
        content.update(std::array<byte, 1>{0});
        content.update(transcript);
        return content.result();
    }

    // ---- client handshake

    // Keeps a ticket in the session cache (#46): blob = psk || age_add || received_ms || ticket.
    void keep_ticket(view message) noexcept {
        detail::reader header{message};
        header.number(1);
        detail::reader body{header.vector(3)};
        const auto lifetime = body.number(4);
        const auto age_add = body.number(4);
        const auto nonce = body.vector(1);
        const auto ticket = body.vector(2);
        body.vector(2); // extensions (early_data: 0-RTT is not supported)
        if (!header.end() || !body.end() || ticket.empty()) return fail(errc::decode_error);
        if (!config_->sessions || !have_resumption_ || lifetime == 0 || nonce.size() > 32) return;
        const auto name = sni_name(config_->server_name);
        if (name.empty() || ticket.size() > psk_identity_.size()) return;
        const detail::secret<> psk{detail::expand_label(resumption_, "resumption", nonce)};
        const auto now = detail::now_ms();
        const auto keep_for = std::min<std::uint64_t>(lifetime, static_cast<std::uint64_t>(config_->sessions->lifetime.count()));
#if defined(__cpp_exceptions) || defined(_CPPUNWIND)
        try {
#endif
            detail::cached_session s;
            s.server_name.assign(name);
            s.engine = 1;
            s.expires_ms = now + keep_for * 1000;
            s.blob.resize(44 + ticket.size());
            auto* out = reinterpret_cast<byte*>(s.blob.data());
            std::ranges::copy(psk, out);
            for (unsigned i = 0; i != 4; ++i) out[32 + i] = static_cast<byte>(age_add >> (24 - 8 * i));
            for (unsigned i = 0; i != 8; ++i) out[36 + i] = static_cast<byte>(now >> (56 - 8 * i));
            std::ranges::copy(ticket, out + 44);
            if (chain_count_ != 0) s.leaf.assign(chain_[0].begin(), chain_[0].end());
            config_->sessions->put(std::move(s));
#if defined(__cpp_exceptions) || defined(_CPPUNWIND)
        } catch (...) {
        }
#endif
    }

    // SNI carries a DNS name: not an IP literal (RFC 6066 §3), without the trailing dot.
    static std::string_view sni_name(std::string_view name) noexcept { return detail::sni_host(name); }

    void send_client_hello() noexcept {
        if (!config_->random(std::as_writable_bytes(std::span(client_random_))) ||
            !config_->random(std::as_writable_bytes(std::span(session_))))
            return fail(errc::entropy_unavailable, false);
        // One share, for this client's first group (#51); a server that prefers another one it
        // supports asks for it with a HelloRetryRequest.
        group_ = group_preference().front();
        if (!new_key_share(group_, scalar_, key_share_, key_share_size_)) return fail(errc::entropy_unavailable, false);
        choose_psk();
        scratch_.clear();
        if (!client_hello({})) return fail(errc::internal_error, false);
        transcript_.update(scratch_.span());
        queue({scratch_.data(), scratch_.size(), detail::handshake_record, false, false});
        state_ = state::wait_server_hello;
    }

    // The PSK this client offers (#46): its external PSK, else a ticket of its session cache for
    // this server, whose certificate still satisfies the pins.
    void choose_psk() noexcept {
        offer_ = psk_offer::none;
        if (config_->psk) {
            if (config_->psk.identity.size() > psk_identity_.size() || config_->psk.identity.empty()) return;
            std::ranges::copy(detail::bytes(config_->psk.identity), psk_identity_.begin());
            psk_identity_size_ = config_->psk.identity.size();
            const auto key = std::as_bytes(std::span(config_->psk.key));
            early_ = early_secret({reinterpret_cast<const byte*>(key.data()), key.size()});
            offer_ = psk_offer::external;
            return;
        }
        if (!config_->sessions || sni_name(config_->server_name).empty()) return;
        detail::cached_session cached;
#if defined(__cpp_exceptions) || defined(_CPPUNWIND)
        try {
#endif
            if (!config_->sessions->take(sni_name(config_->server_name), 1, cached)) return;
#if defined(__cpp_exceptions) || defined(_CPPUNWIND)
        } catch (...) {
            return;
        }
#endif
        // blob: psk(32) || age_add(4) || received_ms(8) || ticket
        if (cached.blob.size() <= 44 || cached.blob.size() - 44 > psk_identity_.size()) return;
        if (const auto& pins = config_->pinned_certificates; !pins.empty()) {
            const auto key = std::as_bytes(detail::certificate_public_key({reinterpret_cast<const byte*>(cached.leaf.data()), cached.leaf.size()}));
            if (key.empty() || !std::ranges::any_of(pins, [&](const certificate& c) { return std::ranges::equal(c.public_key_info(), key); }))
                return;
        }
        const auto* blob = reinterpret_cast<const byte*>(cached.blob.data());
        std::uint32_t age_add = 0;
        std::uint64_t received = 0;
        for (unsigned i = 0; i != 4; ++i) age_add = age_add << 8 | blob[32 + i];
        for (unsigned i = 0; i != 8; ++i) received = received << 8 | blob[36 + i];
        ticket_age_ = static_cast<std::uint32_t>(detail::now_ms() - received) + age_add;
        psk_identity_size_ = cached.blob.size() - 44;
        std::copy_n(blob + 44, psk_identity_size_, psk_identity_.begin());
        early_ = early_secret(view(blob, 32));
        detail::wipe(reinterpret_cast<byte*>(cached.blob.data()), cached.blob.size());
        // The session's certificate, for peer_certificates() if the server resumes it.
        if (cached.leaf.size() <= certificate_.size()) {
            std::copy_n(reinterpret_cast<const byte*>(cached.leaf.data()), cached.leaf.size(), certificate_.begin());
            resumed_leaf_size_ = cached.leaf.size();
        }
        offer_ = psk_offer::ticket;
    }

    // Writes a ClientHello into scratch_ (with the HelloRetryRequest's cookie, if any), and the
    // PSK binder last, over the transcript so far and the ClientHello truncated before the binders.
    bool client_hello(view cookie) noexcept {
        const auto name = sni_name(config_->server_name);
        std::size_t alpn_list = 0;
        for (const auto& p : config_->alpn) {
            if (p.empty() || p.size() > 255) return false;
            alpn_list += 1 + p.size();
        }
        // supported_groups, signature_algorithms, supported_versions, key_share, record_size_limit
        const auto groups = group_preference();
        const auto schemes = verify_schemes();
        std::size_t extensions = (4 + 2 + 2 * groups.size()) + (4 + 2 + 2 * schemes.size()) + 7 + (4 + 2 + 2 + 2 + key_share_size_) + 6;
        if (!name.empty()) extensions += 4 + 2 + 1 + 2 + name.size();
        if (alpn_list != 0) extensions += 4 + 2 + alpn_list;
        if (!cookie.empty()) extensions += 4 + 2 + cookie.size();
        const std::size_t binders = 2 + 1 + 32;
        // psk_key_exchange_modes whenever a PSK is offered or tickets are wanted: a server sends
        // tickets only for the modes a client lists (RFC 8446 §4.2.9).
        const bool modes = offer_ != psk_offer::none || config_->sessions;
        if (modes) extensions += 6;
        if (offer_ != psk_offer::none) extensions += 4 + 2 + 2 + psk_identity_size_ + 4 + binders;
        if (extensions > 0xffff) return false;
        const auto suites = suite_preference(); // #50
        scratch_.put(1, 1);
        scratch_.put(2 + 32 + 1 + session_.size() + 2 + 2 * suites.size() + 1 + 1 + 2 + extensions, 3);
        scratch_.put(0x0303, 2);
        scratch_.append(client_random_);
        scratch_.vector(session_, 1); // middlebox compatibility mode (RFC 8446 appendix D.4)
        scratch_.put(2 * suites.size(), 2);
        for (const auto s : suites) scratch_.put(static_cast<unsigned>(s), 2);
        scratch_.put(1, 1);
        scratch_.put(0, 1);
        scratch_.put(extensions, 2);
        if (!name.empty()) { // server_name
            scratch_.put(0, 2);
            scratch_.put(2 + 1 + 2 + name.size(), 2);
            scratch_.put(1 + 2 + name.size(), 2);
            scratch_.put(0, 1); // host_name
            scratch_.vector(detail::bytes(name), 2);
        }
        scratch_.put(10, 2); // supported_groups
        scratch_.put(2 + 2 * groups.size(), 2);
        scratch_.put(2 * groups.size(), 2);
        for (const auto g : groups) scratch_.put(g, 2);
        scratch_.put(13, 2); // signature_algorithms
        scratch_.put(2 + 2 * schemes.size(), 2);
        scratch_.put(2 * schemes.size(), 2);
        for (const auto s : schemes) scratch_.put(s, 2);
        scratch_.put(43, 2); // supported_versions
        scratch_.put(3, 2);
        scratch_.put(2, 1);
        scratch_.put(0x0304, 2);
        scratch_.put(51, 2); // key_share
        scratch_.put(2 + 2 + 2 + key_share_size_, 2);
        scratch_.put(2 + 2 + key_share_size_, 2);
        scratch_.put(group_, 2);
        scratch_.vector(view(key_share_).first(key_share_size_), 2);
        scratch_.put(28, 2); // record_size_limit (RFC 8449): content type included
        scratch_.put(2, 2);
        scratch_.put(RecordLimit + 1, 2);
        if (alpn_list != 0) { // application_layer_protocol_negotiation
            scratch_.put(16, 2);
            scratch_.put(2 + alpn_list, 2);
            scratch_.put(alpn_list, 2);
            for (const auto& p : config_->alpn) scratch_.vector(detail::bytes(p), 1);
        }
        if (!cookie.empty()) {
            scratch_.put(44, 2);
            scratch_.put(2 + cookie.size(), 2);
            scratch_.vector(cookie, 2);
        }
        if (modes) {
            scratch_.put(45, 2); // psk_key_exchange_modes: psk_dhe_ke only (forward secrecy)
            scratch_.put(2, 2);
            scratch_.put(1, 1);
            scratch_.put(1, 1);
        }
        if (offer_ != psk_offer::none) {
            scratch_.put(41, 2); // pre_shared_key: last (RFC 8446 §4.2.11)
            scratch_.put(2 + 2 + psk_identity_size_ + 4 + binders, 2);
            scratch_.put(2 + psk_identity_size_ + 4, 2);
            scratch_.vector(view(psk_identity_.data(), psk_identity_size_), 2);
            scratch_.put(offer_ == psk_offer::ticket ? ticket_age_ : 0, 4);
            const auto truncated_size = scratch_.size();
            scratch_.put(binders - 2, 2);
            scratch_.put(32, 1);
            scratch_.append(detail::zeros);
            if (!scratch_.ok()) return false;
            const detail::secret<> binder_key{
                detail::expand_label(early_, offer_ == psk_offer::external ? "ext binder" : "res binder", detail::hash())};
            const detail::secret<> finished_key{detail::expand_label(binder_key, "finished")};
            auto truncated = transcript_;
            truncated.update(view(scratch_.data(), truncated_size));
            const auto binder = detail::hmac(finished_key, {truncated.result()});
            std::ranges::copy(binder, scratch_.data() + scratch_.size() - 32);
        }
        sent_sni_ = !name.empty();
        return scratch_.ok();
    }

    // The previous flight points into scratch_: it must be on its way before scratch_ is reused.
    // A peer that answers a flight it cannot have received yet is out of order.
    bool flight_drained() noexcept {
        if (flight_index_ == flight_count_ && out_begin_ == out_end_) return true;
        fail(errc::unexpected_message);
        return false;
    }

    void on_server_hello(view message) noexcept {
        auto hello = body_of(message, 2);
        if (failed()) return;
        const auto legacy_version = hello.number(2);
        const auto random = hello.take(32);
        const auto session = hello.vector(1);
        const auto suite = hello.number(2);
        const auto compression = hello.number(1);
        detail::reader extensions{hello.vector(2)};
        if (!hello.end()) return fail(errc::decode_error);
        const bool retry = std::ranges::equal(random, detail::retry_random);

        bool version = false, unknown = false;
        unsigned seen = 0; // bit 0: supported_versions, 1: key_share, 2: cookie, 3: pre_shared_key
        unsigned selected_group = 0, selected_psk = 0;
        view share, cookie;
        while (!extensions.empty()) {
            const auto kind = extensions.number(2);
            detail::reader data{extensions.vector(2)};
            if (!extensions.ok()) return fail(errc::decode_error);
            const unsigned bit = kind == 43                                          ? 1u
                                 : kind == 51                                        ? 2u
                                 : kind == 44 && retry                               ? 4u
                                 : kind == 41 && !retry && offer_ != psk_offer::none ? 8u
                                                                                     : 0u;
            if (bit == 0) {
                unknown = true;
                continue;
            }
            if (seen & bit) return fail(errc::illegal_parameter);
            seen |= bit;
            if (kind == 43) {
                version = data.number(2) == 0x0304;
            } else if (kind == 51) {
                selected_group = data.number(2);
                if (!retry) share = data.vector(2);
            } else if (kind == 41) {
                selected_psk = data.number(2);
            } else {
                cookie = data.vector(2);
                if (cookie.empty()) return fail(errc::decode_error);
            }
            if (!data.end()) return fail(errc::decode_error);
        }
        // A TLS 1.2 (or older) server answers without supported_versions.
        if (!version || legacy_version != 0x0303) return fail(errc::protocol_version);
        if (unknown) return fail(errc::unsupported_extension);
        // A suite this client offered; the one of a HelloRetryRequest is kept (RFC 8446 §4.1.4).
        const auto offered = suite_preference();
        if (!std::ranges::equal(session, session_) || compression != 0 ||
            std::ranges::find(offered, static_cast<cipher_suite>(suite)) == offered.end() || (suite_ != 0 && suite != suite_))
            return fail(errc::illegal_parameter);
        suite_ = suite;
        read_.use_suite(suite_);
        write_.use_suite(suite_);

        if (retry) {
            // A HelloRetryRequest asks for another group this client offered (#51), or adds a
            // cookie; one that would change nothing is refused (RFC 8446 §4.1.4).
            const bool new_group = (seen & 2) != 0;
            const auto offered_groups = group_preference();
            if (retried_ || (new_group && (selected_group == group_ ||
                                           std::ranges::find(offered_groups, selected_group) == offered_groups.end())) ||
                (!new_group && cookie.empty()))
                return fail(errc::illegal_parameter);
            if (!flight_drained()) return;
            retried_ = true;
            if (new_group) {
                group_ = selected_group;
                if (!new_key_share(group_, scalar_, key_share_, key_share_size_)) return fail(errc::entropy_unavailable);
            }
            const auto first = transcript_.result();
            std::array<byte, 4 + 32> message_hash{254, 0, 0, 32};
            std::ranges::copy(first, message_hash.begin() + 4);
            transcript_ = {};
            transcript_.update(message_hash);
            transcript_.update(message);
            scratch_.clear();
            if (!client_hello(cookie)) return fail(errc::internal_error);
            transcript_.update(scratch_.span());
            queue({compatibility_ccs.data(), 1, detail::change_cipher_spec, false, false});
            ccs_sent_ = true;
            queue({scratch_.data(), scratch_.size(), detail::handshake_record, false, false});
            return;
        }
        if (!(seen & 2)) return fail(errc::missing_extension);
        // The server resumed the offered session or accepted the external PSK (#46).
        if (seen & 8) {
            if (selected_psk != 0) return fail(errc::illegal_parameter); // one identity offered
            resumed_ = true;
        } else {
            early_ = early_secret(detail::zeros);
            resumed_leaf_size_ = 0;
        }
        if (selected_group != group_) return fail(errc::illegal_parameter);
        detail::secret<> shared{};
        const bool agreed = shared_secret(group_, scalar_, share, shared);
        detail::wipe(scalar_.data(), scalar_.size());
        if (!agreed) return fail(errc::illegal_parameter);
        transcript_.update(message);

        handshake_secret_ = derive_handshake_secret(early_, shared);
        const auto after_hello = transcript_.result();
        client_handshake_ = {detail::expand_label(handshake_secret_, "c hs traffic", after_hello)};
        const detail::secret<> server_handshake{detail::expand_label(handshake_secret_, "s hs traffic", after_hello)};
        server_finished_key_ = {detail::expand_label(server_handshake, "finished")};
        read_.install(server_handshake);
        read_encrypted_ = true;
        write_.install(client_handshake_);
        alerts_encrypted_ = true; // the server now reads with the client's handshake keys
        state_ = state::wait_extensions;
    }

    void on_encrypted_extensions(view message) noexcept {
        auto body = body_of(message, 8);
        if (failed()) return;
        detail::reader extensions{body.vector(2)};
        if (!body.end()) return fail(errc::decode_error);
        unsigned seen = 0; // bit 0: server_name, 1: supported_groups, 2: ALPN, 3: record_size_limit
        while (!extensions.empty()) {
            const auto kind = extensions.number(2);
            detail::reader data{extensions.vector(2)};
            if (!extensions.ok()) return fail(errc::decode_error);
            // A server answers only the extensions the client offered (RFC 8446 §4.2).
            const unsigned bit = kind == 0 && sent_sni_                     ? 1u
                                 : kind == 10                               ? 2u
                                 : kind == 16 && !config_->alpn.empty()     ? 4u
                                 : kind == 28                               ? 8u
                                                                            : 0u;
            if (bit == 0) return fail(errc::unsupported_extension);
            if (seen & bit) return fail(errc::illegal_parameter);
            seen |= bit;
            if (kind == 10) {
                if (data.vector(2).empty()) return fail(errc::decode_error);
            } else if (kind == 28) {
                // RFC 8449 §4: at least 64, at most 2^14 + 1 in TLS 1.3 (a client may refuse more).
                const auto limit = data.number(2);
                if (!data.ok()) return fail(errc::decode_error);
                if (limit < 64 || limit > detail::max_plaintext + 1) return fail(errc::illegal_parameter);
                peer_limit_ = limit - 1;
            } else if (kind == 16) {
                detail::reader list{data.vector(2)};
                const auto protocol = list.vector(1);
                if (!list.end() || protocol.empty()) return fail(errc::decode_error);
                const auto& offered = config_->alpn;
                const auto found = std::ranges::find_if(offered, [&](const std::string& p) {
                    return std::ranges::equal(detail::bytes(p), protocol);
                });
                if (found == offered.end()) return fail(errc::illegal_parameter);
                selected_alpn_ = static_cast<int>(found - offered.begin());
            }
            if (!data.end()) return fail(errc::decode_error);
        }
        transcript_.update(message);
        // A PSK authenticates the server: its Finished follows (#46).
        state_ = resumed_ ? state::wait_server_finished : state::wait_certificate_or_request;
    }

    void on_certificate_request(view message) noexcept {
        auto body = body_of(message, 13);
        if (failed()) return;
        const auto context = body.vector(1);
        const auto extensions = body.vector(2);
        if (!body.end() || extensions.empty()) return fail(errc::decode_error);
        std::ranges::copy(context, request_context_.begin());
        request_context_size_ = context.size();
        // What the server accepts (#47): its signature schemes (required) and the CAs it names.
        detail::reader list{extensions};
        bool schemes = false;
        while (!list.empty()) {
            const auto kind = list.number(2);
            detail::reader data{list.vector(2)};
            if (!list.ok()) return fail(errc::decode_error);
            if (kind == 13) {
                detail::reader algorithms{data.vector(2)};
                if (!data.end() || algorithms.empty()) return fail(errc::decode_error);
                request_scheme_count_ = 0;
                server_accepts_p256_ = false;
                while (!algorithms.empty()) {
                    const auto scheme = algorithms.number(2);
                    if (!algorithms.ok()) return fail(errc::decode_error);
                    server_accepts_p256_ |= scheme == detail::signature_scheme; // wherever it is in the list
                    if (request_scheme_count_ != request_schemes_.size())    // the challenge sees the first ones
                        request_schemes_[request_scheme_count_++] = static_cast<signature_scheme>(scheme);
                }
                schemes = true;
            } else if (kind == 47) { // certificate_authorities: DistinguishedName list (best effort, bounded)
                detail::reader names{data.vector(2)};
                request_ca_count_ = 0;
                std::size_t used = 0;
                while (!names.empty()) {
                    const auto name = names.vector(2);
                    if (!names.ok() || name.empty()) return fail(errc::decode_error);
                    if (request_ca_count_ == request_ca_spans_.size() || used + name.size() > request_cas_.size()) continue;
                    std::ranges::copy(name, request_cas_.begin() + static_cast<std::ptrdiff_t>(used));
                    request_ca_spans_[request_ca_count_++] = std::as_bytes(std::span(request_cas_.data() + used, name.size()));
                    used += name.size();
                }
            }
        }
        if (!schemes) return fail(errc::missing_extension);
        certificate_requested_ = true;
        transcript_.update(message);
        state_ = state::wait_certificate;
    }

    // The peer's Certificate: the server's (client role), or the client's (server role, #48).
    void on_certificate(view message) noexcept {
        const bool server = role_ == tls::role::server;
        // The server declined the PSK of a client that has no other way to authenticate it.
        if (!server && config_->pinned_certificates.empty() && !config_->verify_trust) return fail(errc::no_trust_policy, false);
        // Kept for peer_certificates() and the trust-verification sender: copied out of hs_.
        std::ranges::copy(message, certificate_.begin());
        const view stored(certificate_.data(), message.size());
        auto body = body_of(stored, 11);
        if (failed()) return;
        const auto context = body.vector(1);
        detail::reader list{body.vector(3)};
        if (!body.end()) return fail(errc::decode_error);
        if (!context.empty()) return fail(errc::illegal_parameter);
        if (list.empty()) {
            if (!server) return fail(errc::decode_error); // a server must present a certificate
            if (config_->client_auth == client_authentication::require) return fail(errc::certificate_required);
            transcript_.update(message);
            state_ = state::wait_finished; // no certificate, as the client may
            return;
        }
        while (!list.empty()) {
            const auto der = list.vector(3);
            list.vector(2); // CertificateEntry extensions (OCSP, SCT): not used
            if (!list.ok() || der.empty()) return fail(errc::decode_error);
            if (chain_count_ == chain_.size()) return fail(errc::bad_certificate);
            chain_[chain_count_++] = std::as_bytes(std::span(der));
        }
        const auto leaf = detail::certificate_public_key(leaf_certificate());
        if (leaf.empty()) return fail(errc::bad_certificate);
        // A P-256 or an RSA key (2048 to 4096 bits, #51), whose CertificateVerify scheme this side
        // offered: a scheme the configuration excludes is not accepted from the peer.
        const auto point = detail::p256_public_key(leaf);
        peer_rsa_ = point.empty();
        const auto schemes = verify_schemes();
        const auto expected = peer_rsa_ ? detail::rsa_pss_scheme : detail::signature_scheme;
        if (std::ranges::find(schemes, expected) == schemes.end()) return fail(errc::unsupported_certificate);
        if (peer_rsa_) {
            detail::rsa::public_key key;
            if (!detail::rsa::parse(leaf, key)) return fail(errc::unsupported_certificate);
        } else {
            std::ranges::copy(point, peer_key_.begin());
        }
        transcript_.update(message);
        state_ = server ? state::wait_client_verify : state::wait_verify;
    }

    view leaf_certificate() const noexcept {
        return {reinterpret_cast<const byte*>(chain_[0].data()), chain_[0].size()};
    }

    void on_certificate_verify(view message) noexcept {
        auto body = body_of(message, 15);
        if (failed()) return;
        const auto scheme = body.number(2);
        const auto signature = body.vector(2);
        if (!body.end()) return fail(errc::decode_error);
        // The scheme of the certificate's key, offered by this side (checked with the certificate);
        // rsa_pkcs1_sha256 never signs a CertificateVerify.
        const auto offered = verify_schemes();
        if (scheme != (peer_rsa_ ? detail::rsa_pss_scheme : detail::signature_scheme) ||
            std::ranges::find(offered, scheme) == offered.end())
            return fail(errc::illegal_parameter);
        const bool server = role_ == tls::role::server;
        const auto content = verify_content(server ? client_context : server_context, transcript_.result());
        if (peer_rsa_) {
            detail::rsa::public_key key;
            if (!detail::rsa::parse(detail::certificate_public_key(leaf_certificate()), key) || !detail::rsa::verify_pss(key, content, signature))
                return fail(errc::decrypt_error);
        } else if (!detail::verify_signature(peer_key_, content, signature)) {
            return fail(errc::decrypt_error);
        }
        transcript_.update(message);
        if (!server) {
            state_ = state::wait_server_finished;
            return;
        }
        // The client proved it holds the key of its certificate (#48): pins, then the sender.
        if (const auto& pins = config_->pinned_certificates; !pins.empty()) {
            const auto key = std::as_bytes(detail::certificate_public_key(leaf_certificate()));
            if (!std::ranges::any_of(pins, [&](const certificate& c) { return std::ranges::equal(c.public_key_info(), key); }))
                return fail(errc::unknown_ca);
        }
        state_ = config_->verify_trust ? state::wait_trust : state::wait_finished;
    }

    void on_server_finished(view message) noexcept {
        auto body = body_of(message, 20);
        if (failed()) return;
        const auto verification = body.take(32);
        if (!body.end()) return fail(errc::decode_error);
        const detail::secret<> expected{detail::hmac(server_finished_key_, {transcript_.result()})};
        if (!detail::equal_secret(expected, verification)) return fail(errc::decrypt_error);
        transcript_.update(message);

        master_ = derive_master_secret(handshake_secret_);
        const auto after_finished = transcript_.result();
        read_secret_ = {detail::expand_label(master_, "s ap traffic", after_finished)};
        write_secret_ = {detail::expand_label(master_, "c ap traffic", after_finished)};
        read_.install(read_secret_);

        // A resumed session or an external PSK is authenticated by the key (the pins were
        // checked against the session's certificate before offering it): no pin, no sender.
        if (resumed_) {
            if (resumed_leaf_size_ != 0) {
                chain_[0] = std::as_bytes(std::span(certificate_.data(), resumed_leaf_size_));
                chain_count_ = 1;
            }
            return finish_client_handshake();
        }

        // Pinning: the server proved it holds the key of its leaf certificate (CertificateVerify).
        if (const auto& pins = config_->pinned_certificates; !pins.empty()) {
            const auto key = std::as_bytes(detail::certificate_public_key(leaf_certificate()));
            const bool pinned = std::ranges::any_of(pins, [&](const certificate& c) {
                return std::ranges::equal(c.public_key_info(), key);
            });
            if (!pinned) return fail(errc::unknown_ca);
        }
        if (config_->verify_trust) {
            state_ = state::wait_trust;
            return;
        }
        finish_client_handshake();
    }

    // The client's second flight: change_cipher_spec (once), an empty Certificate if the server
    // asked for one (no client certificates), and Finished.
    void finish_client_handshake() noexcept {
        // The server asked for a certificate: the identity challenge decides, else the local
        // identity, if any (#47).
        if (certificate_requested_ && !identity_decided_) {
            if (config_->identity_challenge) {
                state_ = state::wait_identity;
                return;
            }
            client_identity_ = config_->identity;
            identity_decided_ = true;
        }
        if (!flight_drained()) return;
        scratch_.clear();
        const auto context = view(request_context_).first(request_context_size_);
        // An ECDSA P-256 identity is presented if the server accepts its scheme; otherwise none.
        const detail::identity* id = certificate_requested_ && client_identity_ ? client_identity_.native().get() : nullptr;
        if (id && id->type != key_type::ecdsa_p256) return fail(errc::invalid_credentials); // from the challenge (#52)
        if (!server_accepts_p256_) id = nullptr;
        // Certificate: the request's context, then the identity's entries (from the Certificate
        // message built when the credentials were loaded: type, length, empty context, list length).
        const view entries = id ? view(id->certificate_message).subspan(8) : view{};
        const auto certificate_at = scratch_.size();
        if (certificate_requested_) {
            scratch_.put(11, 1);
            scratch_.put(1 + context.size() + 3 + entries.size(), 3);
            scratch_.vector(context, 1);
            scratch_.put(entries.size(), 3);
            transcript_.update(scratch_.span().subspan(certificate_at));
            transcript_.update(entries);
        }
        const auto certificate_size = scratch_.size() - certificate_at;
        // CertificateVerify (RFC 8446 §4.4.3), with the client's context string.
        const auto verify_at = scratch_.size();
        if (id) {
            detail::der_signature signature{};
            if (!detail::sign_with(*id, verify_content(client_context, transcript_.result()), signature)) return fail(errc::internal_error);
            scratch_.put(15, 1);
            scratch_.put(4 + signature.size, 3);
            scratch_.put(detail::signature_scheme, 2);
            scratch_.vector(signature.span(), 2);
            transcript_.update(view(scratch_.data() + verify_at, scratch_.size() - verify_at));
        }
        const auto verify_size = scratch_.size() - verify_at;
        const auto finished_at = scratch_.size();
        {
            const detail::secret<> finished_key{detail::expand_label(client_handshake_, "finished")};
            scratch_.put(20, 1);
            scratch_.put(32, 3);
            scratch_.append(detail::hmac(finished_key, {transcript_.result()}));
        }
        if (!scratch_.ok()) return fail(errc::internal_error);
        // The resumption secret covers the client's Finished (#46): kept for the tickets to come.
        if (config_->sessions) {
            transcript_.update(view(scratch_.data() + finished_at, 4 + 32));
            resumption_ = {detail::expand_label(master_, "res master", transcript_.result())};
            have_resumption_ = true;
        }
        if (!ccs_sent_) queue({compatibility_ccs.data(), 1, detail::change_cipher_spec, false, false});
        ccs_sent_ = true;
        if (certificate_requested_) {
            queue({scratch_.data() + certificate_at, certificate_size, detail::handshake_record, true, false});
            if (!entries.empty()) queue({entries.data(), entries.size(), detail::handshake_record, true, false});
        }
        if (verify_size != 0) queue({scratch_.data() + verify_at, verify_size, detail::handshake_record, true, false});
        queue({scratch_.data() + finished_at, 4 + 32, detail::handshake_record, true, true});
        state_ = state::established;
    }

    // The suites in this engine's order of preference (#50): the configured ones it supports, else
    // ChaCha20-Poly1305 (fast without AES instructions) then AES-128-GCM.
    struct suite_list {
        std::array<cipher_suite, 2> items{};
        std::size_t count = 0;
        const cipher_suite* begin() const noexcept { return items.data(); }
        const cipher_suite* end() const noexcept { return items.data() + count; }
        std::size_t size() const noexcept { return count; }
    };
    suite_list suite_preference() const noexcept {
        suite_list list;
        const auto add = [&](cipher_suite s) {
            if (list.count != list.items.size() && std::ranges::find(list, s) == list.end()) list.items[list.count++] = s;
        };
        if (config_ && !config_->cipher_suites.empty()) {
            for (const auto s : config_->cipher_suites)
                if (supported_suite(s)) add(s);
        } else {
            add(cipher_suite::chacha20_poly1305_sha256);
            add(cipher_suite::aes_128_gcm_sha256);
        }
        return list;
    }

    // Short ordered lists of codes (groups, signature schemes).
    struct code_list {
        std::array<unsigned, 3> items{};
        std::size_t count = 0;
        const unsigned* begin() const noexcept { return items.data(); }
        const unsigned* end() const noexcept { return items.data() + count; }
        std::size_t size() const noexcept { return count; }
        unsigned front() const noexcept { return items[0]; }
    };
    // The configured codes this engine supports, in the configured order, else its defaults (#51).
    template <class Code, class Supported>
    static code_list preference(const std::vector<Code>& configured, std::initializer_list<unsigned> defaults, Supported supported) noexcept {
        code_list list;
        const auto add = [&](unsigned c) {
            if (list.count != list.items.size() && std::ranges::find(list, c) == list.end()) list.items[list.count++] = c;
        };
        if (configured.empty()) {
            for (const auto c : defaults) add(c);
        } else {
            for (const auto c : configured)
                if (supported(static_cast<unsigned>(c))) add(static_cast<unsigned>(c));
        }
        return list;
    }
    // The groups in this engine's order (#51): the configured ones, else x25519 then secp256r1.
    code_list group_preference() const noexcept {
        static const std::vector<named_group> none;
        return preference(config_ ? config_->groups : none, {detail::group, detail::group_p256}, supported_group);
    }
    // The signature schemes this engine verifies (#51): the configured ones, else ECDSA P-256,
    // RSA-PSS, PKCS#1 v1.5.
    code_list verify_schemes() const noexcept {
        static const std::vector<signature_scheme> none;
        return preference(config_ ? config_->signature_algorithms : none,
                          {detail::signature_scheme, detail::rsa_pss_scheme, detail::rsa_pkcs1_scheme}, supported_scheme);
    }
    static view share_for(const detail::client_hello& hello, unsigned g) noexcept {
        return g == detail::group ? hello.share : g == detail::group_p256 ? hello.share_p256 : view{};
    }
    // A fresh secret scalar and its key share for `g`. A P-256 scalar is drawn again in the rare
    // case it is not below the group order (the outcome, not the scalar, is disclosed).
    bool new_key_share(unsigned g, detail::secret<>& scalar, std::array<byte, detail::p256_share_size>& share, std::size_t& size) noexcept {
        for (unsigned attempt = 0; attempt != 8; ++attempt) {
            if (!config_->random(std::as_writable_bytes(std::span(scalar)))) return false;
            if (g == detail::group) {
                const auto key = detail::x25519(scalar, detail::digest{9});
                std::ranges::copy(key, share.begin());
                size = key.size();
                return true;
            }
            auto k = detail::decode(std::span<const byte, 32>(scalar));
            bool valid = detail::p256_order::valid_scalar(k);
            STDNET_TLS_DECLASSIFY(&valid, sizeof(valid));
            if (valid) share = detail::p256_share(k);
            detail::wipe(k.data(), sizeof(k));
            if (valid) {
                size = detail::p256_share_size;
                return true;
            }
        }
        return false;
    }
    // The (EC)DHE shared secret with the peer's share; false for a share of the wrong size, a P-256
    // point off the curve, or an all-zero X25519 result.
    static bool shared_secret(unsigned g, const detail::secret<>& scalar, view peer, detail::secret<>& out) noexcept {
        if (g == detail::group) {
            if (peer.size() != 32) return false;
            out = {detail::x25519(scalar, peer.first<32>())};
            return !detail::equal_secret(out, detail::zeros);
        }
        auto k = detail::decode(std::span<const byte, 32>(scalar));
        detail::digest x{};
        const bool ok = detail::p256_ecdh(k, peer, x);
        out = {x};
        detail::wipe(k.data(), sizeof(k));
        detail::wipe(x.data(), x.size());
        return ok;
    }

    // ---- output

    void queue(segment s) noexcept { flight_[flight_count_++] = s; }

    // Writes one record with `body` at the end of the output; false if there is no room.
    bool seal_record(byte type, view body, bool encrypted) noexcept {
        const auto need = detail::record_header + body.size() + (encrypted ? detail::record_overhead : 0);
        if (output_capacity - out_end_ < need) return false;
        auto record = std::span(out_).subspan(out_end_);
        std::ranges::copy(body, record.begin() + detail::record_header);
        if (encrypted) {
            std::size_t size = 0;
            if (auto e = write_.seal(type, record, body.size(), size); e != detail::no_error) {
                fail(e, false);
                return false;
            }
        } else {
            record[0] = type;
            record[1] = 3;
            record[2] = 3;
            record[3] = static_cast<byte>(body.size() >> 8);
            record[4] = static_cast<byte>(body.size());
        }
        out_end_ += need;
        return true;
    }

    void fill_output() noexcept {
        while (flight_index_ != flight_count_ && state_ != state::failed) {
            const auto& s = flight_[flight_index_];
            const auto chunk = std::min(s.size - flight_offset_, send_limit());
            if (!seal_record(s.type, view(s.data + flight_offset_, chunk), s.encrypted)) break;
            alerts_encrypted_ |= s.encrypted;
            flight_offset_ += chunk;
            if (flight_offset_ != s.size) continue;
            if (s.install_application_keys) write_.install(write_secret_);
            ++flight_index_;
            flight_offset_ = 0;
        }
        if (flight_index_ == flight_count_) flight_count_ = flight_index_ = 0;
        // The answers to the peer's KeyUpdate(update_requested) leave now, not with the next
        // application record (RFC 8446 §4.6.3 allows either): a peer may wait for them before it
        // sends more, while this side waits for that data (tlsfuzzer's keyupdate script, #53).
        while (update_requests_ != 0 && state_ == state::established && flight_count_ == 0 && !close_queued_ && !pending_alert_)
            if (!update_key()) break;
        if (pending_alert_) {
            const std::array<byte, 2> body{static_cast<byte>(*pending_alert_ == 0 ? 1 : 2), *pending_alert_};
            if (seal_record(detail::alert, body, alerts_encrypted_)) {
                pending_alert_.reset();
                close_written_ = true;
            }
        } else if (close_queued_ && !close_written_ && state_ != state::failed && flight_count_ == 0) {
            if (seal_record(detail::alert, std::array<byte, 2>{1, 0}, alerts_encrypted_)) close_written_ = true;
        }
    }

    // KeyUpdate(update_not_requested), then the next sending traffic secret; false if the output
    // buffer has no room for it yet.
    bool update_key() noexcept {
        constexpr std::array<byte, 5> key_update{24, 0, 0, 1, 0};
        if (!seal_record(detail::handshake_record, key_update, true)) return false;
        write_secret_ = {detail::expand_label(write_secret_, "traffic upd")};
        write_.install(write_secret_);
        if (update_requests_ != 0) --update_requests_;
        return true;
    }

    static constexpr std::array<byte, 1> compatibility_ccs{1};

    // The largest plaintext this engine puts in a record: the peer's limit (RFC 8449), and its own.
    std::size_t send_limit() const noexcept { return std::min(peer_limit_, RecordLimit); }

    std::shared_ptr<const engine_config> config_;
    unsigned suite_ = 0; // the negotiated cipher suite (#50)
    state state_ = state::idle;
    tls::role role_ = tls::role::server;
    bool role_chosen_ = false;
    errc error_ = detail::no_error;
    bool eof_ = false;
    bool peer_closed_ = false;
    bool close_queued_ = false;
    bool close_written_ = false;
    std::uint16_t update_requests_ = 0; // the peer's KeyUpdate(update_requested) not answered yet
    bool read_encrypted_ = false;   // the peer's records are protected
    bool alerts_encrypted_ = false; // our alerts are protected
    int selected_alpn_ = -1;
    std::optional<byte> pending_alert_;
    std::size_t peer_limit_ = detail::max_plaintext; // the peer's record_size_limit, minus the content type
    unsigned skipped_ = 0;
    std::size_t early_skip_ = 0;

    detail::sha256 transcript_;
    detail::traffic read_, write_;
    detail::secret<> read_secret_{}, write_secret_{};

    // server
    std::array<char, 255> requested_name_{}; // the client's server_name (#49)
    std::size_t requested_name_size_ = 0;
    detail::digest first_invariant_{};
    detail::secret<> client_finished_key_{};
    bool requested_client_certificate_ = false; // #48

    // PSK and resumption (#46)
    enum class psk_offer : unsigned char { none, external, ticket };
    psk_offer offer_ = psk_offer::none;
    bool resumed_ = false, have_resumption_ = false, tickets_allowed_ = false;
    detail::secret<> early_{}, master_{}, resumption_{};
    std::array<byte, 1024> psk_identity_{}; // the identity offered: the external one, or a ticket
    std::size_t psk_identity_size_ = 0, resumed_leaf_size_ = 0;
    std::uint32_t ticket_age_ = 0;
    detail::bounded_buffer<192> ticket_message_; // server: the NewSessionTicket being sent

    // client
    detail::digest client_random_{}, session_{};
    std::array<byte, detail::p256_share_size> key_share_{}; // the client's share (#51: 32 or 65 bytes)
    std::size_t key_share_size_ = 0;
    unsigned group_ = 0;    // the (EC)DHE group (#51)
    bool peer_rsa_ = false; // the peer's certificate has an RSA key (#51)
    detail::secret<> scalar_{}, handshake_secret_{}, client_handshake_{}, server_finished_key_{};
    std::array<byte, 64> peer_key_{};
    bool sent_sni_ = false, retried_ = false, ccs_sent_ = false, certificate_requested_ = false;
    std::array<byte, 255> request_context_{};
    std::size_t request_context_size_ = 0;
    // The server's CertificateRequest (#47): its schemes and CA names, and the identity presented.
    std::array<signature_scheme, 64> request_schemes_{};
    std::size_t request_scheme_count_ = 0;
    bool server_accepts_p256_ = false;
    std::array<byte, 4096> request_cas_{};
    std::array<std::span<const std::byte>, 32> request_ca_spans_{};
    std::size_t request_ca_count_ = 0;
    credentials client_identity_;
    bool identity_decided_ = false;
    std::array<std::span<const std::byte>, max_chain> chain_{};
    std::size_t chain_count_ = 0;
    std::array<byte, max_handshake_message> certificate_{};

    std::array<segment, 8> flight_{};
    std::size_t flight_count_ = 0, flight_index_ = 0, flight_offset_ = 0;
    detail::bounded_buffer<2048> scratch_;

    std::array<byte, max_handshake_message> hs_{};
    std::size_t hs_size_ = 0;

    std::array<byte, input_capacity> in_{};
    std::size_t in_begin_ = 0, in_end_ = 0, app_begin_ = 0, app_end_ = 0;
    std::array<byte, output_capacity> out_{};
    std::size_t out_begin_ = 0, out_end_ = 0;
};

// The built-in engine with the configured limits (STDNET_TLS_MAX_RECORD, STDNET_TLS_MAX_HANDSHAKE).
using builtin_engine = basic_builtin_engine<STDNET_TLS_MAX_RECORD, STDNET_TLS_MAX_HANDSHAKE>;

static_assert(engine<builtin_engine>);

// The built-in engine as it was in #33 phase 1: server-only, its role fixed at construction (an
// engine without identity has failed with no_local_identity; a client handshake on it completes
// with error::not_supported).
class server_engine : public builtin_engine {
public:
    explicit server_engine(std::shared_ptr<const engine_config> config) noexcept : builtin_engine(std::move(config)) {
        set_role(tls::role::server);
    }
};

static_assert(engine<server_engine>);

} // namespace stdnet::inline STDNET_CONFIG_NAMESPACE::tls
