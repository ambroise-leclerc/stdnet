// SPDX-License-Identifier: Apache-2.0 WITH LLVM-exception
// [net.tls.mbedtls_engine] -- a TLS engine on mbedTLS 3.6 LTS (#33 phase 3, #54), the TLS library
// of ESP-IDF (ESP-TLS) and of most Cortex-M SDKs. Supported and tested in CI: mbedTLS 3.6.3 to
// 3.6.8 (the 3.6 LTS line). 3.6.0 lacks the NewSessionTicket signal that resumption uses (#46);
// the servers of 3.6.1 and 3.6.2 fail on a client's ECDSA certificate (internal_error); 3.6.3 is
// also the security release of the hostname check (CVE-2025-27809). Two members it reads are private to mbedTLS (MBEDTLS_PRIVATE): the
// handshake state, to pause the client between the server's Finished and its own flight for the
// trust-verification sender, and the last record, for the description of a received alert;
// mbedTLS 3.6 has no public accessor for either. Hence the version range below: a new mbedTLS
// line is supported once it is tested.
//
// It models tls::engine through mbedTLS's I/O callbacks, which only move bytes between the
// engine's staging buffers and the SSL context: the adaptors move the records. What it adds to
// the built-in engine:
//
//  * Web PKI validation against engine_config::trust_anchors (mbedTLS has no system store):
//    chain, validity dates and the server's name;
//  * the suites, groups and signature algorithms of the mbedTLS configuration (AES-GCM, ChaCha20-
//    Poly1305; X25519, P-256...; RSA and ECDSA certificates from servers);
//  * engine_config::random feeds mbedTLS's generator (esp_fill_random, a TRNG...).
//
// TLS 1.3 only, no resumption, the trust policy of the built-in engine: a pin is checked when the
// server's Certificate arrives; the trust-verification sender runs once the server has proved
// possession of its key and sent its Finished (the handshake is driven step by step and pauses
// there), and a rejection sends certificate_unknown. psa_crypto_init() is called once.
//
// Include this header and link mbedtls, mbedx509 and mbedcrypto to use it with tls::stream; with
// STDNET_TLS_ENGINE=mbedtls it is the engine of the TAPS layer and CMake links mbedTLS.
#pragma once

#include "engine.hpp"

#include <mbedtls/pk.h>
#include <mbedtls/ssl.h>
#include <mbedtls/ssl_ticket.h>
#include <psa/crypto.h>
#include <mbedtls/version.h>
#include <mbedtls/x509_crt.h>
#include <psa/crypto.h>

#include <array>
#include <cstring>
#include <string>
#include <vector>

#if MBEDTLS_VERSION_NUMBER < 0x03060300 || MBEDTLS_VERSION_NUMBER >= 0x03070000 || !defined(MBEDTLS_SSL_PROTO_TLS1_3)
#error "the mbedTLS engine needs mbedTLS 3.6.3 or a later 3.6 (the LTS line; 3.6.3 to 3.6.8 tested) with MBEDTLS_SSL_PROTO_TLS1_3"
#endif

namespace stdnet::inline STDNET_CONFIG_NAMESPACE::tls {

namespace detail {

// mbedTLS's errors as TLS alerts (RFC 8446 §6.2), for error().
inline errc mbedtls_alert(int error, std::uint32_t verify_flags) noexcept {
    switch (error) {
    case MBEDTLS_ERR_SSL_BAD_CERTIFICATE:
    case MBEDTLS_ERR_X509_CERT_VERIFY_FAILED:
        if (verify_flags & (MBEDTLS_X509_BADCERT_EXPIRED | MBEDTLS_X509_BADCERT_FUTURE)) return errc::certificate_expired;
        if (verify_flags & MBEDTLS_X509_BADCERT_REVOKED) return errc::certificate_revoked;
        if (verify_flags & MBEDTLS_X509_BADCERT_CN_MISMATCH) return errc::certificate_unknown;
        if (verify_flags & MBEDTLS_X509_BADCERT_NOT_TRUSTED) return errc::unknown_ca;
        return errc::bad_certificate;
    case MBEDTLS_ERR_SSL_NO_APPLICATION_PROTOCOL: return errc::no_application_protocol;
    case MBEDTLS_ERR_SSL_HANDSHAKE_FAILURE: return errc::handshake_failure;
    case MBEDTLS_ERR_SSL_BAD_PROTOCOL_VERSION: return errc::protocol_version;
    case MBEDTLS_ERR_SSL_DECODE_ERROR: return errc::decode_error;
    case MBEDTLS_ERR_SSL_ILLEGAL_PARAMETER: return errc::illegal_parameter;
    case MBEDTLS_ERR_SSL_UNEXPECTED_MESSAGE: return errc::unexpected_message;
    case MBEDTLS_ERR_SSL_INVALID_MAC: return errc::bad_record_mac;
    case MBEDTLS_ERR_SSL_UNSUPPORTED_EXTENSION: return errc::unsupported_extension;
    case MBEDTLS_ERR_SSL_UNRECOGNIZED_NAME: return errc::unrecognized_name;
    case MBEDTLS_ERR_SSL_INVALID_RECORD: return errc::record_overflow;
    case MBEDTLS_ERR_SSL_NO_RNG: return errc::entropy_unavailable;
    default: return errc::internal_error;
    }
}

inline bool mbedtls_psa_ready() noexcept {
    static const bool ready = psa_crypto_init() == PSA_SUCCESS;
    return ready;
}

// The ticket keys of a session cache for the mbedTLS servers sharing it (#46): one
// mbedtls_ssl_ticket_context, used under its own mutex (mbedTLS may be built without threading).
// An encrypted PKCS#8 key (#52, PBES2), decrypted by mbedTLS's parser and written back as SEC 1
// or PKCS#1; registered for tls::credentials::from_pem when this header is included (unless the
// OpenSSL engine's header registered its own first).
inline bool mbedtls_decrypt_key(view encrypted, std::string_view passphrase, std::vector<byte>& out) {
    mbedtls_pk_context key;
    mbedtls_pk_init(&key);
    const auto random = [](void*, unsigned char* data, std::size_t size) {
        return psa_generate_random(data, size) == PSA_SUCCESS ? 0 : MBEDTLS_ERR_PK_BAD_INPUT_DATA;
    };
    if (psa_crypto_init() != PSA_SUCCESS ||
        mbedtls_pk_parse_key(&key, encrypted.data(), encrypted.size(), reinterpret_cast<const unsigned char*>(passphrase.data()),
                             passphrase.size(), random, nullptr) != 0) {
        mbedtls_pk_free(&key);
        return false;
    }
    std::vector<byte> buffer;
    bool ok = false;
    try {
        buffer.resize(8192); // an RSA-8192 key in PKCS#1 fits
        const int size = mbedtls_pk_write_key_der(&key, buffer.data(), buffer.size());
        if (size > 0) { // written at the end of the buffer
            out.assign(buffer.end() - size, buffer.end());
            ok = true;
        }
    } catch (...) {
    }
    wipe(buffer.data(), buffer.size());
    mbedtls_pk_free(&key);
    return ok;
}
inline const bool mbedtls_key_decryptor_registered = [] {
    auto& decryptor = encrypted_key_decryptor();
    if (!decryptor) decryptor = &mbedtls_decrypt_key;
    return true;
}();

struct mbedtls_ticket_keys {
    std::mutex mutex;
    mbedtls_ssl_ticket_context context;
    std::array<unsigned char, 32> binding{}; // the HMAC key that binds a ticket to its server_name (#49)
    bool ready = false;
    mbedtls_ticket_keys() { mbedtls_ssl_ticket_init(&context); }
    ~mbedtls_ticket_keys() { mbedtls_ssl_ticket_free(&context); }
    static int random(void*, unsigned char* out, std::size_t size) {
        return psa_generate_random(out, size) == PSA_SUCCESS ? 0 : MBEDTLS_ERR_SSL_NO_RNG;
    }
};

inline std::shared_ptr<mbedtls_ticket_keys> mbedtls_tickets(session_store& store) {
    std::lock_guard lock(store.mutex);
    auto& slot = store.engine_state[3];
    if (!slot) {
        auto keys = std::make_shared<mbedtls_ticket_keys>();
        if (mbedtls_ssl_ticket_setup(&keys->context, &mbedtls_ticket_keys::random, nullptr, MBEDTLS_CIPHER_AES_256_GCM,
                                     static_cast<std::uint32_t>(store.lifetime.count())) != 0 ||
            mbedtls_ticket_keys::random(nullptr, keys->binding.data(), keys->binding.size()) != 0)
            return nullptr;
        keys->ready = true;
        slot = keys;
    }
    return std::static_pointer_cast<mbedtls_ticket_keys>(slot);
}

} // namespace detail

class mbedtls_engine {
public:
    // One record each way: mbedTLS may receive larger records than it sends.
    static constexpr std::size_t input_record_size = MBEDTLS_SSL_IN_CONTENT_LEN + 256 + 5;
    static constexpr std::size_t output_record_size = MBEDTLS_SSL_OUT_CONTENT_LEN + 256 + 5;

    explicit mbedtls_engine(std::shared_ptr<const engine_config> config) noexcept : config_(std::move(config)) {
        mbedtls_ssl_init(&ssl_);
        mbedtls_ssl_config_init(&conf_);
        mbedtls_x509_crt_init(&own_chain_);
        mbedtls_x509_crt_init(&sni_chain_);
        mbedtls_pk_init(&sni_key_);
        mbedtls_x509_crt_init(&anchors_);
        mbedtls_pk_init(&own_key_);
    }
    mbedtls_engine(const mbedtls_engine&) = delete;
    mbedtls_engine& operator=(const mbedtls_engine&) = delete;
    ~mbedtls_engine() {
        mbedtls_ssl_free(&ssl_);
        mbedtls_ssl_config_free(&conf_);
        mbedtls_x509_crt_free(&own_chain_);
        mbedtls_x509_crt_free(&sni_chain_);
        mbedtls_pk_free(&sni_key_);
        mbedtls_x509_crt_free(&anchors_);
        mbedtls_pk_free(&own_key_);
        if (app_) detail::wipe(app_->data(), app_->size());
    }

    // A pin, a trust-verification sender, or trust anchors and a name for the Web PKI.
    // TLS 1.3 (TLS 1.2 is not offered by this engine: its trust decision follows the TLS 1.3
    // handshake states); the TLS 1.3 suites, the groups and the signature schemes mbedTLS 3.6
    // implements (#45).
    static bool supports(const engine_config& c) noexcept {
        // What this mbedTLS build implements (#45): a suite it knows, a group whose curve is
        // compiled in, a scheme whose algorithm and hash are.
        const auto suite = [](cipher_suite s) {
            const auto v = static_cast<int>(s);
            return v >= 0x1301 && v <= 0x1305 && mbedtls_ssl_ciphersuite_from_id(v) != nullptr;
        };
        const auto group = [](named_group g) {
            switch (g) {
#if defined(MBEDTLS_ECP_HAVE_SECP256R1) || defined(MBEDTLS_ECP_DP_SECP256R1_ENABLED)
            case named_group::secp256r1: return true;
#endif
#if defined(MBEDTLS_ECP_HAVE_SECP384R1) || defined(MBEDTLS_ECP_DP_SECP384R1_ENABLED)
            case named_group::secp384r1: return true;
#endif
#if defined(MBEDTLS_ECP_HAVE_SECP521R1) || defined(MBEDTLS_ECP_DP_SECP521R1_ENABLED)
            case named_group::secp521r1: return true;
#endif
#if defined(MBEDTLS_ECP_HAVE_CURVE25519) || defined(MBEDTLS_ECP_DP_CURVE25519_ENABLED)
            case named_group::x25519: return true;
#endif
#if defined(MBEDTLS_ECP_HAVE_CURVE448) || defined(MBEDTLS_ECP_DP_CURVE448_ENABLED)
            case named_group::x448: return true;
#endif
            default: return false;
            }
        };
        const auto scheme = [](signature_scheme s) {
            switch (s) {
#if defined(MBEDTLS_PK_CAN_ECDSA_SOME) || defined(MBEDTLS_ECDSA_C)
            case signature_scheme::ecdsa_secp256r1_sha256: return true;
#if defined(MBEDTLS_MD_CAN_SHA384) || defined(MBEDTLS_SHA384_C)
            case signature_scheme::ecdsa_secp384r1_sha384: return true;
#endif
#if defined(MBEDTLS_MD_CAN_SHA512) || defined(MBEDTLS_SHA512_C)
            case signature_scheme::ecdsa_secp521r1_sha512: return true;
#endif
#endif
#if defined(MBEDTLS_RSA_C) && defined(MBEDTLS_PKCS1_V21)
            case signature_scheme::rsa_pss_rsae_sha256: return true;
#if defined(MBEDTLS_MD_CAN_SHA384) || defined(MBEDTLS_SHA384_C)
            case signature_scheme::rsa_pss_rsae_sha384: return true;
#endif
#if defined(MBEDTLS_MD_CAN_SHA512) || defined(MBEDTLS_SHA512_C)
            case signature_scheme::rsa_pss_rsae_sha512: return true;
#endif
#endif
#if defined(MBEDTLS_RSA_C) && defined(MBEDTLS_PKCS1_V15)
            case signature_scheme::rsa_pkcs1_sha256: return true;
#if defined(MBEDTLS_MD_CAN_SHA384) || defined(MBEDTLS_SHA384_C)
            case signature_scheme::rsa_pkcs1_sha384: return true;
#endif
#if defined(MBEDTLS_MD_CAN_SHA512) || defined(MBEDTLS_SHA512_C)
            case signature_scheme::rsa_pkcs1_sha512: return true;
#endif
#endif
            default: return false;
            }
        };
        // No identity challenge (#47): mbedTLS takes the client's certificate before the handshake.
        return detail::allows(c.protocols, protocol_version::tls1_3) && std::ranges::all_of(c.cipher_suites, suite) &&
               std::ranges::all_of(c.groups, group) && std::ranges::all_of(c.signature_algorithms, scheme) && !c.identity_challenge;
    }

    // Client certificates (#48): pins, the trust-verification sender, or trust anchors.
    // ECDSA P-256 and RSA keys (#52); mbedTLS 3.6 has no EdDSA, and no hardware signer here (PSA
    // drivers are mbedTLS's way to hardware keys).
    static bool supports_credentials(const credentials& c) noexcept {
        return !c || (!c.hardware_signer() && (c.key() == key_type::ecdsa_p256 || c.key() == key_type::rsa));
    }

    static bool can_authenticate_client(const engine_config& c) noexcept {
        return c.client_auth == client_authentication::none || !c.pinned_certificates.empty() || static_cast<bool>(c.verify_trust) ||
               !c.trust_anchors.empty();
    }

    static bool can_authenticate_server(const engine_config& c) noexcept {
        return !c.pinned_certificates.empty() || static_cast<bool>(c.verify_trust) ||
               (!c.trust_anchors.empty() && !detail::web_pki_name(c.server_name).empty()) || static_cast<bool>(c.psk);
    }

    bool set_role(tls::role r) noexcept {
        if (role_chosen_) return r == role_;
        role_chosen_ = true;
        role_ = r;
        state_ = state::handshake;
        if (r == tls::role::server && (!config_ || (!detail::has_identity(*config_) && !config_->psk)))
            return fail(errc::no_local_identity), true;
        if (config_ && !detail::credentials_usable<mbedtls_engine>(*config_)) return fail(errc::invalid_credentials), true; // #52
        // Secure by default (#48): client certificates asked for, and no way to authenticate them.
        if (r == tls::role::server && !can_authenticate_client(*config_)) return fail(errc::no_trust_policy), true;
        if (r == tls::role::client && (!config_ || !can_authenticate_server(*config_))) return fail(errc::no_trust_policy), true;
        if (!supports(*config_)) return fail(errc::unsupported_parameters), true;
        if (const int e = setup(); e != 0) {
            if (state_ != state::failed) fail(e == MBEDTLS_ERR_SSL_NO_RNG ? errc::entropy_unavailable : errc::internal_error);
            return true;
        }
        if (r == tls::role::client) drive(); // queues the ClientHello
        return true;
    }

    // ---- transport -> engine
    std::span<std::byte> receive_buffer() noexcept {
        if (!ready_ || state_ == state::failed || eof_) return {};
        if (in_begin_ != 0) { // keep the start of a partial record, make room behind it
            std::memmove(in_->data(), in_->data() + in_begin_, in_end_ - in_begin_);
            in_end_ -= in_begin_;
            in_begin_ = 0;
        }
        return std::span(*in_).subspan(in_end_);
    }
    void received(std::size_t n) noexcept {
        in_end_ += n;
        drive();
    }
    void received_eof() noexcept {
        eof_ = true;
        if (state_ == state::failed) return;
        if (state_ != state::established || !peer_closed_) fail(errc::truncated_stream);
    }

    // ---- engine -> transport
    std::span<const std::byte> send_buffer() noexcept {
        if (!ready_) return {};
        return std::span<const std::byte>(*out_).subspan(out_begin_, out_end_ - out_begin_);
    }
    void sent(std::size_t n) noexcept {
        out_begin_ += n;
        if (out_begin_ == out_end_) out_begin_ = out_end_ = 0;
        if (blocked_) drive(); // mbedTLS was waiting for room to write
    }

    // Moves the bytes not sent yet to the front of the output staging buffer.
    void compact_output() noexcept {
        if (out_begin_ == 0) return;
        std::memmove(out_->data(), out_->data() + out_begin_, out_end_ - out_begin_);
        out_end_ -= out_begin_;
        out_begin_ = 0;
    }

    // ---- engine -> application
    std::span<const std::byte> read_buffer() const noexcept {
        if (!app_) return {};
        return std::span<const std::byte>(*app_).subspan(app_begin_, app_end_ - app_begin_);
    }
    void consume(std::size_t n) noexcept {
        app_begin_ += n;
        if (app_begin_ == app_end_) {
            app_begin_ = app_end_ = 0;
            drive();
        }
    }

    // ---- application -> engine: plaintext of one record, encrypted by commit(). The room offered
    // is what the output staging buffer can still take once protected: mbedTLS never has to wait
    // for the transport (empty when the output is full, like the built-in engine's).
    std::span<std::byte> write_buffer() noexcept {
        if (state_ != state::established || close_queued_ || blocked_) return {};
        const int payload = mbedtls_ssl_get_max_out_record_payload(&ssl_);
        const int expansion = mbedtls_ssl_get_record_expansion(&ssl_);
        if (payload <= 0 || expansion < 0) return {};
        compact_output();
        const auto free = out_->size() - out_end_;
        const auto overhead = static_cast<std::size_t>(expansion) + 256; // and an alert or a KeyUpdate
        if (free <= overhead) return {};
        return std::span(*plain_).first(std::min({plain_->size(), static_cast<std::size_t>(payload), free - overhead}));
    }
    void commit(std::size_t n) noexcept {
        if (n == 0 || state_ != state::established) return;
        int r = mbedtls_ssl_write(&ssl_, reinterpret_cast<const unsigned char*>(plain_->data()), n);
        if (r == MBEDTLS_ERR_SSL_RECEIVED_NEW_SESSION_TICKET) { // a ticket read on the way (#46)
            keep_session();
            r = mbedtls_ssl_write(&ssl_, reinterpret_cast<const unsigned char*>(plain_->data()), n);
        }
        if (r < 0) return fail_from(r); // write_buffer() left room for the record: never WANT_WRITE
    }
    // Queues close_notify after the data already committed (nothing during a handshake).
    void shutdown() noexcept {
        if (state_ == state::failed || close_queued_) return;
        close_queued_ = true;
        if (state_ == state::established) mbedtls_ssl_close_notify(&ssl_);
        close_written_ = true;
    }

    // ---- trust: the trust-verification sender decides (client)
    bool trust_pending() const noexcept { return state_ == state::wait_trust; }
    void verified(bool accepted) noexcept {
        if (state_ != state::wait_trust) return;
        if (!accepted) {
            mbedtls_ssl_send_alert_message(&ssl_, MBEDTLS_SSL_ALERT_LEVEL_FATAL, MBEDTLS_SSL_ALERT_MSG_CERT_UNKNOWN);
            return fail(errc::certificate_unknown);
        }
        trusted_ = true;
        state_ = state::handshake;
        drive(); // the client's second flight, then the records the server sent after its Finished
    }

    // ---- state
    bool handshake_complete() const noexcept { return state_ == state::established; }
    bool peer_closed() const noexcept { return peer_closed_ && app_begin_ == app_end_; }
    bool failed() const noexcept { return state_ == state::failed; }
    std::error_code error() const noexcept { return state_ == state::failed ? make_error_code(error_) : std::error_code{}; }
    std::string_view alpn() const noexcept { return alpn_; }
    tls::role role() const noexcept { return role_; }
    std::span<const std::span<const std::byte>> peer_certificates() const noexcept { return chain_; }
    protocol_version negotiated_version() const noexcept {
        return handshake_complete() ? static_cast<protocol_version>(mbedtls_ssl_get_version_number(&ssl_)) : protocol_version::none;
    }
    cipher_suite negotiated_cipher_suite() const noexcept {
        return handshake_complete() ? static_cast<cipher_suite>(mbedtls_ssl_get_ciphersuite_id_from_ssl(&ssl_)) : cipher_suite::none;
    }
    // mbedTLS 3.6 has no public accessor for the negotiated group.
    named_group negotiated_group() const noexcept { return named_group::none; }
    bool resumed() const noexcept { return handshake_complete() && resumed_; }
    std::string_view requested_server_name() const noexcept {
        if (role_ == tls::role::client) return sends_name_ ? std::string_view(host_) : std::string_view{}; // as sent
        return requested_name_;
    }
    // A client certificate is the local identity, given before the handshake (#47): no challenge.
    bool identity_pending() const noexcept { return false; }
    identity_request pending_identity_request() const noexcept { return {}; }
    void provide_identity(const credentials&) noexcept {}
    bool wants_input() const noexcept {
        return ready_ && state_ != state::failed && state_ != state::wait_trust && !eof_ && app_begin_ == app_end_ &&
               !peer_closed_ && in_end_ - in_begin_ != in_->size();
    }
    bool close_sent() const noexcept { return close_written_ && out_begin_ == out_end_; }

    mbedtls_ssl_context* native_handle() noexcept { return &ssl_; }

private:
    enum class state : unsigned char { idle, handshake, wait_trust, established, failed };
    using input_buffer = std::array<std::byte, input_record_size>;
    using plaintext_buffer = std::array<std::byte, MBEDTLS_SSL_OUT_CONTENT_LEN>;
    using application_buffer = std::array<std::byte, MBEDTLS_SSL_IN_CONTENT_LEN>;
    using output_buffer = std::array<std::byte, 2 * output_record_size>;

    void fail(errc e) noexcept {
        if (state_ == state::failed) return;
        state_ = state::failed;
        error_ = e;
        app_begin_ = app_end_ = 0;
    }

    void fail_from(int error) noexcept {
        if (reason_ != detail::no_error) return fail(reason_);
        if (error == MBEDTLS_ERR_SSL_FATAL_ALERT_MESSAGE) {
            // The alert received (the record layer keeps it in in_msg).
            const unsigned char* message = ssl_.MBEDTLS_PRIVATE(in_msg);
            const int description = message ? message[1] : static_cast<int>(errc::internal_error);
            return fail(description == 0 ? errc::truncated_stream : static_cast<errc>(description));
        }
        fail(detail::mbedtls_alert(error, mbedtls_ssl_get_verify_result(&ssl_)));
    }

    int setup() noexcept {
        try {
            in_ = std::make_unique<input_buffer>();
            out_ = std::make_unique<output_buffer>();
            plain_ = std::make_unique<plaintext_buffer>();
            app_ = std::make_unique<application_buffer>();
        } catch (...) {
            return MBEDTLS_ERR_SSL_ALLOC_FAILED;
        }
        if (!detail::mbedtls_psa_ready()) return MBEDTLS_ERR_SSL_NO_RNG;
        const int endpoint = role_ == tls::role::server ? MBEDTLS_SSL_IS_SERVER : MBEDTLS_SSL_IS_CLIENT;
        if (int e = mbedtls_ssl_config_defaults(&conf_, endpoint, MBEDTLS_SSL_TRANSPORT_STREAM, MBEDTLS_SSL_PRESET_DEFAULT))
            return e;
        mbedtls_ssl_conf_min_tls_version(&conf_, MBEDTLS_SSL_VERSION_TLS1_3);
        mbedtls_ssl_conf_max_tls_version(&conf_, MBEDTLS_SSL_VERSION_TLS1_3);
        // psk_dhe_ke besides the full handshake when a cache or an external PSK is configured (#46).
        const bool psk_modes = config_->psk || config_->sessions;
        mbedtls_ssl_conf_tls13_key_exchange_modes(&conf_, psk_modes ? MBEDTLS_SSL_TLS1_3_KEY_EXCHANGE_MODE_EPHEMERAL |
                                                                          MBEDTLS_SSL_TLS1_3_KEY_EXCHANGE_MODE_PSK_EPHEMERAL
                                                                    : MBEDTLS_SSL_TLS1_3_KEY_EXCHANGE_MODE_EPHEMERAL);
        if (config_->psk) {
            const auto& psk = config_->psk;
            if (role_ == tls::role::client) {
                if (int e = mbedtls_ssl_conf_psk(&conf_, reinterpret_cast<const unsigned char*>(psk.key.data()), psk.key.size(),
                                                 reinterpret_cast<const unsigned char*>(psk.identity.data()), psk.identity.size()))
                    return e;
                offered_ = true;
            } else {
                mbedtls_ssl_conf_psk_cb(&conf_, &mbedtls_engine::find_psk, this);
            }
        }
        if (config_->sessions) {
            if (role_ == tls::role::client) {
                mbedtls_ssl_conf_tls13_enable_signal_new_session_tickets(&conf_, MBEDTLS_SSL_TLS1_3_SIGNAL_NEW_SESSION_TICKETS_ENABLED);
            } else if (config_->client_auth == client_authentication::none) {
                // A server that asks for client certificates neither issues nor accepts tickets
                // (#48): one from a listener of the shared cache without that policy would skip the
                // client's authentication. Without the callbacks, mbedTLS runs a full handshake.
                try {
                    tickets_ = detail::mbedtls_tickets(*config_->sessions);
                } catch (...) {
                    return MBEDTLS_ERR_SSL_ALLOC_FAILED;
                }
                if (!tickets_) return MBEDTLS_ERR_SSL_ALLOC_FAILED;
                mbedtls_ssl_conf_session_tickets_cb(&conf_, &mbedtls_engine::write_ticket, &mbedtls_engine::parse_ticket, this);
            }
        }
        // The allowed suites, groups and signature schemes (#45): zero-terminated lists that must
        // outlive the configuration.
        try {
            for (const auto s : config_->cipher_suites) suites_.push_back(static_cast<int>(s));
            for (const auto g : config_->groups) groups_.push_back(static_cast<std::uint16_t>(g));
            for (const auto a : config_->signature_algorithms) signatures_.push_back(static_cast<std::uint16_t>(a));
            suites_.push_back(0);
            groups_.push_back(0);     // MBEDTLS_SSL_IANA_TLS_GROUP_NONE
            signatures_.push_back(0); // MBEDTLS_TLS1_3_SIG_NONE
        } catch (...) {
            return MBEDTLS_ERR_SSL_ALLOC_FAILED;
        }
        if (!config_->cipher_suites.empty()) mbedtls_ssl_conf_ciphersuites(&conf_, suites_.data());
        if (!config_->groups.empty()) mbedtls_ssl_conf_groups(&conf_, groups_.data());
        if (!config_->signature_algorithms.empty()) mbedtls_ssl_conf_sig_algs(&conf_, signatures_.data());
        mbedtls_ssl_conf_rng(&conf_, &mbedtls_engine::random, this);
        if (!config_->alpn.empty()) {
            try {
                for (const auto& p : config_->alpn) alpn_list_.push_back(p.c_str());
                alpn_list_.push_back(nullptr);
            } catch (...) {
                return MBEDTLS_ERR_SSL_ALLOC_FAILED;
            }
            if (int e = mbedtls_ssl_conf_alpn_protocols(&conf_, alpn_list_.data())) return e;
        }
        if (role_ == tls::role::server) {
            // Identities by name (#49); the callback also keeps the name for requested_server_name().
            mbedtls_ssl_conf_sni(&conf_, &mbedtls_engine::server_name, this);
            // Called after every ClientHello, with or without server_name: a client that sends
            // none gets unrecognized_name from a listener with named identities only.
            mbedtls_ssl_conf_cert_cb(&conf_, &mbedtls_engine::no_server_name);
            if (int e = config_->identity ? use_identity(*config_->identity.native()) : 0) {
                fail(errc::invalid_credentials);
                return e;
            }
            if (config_->client_auth == client_authentication::none) {
                mbedtls_ssl_conf_authmode(&conf_, MBEDTLS_SSL_VERIFY_NONE);
            } else { // a client certificate (#48): the chain against the anchors, or pins and the sender
                web_pki_ = config_->pinned_certificates.empty() && !config_->verify_trust;
                if (web_pki_) {
                    for (const auto& anchor : config_->trust_anchors) {
                        const auto der = anchor.der();
                        if (mbedtls_x509_crt_parse_der(&anchors_, reinterpret_cast<const unsigned char*>(der.data()), der.size()) != 0) {
                            fail(errc::invalid_credentials);
                            return MBEDTLS_ERR_X509_INVALID_FORMAT;
                        }
                    }
                    mbedtls_ssl_conf_ca_chain(&conf_, &anchors_, nullptr);
                }
                // OPTIONAL: the outcome is checked once the handshake is over (a missing certificate,
                // the chain's verification), REQUIRED would need anchors even with pins.
                mbedtls_ssl_conf_authmode(&conf_, MBEDTLS_SSL_VERIFY_OPTIONAL);
            }
        } else {
            // Web PKI when nothing else authenticates the server; a client with an external PSK and
            // no anchors or no name relies on the PSK alone (#46): a certificate is then refused.
            web_pki_ = config_->pinned_certificates.empty() && !config_->verify_trust &&
                       !(config_->psk && (config_->trust_anchors.empty() || detail::web_pki_name(config_->server_name).empty()));
            if (web_pki_) {
                for (const auto& anchor : config_->trust_anchors) {
                    const auto der = anchor.der();
                    if (mbedtls_x509_crt_parse_der(&anchors_, reinterpret_cast<const unsigned char*>(der.data()), der.size()) != 0) {
                        fail(errc::invalid_credentials);
                        return MBEDTLS_ERR_X509_INVALID_FORMAT;
                    }
                }
                mbedtls_ssl_conf_ca_chain(&conf_, &anchors_, nullptr);
                mbedtls_ssl_conf_authmode(&conf_, MBEDTLS_SSL_VERIFY_REQUIRED);
            } else {
                // Pins and the trust-verification sender replace the chain validation.
                mbedtls_ssl_conf_authmode(&conf_, MBEDTLS_SSL_VERIFY_OPTIONAL);
            }
        }
        if (int e = mbedtls_ssl_setup(&ssl_, &conf_)) return e;
        mbedtls_ssl_set_user_data_p(&ssl_, this); // for the callbacks without their own argument
        if (role_ == tls::role::server && config_->client_auth != client_authentication::none)
            mbedtls_ssl_set_verify(&ssl_, &mbedtls_engine::verify_certificate, this);
        if (role_ == tls::role::client) {
            mbedtls_ssl_set_verify(&ssl_, &mbedtls_engine::verify_certificate, this);
            const auto name = detail::web_pki_name(config_->server_name);
            // An empty name would leave the name unchecked: refused (can_authenticate_server too).
            if (web_pki_ && name.empty()) {
                fail(errc::no_trust_policy);
                return MBEDTLS_ERR_SSL_BAD_INPUT_DATA;
            }
            try {
                host_.assign(name);
            } catch (...) {
                return MBEDTLS_ERR_SSL_ALLOC_FAILED;
            }
            // The name to verify (Web PKI) and SNI. mbedTLS sends whatever name it checks, an IP
            // literal included (RFC 6066 §3 excludes it): set only when Web PKI checks it, as an IP
            // SAN cannot be checked otherwise; with pins or a verifier an IP literal, like no name,
            // is explicitly not set (mbedTLS 3.6 fails a handshake whose name was never set).
            sends_name_ = web_pki_ || !detail::sni_host(host_).empty();
            if (int e = mbedtls_ssl_set_hostname(&ssl_, sends_name_ ? host_.c_str() : nullptr)) return e;
        }
        if (role_ == tls::role::client) offer_cached_session();
        // A client certificate (#47): presented if the server asks.
        if (role_ == tls::role::client && config_->identity) {
            if (int e = use_identity(*config_->identity.native())) {
                fail(errc::invalid_credentials);
                return e;
            }
        }
        mbedtls_ssl_set_bio(&ssl_, this, &mbedtls_engine::send_callback, &mbedtls_engine::receive_callback, nullptr);
        ready_ = true;
        return 0;
    }

    // The certificate chain (from the TLS Certificate message built when the credentials were
    // loaded) and the P-256 key (as a SEC 1 ECPrivateKey).
    int use_identity(const detail::identity& id) noexcept {
        if (int e = load_identity(id, own_chain_, own_key_)) return e;
        return mbedtls_ssl_conf_own_cert(&conf_, &own_chain_, &own_key_);
    }

    // Server: no server_name (the SNI callback did not run), no identity without a name, and no
    // PSK agreed (#49): the same unrecognized_name as an unknown name.
    static int no_server_name(mbedtls_ssl_context* ssl) {
        auto* self = static_cast<mbedtls_engine*>(mbedtls_ssl_get_user_data_p(ssl));
        if (!self || !self->requested_name_.empty() || self->config_->identity || self->resumed_) return 0;
        if (self->config_->identities.empty()) return 0;
        mbedtls_ssl_send_alert_message(ssl, MBEDTLS_SSL_ALERT_LEVEL_FATAL, MBEDTLS_SSL_ALERT_MSG_UNRECOGNIZED_NAME);
        return MBEDTLS_ERR_SSL_UNRECOGNIZED_NAME;
    }

    // Server: the identity for the name the client asked for (#49), loaded for this handshake.
    static int server_name(void* self_pointer, mbedtls_ssl_context* ssl, const unsigned char* name, std::size_t size) {
        auto* self = static_cast<mbedtls_engine*>(self_pointer);
        if (size > 255) return -1; // longer than any DNS name: unrecognized_name, as the built-in engine
        try {
            self->requested_name_.assign(reinterpret_cast<const char*>(name), size);
        } catch (...) {
            return -1;
        }
        const auto* chosen = detail::select_identity(*self->config_, self->requested_name_);
        if (!chosen) return self->config_->psk ? 0 : -1; // unrecognized_name, unless a PSK may agree
        if (chosen == &self->config_->identity) return 0; // the configured one
        if (self->load_identity(*chosen->native(), self->sni_chain_, self->sni_key_) != 0) return -1;
        return mbedtls_ssl_set_hs_own_cert(ssl, &self->sni_chain_, &self->sni_key_);
    }

    int load_identity(const detail::identity& id, mbedtls_x509_crt& chain, mbedtls_pk_context& key) noexcept {
        detail::reader message{id.certificate_message};
        message.number(1);
        detail::reader body{message.vector(3)};
        body.vector(1);
        detail::reader list{body.vector(3)};
        while (!list.empty()) {
            const auto der = list.vector(3);
            list.vector(2);
            if (!list.ok()) return MBEDTLS_ERR_X509_INVALID_FORMAT;
            if (int e = mbedtls_x509_crt_parse_der(&chain, der.data(), der.size())) return e;
        }
        if (id.signer || id.type == key_type::ed25519) return MBEDTLS_ERR_PK_FEATURE_UNAVAILABLE;
        if (id.type == key_type::rsa) // the PKCS#8 key (#52)
            return mbedtls_pk_parse_key(&key, id.key_der.data(), id.key_der.size(), nullptr, 0, &mbedtls_engine::random, this);
        // SEC 1 ECPrivateKey with the public key, which mbedTLS's parser requires for P-256.
        std::array<detail::byte, 121> sec1{0x30, 0x77, 0x02, 0x01, 0x01, 0x04, 0x20};
        std::ranges::copy(id.key, sec1.begin() + 7);
        constexpr std::array<detail::byte, 12> curve{0xa0, 0x0a, 0x06, 0x08, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07};
        std::ranges::copy(curve, sec1.begin() + 39);
        constexpr std::array<detail::byte, 5> point_header{0xa1, 0x44, 0x03, 0x42, 0x00};
        std::ranges::copy(point_header, sec1.begin() + 51);
        const auto point = detail::p256_public_key(detail::certificate_public_key(id.leaf));
        if (point.size() != 64) return MBEDTLS_ERR_X509_INVALID_FORMAT;
        sec1[56] = 4;
        std::ranges::copy(point, sec1.begin() + 57);
        const int e = mbedtls_pk_parse_key(&key, sec1.data(), sec1.size(), nullptr, 0, &mbedtls_engine::random, this);
        detail::wipe(sec1.data(), sec1.size());
        return e;
    }

    void drive() noexcept {
        if (!ready_ || state_ == state::failed || state_ == state::idle || state_ == state::wait_trust) return;
        blocked_ = false;
        if (state_ == state::handshake) {
            // Step by step, so that a client can pause once the server's Finished is checked and
            // ask the trust-verification sender before it sends its own flight (mbedTLS has no
            // asynchronous verification; its handshake state is a private member).
            const bool ask_trust = role_ == tls::role::client && config_->verify_trust;
            while (!mbedtls_ssl_is_handshake_over(&ssl_)) {
                // A resumed session or a PSK is authenticated by the key: no sender (#46).
                if (ask_trust && !trusted_ && server_finished_ && !(offered_ && chain_.empty())) {
                    state_ = state::wait_trust;
                    return;
                }
                const int before = ssl_.MBEDTLS_PRIVATE(state);
                const int r = mbedtls_ssl_handshake_step(&ssl_);
                if (r == MBEDTLS_ERR_SSL_WANT_READ) return;
                if (r == MBEDTLS_ERR_SSL_WANT_WRITE) {
                    blocked_ = true;
                    return;
                }
                if (r == MBEDTLS_ERR_SSL_RECEIVED_NEW_SESSION_TICKET) { // a ticket during the handshake (#46)
                    keep_session();
                    continue;
                }
                if (r != 0) return fail_from(r);
                if (before == MBEDTLS_SSL_SERVER_FINISHED && ssl_.MBEDTLS_PRIVATE(state) != before) server_finished_ = true;
            }
            if (const char* protocol = mbedtls_ssl_get_alpn_protocol(&ssl_)) alpn_ = protocol;
            // A client that offered a PSK and saw no certificate resumed (or used the PSK).
            if (role_ == tls::role::client && offered_ && chain_.empty()) {
                resumed_ = true;
                if (!cached_leaf_.empty()) {
                    try {
                        chain_der_.assign(1, cached_leaf_);
                        chain_.assign(1, chain_der_[0]);
                    } catch (...) {
                    }
                }
            }
            // A server that asked for a client certificate (#48): the outcome, then the sender.
            if (role_ == tls::role::server && config_->client_auth != client_authentication::none && !resumed_ && !trusted_) {
                if (chain_.empty()) {
                    if (config_->client_auth == client_authentication::require) {
                        mbedtls_ssl_send_alert_message(&ssl_, MBEDTLS_SSL_ALERT_LEVEL_FATAL, MBEDTLS_SSL_ALERT_MSG_CERT_REQUIRED);
                        return fail(errc::certificate_required);
                    }
                } else if (web_pki_ && mbedtls_ssl_get_verify_result(&ssl_) != 0) {
                    mbedtls_ssl_send_alert_message(&ssl_, MBEDTLS_SSL_ALERT_LEVEL_FATAL, MBEDTLS_SSL_ALERT_MSG_BAD_CERT);
                    return fail(errc::bad_certificate);
                } else if (config_->verify_trust) {
                    state_ = state::wait_trust;
                    return;
                }
            }
            state_ = state::established;
        }
        while (app_begin_ == app_end_ && !peer_closed_ && state_ == state::established) {
            const int r = mbedtls_ssl_read(&ssl_, reinterpret_cast<unsigned char*>(app_->data()), app_->size());
            if (r > 0) {
                app_end_ = static_cast<std::size_t>(r);
                return;
            }
            if (r == MBEDTLS_ERR_SSL_WANT_READ) return;
            if (r == MBEDTLS_ERR_SSL_WANT_WRITE) {
                blocked_ = true;
                return;
            }
            if (r == MBEDTLS_ERR_SSL_RECEIVED_NEW_SESSION_TICKET) {
                keep_session(); // #46
                continue;
            }
            if (r == 0 || r == MBEDTLS_ERR_SSL_PEER_CLOSE_NOTIFY) {
                peer_closed_ = true; // close_notify: the authenticated end of the stream
                return;
            }
            return fail_from(r);
        }
    }

    // The chain the server sent (DER, leaf first, linked from the leaf), for peer_certificates().
    bool keep_chain(const mbedtls_x509_crt* leaf) noexcept {
        try {
            chain_der_.clear();
            chain_.clear();
            for (const auto* c = leaf; c && c->raw.p; c = c->next) {
                const auto* p = reinterpret_cast<const std::byte*>(c->raw.p);
                chain_der_.emplace_back(p, p + c->raw.len);
            }
            for (const auto& der : chain_der_) chain_.emplace_back(der);
            return !chain_.empty();
        } catch (...) {
            return false;
        }
    }

    // Called for every certificate of the server's chain, the root last; depth 0 is the leaf.
    static int verify_certificate(void* self_pointer, mbedtls_x509_crt* certificate, int depth, std::uint32_t* flags) {
        auto* self = static_cast<mbedtls_engine*>(self_pointer);
        if (depth == 0 && !self->keep_chain(certificate)) return MBEDTLS_ERR_X509_ALLOC_FAILED;
        if (self->web_pki_) return 0; // mbedTLS's own validation decides (flags)
        *flags = 0;                   // no chain validation: pins and the trust-verification sender
        if (depth != 0) return 0;
        if (self->config_->pinned_certificates.empty() && !self->config_->verify_trust) {
            // A client with only an external PSK, which the server declined (#46).
            self->reason_ = errc::no_trust_policy;
            *flags = MBEDTLS_X509_BADCERT_NOT_TRUSTED;
            return MBEDTLS_ERR_X509_CERT_VERIFY_FAILED;
        }
        if (const auto& pins = self->config_->pinned_certificates; !pins.empty()) {
            const auto leaf = detail::certificate_public_key({certificate->raw.p, certificate->raw.len});
            const bool pinned = std::ranges::any_of(pins, [&](const tls::certificate& c) {
                return !leaf.empty() && std::ranges::equal(c.public_key_info(), std::as_bytes(leaf));
            });
            if (!pinned) {
                self->reason_ = errc::unknown_ca;
                *flags = MBEDTLS_X509_BADCERT_NOT_TRUSTED;
                return MBEDTLS_ERR_X509_CERT_VERIFY_FAILED;
            }
        }
        return 0;
    }

    static int random(void* self_pointer, unsigned char* out, std::size_t size) {
        auto* self = static_cast<mbedtls_engine*>(self_pointer);
        return self->config_->random(std::as_writable_bytes(std::span(out, size))) ? 0 : MBEDTLS_ERR_SSL_NO_RNG;
    }

    // ---- resumption and external PSK (#46)

    void offer_cached_session() noexcept {
        if (!config_->sessions || host_.empty()) return;
        detail::cached_session cached;
        try {
            if (!config_->sessions->take(host_, 3, cached)) return;
        } catch (...) {
            return;
        }
        if (const auto& pins = config_->pinned_certificates; !pins.empty()) {
            const auto key = std::as_bytes(detail::certificate_public_key(
                {reinterpret_cast<const detail::byte*>(cached.leaf.data()), cached.leaf.size()}));
            if (key.empty() || !std::ranges::any_of(pins, [&](const certificate& c) { return std::ranges::equal(c.public_key_info(), key); }))
                return;
        }
        mbedtls_ssl_session session;
        mbedtls_ssl_session_init(&session);
        if (mbedtls_ssl_session_load(&session, reinterpret_cast<const unsigned char*>(cached.blob.data()), cached.blob.size()) == 0 &&
            mbedtls_ssl_set_session(&ssl_, &session) == 0) {
            offered_ = true;
            cached_leaf_ = std::move(cached.leaf);
        }
        mbedtls_ssl_session_free(&session);
    }

    // A ticket arrived: the session goes to the cache with the server's certificate.
    void keep_session() noexcept {
        if (!config_->sessions || host_.empty()) return;
        mbedtls_ssl_session session;
        mbedtls_ssl_session_init(&session);
        try {
            if (mbedtls_ssl_get_session(&ssl_, &session) == 0) {
                std::size_t size = 0;
                mbedtls_ssl_session_save(&session, nullptr, 0, &size);
                detail::cached_session s;
                s.server_name = host_;
                s.engine = 3;
                s.blob.resize(size);
                if (size != 0 && mbedtls_ssl_session_save(&session, reinterpret_cast<unsigned char*>(s.blob.data()), size, &size) == 0) {
                    if (!chain_der_.empty()) s.leaf = chain_der_.front();
                    s.expires_ms = detail::now_ms() + static_cast<std::uint64_t>(config_->sessions->lifetime.count()) * 1000;
                    config_->sessions->put(std::move(s));
                }
            }
        } catch (...) {
        }
        mbedtls_ssl_session_free(&session);
    }

    // A ticket is mbedTLS's, followed by HMAC-SHA256(binding key, binding || ticket) (#49): it is
    // resumed only under the server_name it was issued for (parsed before the pre_shared_key, so
    // known here) and while the identity this listener presents for that name is unchanged.
    detail::digest ticket_binding(const unsigned char* ticket, std::size_t size) const noexcept {
        detail::digest name{}; // zeros when nothing authenticates the listener: parse_ticket refuses that case first
        detail::ticket_binding(*config_, requested_name_, name);
        return detail::hmac(detail::view(reinterpret_cast<const detail::byte*>(tickets_->binding.data()), tickets_->binding.size()),
                            {name, detail::view(reinterpret_cast<const detail::byte*>(ticket), size)});
    }
    static int write_ticket(void* self_pointer, const mbedtls_ssl_session* session, unsigned char* start, const unsigned char* end,
                            std::size_t* size, std::uint32_t* lifetime) {
        auto* self = static_cast<mbedtls_engine*>(self_pointer);
        constexpr std::size_t tag = 32;
        if (end - start < static_cast<std::ptrdiff_t>(tag)) return MBEDTLS_ERR_SSL_BUFFER_TOO_SMALL;
        std::lock_guard lock(self->tickets_->mutex);
        if (int r = mbedtls_ssl_ticket_write(&self->tickets_->context, session, start, end - tag, size, lifetime)) return r;
        const auto binding = self->ticket_binding(start, *size);
        std::memcpy(start + *size, binding.data(), tag);
        *size += tag;
        return 0;
    }
    static int parse_ticket(void* self_pointer, mbedtls_ssl_session* session, unsigned char* buffer, std::size_t size) {
        auto* self = static_cast<mbedtls_engine*>(self_pointer);
        constexpr std::size_t tag = 32;
        detail::digest unused{};
        if (size <= tag || !detail::ticket_binding(*self->config_, self->requested_name_, unused)) return MBEDTLS_ERR_SSL_INVALID_MAC;
        std::lock_guard lock(self->tickets_->mutex);
        const auto binding = self->ticket_binding(buffer, size - tag);
        if (!detail::equal_secret(binding, detail::view(reinterpret_cast<const detail::byte*>(buffer + size - tag), tag)))
            return MBEDTLS_ERR_SSL_INVALID_MAC;
        const int r = mbedtls_ssl_ticket_parse(&self->tickets_->context, session, buffer, size - tag);
        if (r == 0) self->resumed_ = true;
        return r;
    }
    static int find_psk(void* self_pointer, mbedtls_ssl_context* ssl, const unsigned char* identity, std::size_t size) {
        auto* self = static_cast<mbedtls_engine*>(self_pointer);
        const auto& psk = self->config_->psk;
        if (std::string_view(reinterpret_cast<const char*>(identity), size) != psk.identity) return -1;
        if (mbedtls_ssl_set_hs_psk(ssl, reinterpret_cast<const unsigned char*>(psk.key.data()), psk.key.size()) != 0) return -1;
        self->resumed_ = true;
        return 0;
    }

    static int send_callback(void* self_pointer, const unsigned char* data, std::size_t size) {
        auto* self = static_cast<mbedtls_engine*>(self_pointer);
        self->compact_output();
        const auto room = self->out_->size() - self->out_end_;
        if (room == 0) return MBEDTLS_ERR_SSL_WANT_WRITE;
        const auto n = std::min(room, size);
        std::memcpy(self->out_->data() + self->out_end_, data, n);
        self->out_end_ += n;
        return static_cast<int>(n);
    }

    static int receive_callback(void* self_pointer, unsigned char* data, std::size_t size) {
        auto* self = static_cast<mbedtls_engine*>(self_pointer);
        const auto available = self->in_end_ - self->in_begin_;
        if (available == 0) return MBEDTLS_ERR_SSL_WANT_READ;
        const auto n = std::min(available, size);
        std::memcpy(data, self->in_->data() + self->in_begin_, n);
        self->in_begin_ += n;
        return static_cast<int>(n);
    }

    std::shared_ptr<const engine_config> config_;
    mbedtls_ssl_context ssl_;
    mbedtls_ssl_config conf_;
    mbedtls_x509_crt own_chain_, anchors_;
    mbedtls_pk_context own_key_;
    std::vector<const char*> alpn_list_;
    std::vector<int> suites_;
    bool resumed_ = false, offered_ = false; // a ticket or an external PSK was used / offered (#46)
    std::vector<std::byte> cached_leaf_;     // the certificate of the session offered
    std::string requested_name_;             // server: the client's server_name (#49)
    mbedtls_x509_crt sni_chain_;             // the identity chosen for it
    mbedtls_pk_context sni_key_;
    std::shared_ptr<detail::mbedtls_ticket_keys> tickets_;
    std::vector<std::uint16_t> groups_, signatures_;
    std::string host_;
    bool sends_name_ = false; // client: host_ is sent as server_name (#49)
    std::unique_ptr<input_buffer> in_;
    std::unique_ptr<plaintext_buffer> plain_;
    std::unique_ptr<application_buffer> app_;
    std::unique_ptr<output_buffer> out_;
    std::size_t in_begin_ = 0, in_end_ = 0, out_begin_ = 0, out_end_ = 0, app_begin_ = 0, app_end_ = 0;
    state state_ = state::idle;
    tls::role role_ = tls::role::server;
    bool role_chosen_ = false, ready_ = false, eof_ = false, peer_closed_ = false, close_queued_ = false,
         close_written_ = false, web_pki_ = false, blocked_ = false, server_finished_ = false, trusted_ = false;
    errc error_ = detail::no_error;
    errc reason_ = detail::no_error;
    std::string alpn_;
    std::vector<std::vector<std::byte>> chain_der_;
    std::vector<std::span<const std::byte>> chain_;
};

static_assert(engine<mbedtls_engine>);

} // namespace stdnet::inline STDNET_CONFIG_NAMESPACE::tls
