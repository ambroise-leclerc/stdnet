// SPDX-License-Identifier: Apache-2.0 WITH LLVM-exception
// [net.tls.openssl_engine] -- a TLS engine on OpenSSL 3 (#33 phase 3), for hosted systems.
//
// It models tls::engine with memory BIOs: the adaptors move the records, OpenSSL never touches a
// socket. What it adds to the built-in engine:
//
//  * Web PKI validation: with neither a pinned certificate nor a trust-verification sender, a
//    client validates the server's chain against the system's trust store: OpenSSL's own
//    locations and the platform's roots, see system_trust.hpp (or the configured
//    trust_anchors), checks the validity dates and the server's name (DNS name or IP address);
//  * every suite and group OpenSSL enables for TLS 1.3 (AES-GCM, ChaCha20-Poly1305; X25519,
//    P-256, the hybrid post-quantum groups...), RSA and ECDSA certificates from servers.
//
// Like the built-in engine it speaks TLS 1.3 only, does not resume sessions, and supports the
// same trust policy: public-key pinning (checked when the server's Certificate arrives) and the
// trust-verification sender, asked once the server has proved possession of its key and its
// Finished is checked: the client's last flight is held back until the decision, and a rejection
// sends certificate_unknown instead (in plaintext: OpenSSL has no hook between the server's
// Finished and the client's). engine_config::random is not used
// (OpenSSL has its own generator). The engine allocates (OpenSSL objects and 32 KiB of staging
// buffers per connection); the record path does not throw.
//
// Include this header and link OpenSSL (libssl, libcrypto) to use it with tls::stream; with
// STDNET_TLS_ENGINE=openssl it is also the engine of the TAPS layer and CMake links OpenSSL.
#pragma once

#include "engine.hpp"
#include "system_trust.hpp"

#include <openssl/core_names.h>
#include <openssl/err.h>
#include <openssl/evp.h>
#include <openssl/pkcs12.h>
#include <openssl/rand.h>
#include <openssl/ssl.h>
#include <openssl/x509.h>
#include <openssl/x509_vfy.h>
#include <openssl/x509v3.h>

#include <array>
#include <cstring>
#include <mutex>
#include <string>
#include <vector>

#if OPENSSL_VERSION_NUMBER < 0x30000000L
#error "the OpenSSL engine needs OpenSSL 3.0 or later"
#endif

namespace stdnet::inline STDNET_CONFIG_NAMESPACE::tls {

namespace detail {

// The X.509 verification errors as TLS alerts (RFC 8446 §6.2), for error().
inline errc verify_error_alert(long result) noexcept {
    switch (result) {
    case X509_V_ERR_CERT_HAS_EXPIRED:
    case X509_V_ERR_CERT_NOT_YET_VALID: return errc::certificate_expired;
    case X509_V_ERR_CERT_REVOKED: return errc::certificate_revoked;
    case X509_V_ERR_UNABLE_TO_GET_ISSUER_CERT:
    case X509_V_ERR_UNABLE_TO_GET_ISSUER_CERT_LOCALLY:
    case X509_V_ERR_DEPTH_ZERO_SELF_SIGNED_CERT:
    case X509_V_ERR_SELF_SIGNED_CERT_IN_CHAIN:
    case X509_V_ERR_UNABLE_TO_VERIFY_LEAF_SIGNATURE:
    case X509_V_ERR_CERT_UNTRUSTED: return errc::unknown_ca;
    case X509_V_ERR_HOSTNAME_MISMATCH:
    case X509_V_ERR_IP_ADDRESS_MISMATCH: return errc::certificate_unknown;
    default: return errc::bad_certificate;
    }
}

// An IP literal (v4 or v6), checked against the certificate's IP addresses instead of its names.
// An encrypted PKCS#8 key (#52, PBES2 and the older schemes OpenSSL reads), decrypted into its
// PrivateKeyInfo; registered for tls::credentials::from_pem when this header is included.
inline bool openssl_decrypt_key(view encrypted, std::string_view passphrase, std::vector<byte>& out) {
    if (passphrase.size() > 1024) return false;
    const auto* p = encrypted.data();
    X509_SIG* sealed = d2i_X509_SIG(nullptr, &p, static_cast<long>(encrypted.size()));
    if (!sealed) return false;
    PKCS8_PRIV_KEY_INFO* info = PKCS8_decrypt(sealed, passphrase.data(), static_cast<int>(passphrase.size()));
    X509_SIG_free(sealed);
    if (!info) {
        ERR_clear_error();
        return false;
    }
    unsigned char* der = nullptr;
    const int size = i2d_PKCS8_PRIV_KEY_INFO(info, &der);
    PKCS8_PRIV_KEY_INFO_free(info);
    if (size <= 0) return false;
    bool ok = true;
    try {
        out.assign(der, der + size);
    } catch (...) {
        ok = false;
    }
    OPENSSL_clear_free(der, static_cast<std::size_t>(size));
    return ok;
}
inline const bool openssl_key_decryptor_registered = [] {
    auto& decryptor = encrypted_key_decryptor();
    if (!decryptor) decryptor = &openssl_decrypt_key;
    return true;
}();

inline bool ip_literal(std::string_view name) noexcept {
    return !name.empty() && (name.find(':') != name.npos || name.find_first_not_of("0123456789.") == name.npos);
}

// Adds certificates to a store; false if one cannot be added.
inline bool add_to_store(X509_STORE* store, const std::vector<certificate>& certificates) noexcept {
    for (const auto& c : certificates) {
        const auto der = c.der();
        const auto* p = reinterpret_cast<const unsigned char*>(der.data());
        X509* x = d2i_X509(nullptr, &p, static_cast<long>(der.size()));
        if (!x) return false;
        const int ok = X509_STORE_add_cert(store, x); // a duplicate is not an error
        X509_free(x);
        if (ok != 1) return false;
    }
    return true;
}

// The system's trust store, loaded once per process and shared by every engine (reference counted):
// OpenSSL's own locations (OPENSSLDIR, SSL_CERT_FILE, SSL_CERT_DIR) and the platform's roots
// (system_trust_anchors: the Windows ROOT store, /etc/ssl/cert.pem on macOS, the distribution's
// bundle). With OpenSSL linked statically, OPENSSLDIR is a directory of the build machine, which
// usually does not exist where the program runs, and Windows keeps its roots in a store that
// OpenSSL does not read: without the platform's roots every Web PKI handshake failed (#42).
inline X509_STORE* openssl_default_store() noexcept {
    static X509_STORE* store = [] {
        X509_STORE* s = X509_STORE_new();
        if (!s) return s;
        ERR_set_mark();
        (void)X509_STORE_set_default_paths(s); // missing locations are not an error
        ERR_pop_to_mark();
        std::vector<certificate> roots;
        std::error_code ec; // no platform store: OpenSSL's locations only
#if defined(__cpp_exceptions) || defined(_CPPUNWIND)
        try {
            roots = system_trust_anchors(ec);
        } catch (...) { // out of memory: OpenSSL's locations only
        }
#else
        roots = system_trust_anchors(ec);
#endif
        if (!add_to_store(s, roots)) {
            X509_STORE_free(s);
            s = nullptr;
        }
        ERR_clear_error();
        return s;
    }();
    return store;
}

// OpenSSL's names for the groups this engine can be restricted to (#45); empty if unknown.
inline std::string_view openssl_group_name(named_group g) noexcept {
    switch (g) {
    case named_group::secp256r1: return "P-256";
    case named_group::secp384r1: return "P-384";
    case named_group::secp521r1: return "P-521";
    case named_group::x25519: return "X25519";
    case named_group::x448: return "X448";
    case named_group::secp256r1_mlkem768: return "SecP256r1MLKEM768";
    case named_group::x25519_mlkem768: return "X25519MLKEM768";
    case named_group::secp384r1_mlkem1024: return "SecP384r1MLKEM1024";
    default: return {};
    }
}

// The negotiated group, from SSL_get_negotiated_group's NID.
inline named_group openssl_group(int nid) noexcept {
    switch (nid) {
    case NID_X9_62_prime256v1: return named_group::secp256r1;
    case NID_secp384r1: return named_group::secp384r1;
    case NID_secp521r1: return named_group::secp521r1;
    case NID_X25519: return named_group::x25519;
    case NID_X448: return named_group::x448;
    default: // a group without NID (the hybrid post-quantum ones): its TLS code point
        return (nid & TLSEXT_nid_unknown) ? static_cast<named_group>(nid & 0xffff) : named_group::none;
    }
}

// A colon-separated list of names, or false if a value has no name.
template <class T, class Name>
bool openssl_list(const std::vector<T>& values, Name name, std::string& out) {
    out.clear();
    for (const auto v : values) {
        const std::string_view n = name(v);
        if (n.empty()) return false;
        if (!out.empty()) out += ':';
        out += n;
    }
    return true;
}

// Applies the allowed protocols, cipher suites, groups and signature schemes (#45) to an SSL
// object; false if OpenSSL cannot honour them. With TLS 1.2 allowed, the suites restrict both
// versions: TLS 1.3 suites (0x13xx) through SSL_set_ciphersuites, TLS 1.2 ones (any other IANA
// code point, found with SSL_CIPHER_find) through SSL_set_cipher_list; a version left without an
// allowed suite is disabled, and the configuration fails if no version remains.
inline bool openssl_restrict(SSL* ssl, const engine_config& c) noexcept {
    const auto& versions = c.protocols;
    bool v12 = std::ranges::find(versions, protocol_version::tls1_2) != versions.end();
    bool v13 = versions.empty() || std::ranges::find(versions, protocol_version::tls1_3) != versions.end();
    std::string list;
    try {
        if (!c.cipher_suites.empty()) {
            std::string tls13, tls12;
            for (const auto s : c.cipher_suites) {
                const auto code = static_cast<unsigned>(s);
                if ((code >> 8) == 0x13) {
                    if (name(s).empty()) return false;
                    if (!tls13.empty()) tls13 += ':';
                    tls13 += name(s);
                } else {
                    const unsigned char bytes[2] = {static_cast<unsigned char>(code >> 8), static_cast<unsigned char>(code)};
                    const SSL_CIPHER* cipher = SSL_CIPHER_find(ssl, bytes);
                    if (!cipher) return false; // unknown to this OpenSSL
                    if (!tls12.empty()) tls12 += ':';
                    tls12 += SSL_CIPHER_get_name(cipher);
                }
            }
            if (SSL_set_ciphersuites(ssl, tls13.c_str()) != 1) return false; // "" disables TLS 1.3 suites
            if (tls13.empty()) v13 = false;
            if (tls12.empty()) v12 = false;
            else if (v12 && SSL_set_cipher_list(ssl, tls12.c_str()) != 1) return false;
        }
        if (!v12 && !v13) return false;
        if (SSL_set_min_proto_version(ssl, v12 ? TLS1_2_VERSION : TLS1_3_VERSION) != 1 ||
            SSL_set_max_proto_version(ssl, v13 ? TLS1_3_VERSION : TLS1_2_VERSION) != 1)
            return false;
        if (!c.groups.empty()) {
            if (!openssl_list(c.groups, &openssl_group_name, list) || SSL_set1_groups_list(ssl, list.c_str()) != 1) return false;
        }
        if (!c.signature_algorithms.empty()) {
            if (!openssl_list(c.signature_algorithms, [](tls::signature_scheme s) { return name(s); }, list) ||
                SSL_set1_sigalgs_list(ssl, list.c_str()) != 1)
                return false;
        }
    } catch (...) {
        return false;
    }
    return true;
}

} // namespace detail

class openssl_engine {
public:
    static constexpr std::size_t staging_size = 16384 + 256 + 5; // one record

    explicit openssl_engine(std::shared_ptr<const engine_config> config) noexcept : config_(std::move(config)) {}
    openssl_engine(const openssl_engine&) = delete;
    openssl_engine& operator=(const openssl_engine&) = delete;
    ~openssl_engine() {
        if (ssl_) SSL_free(ssl_); // frees both BIOs
        if (ctx_) SSL_CTX_free(ctx_);
        if (app_) detail::wipe(app_->data(), app_->size());
    }

    // A pin, a trust-verification sender, or a name to validate with the Web PKI.
    // TLS 1.3 and 1.2; the suites, groups and signature schemes OpenSSL names (#45). A group or a
    // scheme this OpenSSL build lacks (ML-KEM before 3.5) fails at set_role.
    // Probed on a throwaway SSL object, so that what this OpenSSL build lacks (a group, a scheme,
    // a suite) is found by select(), before connecting.
    static bool supports(const engine_config& c) noexcept {
        const auto known_version = [](protocol_version v) { return v == protocol_version::tls1_2 || v == protocol_version::tls1_3; };
        if (!c.protocols.empty() && !std::ranges::any_of(c.protocols, known_version)) return false;
        if (c.protocols.empty() && c.cipher_suites.empty() && c.groups.empty() && c.signature_algorithms.empty()) return true;
        SSL_CTX* ctx = SSL_CTX_new(TLS_method());
        SSL* ssl = ctx ? SSL_new(ctx) : nullptr;
        const bool ok = ssl && detail::openssl_restrict(ssl, c);
        if (ssl) SSL_free(ssl);
        if (ctx) SSL_CTX_free(ctx);
        ERR_clear_error();
        return ok;
    }

    // Client certificates (#48): pins, the trust-verification sender, or trust anchors (the chain
    // validated for client authentication, without a name).
    // ECDSA P-256, RSA and Ed25519 keys (#52), not a hardware signer (OpenSSL reaches hardware keys
    // through its providers).
    static bool supports_credentials(const credentials& c) noexcept { return !c || (!c.hardware_signer() && c.key() != key_type::none); }

    static bool can_authenticate_client(const engine_config& c) noexcept {
        return c.client_auth == client_authentication::none || !c.pinned_certificates.empty() || static_cast<bool>(c.verify_trust) ||
               !c.trust_anchors.empty();
    }

    static bool can_authenticate_server(const engine_config& c) noexcept {
        return !c.pinned_certificates.empty() || static_cast<bool>(c.verify_trust) || !detail::web_pki_name(c.server_name).empty() ||
               static_cast<bool>(c.psk);
    }

    bool set_role(tls::role r) noexcept {
        if (role_chosen_) return r == role_;
        role_chosen_ = true;
        role_ = r;
        state_ = state::handshake;
        if (r == tls::role::server && (!config_ || (!detail::has_identity(*config_) && !config_->psk)))
            return fail(errc::no_local_identity), true;
        if (config_ && !detail::credentials_usable<openssl_engine>(*config_)) return fail(errc::invalid_credentials), true; // #52
        // Secure by default (#48): client certificates asked for, and no way to authenticate them.
        if (r == tls::role::server && !can_authenticate_client(*config_)) return fail(errc::no_trust_policy), true;
        if (r == tls::role::client && (!config_ || !can_authenticate_server(*config_))) return fail(errc::no_trust_policy), true;
        if (!supports(*config_)) return fail(errc::unsupported_parameters), true;
        if (!setup()) {
            if (state_ != state::failed) fail(errc::internal_error);
            return true;
        }
        if (r == tls::role::client) drive(); // queues the ClientHello
        return true;
    }

    // ---- transport -> engine
    std::span<std::byte> receive_buffer() noexcept {
        if (!ssl_ || state_ == state::failed || eof_) return {};
        return std::span(*in_);
    }
    void received(std::size_t n) noexcept {
        if (!ssl_ || n == 0) return;
        if (BIO_write(rbio_, in_->data(), static_cast<int>(n)) != static_cast<int>(n)) return fail(errc::internal_error);
        drive();
    }
    void received_eof() noexcept {
        eof_ = true;
        if (state_ == state::failed) return;
        if (state_ != state::established || !peer_closed_) fail(errc::truncated_stream, false);
    }

    // ---- engine -> transport
    std::span<const std::byte> send_buffer() noexcept {
        if (!ssl_ || state_ == state::wait_trust) return {}; // the client's Finished waits for the decision
        if (out_begin_ == out_end_) {
            out_begin_ = out_end_ = 0;
            if (BIO_ctrl_pending(wbio_) != 0) {
                const int n = BIO_read(wbio_, out_->data(), static_cast<int>(out_->size()));
                if (n > 0) out_end_ = static_cast<std::size_t>(n);
            }
        }
        return std::span<const std::byte>(*out_).subspan(out_begin_, out_end_ - out_begin_);
    }
    void sent(std::size_t n) noexcept { out_begin_ += n; }

    // ---- engine -> application
    std::span<const std::byte> read_buffer() const noexcept {
        if (!app_) return {};
        return std::span<const std::byte>(*app_).subspan(app_begin_, app_end_ - app_begin_);
    }
    void consume(std::size_t n) noexcept {
        app_begin_ += n;
        if (app_begin_ == app_end_) {
            app_begin_ = app_end_ = 0;
            drive(); // records already received behind the one just delivered
        }
    }

    // ---- application -> engine: plaintext of one record, encrypted by commit()
    // Back pressure: no room while a record's worth of output waits for the transport.
    std::span<std::byte> write_buffer() noexcept {
        if (state_ != state::established || close_queued_) return {};
        if ((out_end_ - out_begin_) + BIO_ctrl_pending(wbio_) >= staging_size) return {};
        return std::span(*plain_).first(16384);
    }
    void commit(std::size_t n) noexcept {
        if (n == 0 || state_ != state::established) return;
        ERR_clear_error();
        const int r = SSL_write(ssl_, plain_->data(), static_cast<int>(n));
        if (r <= 0) fail_from(r);
    }
    // Queues close_notify after the data already committed (nothing during a handshake).
    void shutdown() noexcept {
        if (state_ == state::failed || close_queued_) return;
        close_queued_ = true;
        if (state_ == state::established) {
            ERR_clear_error();
            SSL_shutdown(ssl_); // queues close_notify after the data already written
        }
        close_written_ = true;
    }

    // ---- identity (client, #47): OpenSSL's certificate callback suspends the handshake
    bool identity_pending() const noexcept { return state_ == state::wait_identity; }
    identity_request pending_identity_request() const noexcept {
        return {config_ ? std::string_view(config_->server_name) : std::string_view{}, request_schemes_, request_cas_};
    }
    void provide_identity(const credentials& identity) noexcept {
        if (state_ != state::wait_identity) return;
        identity_decided_ = true;
        state_ = state::handshake;
        if (identity && !use_identity(*identity.native())) return fail(errc::invalid_credentials);
        drive();
    }

    // ---- trust: the trust-verification sender decides (client)
    bool trust_pending() const noexcept { return state_ == state::wait_trust; }
    void verified(bool accepted) noexcept {
        if (state_ != state::wait_trust) return;
        if (!accepted) {
            // The held flight is dropped; certificate_unknown goes in its place.
            (void)BIO_reset(wbio_);
            constexpr std::array<std::byte, 7> alert{std::byte{21}, std::byte{3}, std::byte{3}, std::byte{0},
                                                     std::byte{2}, std::byte{2}, std::byte{46}};
            std::ranges::copy(alert, out_->begin());
            out_begin_ = 0;
            out_end_ = alert.size();
            return fail(errc::certificate_unknown);
        }
        trusted_ = true;
        // Accepted from the certificate callback (the server asked for a certificate): the
        // handshake goes on; otherwise it is complete.
        state_ = SSL_is_init_finished(ssl_) ? state::established : state::handshake;
        drive(); // the records the server sent after its Finished
    }

    // ---- state
    bool handshake_complete() const noexcept { return state_ == state::established; }
    bool peer_closed() const noexcept { return peer_closed_ && app_begin_ == app_end_; }
    bool failed() const noexcept { return state_ == state::failed; }
    std::error_code error() const noexcept { return state_ == state::failed ? make_error_code(error_) : std::error_code{}; }
    std::string_view alpn() const noexcept { return alpn_; }
    tls::role role() const noexcept { return role_; }
    std::span<const std::span<const std::byte>> peer_certificates() const noexcept { return chain_; }
    bool wants_input() const noexcept {
        return ssl_ && state_ != state::failed && state_ != state::wait_trust && state_ != state::wait_identity && !eof_ &&
               app_begin_ == app_end_ && !peer_closed_;
    }
    bool close_sent() const noexcept { return close_written_ && out_begin_ == out_end_ && (!wbio_ || BIO_ctrl_pending(wbio_) == 0); }

    protocol_version negotiated_version() const noexcept {
        if (!handshake_complete()) return protocol_version::none;
        return static_cast<protocol_version>(SSL_version(ssl_));
    }
    cipher_suite negotiated_cipher_suite() const noexcept {
        if (!handshake_complete()) return cipher_suite::none;
        const SSL_CIPHER* c = SSL_get_current_cipher(ssl_);
        return c ? static_cast<cipher_suite>(SSL_CIPHER_get_protocol_id(c)) : cipher_suite::none;
    }
    named_group negotiated_group() const noexcept {
        if (!handshake_complete()) return named_group::none;
        return detail::openssl_group(SSL_get_negotiated_group(ssl_));
    }
    bool resumed() const noexcept { return handshake_complete() && SSL_session_reused(ssl_) == 1; }
    std::string_view requested_server_name() const noexcept {
        if (role_ == tls::role::client) return config_ ? detail::sni_host(config_->server_name) : std::string_view{}; // as sent
        return requested_name_;
    }

    SSL* native_handle() const noexcept { return ssl_; }

private:
    enum class state : unsigned char { idle, handshake, wait_trust, wait_identity, established, failed };
    using buffer = std::array<std::byte, staging_size>;

    void fail(errc e, bool = true) noexcept {
        if (state_ == state::failed) return;
        state_ = state::failed;
        error_ = e;
        app_begin_ = app_end_ = 0;
    }

    // An OpenSSL failure: the reason this engine decided, else the alert received or sent.
    void fail_from(int result) noexcept {
        const int code = SSL_get_error(ssl_, result);
        if (reason_ != detail::no_error) fail(reason_);
        else if (received_alert_ >= 0) fail(received_alert_ == 0 ? errc::truncated_stream : static_cast<errc>(received_alert_));
        else if (sent_alert_ >= 0) fail(static_cast<errc>(sent_alert_));
        else if (code == SSL_ERROR_SYSCALL || code == SSL_ERROR_SSL) fail(errc::internal_error);
        else fail(errc::internal_error);
        ERR_clear_error();
    }

    bool setup() noexcept {
        try {
            in_ = std::make_unique<buffer>();
            out_ = std::make_unique<buffer>();
            plain_ = std::make_unique<buffer>();
            app_ = std::make_unique<buffer>();
        } catch (...) {
            return false;
        }
        ERR_clear_error();
        ctx_ = SSL_CTX_new(TLS_method());
        if (!ctx_) return false;
        // TLS 1.3 only, unless TLS 1.2 is allowed explicitly (#45): set on the SSL object below.
        SSL_CTX_set_options(ctx_, SSL_OP_NO_RENEGOTIATION); // TLS 1.2: no renegotiation
        // Resumption (#46): a client keeps its sessions in the cache (not OpenSSL's), a server issues
        // one ticket per handshake with the cache's keys; without a cache, none.
        if (config_->sessions && role_ == tls::role::client) {
            SSL_CTX_set_session_cache_mode(ctx_, SSL_SESS_CACHE_CLIENT | SSL_SESS_CACHE_NO_INTERNAL_STORE);
            SSL_CTX_sess_set_new_cb(ctx_, &openssl_engine::new_session);
        } else {
            SSL_CTX_set_session_cache_mode(ctx_, SSL_SESS_CACHE_OFF);
        }
        // A server that asks for client certificates neither issues nor accepts tickets (#48): a
        // ticket of the shared cache may come from a listener without that policy, and a resumed
        // session skips the client's authentication. Without the cache's keys, OpenSSL cannot
        // decrypt it and runs a full handshake. (An external PSK still authenticates the client.)
        if (config_->sessions && role_ == tls::role::server && config_->client_auth == client_authentication::none) {
            SSL_CTX_set_num_tickets(ctx_, 1);
            SSL_CTX_set_tlsext_ticket_key_evp_cb(ctx_, &openssl_engine::ticket_key);
            SSL_CTX_set_session_ticket_cb(ctx_, &openssl_engine::bind_ticket, &openssl_engine::check_ticket, this); // #49
            // The cache's lifetime bounds the sessions (the advertised ticket lifetime and their
            // acceptance), whatever the key rotation allows.
            SSL_CTX_set_timeout(ctx_, static_cast<long>(config_->sessions->lifetime.count()));
            constexpr unsigned char context[] = "stdnet";
            SSL_CTX_set_session_id_context(ctx_, context, sizeof(context) - 1);
        } else {
            SSL_CTX_set_num_tickets(ctx_, 0);
            SSL_CTX_set_options(ctx_, SSL_OP_NO_TICKET);
        }
        ssl_ = SSL_new(ctx_);
        if (!ssl_) return false;
        if (!detail::openssl_restrict(ssl_, *config_)) return fail(errc::unsupported_parameters), false;
        ERR_clear_error();
        rbio_ = BIO_new(BIO_s_mem());
        wbio_ = BIO_new(BIO_s_mem());
        if (!rbio_ || !wbio_) {
            if (rbio_) BIO_free(rbio_);
            if (wbio_) BIO_free(wbio_);
            rbio_ = wbio_ = nullptr;
            return false;
        }
        BIO_set_mem_eof_return(rbio_, -1); // an empty input means "retry", not end of stream
        SSL_set_bio(ssl_, rbio_, wbio_);
        SSL_set_app_data(ssl_, this);
        SSL_set_info_callback(ssl_, &openssl_engine::on_info);
        if (config_->psk) { // an external PSK (#46): a SHA-256 key, so SHA-256 suites unless restricted
            if (config_->cipher_suites.empty() &&
                SSL_set_ciphersuites(ssl_, "TLS_AES_128_GCM_SHA256:TLS_CHACHA20_POLY1305_SHA256:TLS_AES_128_CCM_SHA256") != 1)
                return false;
            if (role_ == tls::role::server) SSL_set_psk_find_session_callback(ssl_, &openssl_engine::find_psk);
            else SSL_set_psk_use_session_callback(ssl_, &openssl_engine::use_psk);
        }
        if (role_ == tls::role::server) {
            if (config_->identity && !use_identity(*config_->identity.native())) {
                fail(errc::invalid_credentials);
                return false;
            }
            // Identities by name (#49): chosen when the ClientHello's server_name is known. The
            // callback also keeps the name for requested_server_name() with a single identity.
            SSL_CTX_set_tlsext_servername_callback(ctx_, &openssl_engine::server_name);
            SSL_CTX_set_tlsext_servername_arg(ctx_, this);
            SSL_CTX_set_client_hello_cb(ctx_, &openssl_engine::client_hello, this);
            if (config_->client_auth == client_authentication::none) {
                SSL_set_verify(ssl_, SSL_VERIFY_NONE, nullptr);
            } else { // a client certificate (#48), authenticated as a server's would be
                const bool require = config_->client_auth == client_authentication::require;
                SSL_set_verify(ssl_, SSL_VERIFY_PEER | (require ? SSL_VERIFY_FAIL_IF_NO_PEER_CERT : 0), nullptr);
                SSL_CTX_set_cert_verify_callback(ctx_, &openssl_engine::verify_certificate, nullptr);
                web_pki_ = config_->pinned_certificates.empty() && !config_->verify_trust;
                if (web_pki_) {
                    X509_STORE* store = X509_STORE_new();
                    if (!store) return false;
                    SSL_CTX_set_cert_store(ctx_, store);
                    if (!detail::add_to_store(store, config_->trust_anchors)) return fail(errc::invalid_credentials), false;
                    SSL_set_purpose(ssl_, X509_PURPOSE_SSL_CLIENT);
                }
            }
            if (!config_->alpn.empty()) SSL_CTX_set_alpn_select_cb(ctx_, &openssl_engine::select_alpn, this);
            SSL_set_accept_state(ssl_);
            return true;
        }
        // Client: SNI, ALPN, trust.
        const auto name = std::string_view(config_->server_name);
        const std::string sni(detail::sni_host(name)); // what requested_server_name() reports
        if (!sni.empty() && SSL_set_tlsext_host_name(ssl_, sni.c_str()) != 1) return false;
        if (!config_->alpn.empty()) {
            std::string wire;
            for (const auto& p : config_->alpn) {
                if (p.empty() || p.size() > 255) return fail(errc::internal_error), false;
                wire += static_cast<char>(p.size());
                wire += p;
            }
            if (SSL_set_alpn_protos(ssl_, reinterpret_cast<const unsigned char*>(wire.data()), static_cast<unsigned>(wire.size())) != 0)
                return false;
        }
        web_pki_ = config_->pinned_certificates.empty() && !config_->verify_trust && !detail::web_pki_name(name).empty();
        if (web_pki_) {
            if (config_->trust_anchors.empty()) {
                X509_STORE* store = detail::openssl_default_store();
                if (!store) return false;
                SSL_CTX_set1_cert_store(ctx_, store);
            } else {
                X509_STORE* store = X509_STORE_new();
                if (!store) return false;
                SSL_CTX_set_cert_store(ctx_, store); // owned by the context from here
                if (!detail::add_to_store(store, config_->trust_anchors)) return fail(errc::invalid_credentials), false;
            }
            X509_VERIFY_PARAM* param = SSL_get0_param(ssl_);
            const std::string host(detail::web_pki_name(name));
            // An empty name would turn the name check off: refused (can_authenticate_server too).
            if (host.empty()) return fail(errc::no_trust_policy), false;
            const int set = detail::ip_literal(host) ? X509_VERIFY_PARAM_set1_ip_asc(param, host.c_str())
                                                     : X509_VERIFY_PARAM_set1_host(param, host.c_str(), host.size());
            if (set != 1) return false;
        }
        SSL_set_verify(ssl_, SSL_VERIFY_PEER, nullptr);
        SSL_CTX_set_cert_verify_callback(ctx_, &openssl_engine::verify_certificate, nullptr);
        // A client certificate (#47): presented if the server asks, the identity challenge or the
        // local identity, through the certificate callback. With a trust-verification sender, the
        // callback first suspends for the trust decision: nothing is chosen for a server the
        // application has not accepted.
        if (config_->identity_challenge || (config_->identity && config_->verify_trust))
            SSL_set_cert_cb(ssl_, &openssl_engine::client_certificate, this);
        else if (config_->identity && !use_identity(*config_->identity.native())) return fail(errc::invalid_credentials), false;
        offer_cached_session();
        SSL_set_connect_state(ssl_);
        return true;
    }

    // Client: the server asked for a certificate; the identity challenge decides (#47).
    static int client_certificate(SSL* ssl, void* arg) {
        auto* self = static_cast<openssl_engine*>(arg);
        if (self->identity_decided_) return 1;
        // The server is authenticated (its CertificateVerify and Finished are checked): the trust
        // decision comes first.
        if (self->config_->verify_trust && !self->trusted_) {
            self->state_ = state::wait_trust;
            return -1; // suspended: SSL_ERROR_WANT_X509_LOOKUP
        }
        if (!self->config_->identity_challenge) { // the local identity, now that the server is trusted
            self->identity_decided_ = true;
            return self->use_identity(*self->config_->identity.native()) ? 1 : 0;
        }
        try {
            self->request_schemes_.clear();
            const int count = SSL_get_sigalgs(ssl, -1, nullptr, nullptr, nullptr, nullptr, nullptr);
            for (int i = 0; i < count; ++i) {
                unsigned char hash = 0, signature = 0;
                SSL_get_sigalgs(ssl, i, nullptr, nullptr, nullptr, &signature, &hash);
                self->request_schemes_.push_back(static_cast<signature_scheme>(hash << 8 | signature));
            }
            self->request_ca_der_.clear();
            self->request_cas_.clear();
            if (const STACK_OF(X509_NAME)* names = SSL_get0_peer_CA_list(ssl)) {
                for (int i = 0; i < sk_X509_NAME_num(names); ++i) {
                    const int size = i2d_X509_NAME(sk_X509_NAME_value(names, i), nullptr);
                    if (size <= 0) continue;
                    auto& der = self->request_ca_der_.emplace_back(static_cast<std::size_t>(size));
                    auto* p = reinterpret_cast<unsigned char*>(der.data());
                    i2d_X509_NAME(sk_X509_NAME_value(names, i), &p);
                }
                for (const auto& der : self->request_ca_der_) self->request_cas_.emplace_back(der);
            }
        } catch (...) {
            return 0;
        }
        self->state_ = state::wait_identity;
        return -1; // suspended: SSL_ERROR_WANT_X509_LOOKUP
    }

    // Server: the identity for the name the client asked for (#49).
    static int server_name(SSL* ssl, int* alert, void* arg) {
        auto* self = static_cast<openssl_engine*>(arg);
        const char* name = SSL_get_servername(ssl, TLSEXT_NAMETYPE_host_name);
        try {
            self->requested_name_ = name ? name : "";
        } catch (...) {
            return SSL_TLSEXT_ERR_ALERT_FATAL;
        }
        const auto* chosen = detail::select_identity(*self->config_, self->requested_name_);
        if (!chosen) {
            if (self->config_->psk) return SSL_TLSEXT_ERR_OK; // a PSK may still agree
            *alert = SSL_AD_UNRECOGNIZED_NAME;
            self->reason_ = errc::unrecognized_name;
            return SSL_TLSEXT_ERR_ALERT_FATAL;
        }
        if (chosen != &self->config_->identity) {
            SSL_certs_clear(ssl);
            if (!self->use_identity(*chosen->native())) {
                *alert = SSL_AD_INTERNAL_ERROR;
                return SSL_TLSEXT_ERR_ALERT_FATAL;
            }
        }
        return SSL_TLSEXT_ERR_OK;
    }

    // ---- resumption and external PSK (#46)

    // Client: offers a session of the cache for this server, if its certificate satisfies the pins.
    void offer_cached_session() noexcept {
        if (!config_->sessions) return;
        const auto name = detail::web_pki_name(config_->server_name);
        if (name.empty()) return;
        detail::cached_session cached;
        try {
            if (!config_->sessions->take(name, 2, cached)) return;
        } catch (...) {
            return;
        }
        if (const auto& pins = config_->pinned_certificates; !pins.empty()) {
            const auto key = std::as_bytes(detail::certificate_public_key(
                {reinterpret_cast<const detail::byte*>(cached.leaf.data()), cached.leaf.size()}));
            if (key.empty() || !std::ranges::any_of(pins, [&](const certificate& c) { return std::ranges::equal(c.public_key_info(), key); }))
                return;
        }
        const auto* p = reinterpret_cast<const unsigned char*>(cached.blob.data());
        SSL_SESSION* session = d2i_SSL_SESSION(nullptr, &p, static_cast<long>(cached.blob.size()));
        if (!session) return;
        SSL_set_session(ssl_, session);
        SSL_SESSION_free(session);
    }

    // Client: a new session (a ticket arrived): kept in the cache, with the server's certificate.
    static int new_session(SSL* ssl, SSL_SESSION* session) {
        auto* self = static_cast<openssl_engine*>(SSL_get_app_data(ssl));
        const auto name = detail::web_pki_name(self->config_->server_name);
        if (name.empty() || !self->config_->sessions) return 0;
        const int size = i2d_SSL_SESSION(session, nullptr);
        if (size <= 0) return 0;
        try {
            detail::cached_session s;
            s.server_name.assign(name);
            s.engine = 2;
            s.blob.resize(static_cast<std::size_t>(size));
            auto* out = reinterpret_cast<unsigned char*>(s.blob.data());
            i2d_SSL_SESSION(session, &out);
            if (X509* leaf = SSL_SESSION_get0_peer(session)) {
                const int leaf_size = i2d_X509(leaf, nullptr);
                if (leaf_size > 0) {
                    s.leaf.resize(static_cast<std::size_t>(leaf_size));
                    auto* l = reinterpret_cast<unsigned char*>(s.leaf.data());
                    i2d_X509(leaf, &l);
                }
            }
            const auto lifetime = std::min<std::uint64_t>(SSL_SESSION_get_ticket_lifetime_hint(session),
                                                          static_cast<std::uint64_t>(self->config_->sessions->lifetime.count()));
            s.expires_ms = detail::now_ms() + lifetime * 1000;
            self->config_->sessions->put(std::move(s));
        } catch (...) {
        }
        return 0; // OpenSSL keeps ownership of the session
    }

    // Server: the ClientHello's server_name, kept before its extensions are processed (#49): the
    // ticket callback runs while the pre_shared_key is parsed, when SSL_get_servername does not
    // return it yet.
    static int client_hello(SSL* ssl, int* alert, void* arg) {
        auto* self = static_cast<openssl_engine*>(arg);
        const unsigned char* data = nullptr;
        std::size_t size = 0;
        self->requested_name_.clear();
        if (SSL_client_hello_get0_ext(ssl, TLSEXT_TYPE_server_name, &data, &size) != 1) return SSL_CLIENT_HELLO_SUCCESS;
        detail::reader extension{detail::view(reinterpret_cast<const detail::byte*>(data), size)};
        detail::reader names{extension.vector(2)};
        while (names.ok() && !names.empty()) {
            const auto type = names.number(1);
            const auto name = names.vector(2);
            if (!names.ok() || type != 0) continue;
            if (name.size() > 255) { // longer than any DNS name: unrecognized_name, as the built-in engine
                *alert = SSL_AD_UNRECOGNIZED_NAME;
                self->reason_ = errc::unrecognized_name;
                return SSL_CLIENT_HELLO_ERROR;
            }
            try {
                self->requested_name_.assign(reinterpret_cast<const char*>(name.data()), name.size());
            } catch (...) {
                return SSL_CLIENT_HELLO_ERROR;
            }
            break;
        }
        return SSL_CLIENT_HELLO_SUCCESS;
    }

    // Server: a ticket carries its binding (#49: the name it was issued for and the identity that
    // served it), checked before it is resumed: another name, one this listener has no identity
    // for, or a renewed identity gets a full handshake.
    static int bind_ticket(SSL* ssl, void* arg) {
        auto* self = static_cast<openssl_engine*>(arg);
        detail::digest binding{}; // zeros when nothing authenticates the listener: never accepted
        detail::ticket_binding(*self->config_, self->requested_name_, binding);
        return SSL_SESSION_set1_ticket_appdata(SSL_get0_session(ssl), binding.data(), binding.size());
    }
    static SSL_TICKET_RETURN check_ticket(SSL*, SSL_SESSION* session, const unsigned char*, std::size_t, SSL_TICKET_STATUS status,
                                          void* arg) {
        if (status != SSL_TICKET_SUCCESS && status != SSL_TICKET_SUCCESS_RENEW)
            return status == SSL_TICKET_EMPTY || status == SSL_TICKET_NO_DECRYPT ? SSL_TICKET_RETURN_IGNORE_RENEW : SSL_TICKET_RETURN_IGNORE;
        auto* self = static_cast<openssl_engine*>(arg);
        void* data = nullptr;
        std::size_t size = 0;
        detail::digest binding{};
        if (!detail::ticket_binding(*self->config_, self->requested_name_, binding) ||
            SSL_SESSION_get0_ticket_appdata(session, &data, &size) != 1 || size != binding.size() ||
            std::memcmp(data, binding.data(), size) != 0)
            return SSL_TICKET_RETURN_IGNORE_RENEW;
        return status == SSL_TICKET_SUCCESS_RENEW ? SSL_TICKET_RETURN_USE_RENEW : SSL_TICKET_RETURN_USE;
    }

    // Server: the cache's ticket keys (AES-256-CBC and HMAC-SHA256 from the 64-byte secret).
    static int ticket_key(SSL* ssl, unsigned char name[16], unsigned char* iv, EVP_CIPHER_CTX* cipher, EVP_MAC_CTX* mac, int encrypt) {
        auto* self = static_cast<openssl_engine*>(SSL_get_app_data(ssl));
        detail::session_store::ticket_key key;
        if (encrypt) {
            const auto random = [](auto out) {
                return RAND_bytes(reinterpret_cast<unsigned char*>(out.data()), static_cast<int>(out.size())) == 1;
            };
            if (!self->config_->sessions->encryption_key(random, key)) return -1;
            std::memcpy(name, key.name.data(), 16);
            if (RAND_bytes(iv, 16) != 1) return -1;
        } else if (!self->config_->sessions->decryption_key(std::as_bytes(std::span(name, 16)), key)) {
            return 0; // not a ticket of this cache: a full handshake
        }
        const auto* secret = reinterpret_cast<const unsigned char*>(key.secret.data());
        const int ok = encrypt ? EVP_EncryptInit_ex(cipher, EVP_aes_256_cbc(), nullptr, secret, iv)
                               : EVP_DecryptInit_ex(cipher, EVP_aes_256_cbc(), nullptr, secret, iv);
        char digest[] = "SHA256";
        OSSL_PARAM params[] = {OSSL_PARAM_construct_utf8_string(OSSL_MAC_PARAM_DIGEST, digest, 0), OSSL_PARAM_construct_end()};
        if (ok != 1 || EVP_MAC_init(mac, secret + 32, 32, params) != 1) return -1;
        return 1;
    }

    // A TLS 1.3 session holding the external PSK, with a SHA-256 suite (the PSK's hash).
    static SSL_SESSION* psk_session(SSL* ssl, const pre_shared_key& psk) {
        constexpr unsigned char aes_128_gcm_sha256[2] = {0x13, 0x01};
        const SSL_CIPHER* cipher = SSL_CIPHER_find(ssl, aes_128_gcm_sha256);
        SSL_SESSION* session = cipher ? SSL_SESSION_new() : nullptr;
        if (!session) return nullptr;
        if (SSL_SESSION_set1_master_key(session, reinterpret_cast<const unsigned char*>(psk.key.data()), psk.key.size()) != 1 ||
            SSL_SESSION_set_cipher(session, cipher) != 1 || SSL_SESSION_set_protocol_version(session, TLS1_3_VERSION) != 1) {
            SSL_SESSION_free(session);
            return nullptr;
        }
        return session;
    }
    static int use_psk(SSL* ssl, const EVP_MD* md, const unsigned char** id, std::size_t* id_size, SSL_SESSION** session) {
        auto* self = static_cast<openssl_engine*>(SSL_get_app_data(ssl));
        *session = psk_session(ssl, self->config_->psk);
        if (*session && md && md != SSL_CIPHER_get_handshake_digest(SSL_SESSION_get0_cipher(*session))) {
            SSL_SESSION_free(*session); // a HelloRetryRequest chose another hash: no PSK
            *session = nullptr;
        }
        *id = reinterpret_cast<const unsigned char*>(self->config_->psk.identity.data());
        *id_size = self->config_->psk.identity.size();
        return 1;
    }
    static int find_psk(SSL* ssl, const unsigned char* id, std::size_t id_size, SSL_SESSION** session) {
        auto* self = static_cast<openssl_engine*>(SSL_get_app_data(ssl));
        const auto& psk = self->config_->psk;
        *session = std::string_view(reinterpret_cast<const char*>(id), id_size) == psk.identity ? psk_session(ssl, psk) : nullptr;
        return 1;
    }

    // The certificate chain (from the TLS Certificate message built when the credentials were
    // loaded) and the P-256 key (as a SEC 1 ECPrivateKey; OpenSSL derives the public key).
    bool use_identity(const detail::identity& id) noexcept {
        detail::reader message{id.certificate_message};
        message.number(1);
        detail::reader body{message.vector(3)};
        body.vector(1); // request context
        detail::reader list{body.vector(3)};
        bool first = true;
        while (!list.empty()) {
            const auto der = list.vector(3);
            list.vector(2);
            if (!list.ok()) return false;
            const auto* p = der.data();
            X509* x = d2i_X509(nullptr, &p, static_cast<long>(der.size()));
            if (!x) return false;
            const int ok = first ? SSL_use_certificate(ssl_, x) : static_cast<int>(SSL_add1_chain_cert(ssl_, x));
            X509_free(x);
            if (ok != 1) return false;
            first = false;
        }
        if (id.signer) return false;
        if (id.type != key_type::ecdsa_p256) { // RSA or Ed25519 (#52): the PKCS#8 key
            const auto* der = id.key_der.data();
            EVP_PKEY* key = d2i_AutoPrivateKey(nullptr, &der, static_cast<long>(id.key_der.size()));
            if (!key) return false;
            const int ok = SSL_use_PrivateKey(ssl_, key);
            EVP_PKEY_free(key);
            return ok == 1 && SSL_check_private_key(ssl_) == 1;
        }
        std::array<detail::byte, 51> sec1{0x30, 0x31, 0x02, 0x01, 0x01, 0x04, 0x20};
        std::ranges::copy(id.key, sec1.begin() + 7);
        constexpr std::array<detail::byte, 12> curve{0xa0, 0x0a, 0x06, 0x08, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07};
        std::ranges::copy(curve, sec1.begin() + 39);
        const auto* p = sec1.data();
        EVP_PKEY* key = d2i_PrivateKey(EVP_PKEY_EC, nullptr, &p, static_cast<long>(sec1.size()));
        detail::wipe(sec1.data(), sec1.size());
        if (!key) return false;
        const int ok = SSL_use_PrivateKey(ssl_, key);
        EVP_PKEY_free(key);
        return ok == 1 && SSL_check_private_key(ssl_) == 1;
    }

    void drive() noexcept {
        if (!ssl_ || state_ == state::failed || state_ == state::idle || state_ == state::wait_trust || state_ == state::wait_identity) return;
        if (state_ == state::handshake) {
            ERR_clear_error();
            const int r = SSL_do_handshake(ssl_);
            if (r != 1) {
                const int code = SSL_get_error(ssl_, r);
                if (code == SSL_ERROR_WANT_READ) return;
                if (code == SSL_ERROR_WANT_X509_LOOKUP && (state_ == state::wait_identity || state_ == state::wait_trust))
                    return; // the trust decision or the identity challenge decides
                return fail_from(r);
            }
            const unsigned char* protocol = nullptr;
            unsigned size = 0;
            SSL_get0_alpn_selected(ssl_, &protocol, &size);
            alpn_.assign(reinterpret_cast<const char*>(protocol), size);
            // A resumed session or a PSK is authenticated by the key: the sender is not asked again
            // (#46); the session's certificate stays the peer's.
            if (SSL_session_reused(ssl_) == 1) keep_session_chain();
            if (role_ == tls::role::client && config_->verify_trust && SSL_session_reused(ssl_) != 1 && !trusted_) {
                state_ = state::wait_trust; // the server proved its key and sent its Finished
                return;
            }
            // A server's sender decides on the client's certificate, if one was sent (#48); what
            // the server would send meanwhile (its ticket) waits.
            if (role_ == tls::role::server && config_->client_auth != client_authentication::none && config_->verify_trust &&
                !chain_.empty() && SSL_session_reused(ssl_) != 1 && !trusted_) {
                state_ = state::wait_trust;
                return;
            }
            state_ = state::established;
        }
        while (app_begin_ == app_end_ && !peer_closed_ && state_ == state::established) {
            ERR_clear_error();
            const int r = SSL_read(ssl_, app_->data(), static_cast<int>(app_->size()));
            if (r > 0) {
                app_end_ = static_cast<std::size_t>(r);
                return;
            }
            const int code = SSL_get_error(ssl_, r);
            if (code == SSL_ERROR_WANT_READ) return;
            if (code == SSL_ERROR_ZERO_RETURN) {
                peer_closed_ = true; // close_notify: the authenticated end of the stream
                return;
            }
            return fail_from(r);
        }
    }

    // Records the alerts OpenSSL sends and receives: error() reports them.
    static void on_info(const SSL* ssl, int where, int value) {
        if (!(where & SSL_CB_ALERT)) return;
        auto* self = static_cast<openssl_engine*>(SSL_get_app_data(ssl));
        const int level = value >> 8, description = value & 0xff;
        if (where & SSL_CB_READ) {
            if (description == 0 && self->state_ == state::established) return; // close_notify
            if (level == 2 || description == 0) self->received_alert_ = description;
        } else if (level == 2) {
            self->sent_alert_ = description;
        }
    }

    // Server ALPN: the server's preference order wins (RFC 7301 §3.2).
    static int select_alpn(SSL*, const unsigned char** out, unsigned char* out_size, const unsigned char* in, unsigned in_size, void* arg) {
        auto* self = static_cast<openssl_engine*>(arg);
        for (const auto& p : self->config_->alpn) {
            detail::reader offered{detail::view(in, in_size)};
            while (!offered.empty()) {
                const auto candidate = offered.vector(1);
                if (!offered.ok()) return SSL_TLSEXT_ERR_ALERT_FATAL;
                if (std::ranges::equal(candidate, detail::bytes(p))) {
                    *out = candidate.data();
                    *out_size = static_cast<unsigned char>(candidate.size());
                    return SSL_TLSEXT_ERR_OK;
                }
            }
        }
        return SSL_TLSEXT_ERR_ALERT_FATAL; // no_application_protocol
    }

    // Client: replaces OpenSSL's chain verification. Pins and the trust-verification sender, or
    // the Web PKI (OpenSSL's own verification, with the server's name).
    static int verify_certificate(X509_STORE_CTX* store, void*) {
        auto* ssl = static_cast<SSL*>(X509_STORE_CTX_get_ex_data(store, SSL_get_ex_data_X509_STORE_CTX_idx()));
        auto* self = static_cast<openssl_engine*>(SSL_get_app_data(ssl));
        if (!self->keep_chain(store)) {
            self->reason_ = errc::internal_error;
            X509_STORE_CTX_set_error(store, X509_V_ERR_OUT_OF_MEM);
            return 0;
        }
        if (self->web_pki_) {
            const int ok = X509_verify_cert(store);
            if (ok != 1) {
                const auto error = X509_STORE_CTX_get_error(store);
#if defined(_WIN32)
                // Windows' chain engine, offline, with the same name: the intermediates Windows has
                // cached, and the roots added to its stores since the process loaded them (#42).
                if (self->config_->trust_anchors.empty() &&
                    (error == X509_V_ERR_UNABLE_TO_GET_ISSUER_CERT_LOCALLY || error == X509_V_ERR_UNABLE_TO_GET_ISSUER_CERT ||
                     error == X509_V_ERR_SELF_SIGNED_CERT_IN_CHAIN)) {
                    const auto verdict = detail::windows_web_pki(self->chain_, detail::web_pki_name(self->config_->server_name), {});
                    if (verdict == detail::no_error) {
                        X509_STORE_CTX_set_error(store, X509_V_OK);
                        return 1;
                    }
                }
#endif
                self->reason_ = detail::verify_error_alert(error);
                return 0;
            }
            // The platform's refusal of any certificate of the chain (Windows' Disallowed store, a root
            // restricted from server authentication), which OpenSSL's own locations ignore (#42).
            if (!self->config_->trust_anchors.empty()) return 1;
            STACK_OF(X509)* chain = X509_STORE_CTX_get0_chain(store);
            for (int i = 0; chain && i < sk_X509_num(chain); ++i) {
                unsigned char* der = nullptr;
                const int size = i2d_X509(sk_X509_value(chain, i), &der);
                if (size <= 0) {
                    self->reason_ = errc::internal_error;
                    return 0;
                }
                const bool distrusted = detail::system_distrusts(std::as_bytes(std::span(der, static_cast<std::size_t>(size))));
                OPENSSL_free(der);
                if (distrusted) {
                    self->reason_ = errc::certificate_revoked;
                    X509_STORE_CTX_set_error(store, X509_V_ERR_CERT_REJECTED);
                    return 0;
                }
            }
            return 1;
        }
        if (self->config_->pinned_certificates.empty() && !self->config_->verify_trust) {
            // A client with only an external PSK, which the server declined (#46).
            self->reason_ = errc::no_trust_policy;
            X509_STORE_CTX_set_error(store, X509_V_ERR_APPLICATION_VERIFICATION);
            return 0;
        }
        if (const auto& pins = self->config_->pinned_certificates; !pins.empty()) {
            const auto leaf = detail::certificate_public_key(
                {reinterpret_cast<const detail::byte*>(self->chain_[0].data()), self->chain_[0].size()});
            const bool pinned = std::ranges::any_of(pins, [&](const certificate& c) {
                return !leaf.empty() && std::ranges::equal(c.public_key_info(), std::as_bytes(leaf));
            });
            if (!pinned) {
                self->reason_ = errc::unknown_ca;
                X509_STORE_CTX_set_error(store, X509_V_ERR_UNABLE_TO_GET_ISSUER_CERT_LOCALLY);
                return 0;
            }
        }
        return 1; // the trust-verification sender, if any, decides once the handshake is verified
    }

    // The chain as the server sent it (DER, leaf first), for peer_certificates().
    void keep_session_chain() noexcept {
        X509* leaf = SSL_get0_peer_certificate(ssl_);
        if (!leaf) return;
        try {
            const int size = i2d_X509(leaf, nullptr);
            if (size <= 0) return;
            chain_der_.assign(1, std::vector<std::byte>(static_cast<std::size_t>(size)));
            auto* p = reinterpret_cast<unsigned char*>(chain_der_[0].data());
            i2d_X509(leaf, &p);
            chain_.assign(1, chain_der_[0]);
        } catch (...) {
        }
    }

    bool keep_chain(X509_STORE_CTX* store) noexcept {
        try {
            chain_der_.clear();
            chain_.clear();
            STACK_OF(X509)* sent = X509_STORE_CTX_get0_untrusted(store);
            const int count = sent ? sk_X509_num(sent) : 0;
            for (int i = 0; i < count; ++i) {
                X509* x = sk_X509_value(sent, i);
                const int size = i2d_X509(x, nullptr);
                if (size <= 0) return false;
                auto& der = chain_der_.emplace_back(static_cast<std::size_t>(size));
                auto* p = reinterpret_cast<unsigned char*>(der.data());
                i2d_X509(x, &p);
            }
            if (chain_der_.empty()) return false;
            for (const auto& der : chain_der_) chain_.emplace_back(der);
            return true;
        } catch (...) {
            return false;
        }
    }

    std::shared_ptr<const engine_config> config_;
    SSL_CTX* ctx_ = nullptr;
    SSL* ssl_ = nullptr;
    BIO* rbio_ = nullptr; // records from the peer (owned by ssl_)
    BIO* wbio_ = nullptr; // records to the peer (owned by ssl_)
    std::unique_ptr<buffer> in_, out_, plain_, app_;
    std::size_t out_begin_ = 0, out_end_ = 0, app_begin_ = 0, app_end_ = 0;
    state state_ = state::idle;
    tls::role role_ = tls::role::server;
    bool role_chosen_ = false, eof_ = false, peer_closed_ = false, close_queued_ = false, close_written_ = false;
    bool web_pki_ = false;
    errc error_ = detail::no_error;
    errc reason_ = detail::no_error;
    int received_alert_ = -1, sent_alert_ = -1;
    std::string alpn_;
    std::vector<std::vector<std::byte>> chain_der_;
    std::vector<std::span<const std::byte>> chain_;
    bool identity_decided_ = false;                     // #47
    std::string requested_name_;                        // server: the client's server_name (#49)
    bool trusted_ = false;                              // the trust decision accepted the server
    std::vector<signature_scheme> request_schemes_;
    std::vector<std::vector<std::byte>> request_ca_der_;
    std::vector<std::span<const std::byte>> request_cas_;
};

static_assert(engine<openssl_engine>);

} // namespace stdnet::inline STDNET_CONFIG_NAMESPACE::tls
