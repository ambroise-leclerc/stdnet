// SPDX-License-Identifier: Apache-2.0 WITH LLVM-exception
// [net.tls.schannel_engine] -- a TLS engine on Windows' Schannel (SSPI), client role (#43).
//
// It models tls::engine with memory buffers: InitializeSecurityContextW for the handshake,
// EncryptMessage / DecryptMessage for the records, never a socket. What it brings on Windows:
//
//  * no TLS library to ship or patch: Schannel is part of the system and serviced with it;
//  * Web PKI through the system chain engine (CertGetCertificateChain, then
//    CertVerifyCertificateChainPolicy with CERT_CHAIN_POLICY_SSL): the roots Windows Update has downloaded and
//    those an administrator installed (the proxy roots of an enterprise), the Disallowed store,
//    the name check, offline (nothing is fetched: the engine must not block); or exclusively the
//    configured trust_anchors.
//
// TLS 1.3 only, like the other engines (Schannel offers it from Windows 11 and Windows Server
// 2022; elsewhere the handshake fails with protocol_version). The suites, groups and signature
// schemes are those the system enables. Same trust policy as the other engines: a pinned
// certificate (public-key pinning), the trust-verification sender (asked once the handshake is
// verified; the client's Finished is held back until the decision, and a rejection sends
// certificate_unknown instead, in plaintext), else the Web PKI with the server's name. Revocation
// is not checked (as with OpenSSL). engine_config::random is not used. Server role: not supported
// yet (set_role(role::server) returns false); servers use the built-in or OpenSSL engine.
//
// The engine allocates (Schannel's buffers, about 50 KiB of staging per connection); the record
// path does not throw. Include this header (it links secur32 and crypt32 with MSVC) to use it
// with tls::stream; with STDNET_TLS_ENGINE=schannel it is also the engine of the TAPS layer.
#pragma once

#include "engine.hpp"
#include "system_trust.hpp" // <wincrypt.h>, store_handle

#if !defined(_WIN32)
#error "the Schannel engine is Windows only"
#endif

#ifndef SECURITY_WIN32
#define SECURITY_WIN32
#endif
#include <schannel.h>
#include <security.h>
#if defined(_MSC_VER)
#pragma comment(lib, "secur32")
#pragma comment(lib, "crypt32")
#endif
#undef X509_NAME // <schannel.h> brings <wincrypt.h> back: see system_trust.hpp
#undef X509_EXTENSIONS
#undef X509_CERT_PAIR
#undef PKCS7_ISSUER_AND_SERIAL
#undef OCSP_REQUEST
#undef OCSP_RESPONSE

#include <array>
#include <cstring>
#include <memory>
#include <string>
#include <vector>

namespace stdnet::inline STDNET_CONFIG_NAMESPACE::tls {

namespace detail {

// SCH_CREDENTIALS and TLS_PARAMETERS (<schannel.h>) are only declared when SCHANNEL_USE_BLACKLISTS
// is defined before the first inclusion of <schannel.h>, which a program may have done without
// it: the same layout, declared here.
struct schannel_tls_parameters {
    DWORD alpn_ids = 0;
    void* alpn_id_list = nullptr;
    DWORD disabled_protocols = 0;
    DWORD disabled_crypto_count = 0;
    void* disabled_crypto = nullptr;
    DWORD flags = 0;
};
struct schannel_credentials {
    DWORD version = 5; // SCH_CREDENTIALS_VERSION
    DWORD format = 0;
    DWORD credential_count = 0;
    PCCERT_CONTEXT* credentials = nullptr;
    HCERTSTORE root_store = nullptr;
    DWORD mapper_count = 0;
    void** mappers = nullptr;
    DWORD session_lifespan = 0;
    DWORD flags = 0;
    DWORD tls_parameter_count = 0;
    schannel_tls_parameters* tls_parameters = nullptr;
};

// SSPI status codes of a failed handshake or record as TLS alerts.
inline errc schannel_alert(SECURITY_STATUS status) noexcept {
    switch (status) {
    case SEC_E_ALGORITHM_MISMATCH: return errc::handshake_failure;
    case SEC_E_UNSUPPORTED_FUNCTION: return errc::protocol_version;
    case SEC_E_DECRYPT_FAILURE:
    case SEC_E_MESSAGE_ALTERED: return errc::bad_record_mac;
    case SEC_E_ILLEGAL_MESSAGE: return errc::unexpected_message;
    case SEC_E_INVALID_TOKEN: return errc::decode_error;
    case SEC_E_INSUFFICIENT_MEMORY: return errc::internal_error;
    case SEC_E_NO_CREDENTIALS:
    case SEC_E_CERT_UNKNOWN: return errc::bad_certificate;
    case SEC_E_UNTRUSTED_ROOT: return errc::unknown_ca;
    case SEC_E_CERT_EXPIRED: return errc::certificate_expired;
    default: return errc::handshake_failure;
    }
}

// An IP literal (v4 or v6): neither sent as SNI nor given to Schannel as its target name.
inline bool schannel_ip_literal(std::string_view name) noexcept {
    return !name.empty() && (name.find(':') != name.npos || name.find_first_not_of("0123456789.") == name.npos);
}

inline std::wstring widen_ascii(std::string_view s) {
    std::wstring w;
    w.reserve(s.size());
    for (const char c : s) w.push_back(static_cast<wchar_t>(static_cast<unsigned char>(c)));
    return w;
}

} // namespace detail

class schannel_engine {
public:
    static constexpr std::size_t max_record = 16384;
    static constexpr std::size_t input_capacity = 2 * (16384 + 256 + 5);

    explicit schannel_engine(std::shared_ptr<const engine_config> config) noexcept : config_(std::move(config)) {}
    schannel_engine(const schannel_engine&) = delete;
    schannel_engine& operator=(const schannel_engine&) = delete;
    ~schannel_engine() {
        if (context_valid_) DeleteSecurityContext(&context_);
        if (credentials_valid_) FreeCredentialsHandle(&credentials_);
        if (app_size_ != 0) detail::wipe(reinterpret_cast<detail::byte*>(in_->data()) + app_begin_, app_size_);
    }

    // A pin, a trust-verification sender, or a name to validate with the Web PKI.
    // TLS 1.3 and 1.2 (#45). Schannel chooses the suites, groups and signature schemes from the
    // system's policy: a restriction of them cannot be honoured by this engine.
    static bool supports(const engine_config& c) noexcept {
        const auto known = [](protocol_version v) { return v == protocol_version::tls1_2 || v == protocol_version::tls1_3; };
        // No external PSK either (#46): Schannel offers none.
        return (c.protocols.empty() || std::ranges::any_of(c.protocols, known)) && c.cipher_suites.empty() &&
               c.groups.empty() && c.signature_algorithms.empty() && !c.psk && !c.identity && !c.identity_challenge; // no client certificate (#47)
    }

    // No server role: a configuration asking for client certificates is refused (#48).
    static bool can_authenticate_client(const engine_config& c) noexcept { return c.client_auth == client_authentication::none; }
    // No identity (#47, #52): a client certificate is not supported.
    static bool supports_credentials(const credentials& c) noexcept { return !c; }

    static bool can_authenticate_server(const engine_config& c) noexcept {
        return !c.pinned_certificates.empty() || static_cast<bool>(c.verify_trust) || !detail::web_pki_name(c.server_name).empty();
    }

    bool set_role(tls::role r) noexcept {
        if (role_chosen_) return r == tls::role::client;
        if (r != tls::role::client) return false; // server role: not supported yet
        role_chosen_ = true;
        state_ = state::handshake;
        if (!config_ || !can_authenticate_server(*config_)) return fail(errc::no_trust_policy), true;
        if (!supports(*config_)) return fail(errc::unsupported_parameters), true;
        if (!setup()) {
            if (state_ != state::failed) fail(errc::internal_error);
            return true;
        }
        step(); // the ClientHello
        return true;
    }

    // ---- transport -> engine
    std::span<std::byte> receive_buffer() noexcept {
        if (!in_ || state_ == state::failed || eof_ || peer_closed_) return {};
        return std::span(*in_).subspan(in_end_);
    }
    void received(std::size_t n) noexcept {
        if (n == 0 || !in_) return;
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
        return std::span<const std::byte>(out_).subspan(out_begin_);
    }
    void sent(std::size_t n) noexcept {
        out_begin_ += n;
        if (out_begin_ == out_.size()) {
            out_.clear();
            out_begin_ = 0;
        }
    }

    // ---- engine -> application: decrypted in place, inside the input buffer
    std::span<const std::byte> read_buffer() const noexcept {
        if (app_size_ == 0) return {};
        return std::span<const std::byte>(*in_).subspan(app_begin_, app_size_);
    }
    void consume(std::size_t n) noexcept {
        app_begin_ += n;
        app_size_ -= n;
        if (app_size_ == 0) {
            // The bytes received behind the decrypted record move to the front.
            detail::wipe(reinterpret_cast<detail::byte*>(in_->data()), extra_at_);
            std::memmove(in_->data(), in_->data() + extra_at_, in_end_ - extra_at_);
            in_end_ -= extra_at_;
            app_begin_ = extra_at_ = 0;
            process(); // records received behind the one just delivered
        }
    }

    // ---- application -> engine: plaintext of one record, encrypted by commit()
    // Back pressure: no room while a record waits for the transport.
    std::span<std::byte> write_buffer() noexcept {
        if (state_ != state::established || close_queued_ || out_begin_ != out_.size()) return {};
        return std::span(*plain_).first(std::min<std::size_t>(sizes_.cbMaximumMessage, max_record));
    }
    void commit(std::size_t n) noexcept {
        if (n == 0 || state_ != state::established) return;
        const std::size_t at = out_.size();
        if (!grow_output(sizes_.cbHeader + n + sizes_.cbTrailer)) return fail(errc::internal_error, false);
        auto* record = reinterpret_cast<char*>(out_.data() + at);
        std::memcpy(record + sizes_.cbHeader, plain_->data(), n);
        std::array<SecBuffer, 4> buffers{{
            {sizes_.cbHeader, SECBUFFER_STREAM_HEADER, record},
            {static_cast<unsigned long>(n), SECBUFFER_DATA, record + sizes_.cbHeader},
            {sizes_.cbTrailer, SECBUFFER_STREAM_TRAILER, record + sizes_.cbHeader + n},
            {0, SECBUFFER_EMPTY, nullptr},
        }};
        SecBufferDesc desc{SECBUFFER_VERSION, static_cast<unsigned long>(buffers.size()), buffers.data()};
        const SECURITY_STATUS status = EncryptMessage(&context_, 0, &desc, 0);
        detail::wipe(reinterpret_cast<detail::byte*>(plain_->data()), n);
        if (status != SEC_E_OK) {
            out_.resize(at);
            return fail(detail::schannel_alert(status), false);
        }
        out_.resize(at + buffers[0].cbBuffer + buffers[1].cbBuffer + buffers[2].cbBuffer);
    }

    // Queues close_notify after the data already committed (nothing during a handshake).
    void shutdown() noexcept {
        if (state_ == state::failed || close_queued_) return;
        close_queued_ = true;
        if (state_ == state::established) {
            DWORD type = SCHANNEL_SHUTDOWN;
            SecBuffer token{sizeof(type), SECBUFFER_TOKEN, &type};
            SecBufferDesc desc{SECBUFFER_VERSION, 1, &token};
            if (ApplyControlToken(&context_, &desc) == SEC_E_OK) {
                SecBuffer out{0, SECBUFFER_TOKEN, nullptr};
                SecBufferDesc out_desc{SECBUFFER_VERSION, 1, &out};
                const auto status = initialize(nullptr, &out_desc);
                if ((status == SEC_E_OK || status == SEC_I_CONTEXT_EXPIRED) && out.pvBuffer) append(out);
                if (out.pvBuffer) FreeContextBuffer(out.pvBuffer);
            }
        }
        close_written_ = true;
    }

    // ---- trust: the trust-verification sender decides
    bool trust_pending() const noexcept { return state_ == state::wait_trust; }
    void verified(bool accepted) noexcept {
        if (state_ != state::wait_trust) return;
        if (!accepted) return reject(errc::certificate_unknown);
        if (!grow_output(held_.size())) return fail(errc::internal_error, false);
        std::memcpy(out_.data() + out_.size() - held_.size(), held_.data(), held_.size());
        held_.clear();
        state_ = state::established;
        process(); // the records the server sent after its Finished
    }

    // ---- state
    bool handshake_complete() const noexcept { return state_ == state::established; }
    bool peer_closed() const noexcept { return peer_closed_ && app_size_ == 0; }
    bool failed() const noexcept { return state_ == state::failed; }
    std::error_code error() const noexcept { return state_ == state::failed ? make_error_code(error_) : std::error_code{}; }
    std::string_view alpn() const noexcept { return alpn_; }
    tls::role role() const noexcept { return tls::role::client; }
    std::span<const std::span<const std::byte>> peer_certificates() const noexcept { return chain_; }
    protocol_version negotiated_version() const noexcept { return handshake_complete() ? negotiated_.version : protocol_version::none; }
    cipher_suite negotiated_cipher_suite() const noexcept { return handshake_complete() ? negotiated_.suite : cipher_suite::none; }
    named_group negotiated_group() const noexcept { return handshake_complete() ? negotiated_.group : named_group::none; }
    // Schannel resumes within one credentials handle; each engine has its own (#46): never.
    bool resumed() const noexcept { return false; }
    std::string_view requested_server_name() const noexcept {
        return config_ ? detail::sni_host(config_->server_name) : std::string_view{}; // as sent: no IP literal
    }
    // No client certificate (#47): supports() refuses an identity or a challenge.
    bool identity_pending() const noexcept { return false; }
    identity_request pending_identity_request() const noexcept { return {}; }
    void provide_identity(const credentials&) noexcept {}
    bool wants_input() const noexcept {
        return in_ && state_ != state::idle && state_ != state::failed && state_ != state::wait_trust && !eof_ &&
               app_size_ == 0 && !peer_closed_ && in_end_ != in_->size();
    }
    bool close_sent() const noexcept { return close_written_ && out_begin_ == out_.size(); }

    CtxtHandle* native_handle() noexcept { return context_valid_ ? &context_ : nullptr; }

private:
    enum class state : unsigned char { idle, handshake, wait_trust, established, failed };
    static constexpr unsigned long request_flags = ISC_REQ_SEQUENCE_DETECT | ISC_REQ_REPLAY_DETECT | ISC_REQ_CONFIDENTIALITY |
                                                   ISC_REQ_ALLOCATE_MEMORY | ISC_REQ_STREAM | ISC_REQ_EXTENDED_ERROR |
                                                   ISC_REQ_MANUAL_CRED_VALIDATION | ISC_REQ_USE_SUPPLIED_CREDS;

    void fail(errc e, bool = true) noexcept {
        if (state_ == state::failed) return;
        state_ = state::failed;
        error_ = e;
        if (app_size_ != 0) detail::wipe(reinterpret_cast<detail::byte*>(in_->data()) + app_begin_, app_size_);
        app_begin_ = app_size_ = 0;
    }

    // The client's held flight is dropped; a plaintext alert goes in its place.
    void reject(errc e) noexcept {
        held_.clear();
        const std::array<std::byte, 7> alert{std::byte{21}, std::byte{3}, std::byte{3}, std::byte{0},
                                             std::byte{2}, std::byte{2}, static_cast<std::byte>(e)};
        if (grow_output(alert.size())) std::ranges::copy(alert, out_.end() - static_cast<std::ptrdiff_t>(alert.size()));
        fail(e);
    }

    bool grow_output(std::size_t n) noexcept {
#if defined(__cpp_exceptions) || defined(_CPPUNWIND)
        try {
            out_.resize(out_.size() + n);
        } catch (...) {
            return false;
        }
#else
        out_.resize(out_.size() + n);
#endif
        return true;
    }

    void append(const SecBuffer& b) noexcept {
        if (b.cbBuffer == 0 || !b.pvBuffer) return;
        if (!grow_output(b.cbBuffer)) return fail(errc::internal_error, false);
        std::memcpy(out_.data() + out_.size() - b.cbBuffer, b.pvBuffer, b.cbBuffer);
    }

    bool setup() noexcept {
#if defined(__cpp_exceptions) || defined(_CPPUNWIND)
        try {
#endif
            in_ = std::make_unique<std::array<std::byte, input_capacity>>();
            plain_ = std::make_unique<std::array<std::byte, max_record>>();
            target_ = detail::widen_ascii(detail::web_pki_name(config_->server_name));
            // ALPN: a SEC_APPLICATION_PROTOCOLS block (list size, extension, protocol list).
            if (!config_->alpn.empty()) {
                std::string list;
                for (const auto& p : config_->alpn) {
                    if (p.empty() || p.size() > 255) return fail(errc::internal_error), false;
                    list += static_cast<char>(p.size());
                    list += p;
                }
                if (list.size() > 0xffff - 8) return fail(errc::internal_error), false;
                const unsigned long lists_size = static_cast<unsigned long>(4 + 2 + list.size());
                const unsigned long extension = SecApplicationProtocolNegotiationExt_ALPN;
                const unsigned short list_size = static_cast<unsigned short>(list.size());
                alpn_offer_.resize(4 + lists_size);
                std::memcpy(alpn_offer_.data(), &lists_size, 4);
                std::memcpy(alpn_offer_.data() + 4, &extension, 4);
                std::memcpy(alpn_offer_.data() + 8, &list_size, 2);
                std::memcpy(alpn_offer_.data() + 10, list.data(), list.size());
            }
#if defined(__cpp_exceptions) || defined(_CPPUNWIND)
        } catch (...) {
            return false;
        }
#endif
        detail::schannel_tls_parameters parameters;
        // TLS 1.3 only, unless TLS 1.2 is allowed explicitly (#45).
        DWORD enabled = 0;
        const auto& versions = config_->protocols;
        if (versions.empty() || std::ranges::find(versions, protocol_version::tls1_3) != versions.end()) enabled |= SP_PROT_TLS1_3_CLIENT;
        if (std::ranges::find(versions, protocol_version::tls1_2) != versions.end()) enabled |= SP_PROT_TLS1_2_CLIENT;
        parameters.disabled_protocols = ~enabled;
        detail::schannel_credentials credentials;
        credentials.flags = SCH_CRED_MANUAL_CRED_VALIDATION | SCH_CRED_NO_DEFAULT_CREDS | SCH_USE_STRONG_CRYPTO;
        credentials.tls_parameter_count = 1;
        credentials.tls_parameters = &parameters;
        TimeStamp expiry{};
        const auto status = AcquireCredentialsHandleW(nullptr, const_cast<wchar_t*>(UNISP_NAME_W), SECPKG_CRED_OUTBOUND, nullptr,
                                                      &credentials, nullptr, nullptr, &credentials_, &expiry);
        if (status != SEC_E_OK) return fail(errc::internal_error), false;
        credentials_valid_ = true;
        return true;
    }

    SECURITY_STATUS initialize(SecBufferDesc* input, SecBufferDesc* output) noexcept {
        unsigned long attributes = 0;
        // SNI and Schannel's target name: a DNS name only (an IP literal is not sent).
        SEC_WCHAR* target = target_.empty() || detail::schannel_ip_literal(detail::web_pki_name(config_->server_name))
                                ? nullptr
                                : const_cast<SEC_WCHAR*>(target_.c_str());
        const auto status = InitializeSecurityContextW(&credentials_, context_valid_ ? &context_ : nullptr, target, request_flags,
                                                       0, 0, input, 0, context_valid_ ? nullptr : &context_, output, &attributes, nullptr);
        if (!context_valid_ && (status == SEC_E_OK || status == SEC_I_CONTINUE_NEEDED || status == SEC_E_INCOMPLETE_MESSAGE))
            context_valid_ = true;
        return status;
    }

    // Runs the handshake as far as the bytes received so far allow.
    void step() noexcept {
        for (int incomplete_credentials = 0; state_ == state::handshake;) {
            // A plaintext alert before the server's first flight (no_application_protocol,
            // handshake_failure, protocol_version): its description, which Schannel does not report.
            if (in_end_ >= 7 && (*in_)[0] == std::byte{21} && (*in_)[3] == std::byte{0} && (*in_)[4] == std::byte{2})
                return fail(static_cast<errc>(std::to_integer<int>((*in_)[6])), false);
            const bool first = !context_valid_;
            if (!first && in_end_ == 0) return;
            std::array<SecBuffer, 2> input{};
            SecBufferDesc input_desc{SECBUFFER_VERSION, 0, input.data()};
            SecBufferDesc* input_ptr = &input_desc;
            if (!first) { // the server's records
                input[0] = {static_cast<unsigned long>(in_end_), SECBUFFER_TOKEN, in_->data()};
                input[1] = {0, SECBUFFER_EMPTY, nullptr};
                input_desc.cBuffers = 2;
            } else if (!alpn_offer_.empty()) { // the ClientHello, with ALPN
                input[0] = {static_cast<unsigned long>(alpn_offer_.size()), SECBUFFER_APPLICATION_PROTOCOLS, alpn_offer_.data()};
                input_desc.cBuffers = 1;
            } else {
                input_ptr = nullptr;
            }
            std::array<SecBuffer, 2> output{{{0, SECBUFFER_TOKEN, nullptr}, {0, SECBUFFER_ALERT, nullptr}}};
            SecBufferDesc output_desc{SECBUFFER_VERSION, static_cast<unsigned long>(output.size()), output.data()};
            const auto status = initialize(input_ptr, &output_desc);
            struct release_output {
                std::array<SecBuffer, 2>& buffers;
                ~release_output() {
                    for (auto& b : buffers)
                        if (b.pvBuffer) FreeContextBuffer(b.pvBuffer);
                }
            } release{output};
            if (status == SEC_E_INCOMPLETE_MESSAGE) return; // more bytes needed
            if (status == SEC_I_INCOMPLETE_CREDENTIALS) {
                // The server asked for a client certificate: none is sent (no default credentials);
                // the same input is given again.
                if (++incomplete_credentials > 2) return fail(errc::internal_error, false);
                continue;
            }
            if (status != SEC_E_OK && status != SEC_I_CONTINUE_NEEDED) {
                append(output[0]); // the alert Schannel sends (extended errors)
                return fail(detail::schannel_alert(status), false);
            }
            if (!first) keep_extra(input[1]);
            if (status == SEC_E_OK) {
                // The client's last flight (Finished) is sent now, or held for the trust decision.
                finish_handshake(output[0]);
                return;
            }
            append(output[0]); // the ClientHello, or a second one after a HelloRetryRequest
        }
    }

    // Keeps the bytes Schannel did not consume (SECBUFFER_EXTRA), at the front of the input.
    void keep_extra(const SecBuffer& extra) noexcept {
        if (extra.BufferType == SECBUFFER_EXTRA && extra.cbBuffer != 0) {
            std::memmove(in_->data(), in_->data() + in_end_ - extra.cbBuffer, extra.cbBuffer);
            in_end_ = extra.cbBuffer;
        } else {
            in_end_ = 0;
        }
    }

    // The handshake is verified: ALPN, the server's chain, the trust policy.
    void finish_handshake(const SecBuffer& last_flight) noexcept {
        if (QueryContextAttributesW(&context_, SECPKG_ATTR_STREAM_SIZES, &sizes_) != SEC_E_OK) return fail(errc::internal_error);
        // What was negotiated (#45): the version and the IANA suite. Schannel does not report the
        // key exchange group (dwKeyType is the certificate's key type): none.
        SecPkgContext_CipherInfo info{};
        info.dwVersion = SECPKGCONTEXT_CIPHERINFO_V1;
        if (QueryContextAttributesW(&context_, SECPKG_ATTR_CIPHER_INFO, &info) == SEC_E_OK) {
            // dwProtocol: the wire version (0x0304), or SP_PROT_* flags on some systems.
            const DWORD p = info.dwProtocol;
            negotiated_.version = p == 0x0304 || (p & SP_PROT_TLS1_3) ? protocol_version::tls1_3
                                  : p == 0x0303 || (p & SP_PROT_TLS1_2) ? protocol_version::tls1_2
                                                                        : protocol_version::none;
            negotiated_.suite = static_cast<cipher_suite>(info.dwCipherSuite & 0xffff);
        }
        SecPkgContext_ApplicationProtocol protocol{};
        if (QueryContextAttributesW(&context_, SECPKG_ATTR_APPLICATION_PROTOCOL, &protocol) == SEC_E_OK &&
            protocol.ProtoNegoStatus == SecApplicationProtocolNegotiationStatus_Success && protocol.ProtocolIdSize != 0) {
            alpn_.assign(reinterpret_cast<const char*>(protocol.ProtocolId), protocol.ProtocolIdSize);
        }
        PCCERT_CONTEXT leaf = nullptr;
        if (QueryContextAttributesW(&context_, SECPKG_ATTR_REMOTE_CERT_CONTEXT, &leaf) != SEC_E_OK || !leaf)
            return reject(errc::bad_certificate);
        const errc verdict = authenticate(leaf);
        CertFreeCertificateContext(leaf);
        if (verdict != detail::no_error) return reject(verdict);
        // The client's Finished: sent now, or held for the trust-verification sender.
#if defined(__cpp_exceptions) || defined(_CPPUNWIND)
        try {
#endif
            const auto* flight = static_cast<const std::byte*>(last_flight.pvBuffer);
            held_.assign(flight, flight + (flight ? last_flight.cbBuffer : 0));
#if defined(__cpp_exceptions) || defined(_CPPUNWIND)
        } catch (...) {
            return fail(errc::internal_error);
        }
#endif
        state_ = state::wait_trust;
        if (!config_->verify_trust) verified(true);
    }

    // Keeps the server's chain (leaf first) and applies the trust policy.
    errc authenticate(PCCERT_CONTEXT leaf) noexcept {
#if defined(__cpp_exceptions) || defined(_CPPUNWIND)
        try {
#endif
            chain_der_.clear();
            chain_.clear();
            chain_der_.emplace_back(reinterpret_cast<const std::byte*>(leaf->pbCertEncoded),
                                    reinterpret_cast<const std::byte*>(leaf->pbCertEncoded) + leaf->cbCertEncoded);
            for (PCCERT_CONTEXT c = nullptr; leaf->hCertStore && (c = CertEnumCertificatesInStore(leaf->hCertStore, c)) != nullptr;) {
                if (CertCompareCertificate(X509_ASN_ENCODING, c->pCertInfo, leaf->pCertInfo)) continue;
                chain_der_.emplace_back(reinterpret_cast<const std::byte*>(c->pbCertEncoded),
                                        reinterpret_cast<const std::byte*>(c->pbCertEncoded) + c->cbCertEncoded);
            }
            for (const auto& der : chain_der_) chain_.emplace_back(der);
#if defined(__cpp_exceptions) || defined(_CPPUNWIND)
        } catch (...) {
            return errc::internal_error;
        }
#endif
        if (const auto& pins = config_->pinned_certificates; !pins.empty()) {
            const auto key = detail::certificate_public_key({reinterpret_cast<const detail::byte*>(chain_[0].data()), chain_[0].size()});
            const bool pinned = std::ranges::any_of(pins, [&](const certificate& c) {
                return !key.empty() && std::ranges::equal(c.public_key_info(), std::as_bytes(key));
            });
            return pinned ? detail::no_error : errc::unknown_ca;
        }
        if (config_->verify_trust) return detail::no_error; // the sender decides
        return web_pki(leaf);
    }

    // Web PKI with Windows' chain engine (system_trust.hpp): the system's roots (offline),
    // or exclusively the configured trust anchors; the server's name.
    errc web_pki(PCCERT_CONTEXT) noexcept {
        return detail::windows_web_pki(chain_, detail::web_pki_name(config_->server_name), config_->trust_anchors);
    }

    void process() noexcept {
        if (state_ == state::handshake) return step();
        if (state_ == state::established) decrypt();
    }

    // Decrypts the next record in place, when no decrypted data waits for the application.
    void decrypt() noexcept {
        while (state_ == state::established && app_size_ == 0 && !peer_closed_ && in_end_ != 0) {
            // A post-handshake exchange that needed more bytes resumes first (#43 review).
            if (post_handshake_) {
                if (!post_handshake()) return;
                continue;
            }
            std::array<SecBuffer, 4> buffers{{
                {static_cast<unsigned long>(in_end_), SECBUFFER_DATA, in_->data()},
                {0, SECBUFFER_EMPTY, nullptr},
                {0, SECBUFFER_EMPTY, nullptr},
                {0, SECBUFFER_EMPTY, nullptr},
            }};
            SecBufferDesc desc{SECBUFFER_VERSION, static_cast<unsigned long>(buffers.size()), buffers.data()};
            const SECURITY_STATUS status = DecryptMessage(&context_, &desc, 0, nullptr);
            if (status == SEC_E_INCOMPLETE_MESSAGE) return;
            const SecBuffer* data = nullptr;
            const SecBuffer* extra = nullptr;
            for (const auto& b : buffers) {
                if (b.BufferType == SECBUFFER_DATA) data = &b;
                if (b.BufferType == SECBUFFER_EXTRA) extra = &b;
            }
            if (status == SEC_I_CONTEXT_EXPIRED) { // close_notify: the authenticated end of the stream
                peer_closed_ = true;
                in_end_ = 0;
                return;
            }
            if (status == SEC_I_RENEGOTIATE) {
                // TLS 1.3 post-handshake messages (NewSessionTicket, KeyUpdate): Schannel takes
                // them through InitializeSecurityContext, with the bytes that follow.
                const std::size_t size = extra ? extra->cbBuffer : 0;
                std::memmove(in_->data(), in_->data() + in_end_ - size, size);
                in_end_ = size;
                post_handshake_ = true;
                if (!post_handshake()) return;
                continue;
            }
            if (status != SEC_E_OK) return fail(detail::schannel_alert(status));
            // The plaintext lies inside the input buffer, before the bytes of the next records
            // (SECBUFFER_EXTRA). Those stay where they are, and receive_buffer() appends behind
            // them, until the plaintext is consumed.
            const std::size_t extra_size = extra ? extra->cbBuffer : 0;
            if (data && data->cbBuffer != 0) {
                app_begin_ = static_cast<std::size_t>(static_cast<std::byte*>(data->pvBuffer) - in_->data());
                app_size_ = data->cbBuffer;
                extra_at_ = in_end_ - extra_size;
                return;
            }
            // An empty record: drop it, keep what follows.
            std::memmove(in_->data(), in_->data() + in_end_ - extra_size, extra_size);
            in_end_ = extra_size;
        }
    }

    // Feeds the input buffer to InitializeSecurityContext while a post-handshake exchange is under
    // way. Returns true when records remain to decrypt.
    bool post_handshake() noexcept {
        std::array<SecBuffer, 2> input{{{static_cast<unsigned long>(in_end_), SECBUFFER_TOKEN, in_->data()}, {0, SECBUFFER_EMPTY, nullptr}}};
        SecBufferDesc input_desc{SECBUFFER_VERSION, 2, input.data()};
        std::array<SecBuffer, 2> output{{{0, SECBUFFER_TOKEN, nullptr}, {0, SECBUFFER_ALERT, nullptr}}};
        SecBufferDesc output_desc{SECBUFFER_VERSION, 2, output.data()};
        const auto status = initialize(in_end_ ? &input_desc : nullptr, &output_desc);
        append(output[0]); // a KeyUpdate answer, if any
        for (auto& b : output)
            if (b.pvBuffer) FreeContextBuffer(b.pvBuffer);
        if (status != SEC_E_OK && status != SEC_I_CONTINUE_NEEDED && status != SEC_E_INCOMPLETE_MESSAGE) {
            fail(detail::schannel_alert(status));
            return false;
        }
        if (status == SEC_E_INCOMPLETE_MESSAGE) return false; // resumed by the next received()
        post_handshake_ = false;
        keep_extra(input[1]);
        return in_end_ != 0;
    }

    std::shared_ptr<const engine_config> config_;
    CredHandle credentials_{};
    CtxtHandle context_{};
    bool credentials_valid_ = false, context_valid_ = false;
    SecPkgContext_StreamSizes sizes_{};
    std::wstring target_;
    std::vector<unsigned char> alpn_offer_;
    std::unique_ptr<std::array<std::byte, input_capacity>> in_;
    std::unique_ptr<std::array<std::byte, max_record>> plain_;
    std::size_t in_end_ = 0, app_begin_ = 0, app_size_ = 0, extra_at_ = 0;
    std::vector<std::byte> out_, held_;
    std::size_t out_begin_ = 0;
    struct negotiated_parameters {
        protocol_version version = protocol_version::none;
        cipher_suite suite = cipher_suite::none;
        named_group group = named_group::none;
    } negotiated_; // read once the handshake is verified
    state state_ = state::idle;
    bool role_chosen_ = false, eof_ = false, peer_closed_ = false, close_queued_ = false, close_written_ = false;
    bool post_handshake_ = false; // InitializeSecurityContext owns the input until the exchange ends
    errc error_ = detail::no_error;
    std::string alpn_;
    std::vector<std::vector<std::byte>> chain_der_;
    std::vector<std::span<const std::byte>> chain_;
};

static_assert(engine<schannel_engine>);

} // namespace stdnet::inline STDNET_CONFIG_NAMESPACE::tls
