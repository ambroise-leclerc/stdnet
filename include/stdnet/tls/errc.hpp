// SPDX-License-Identifier: Apache-2.0 WITH LLVM-exception
// [net.tls.err] -- TLS error codes: one value per TLS alert (RFC 8446 §6) plus local conditions.
//
// A fatal alert, sent or received, is reported as the error code of that alert. Errors travel in
// the error channel of the senders (set_error(error_code)), so `| as_expected` works unchanged.
#pragma once

#include "../detail/config_macros.hpp"

#include <string>
#include <system_error>
#include <type_traits>

namespace stdnet::inline STDNET_CONFIG_NAMESPACE::tls {

enum class errc {
    // Alerts (RFC 8446 §6, values of AlertDescription).
    close_notify = 0,
    unexpected_message = 10,
    bad_record_mac = 20,
    record_overflow = 22,
    handshake_failure = 40,
    bad_certificate = 42,
    unsupported_certificate = 43,
    certificate_revoked = 44,
    certificate_expired = 45,
    certificate_unknown = 46,
    illegal_parameter = 47,
    unknown_ca = 48,
    access_denied = 49,
    decode_error = 50,
    decrypt_error = 51,
    protocol_version = 70,
    insufficient_security = 71,
    internal_error = 80,
    inappropriate_fallback = 86,
    user_canceled = 90,
    missing_extension = 109,
    unsupported_extension = 110,
    unrecognized_name = 112,
    bad_certificate_status_response = 113,
    unknown_psk_identity = 115,
    certificate_required = 116,
    no_application_protocol = 120,

    // Local conditions (no alert value).
    handshake_timeout = 256,  // the handshake did not complete within the configured time
    truncated_stream,         // the transport ended without close_notify (truncation attack)
    invalid_credentials,      // a certificate chain or private key could not be loaded
    no_local_identity,        // a server needs security_parameters::local_identity()
    entropy_unavailable,      // the random source failed
    sequence_exhausted,       // 2^64 - 1 records were protected with one key
    too_many_handshakes,      // the listener's limit of concurrent handshakes is reached
    not_established,          // data operation before the handshake completed, or after a failure
    no_trust_policy,          // a client needs pinned certificates or a trust verification sender
    unsupported_parameters,   // the engine cannot honour the allowed protocols, suites, groups or signatures
};

class tls_category_impl final : public std::error_category {
public:
    const char* name() const noexcept override { return "stdnet.tls"; }
    std::string message(int ev) const override {
        switch (static_cast<errc>(ev)) {
        case errc::close_notify: return "TLS alert: close_notify";
        case errc::unexpected_message: return "TLS alert: unexpected_message";
        case errc::bad_record_mac: return "TLS alert: bad_record_mac";
        case errc::record_overflow: return "TLS alert: record_overflow";
        case errc::handshake_failure: return "TLS alert: handshake_failure";
        case errc::bad_certificate: return "TLS alert: bad_certificate";
        case errc::unsupported_certificate: return "TLS alert: unsupported_certificate";
        case errc::certificate_revoked: return "TLS alert: certificate_revoked";
        case errc::certificate_expired: return "TLS alert: certificate_expired";
        case errc::certificate_unknown: return "TLS alert: certificate_unknown";
        case errc::illegal_parameter: return "TLS alert: illegal_parameter";
        case errc::unknown_ca: return "TLS alert: unknown_ca";
        case errc::access_denied: return "TLS alert: access_denied";
        case errc::decode_error: return "TLS alert: decode_error";
        case errc::decrypt_error: return "TLS alert: decrypt_error";
        case errc::protocol_version: return "TLS alert: protocol_version";
        case errc::insufficient_security: return "TLS alert: insufficient_security";
        case errc::internal_error: return "TLS alert: internal_error";
        case errc::inappropriate_fallback: return "TLS alert: inappropriate_fallback";
        case errc::user_canceled: return "TLS alert: user_canceled";
        case errc::missing_extension: return "TLS alert: missing_extension";
        case errc::unsupported_extension: return "TLS alert: unsupported_extension";
        case errc::unrecognized_name: return "TLS alert: unrecognized_name";
        case errc::bad_certificate_status_response: return "TLS alert: bad_certificate_status_response";
        case errc::unknown_psk_identity: return "TLS alert: unknown_psk_identity";
        case errc::certificate_required: return "TLS alert: certificate_required";
        case errc::no_application_protocol: return "TLS alert: no_application_protocol";
        case errc::handshake_timeout: return "TLS handshake timed out";
        case errc::truncated_stream: return "TLS stream truncated (no close_notify)";
        case errc::invalid_credentials: return "invalid TLS credentials";
        case errc::no_local_identity: return "a TLS server needs a local identity";
        case errc::entropy_unavailable: return "random source unavailable";
        case errc::sequence_exhausted: return "TLS record sequence number exhausted";
        case errc::too_many_handshakes: return "too many concurrent TLS handshakes";
        case errc::not_established: return "TLS connection not established";
        case errc::no_trust_policy: return "a TLS client needs a pinned server certificate or a trust verification sender";
        case errc::unsupported_parameters: return "the TLS engine cannot honour the allowed protocols, cipher suites, groups or signature algorithms";
        }
        return "unknown TLS error";
    }
};

inline const std::error_category& tls_category() noexcept {
    static const tls_category_impl instance;
    return instance;
}

inline std::error_code make_error_code(errc e) noexcept { return {static_cast<int>(e), tls_category()}; }

} // namespace stdnet::inline STDNET_CONFIG_NAMESPACE::tls

template <>
struct std::is_error_code_enum<stdnet::tls::errc> : std::true_type {};
