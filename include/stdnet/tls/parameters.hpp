// SPDX-License-Identifier: Apache-2.0 WITH LLVM-exception
// [net.tls.parameters] -- the values of the RFC 9622 §6.3.1 security parameters that restrict a
// handshake (#45): allowed security protocols, cipher suites, groups and signature algorithms.
//
// Each enumeration takes the IANA code point of the TLS registries, so a value an enumerator does
// not name can still be given (static_cast) and passed to an engine that knows it. The order of a
// list given to security_parameters is the order of preference. An empty list means "what the
// engine considers secure" (its default); a list the engine cannot honour fails with
// error::not_supported (initiate, listen) or tls::errc::unsupported_parameters (an engine driven
// directly), never with a silent widening.
#pragma once

#include "../detail/config_macros.hpp"

#include <cstdint>
#include <string_view>

namespace stdnet::inline STDNET_CONFIG_NAMESPACE::tls {

// ProtocolVersion (RFC 8446 §4.2.1).
enum class protocol_version : std::uint16_t { none = 0, tls1_2 = 0x0303, tls1_3 = 0x0304 };

// CipherSuite (RFC 8446 §B.4).
enum class cipher_suite : std::uint16_t {
    none = 0,
    aes_128_gcm_sha256 = 0x1301,
    aes_256_gcm_sha384 = 0x1302,
    chacha20_poly1305_sha256 = 0x1303,
    aes_128_ccm_sha256 = 0x1304,
};

// NamedGroup (RFC 8446 §4.2.7, and the hybrid post-quantum groups of the IANA registry).
enum class named_group : std::uint16_t {
    none = 0,
    secp256r1 = 23,
    secp384r1 = 24,
    secp521r1 = 25,
    x25519 = 29,
    x448 = 30,
    secp256r1_mlkem768 = 0x11eb,
    x25519_mlkem768 = 0x11ec,
    secp384r1_mlkem1024 = 0x11ed,
};

// SignatureScheme (RFC 8446 §4.2.3).
enum class signature_scheme : std::uint16_t {
    none = 0,
    rsa_pkcs1_sha256 = 0x0401,
    rsa_pkcs1_sha384 = 0x0501,
    rsa_pkcs1_sha512 = 0x0601,
    ecdsa_secp256r1_sha256 = 0x0403,
    ecdsa_secp384r1_sha384 = 0x0503,
    ecdsa_secp521r1_sha512 = 0x0603,
    rsa_pss_rsae_sha256 = 0x0804,
    rsa_pss_rsae_sha384 = 0x0805,
    rsa_pss_rsae_sha512 = 0x0806,
    ed25519 = 0x0807,
    ed448 = 0x0808,
    rsa_pss_pss_sha256 = 0x0809,
    rsa_pss_pss_sha384 = 0x080a,
    rsa_pss_pss_sha512 = 0x080b,
};

// Whether a server asks the client for a certificate (#48): not at all, if it has one (an empty
// Certificate is accepted), or always (an empty Certificate fails with certificate_required).
enum class client_authentication : unsigned char { none, request, require };

// The IANA names, for diagnostics; empty for a value this enumeration does not name.
constexpr std::string_view name(protocol_version v) noexcept {
    switch (v) {
    case protocol_version::tls1_2: return "TLSv1.2";
    case protocol_version::tls1_3: return "TLSv1.3";
    default: return {};
    }
}
constexpr std::string_view name(cipher_suite s) noexcept {
    switch (s) {
    case cipher_suite::aes_128_gcm_sha256: return "TLS_AES_128_GCM_SHA256";
    case cipher_suite::aes_256_gcm_sha384: return "TLS_AES_256_GCM_SHA384";
    case cipher_suite::chacha20_poly1305_sha256: return "TLS_CHACHA20_POLY1305_SHA256";
    case cipher_suite::aes_128_ccm_sha256: return "TLS_AES_128_CCM_SHA256";
    default: return {};
    }
}
constexpr std::string_view name(named_group g) noexcept {
    switch (g) {
    case named_group::secp256r1: return "secp256r1";
    case named_group::secp384r1: return "secp384r1";
    case named_group::secp521r1: return "secp521r1";
    case named_group::x25519: return "x25519";
    case named_group::x448: return "x448";
    case named_group::secp256r1_mlkem768: return "SecP256r1MLKEM768";
    case named_group::x25519_mlkem768: return "X25519MLKEM768";
    case named_group::secp384r1_mlkem1024: return "SecP384r1MLKEM1024";
    default: return {};
    }
}
constexpr std::string_view name(signature_scheme s) noexcept {
    switch (s) {
    case signature_scheme::rsa_pkcs1_sha256: return "rsa_pkcs1_sha256";
    case signature_scheme::rsa_pkcs1_sha384: return "rsa_pkcs1_sha384";
    case signature_scheme::rsa_pkcs1_sha512: return "rsa_pkcs1_sha512";
    case signature_scheme::ecdsa_secp256r1_sha256: return "ecdsa_secp256r1_sha256";
    case signature_scheme::ecdsa_secp384r1_sha384: return "ecdsa_secp384r1_sha384";
    case signature_scheme::ecdsa_secp521r1_sha512: return "ecdsa_secp521r1_sha512";
    case signature_scheme::rsa_pss_rsae_sha256: return "rsa_pss_rsae_sha256";
    case signature_scheme::rsa_pss_rsae_sha384: return "rsa_pss_rsae_sha384";
    case signature_scheme::rsa_pss_rsae_sha512: return "rsa_pss_rsae_sha512";
    case signature_scheme::ed25519: return "ed25519";
    case signature_scheme::ed448: return "ed448";
    case signature_scheme::rsa_pss_pss_sha256: return "rsa_pss_pss_sha256";
    case signature_scheme::rsa_pss_pss_sha384: return "rsa_pss_pss_sha384";
    case signature_scheme::rsa_pss_pss_sha512: return "rsa_pss_pss_sha512";
    default: return {};
    }
}

} // namespace stdnet::inline STDNET_CONFIG_NAMESPACE::tls
