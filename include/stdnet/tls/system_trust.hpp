// SPDX-License-Identifier: Apache-2.0 WITH LLVM-exception
// [net.tls.system_trust] -- the platform's trust anchors, as certificates (#42). Hosted only.
//
//   auto roots = net::tls::system_trust_anchors(ec);
//   auto sp = net::security_parameters{}.trust_anchors(std::move(roots));
//
// Where they come from:
//
//  * Windows: the ROOT system store (CertOpenSystemStoreW), which includes the roots an
//    administrator installed and the ones Windows Update downloads on demand once used;
//  * macOS: the system's anchors (SecTrustCopyAnchorCertificates, Security.framework), the roots
//    Apple's own verification uses, which /etc/ssl/cert.pem lags behind (a root of 2022 missing
//    there failed public servers); SSL_CERT_FILE, if it names a file, replaces them as elsewhere;
//  * Linux and the BSDs: the file named by SSL_CERT_FILE, else the first CA bundle found among the
//    usual locations of the distributions (the list of Go's crypto/x509).
//
// Fails with std::errc::no_such_file_or_directory if no store is found, invalid_credentials if
// the store found holds no certificate stdnet can use. Certificates that stdnet cannot parse
// (larger than 64 KiB, malformed) are skipped, and on Windows so are the roots that are also in
// the Disallowed store. Loading allocates and reads files: call it once, at start-up.
#pragma once

#include "credentials.hpp"

#include <array>
#include <cstdlib>
#include <filesystem>
#include <memory>
#include <new>
#include <string_view>
#include <system_error>
#include <vector>

#if defined(_WIN32)
#include "../detail/platform.hpp" // <winsock2.h> with NOMINMAX and WIN32_LEAN_AND_MEAN
#include <wincrypt.h>
#if defined(_MSC_VER)
#pragma comment(lib, "crypt32")
#endif
// <wincrypt.h> defines these as macros; OpenSSL declares them as types. Undefined, as OpenSSL's
// own headers do, so that <network> and <openssl/x509.h> can be included in either order.
#undef X509_NAME
#undef X509_EXTENSIONS
#undef X509_CERT_PAIR
#undef PKCS7_ISSUER_AND_SERIAL
#undef OCSP_REQUEST
#undef OCSP_RESPONSE
#endif
#if defined(__APPLE__)
#include <TargetConditionals.h>
#if TARGET_OS_OSX
// <AssertMacros.h>, included by these headers, would define check(), verify() and require() as
// macros (breaking tls::detail::verify and user code): only the __-prefixed versions.
#ifndef __ASSERT_MACROS_DEFINE_VERSIONS_WITHOUT_UNDERSCORES
#define __ASSERT_MACROS_DEFINE_VERSIONS_WITHOUT_UNDERSCORES 0
#endif
#include <CoreFoundation/CoreFoundation.h>
#include <Security/Security.h>
#define STDNET_DETAIL_APPLE_ANCHORS 1 // links Security and CoreFoundation (CMake does)
#endif
#endif

namespace stdnet::inline STDNET_CONFIG_NAMESPACE::tls {

namespace detail {

// The CA bundles of the distributions, in Go's order (crypto/x509/root_linux.go, root_bsd.go).
inline constexpr std::string_view system_bundles[] = {
    "/etc/ssl/certs/ca-certificates.crt",                // Debian, Ubuntu, Gentoo, Arch
    "/etc/pki/tls/certs/ca-bundle.crt",                  // Fedora, RHEL 6
    "/etc/ssl/ca-bundle.pem",                            // openSUSE
    "/etc/pki/tls/cacert.pem",                           // OpenELEC
    "/etc/pki/ca-trust/extracted/pem/tls-ca-bundle.pem", // CentOS, RHEL 7
    "/etc/ssl/cert.pem",                                 // Alpine, macOS, the BSDs
    "/usr/local/etc/ssl/cert.pem",                       // FreeBSD
    "/usr/local/share/certs/ca-root-nss.crt",            // DragonFly
    "/etc/openssl/certs/ca-certificates.crt",            // NetBSD
};

// The certificates of a system bundle. Unlike certificate::all_from_pem, a block that stdnet
// cannot parse (malformed, an algorithm or size it does not handle) is skipped: one exotic root
// must not cost every other one.
inline std::vector<certificate> system_bundle(const std::filesystem::path& path, std::error_code& ec) {
    std::string text;
    if (!read_file(path, certificate::max_bundle_bytes, text)) {
        ec = make_error_code(errc::invalid_credentials);
        return {};
    }
    std::vector<certificate> result;
    for (std::string_view rest = text;;) {
        std::vector<byte> der;
        bool found = false;
        const bool well_formed = next_pem_block(rest, "CERTIFICATE", der, found); // advances past each BEGIN line
        if (well_formed && !found) break;
        if (!well_formed) continue;
        std::error_code skipped;
        auto c = certificate::from_der(std::as_bytes(std::span(der)), skipped);
        if (!skipped) result.push_back(std::move(c));
    }
    if (result.empty()) {
        ec = make_error_code(errc::invalid_credentials);
        return {};
    }
    ec.clear();
    return result;
}

#if defined(_WIN32)
// Closes a certificate store, whatever the way out (exceptions may be disabled).
struct store_handle {
    HCERTSTORE handle;
    ~store_handle() {
        if (handle) CertCloseStore(handle, 0);
    }
};

// Whether a certificate of the store is also in Windows' Disallowed store (explicit distrust).
inline bool in_disallowed(HCERTSTORE disallowed, PCCERT_CONTEXT c) noexcept {
    if (!disallowed) return false;
    PCCERT_CONTEXT found = CertFindCertificateInStore(disallowed, X509_ASN_ENCODING | PKCS_7_ASN_ENCODING, 0, CERT_FIND_EXISTING, c, nullptr);
    if (!found) return false;
    CertFreeCertificateContext(found);
    return true;
}

// Whether a root of the store may anchor a TLS server's chain: an administrator can restrict a
// root's usages with a property of the store entry, which the DER does not carry.
inline bool root_for_server_authentication(PCCERT_CONTEXT c) noexcept {
    DWORD size = 0;
    if (!CertGetEnhancedKeyUsage(c, CERT_FIND_PROP_ONLY_ENHKEY_USAGE_FLAG, nullptr, &size))
        return GetLastError() == static_cast<DWORD>(CRYPT_E_NOT_FOUND); // no property: no restriction
    const std::unique_ptr<unsigned char[]> storage(new (std::nothrow) unsigned char[size]);
    if (!storage) return false;
    auto* usage = reinterpret_cast<CERT_ENHKEY_USAGE*>(storage.get());
    SetLastError(0);
    if (!CertGetEnhancedKeyUsage(c, CERT_FIND_PROP_ONLY_ENHKEY_USAGE_FLAG, usage, &size))
        return GetLastError() == static_cast<DWORD>(CRYPT_E_NOT_FOUND);
    // No usage identifier: valid for every usage if the property is absent (CRYPT_E_NOT_FOUND),
    // for none if it is present and empty.
    if (usage->cUsageIdentifier == 0) return GetLastError() == static_cast<DWORD>(CRYPT_E_NOT_FOUND);
    for (DWORD i = 0; i != usage->cUsageIdentifier; ++i)
        if (const std::string_view oid = usage->rgpszUsageIdentifier[i];
            oid == szOID_PKIX_KP_SERVER_AUTH || oid == szOID_ANY_ENHANCED_KEY_USAGE) // anyExtendedKeyUsage: every usage
            return true;
    return false; // a property without server authentication (an empty one allows nothing)
}
#endif

// Whether the platform refuses this certificate (DER) in a TLS server's chain, whatever its place
// in it: on Windows, a certificate of the Disallowed store, or one of the ROOT store whose usages an
// administrator restricted away from server authentication; elsewhere, distrust is expressed by
// leaving the root out of the bundle, so nothing more is checked. A Web PKI validation that may
// trust roots from other sources than system_trust_anchors() (OpenSSL's own locations) checks every
// certificate of the chain with it (the OpenSSL engine does).
inline bool system_distrusts(std::span<const std::byte> der) noexcept {
#if defined(_WIN32)
    static const HCERTSTORE disallowed = CertOpenSystemStoreW(0, L"Disallowed"); // for the process
    static const HCERTSTORE roots = CertOpenSystemStoreW(0, L"ROOT");
    if (der.empty()) return false;
    PCCERT_CONTEXT c = CertCreateCertificateContext(X509_ASN_ENCODING, reinterpret_cast<const BYTE*>(der.data()),
                                                    static_cast<DWORD>(der.size()));
    if (!c) return false;
    bool refused = in_disallowed(disallowed, c);
    if (!refused && roots) {
        if (PCCERT_CONTEXT entry = CertFindCertificateInStore(roots, X509_ASN_ENCODING | PKCS_7_ASN_ENCODING, 0, CERT_FIND_EXISTING, c, nullptr)) {
            refused = !root_for_server_authentication(entry); // the usages are a property of the store entry
            CertFreeCertificateContext(entry);
        }
    }
    CertFreeCertificateContext(c);
    return refused;
#else
    (void)der;
    return false;
#endif
}

#if defined(_WIN32)
// The X.509 policy errors of CertVerifyCertificateChainPolicy as TLS alerts.
inline errc chain_policy_alert(DWORD error) noexcept {
    switch (error) {
    case static_cast<DWORD>(CERT_E_EXPIRED):
    case static_cast<DWORD>(CERT_E_VALIDITYPERIODNESTING): return errc::certificate_expired;
    case static_cast<DWORD>(CRYPT_E_REVOKED): return errc::certificate_revoked;
    case static_cast<DWORD>(CERT_E_UNTRUSTEDROOT):
    case static_cast<DWORD>(CERT_E_CHAINING):
    case static_cast<DWORD>(CERT_E_UNTRUSTEDCA):
    case static_cast<DWORD>(TRUST_E_CERT_SIGNATURE): return errc::unknown_ca;
    case static_cast<DWORD>(CERT_E_CN_NO_MATCH): return errc::certificate_unknown;
    default: return errc::bad_certificate;
    }
}

// Web PKI with Windows' chain engine: the server's chain (DER, leaf first) and the name it must
// carry (DNS name or IP address). Without anchors, the system's roots, the Disallowed store, the
// usages an administrator set and the intermediates Windows has cached; with anchors, exclusively
// those roots. Nothing is fetched from the network (the engines must not block), so a public root
// that Windows' automatic root update has not downloaded yet on this machine is unknown, as with
// system_trust_anchors(). Revocation is not checked. Returns no_error, or the alert to send.
inline errc windows_web_pki(std::span<const std::span<const std::byte>> chain, std::string_view name,
                            const std::vector<certificate>& anchors) noexcept {
    if (chain.empty() || name.empty() || name.size() > 255) return name.empty() ? errc::no_trust_policy : errc::bad_certificate;
    const auto context = [](std::span<const std::byte> der) {
        return CertCreateCertificateContext(X509_ASN_ENCODING, reinterpret_cast<const BYTE*>(der.data()), static_cast<DWORD>(der.size()));
    };
    struct context_guard {
        PCCERT_CONTEXT c;
        ~context_guard() {
            if (c) CertFreeCertificateContext(c);
        }
    } leaf{context(chain[0])};
    if (!leaf.c) return errc::bad_certificate;
    // The certificates the server sent after its leaf, as untrusted intermediates.
    const store_handle sent{CertOpenStore(CERT_STORE_PROV_MEMORY, 0, 0, 0, nullptr)};
    if (!sent.handle) return errc::internal_error;
    for (const auto der : chain.subspan(1))
        if (!CertAddEncodedCertificateToStore(sent.handle, X509_ASN_ENCODING, reinterpret_cast<const BYTE*>(der.data()),
                                              static_cast<DWORD>(der.size()), CERT_STORE_ADD_ALWAYS, nullptr))
            return errc::bad_certificate;
    // An engine whose only roots are the anchors (Windows 8 and later), or the system's.
    const store_handle roots{anchors.empty() ? nullptr : CertOpenStore(CERT_STORE_PROV_MEMORY, 0, 0, 0, nullptr)};
    struct engine_guard {
        HCERTCHAINENGINE e = nullptr;
        ~engine_guard() {
            if (e) CertFreeCertificateChainEngine(e);
        }
    } engine;
    if (!anchors.empty()) {
        if (!roots.handle) return errc::internal_error;
        for (const auto& a : anchors) {
            const auto der = a.der();
            if (!CertAddEncodedCertificateToStore(roots.handle, X509_ASN_ENCODING, reinterpret_cast<const BYTE*>(der.data()),
                                                  static_cast<DWORD>(der.size()), CERT_STORE_ADD_ALWAYS, nullptr))
                return errc::invalid_credentials;
        }
        CERT_CHAIN_ENGINE_CONFIG config{};
        config.cbSize = sizeof(config);
        config.hExclusiveRoot = roots.handle;
        if (!CertCreateCertificateChainEngine(&config, &engine.e)) return errc::internal_error;
    }
    CERT_CHAIN_PARA parameters{};
    parameters.cbSize = sizeof(parameters);
    LPSTR server_usage[] = {const_cast<LPSTR>(szOID_PKIX_KP_SERVER_AUTH)};
    parameters.RequestedUsage.dwType = USAGE_MATCH_TYPE_AND;
    parameters.RequestedUsage.Usage.cUsageIdentifier = 1;
    parameters.RequestedUsage.Usage.rgpszUsageIdentifier = server_usage;
    PCCERT_CHAIN_CONTEXT built = nullptr;
    // Never the network: the engines are sans-I/O and must not block (no AIA fetch, no download of
    // a root by the automatic root update). What Windows has cached is used.
    constexpr DWORD offline = CERT_CHAIN_CACHE_ONLY_URL_RETRIEVAL | CERT_CHAIN_DISABLE_AUTH_ROOT_AUTO_UPDATE;
    if (!CertGetCertificateChain(engine.e, leaf.c, nullptr, sent.handle, &parameters, offline, nullptr, &built) || !built)
        return errc::bad_certificate;
    struct chain_guard {
        PCCERT_CHAIN_CONTEXT c;
        ~chain_guard() { CertFreeCertificateChain(c); }
    } built_owner{built};
    std::array<wchar_t, 256> wide{};
    for (std::size_t i = 0; i != name.size(); ++i) wide[i] = static_cast<wchar_t>(static_cast<unsigned char>(name[i]));
    HTTPSPolicyCallbackData https{};
    https.cbStruct = sizeof(https);
    https.dwAuthType = AUTHTYPE_SERVER;
    https.pwszServerName = wide.data();
    CERT_CHAIN_POLICY_PARA policy{};
    policy.cbSize = sizeof(policy);
    policy.pvExtraPolicyPara = &https;
    CERT_CHAIN_POLICY_STATUS status{};
    status.cbSize = sizeof(status);
    if (!CertVerifyCertificateChainPolicy(CERT_CHAIN_POLICY_SSL, built, &policy, &status)) return errc::bad_certificate;
    return status.dwError == 0 ? no_error : chain_policy_alert(status.dwError);
}
#endif

} // namespace detail

inline std::vector<certificate> system_trust_anchors(std::error_code& ec) {
#if defined(_WIN32)
    const detail::store_handle roots{CertOpenSystemStoreW(0, L"ROOT")};
    if (!roots.handle) {
        ec = std::error_code(static_cast<int>(GetLastError()), std::system_category());
        return {};
    }
    // What Windows' own verification honours and the DER does not carry: a root an administrator
    // distrusted (it stays in ROOT and is also in Disallowed), and a root whose usages exclude
    // server authentication. Such roots are left out.
    const detail::store_handle disallowed{CertOpenSystemStoreW(0, L"Disallowed")};
    std::vector<certificate> result;
    for (PCCERT_CONTEXT c = nullptr; (c = CertEnumCertificatesInStore(roots.handle, c)) != nullptr;) {
        if (detail::in_disallowed(disallowed.handle, c) || !detail::root_for_server_authentication(c)) continue;
        std::error_code skipped;
        auto cert = certificate::from_der(std::as_bytes(std::span(c->pbCertEncoded, c->cbCertEncoded)), skipped);
        if (!skipped) result.push_back(std::move(cert));
    }
    if (result.empty()) {
        ec = std::make_error_code(std::errc::no_such_file_or_directory);
        return {};
    }
    ec.clear();
    return result;
#else
    namespace fs = std::filesystem;
    // SSL_CERT_FILE overrides the system's choice, as with OpenSSL and Go.
    if (const char* file = std::getenv("SSL_CERT_FILE"); file && *file) {
        std::error_code exists;
        if (fs::is_regular_file(file, exists)) return detail::system_bundle(file, ec);
    }
#if defined(STDNET_DETAIL_APPLE_ANCHORS)
    // The system's anchors, as Security.framework's own verification sees them.
    CFArrayRef anchors = nullptr;
    if (SecTrustCopyAnchorCertificates(&anchors) == errSecSuccess && anchors) {
        std::vector<certificate> result;
        const CFIndex count = CFArrayGetCount(anchors);
        for (CFIndex i = 0; i != count; ++i) {
            auto cert = static_cast<SecCertificateRef>(const_cast<void*>(CFArrayGetValueAtIndex(anchors, i)));
            CFDataRef data = SecCertificateCopyData(cert);
            if (!data) continue;
            std::error_code skipped;
            auto c = certificate::from_der(std::as_bytes(std::span(CFDataGetBytePtr(data), static_cast<std::size_t>(CFDataGetLength(data)))), skipped);
            CFRelease(data);
            if (!skipped) result.push_back(std::move(c));
        }
        CFRelease(anchors);
        if (!result.empty()) {
            ec.clear();
            return result;
        }
    }
#endif
    for (const auto bundle : detail::system_bundles) {
        std::error_code exists;
        if (fs::is_regular_file(fs::path(bundle), exists)) return detail::system_bundle(fs::path(bundle), ec);
    }
    ec = std::make_error_code(std::errc::no_such_file_or_directory);
    return {};
#endif
}

#if defined(__cpp_exceptions) || defined(_CPPUNWIND) // the throwing overload needs exceptions
inline std::vector<certificate> system_trust_anchors() {
    std::error_code ec;
    auto roots = system_trust_anchors(ec);
    if (ec) throw std::system_error(ec, "tls::system_trust_anchors");
    return roots;
}
#endif

} // namespace stdnet::inline STDNET_CONFIG_NAMESPACE::tls
