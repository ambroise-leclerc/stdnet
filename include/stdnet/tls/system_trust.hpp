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
//  * macOS: /etc/ssl/cert.pem, the bundle Apple maintains for OpenSSL-style libraries (the roots
//    added to the keychain by an administrator are not in it);
//  * Linux and the BSDs: the file named by SSL_CERT_FILE, else the first CA bundle found among the
//    usual locations of the distributions (the list of Go's crypto/x509).
//
// Fails with std::errc::no_such_file_or_directory if no store is found, invalid_credentials if
// the store found holds no certificate stdnet can use. Certificates that stdnet cannot parse
// (larger than 64 KiB, malformed) are skipped, and on Windows so are the roots that are also in
// the Disallowed store. Loading allocates and reads files: call it once, at start-up.
#pragma once

#include "credentials.hpp"

#include <cstdlib>
#include <filesystem>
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
#endif

} // namespace detail

inline std::vector<certificate> system_trust_anchors(std::error_code& ec) {
#if defined(_WIN32)
    const detail::store_handle roots{CertOpenSystemStoreW(0, L"ROOT")};
    if (!roots.handle) {
        ec = std::error_code(static_cast<int>(GetLastError()), std::system_category());
        return {};
    }
    // A root an administrator distrusted stays in ROOT and is also in Disallowed, which Windows'
    // own verification honours: such roots are left out.
    const detail::store_handle disallowed{CertOpenSystemStoreW(0, L"Disallowed")};
    std::vector<certificate> result;
    for (PCCERT_CONTEXT c = nullptr; (c = CertEnumCertificatesInStore(roots.handle, c)) != nullptr;) {
        if (disallowed.handle) {
            if (PCCERT_CONTEXT found = CertFindCertificateInStore(disallowed.handle, X509_ASN_ENCODING | PKCS_7_ASN_ENCODING, 0,
                                                                  CERT_FIND_EXISTING, c, nullptr)) {
                CertFreeCertificateContext(found);
                continue;
            }
        }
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
