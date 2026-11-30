// SPDX-License-Identifier: Apache-2.0 WITH LLVM-exception
// [net.tls.credentials] -- a server identity: an ECDSA P-256 certificate chain and its private key.
//
// Loaded from memory (PEM or DER), so that no file system is needed; from_pem_files() is a hosted
// convenience. The chain starts with the leaf; the loader checks that every certificate is
// well-formed DER and that the leaf's public key matches the private key, not the validity dates
// or the trust of the chain (the client does). A credentials object is an immutable, cheap-to-copy
// value: to renew a certificate, build new credentials and give them to new connections
// (existing connections keep their negotiated keys). Loading allocates; handshakes do not.
#pragma once

#include "detail/rsa.hpp"
#include "detail/wire.hpp"

#include <filesystem>
#include <fstream>
#include <memory>
#include <span>
#include <string>
#include <string_view>
#include <system_error>
#include <vector>

namespace stdnet::inline STDNET_CONFIG_NAMESPACE::tls {

namespace detail {

inline constexpr std::array<byte, 7> ec_public_key_oid{0x2a, 0x86, 0x48, 0xce, 0x3d, 2, 1};
inline constexpr std::array<byte, 8> prime256v1_oid{0x2a, 0x86, 0x48, 0xce, 0x3d, 3, 1, 7};

struct identity {
    std::vector<byte> certificate_message; // the TLS Certificate handshake message, built once
    std::vector<byte> leaf;                // DER of the leaf certificate
    secret<> key{};
};

inline bool ec_algorithm(reader oid) noexcept {
    // AlgorithmIdentifier carries the algorithm OID followed by the named-curve OID.
    const auto algorithm = oid.der(6);
    const auto curve = oid.der(6);
    return oid.end() && std::ranges::equal(algorithm, ec_public_key_oid) && std::ranges::equal(curve, prime256v1_oid);
}

// Checks the structure of an X.509 certificate and returns its SubjectPublicKeyInfo, or an empty
// view if it is malformed.
inline view certificate_public_key(view certificate) noexcept {
    reader input{certificate};
    reader outer{input.der(0x30)};
    if (!input.end()) return {};
    reader body{outer.der(0x30)};
    reader signature_algorithm{outer.der(0x30)};
    if (signature_algorithm.der(6).empty()) return {};
    const auto signature = outer.der(3);
    if (signature.size() < 2 || signature.front() != 0 || !outer.end()) return {};
    if (!body.empty() && body.remaining.front() == 0xa0) body.der(0xa0); // version
    for (const byte type : std::array<byte, 5>{2, 0x30, 0x30, 0x30, 0x30})
        body.der(type); // serial, signature, issuer, validity, subject
    const auto public_key = body.der(0x30);
    reader components{public_key};
    reader algorithm{components.der(0x30)};
    const auto point = components.der(3);
    if (!components.end() || algorithm.der(6).empty() || point.size() < 2 || point.front() != 0) return {};
    for (const byte t : std::array<byte, 3>{0x81, 0x82, 0xa3})
        if (!body.empty() && body.remaining.front() == t) body.der(t);
    if (!body.end()) return {};
    return public_key;
}

// The uncompressed P-256 point (x || y) of a SubjectPublicKeyInfo, or an empty view.
inline view p256_public_key(view public_key_info) noexcept {
    reader public_key{public_key_info};
    if (!ec_algorithm(reader{public_key.der(0x30)})) return {};
    const auto point = public_key.der(3);
    if (!public_key.end() || point.size() != 66 || point[0] != 0 || point[1] != 4) return {};
    return point.subspan(2);
}

// SEC 1 ECPrivateKey, or PKCS#8 PrivateKeyInfo wrapping one.
inline bool private_key(view input, bool pkcs8, secret<>& out) noexcept {
    reader source{input};
    reader key{source.der(0x30)};
    if (!source.end()) return false;
    auto version = key.der(2);
    if (pkcs8) {
        if (version.size() != 1 || version.front() != 0) return false;
        if (!ec_algorithm(reader{key.der(0x30)})) return false;
        reader wrapped{key.der(4)};
        key = reader{wrapped.der(0x30)};
        if (!wrapped.end()) return false;
        version = key.der(2);
    }
    if (version.size() != 1 || version.front() != 1) return false;
    const auto scalar = key.der(4);
    if (scalar.size() != 32) return false;
    if (!key.empty() && key.remaining.front() == 0xa0) {
        reader parameters{key.der(0xa0)};
        if (!std::ranges::equal(parameters.der(6), prime256v1_oid) || !parameters.end()) return false;
    } else if (!pkcs8) {
        return false; // a SEC 1 key must name its curve
    }
    if (!key.empty()) key.der(0xa1); // public key
    if (!key.end()) return false;
    std::ranges::copy(scalar, out.begin());
    return true;
}

// The value of a base64 digit, or -1. Neither a branch nor a table lookup depends on the
// character: PEM text carries private keys.
inline int base64_digit(char character) noexcept {
    const auto c = static_cast<unsigned>(static_cast<unsigned char>(character));
    const auto in = [c](unsigned low, unsigned high) { return 0u - ((((c - low) | (high - c)) >> 31) ^ 1u); };
    const unsigned upper = in('A', 'Z'), lower = in('a', 'z'), digit = in('0', '9'), plus = in('+', '+'), slash = in('/', '/');
    const unsigned value = (upper & (c - 'A')) | (lower & (c - 'a' + 26)) | (digit & (c - '0' + 52)) | (plus & 62u) | (slash & 63u);
    const unsigned valid = upper | lower | digit | plus | slash;
    return static_cast<int>((value & valid) | ~valid);
}

// Decodes the body of a PEM block, `source` starting just after its BEGIN line, up to and
// including its END line. Returns false on a malformed block. The decoding of the base64 digits is
// constant time; the layout (line breaks, padding) is not secret.
inline bool pem_body(std::string_view& source, std::string_view label, std::vector<byte>& decoded) {
    constexpr std::string_view whitespace = " \r\n\t";
    const std::string end = "-----END " + std::string(label) + "-----";
    const auto stop = source.find(end);
    if (stop == source.npos) return false;
    decoded.reserve(stop / 4 * 3 + 3);
    unsigned bits = 0, count = 0, padding = 0;
    for (const auto character : source.substr(0, stop)) {
        if (whitespace.find(character) != whitespace.npos) continue;
        if (character == '=') {
            ++padding;
            continue;
        }
        const int digit = base64_digit(character);
        if (digit < 0 || padding) return false;
        bits = (bits << 6) | static_cast<unsigned>(digit);
        count += 6;
        if (count >= 8) {
            count -= 8;
            decoded.push_back(static_cast<byte>(bits >> count));
        }
    }
    if (decoded.empty() || count != 2 * padding || padding > 2 || (bits & ((1u << count) - 1)) != 0) return false;
    source.remove_prefix(stop + end.size());
    return true;
}

// Decodes the next PEM block with the given label. Returns false on a malformed block, or on text
// other than whitespace before it; `found` is false when only whitespace remains.
inline bool pem_block(std::string_view& source, std::string_view label, std::vector<byte>& decoded, bool& found) {
    decoded.clear();
    found = false;
    const auto first = source.find_first_not_of(" \r\n\t");
    if (first == source.npos) return true;
    source.remove_prefix(first);
    const std::string begin = "-----BEGIN " + std::string(label) + "-----";
    if (!source.starts_with(begin)) return false;
    source.remove_prefix(begin.size());
    if (!pem_body(source, label, decoded)) return false;
    found = true;
    return true;
}

// Decodes the next PEM block with the given label anywhere in `source`, skipping the text before
// it (the comments of a CA bundle, blocks of other types), as OpenSSL does when it reads a bundle.
// Returns false on a malformed block; `found` is false when no such block remains.
inline bool next_pem_block(std::string_view& source, std::string_view label, std::vector<byte>& decoded, bool& found) {
    decoded.clear();
    found = false;
    const std::string begin = "-----BEGIN " + std::string(label) + "-----";
    const auto at = source.find(begin);
    if (at == source.npos) {
        source = {};
        return true;
    }
    source.remove_prefix(at + begin.size());
    if (!pem_body(source, label, decoded)) return false;
    found = true;
    return true;
}

// Reads a whole file of at most `limit` bytes (hosted).
inline bool read_file(const std::filesystem::path& path, std::size_t limit, std::string& contents) {
    std::ifstream file(path, std::ios::binary);
    if (!file) return false;
    contents.resize(limit + 1);
    file.read(contents.data(), static_cast<std::streamsize>(contents.size()));
    if (!file.eof() || file.bad()) return false;
    contents.resize(static_cast<std::size_t>(file.gcount()));
    return true;
}

struct wipe_on_exit {
    std::vector<byte>& bytes;
    ~wipe_on_exit() { wipe(bytes.data(), bytes.size()); }
};

inline std::shared_ptr<const identity> make_identity(std::span<const std::vector<byte>> chain, view key_der, bool pkcs8,
                                                     std::error_code& ec) {
    ec = make_error_code(errc::invalid_credentials);
    if (chain.empty() || chain.size() > 16) return nullptr;
    auto result = std::make_shared<identity>();
    if (!private_key(key_der, pkcs8, result->key)) return nullptr;
    auto scalar = decode(result->key);
    if (!p256_order::valid_scalar(scalar)) {
        wipe(scalar.data(), sizeof(scalar));
        return nullptr;
    }
    const auto [x, y] = p256_base(scalar);
    wipe(scalar.data(), sizeof(scalar));
    std::array<byte, 64> point;
    std::ranges::copy(encode(x), point.begin());
    std::ranges::copy(encode(y), point.begin() + 32);
    if (!std::ranges::equal(p256_public_key(certificate_public_key(chain.front())), point)) return nullptr;
    std::size_t total = 0;
    for (const auto& certificate : chain) {
        if (certificate.empty() || certificate.size() > 0xffff || certificate_public_key(certificate).empty()) return nullptr;
        total += 3 + certificate.size() + 2;
    }
    // Certificate message (RFC 8446 §4.4.2): empty request context, then the entries.
    auto& m = result->certificate_message;
    m.reserve(4 + 1 + 3 + total);
    const auto put = [&m](std::size_t value, unsigned width) {
        while (width) m.push_back(static_cast<byte>(value >> (8 * --width)));
    };
    m.push_back(11);
    put(1 + 3 + total, 3);
    m.push_back(0);
    put(total, 3);
    for (const auto& certificate : chain) {
        put(certificate.size(), 3);
        m.insert(m.end(), certificate.begin(), certificate.end());
        put(0, 2); // CertificateEntry extensions
    }
    result->leaf = chain.front();
    ec.clear();
    return result;
}

} // namespace detail

class credentials {
public:
    // From PEM text: a chain of CERTIFICATE blocks (leaf first) and one unencrypted PRIVATE KEY
    // (PKCS#8) or EC PRIVATE KEY (SEC 1) block for a P-256 key. Whitespace around blocks is
    // accepted; anything else is refused.
    static credentials from_pem(std::string_view chain_pem, std::string_view key_pem, std::error_code& ec) {
        std::vector<std::vector<detail::byte>> chain;
        std::vector<detail::byte> key;
        detail::wipe_on_exit erase{key};
        ec = make_error_code(errc::invalid_credentials);
        if (chain_pem.size() > detail::max_credential_bytes || key_pem.size() > detail::max_credential_bytes) return {};
        bool found = true;
        while (found) {
            std::vector<detail::byte> certificate;
            if (!detail::pem_block(chain_pem, "CERTIFICATE", certificate, found)) return {};
            if (found) chain.push_back(std::move(certificate));
        }
        const auto start = key_pem.find_first_not_of(" \r\n\t");
        const bool pkcs8 = start != key_pem.npos && key_pem.substr(start).starts_with("-----BEGIN PRIVATE KEY-----");
        if (!detail::pem_block(key_pem, pkcs8 ? "PRIVATE KEY" : "EC PRIVATE KEY", key, found) || !found) return {};
        if (key_pem.find_first_not_of(" \r\n\t") != key_pem.npos) return {}; // extra key material
        return credentials(detail::make_identity(chain, key, pkcs8, ec));
    }
#if defined(__cpp_exceptions) || defined(_CPPUNWIND) // the throwing overloads need exceptions
    static credentials from_pem(std::string_view chain_pem, std::string_view key_pem) {
        std::error_code ec;
        auto c = from_pem(chain_pem, key_pem, ec);
        if (ec) throw std::system_error(ec, "tls::credentials::from_pem");
        return c;
    }
#endif

    // From DER: the certificates (leaf first) and a PKCS#8 or SEC 1 private key.
    static credentials from_der(std::span<const std::span<const std::byte>> chain, std::span<const std::byte> key,
                                std::error_code& ec) {
        std::vector<std::vector<detail::byte>> certificates;
        for (auto c : chain) {
            const auto* p = reinterpret_cast<const detail::byte*>(c.data());
            certificates.emplace_back(p, p + c.size());
        }
        const detail::view key_der{reinterpret_cast<const detail::byte*>(key.data()), key.size()};
        // PKCS#8 starts with version 0 (INTEGER 0), SEC 1 with version 1.
        detail::reader probe{key_der};
        detail::reader body{probe.der(0x30)};
        const auto version = body.der(2);
        const bool pkcs8 = version.size() == 1 && version.front() == 0;
        return credentials(detail::make_identity(certificates, key_der, pkcs8, ec));
    }
#if defined(__cpp_exceptions) || defined(_CPPUNWIND) // the throwing overloads need exceptions
    static credentials from_der(std::span<const std::span<const std::byte>> chain, std::span<const std::byte> key) {
        std::error_code ec;
        auto c = from_der(chain, key, ec);
        if (ec) throw std::system_error(ec, "tls::credentials::from_der");
        return c;
    }
#endif

    // Hosted convenience: reads two PEM files (each at most 256 KiB).
    static credentials from_pem_files(const std::filesystem::path& chain, const std::filesystem::path& key,
                                      std::error_code& ec) {
        std::string chain_pem, key_pem;
        struct erase {
            std::string& s;
            ~erase() { detail::wipe(s.data(), s.size()); }
        } erase_key{key_pem};
        if (!detail::read_file(chain, detail::max_credential_bytes, chain_pem) ||
            !detail::read_file(key, detail::max_credential_bytes, key_pem)) {
            ec = make_error_code(errc::invalid_credentials);
            return {};
        }
        return from_pem(chain_pem, key_pem, ec);
    }
#if defined(__cpp_exceptions) || defined(_CPPUNWIND) // the throwing overloads need exceptions
    static credentials from_pem_files(const std::filesystem::path& chain, const std::filesystem::path& key) {
        std::error_code ec;
        auto c = from_pem_files(chain, key, ec);
        if (ec) throw std::system_error(ec, "tls::credentials::from_pem_files");
        return c;
    }
#endif

    credentials() = default; // empty: no identity
    explicit operator bool() const noexcept { return identity_ != nullptr; }

    // DER of the leaf certificate (empty if no identity).
    std::span<const std::byte> leaf_certificate() const noexcept {
        if (!identity_) return {};
        return std::as_bytes(std::span(identity_->leaf));
    }

    // Implementation detail used by the engines.
    const std::shared_ptr<const detail::identity>& native() const noexcept { return identity_; }

private:
    explicit credentials(std::shared_ptr<const detail::identity> id) noexcept : identity_(std::move(id)) {}

    std::shared_ptr<const detail::identity> identity_;
};

// [net.tls.certificate] -- one X.509 certificate (DER), for instance a server certificate a client
// pins (security_parameters::pinned_server_certificate). The loader checks the DER structure only.
// An immutable, cheap-to-copy value.
class certificate {
public:
    // From PEM text holding exactly one CERTIFICATE block.
    static certificate from_pem(std::string_view pem, std::error_code& ec) {
        ec = make_error_code(errc::invalid_credentials);
        if (pem.size() > detail::max_credential_bytes) return {};
        std::vector<detail::byte> der, extra;
        bool found = false;
        if (!detail::pem_block(pem, "CERTIFICATE", der, found) || !found) return {};
        if (!detail::pem_block(pem, "CERTIFICATE", extra, found) || found) return {}; // more than one
        return make(std::move(der), ec);
    }
#if defined(__cpp_exceptions) || defined(_CPPUNWIND) // the throwing overloads need exceptions
    static certificate from_pem(std::string_view pem) {
        std::error_code ec;
        auto c = from_pem(pem, ec);
        if (ec) throw std::system_error(ec, "tls::certificate::from_pem");
        return c;
    }
#endif
    // Every CERTIFICATE block of a PEM text, in order: a CA bundle, a private CA chain. The text
    // outside CERTIFICATE blocks (comments, blocks of other types) is ignored, as OpenSSL does.
    // Fails with invalid_credentials if there is no block, if one is malformed, or if the text is
    // larger than max_bundle_bytes (a system bundle holds some 150 roots in about 200 KiB).
    static constexpr std::size_t max_bundle_bytes = 4 * 1024 * 1024;
    static std::vector<certificate> all_from_pem(std::string_view pem, std::error_code& ec) {
        ec = make_error_code(errc::invalid_credentials);
        if (pem.size() > max_bundle_bytes) return {};
        std::vector<certificate> result;
        for (;;) {
            std::vector<detail::byte> der;
            bool found = false;
            if (!detail::next_pem_block(pem, "CERTIFICATE", der, found)) break;
            if (!found) {
                if (result.empty()) break;
                ec.clear();
                return result;
            }
            std::error_code certificate_ec;
            auto c = make(std::move(der), certificate_ec);
            if (certificate_ec) break;
            result.push_back(std::move(c));
        }
        return {}; // no block, or a malformed one: ec is still invalid_credentials
    }
#if defined(__cpp_exceptions) || defined(_CPPUNWIND) // the throwing overloads need exceptions
    static std::vector<certificate> all_from_pem(std::string_view pem) {
        std::error_code ec;
        auto c = all_from_pem(pem, ec);
        if (ec) throw std::system_error(ec, "tls::certificate::all_from_pem");
        return c;
    }
#endif
    // Hosted convenience: every certificate of a PEM file of at most max_bundle_bytes.
    static std::vector<certificate> all_from_pem_file(const std::filesystem::path& path, std::error_code& ec) {
        std::string text;
        if (!detail::read_file(path, max_bundle_bytes, text)) {
            ec = make_error_code(errc::invalid_credentials);
            return {};
        }
        return all_from_pem(text, ec);
    }
#if defined(__cpp_exceptions) || defined(_CPPUNWIND) // the throwing overloads need exceptions
    static std::vector<certificate> all_from_pem_file(const std::filesystem::path& path) {
        std::error_code ec;
        auto c = all_from_pem_file(path, ec);
        if (ec) throw std::system_error(ec, "tls::certificate::all_from_pem_file");
        return c;
    }
#endif

    static certificate from_der(std::span<const std::byte> der, std::error_code& ec) {
        const auto* p = reinterpret_cast<const detail::byte*>(der.data());
        return make(std::vector<detail::byte>(p, p + der.size()), ec);
    }
#if defined(__cpp_exceptions) || defined(_CPPUNWIND) // the throwing overloads need exceptions
    static certificate from_der(std::span<const std::byte> der) {
        std::error_code ec;
        auto c = from_der(der, ec);
        if (ec) throw std::system_error(ec, "tls::certificate::from_der");
        return c;
    }
#endif

    certificate() = default; // empty
    explicit operator bool() const noexcept { return der_ != nullptr; }

    // The certificate (DER), and its SubjectPublicKeyInfo inside it; empty for an empty object.
    std::span<const std::byte> der() const noexcept {
        if (!der_) return {};
        return std::as_bytes(std::span(*der_));
    }
    std::span<const std::byte> public_key_info() const noexcept {
        if (!der_) return {};
        return std::as_bytes(detail::certificate_public_key(*der_));
    }

private:
    static certificate make(std::vector<detail::byte> der, std::error_code& ec) {
        ec = make_error_code(errc::invalid_credentials);
        if (der.empty() || der.size() > 0xffff || detail::certificate_public_key(der).empty()) return {};
        certificate c;
        c.der_ = std::make_shared<const std::vector<detail::byte>>(std::move(der));
        ec.clear();
        return c;
    }

    std::shared_ptr<const std::vector<detail::byte>> der_;
};

} // namespace stdnet::inline STDNET_CONFIG_NAMESPACE::tls
