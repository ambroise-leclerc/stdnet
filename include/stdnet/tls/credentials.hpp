// SPDX-License-Identifier: Apache-2.0 WITH LLVM-exception
// [net.tls.credentials] -- an identity: a certificate chain and its private key (ECDSA P-256 for
// every engine; RSA and Ed25519 for the engines that support them, #52), or a signer for a P-256
// key held in hardware.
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
#if STDNET_TLS_ENGINE_ID == 2
#include "detail/openssl_key.hpp"
#elif STDNET_TLS_ENGINE_ID == 3
#include "detail/mbedtls_key.hpp"
#endif

#include <cstdint>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <functional>
#include <memory>
#include <span>
#include <string>
#include <string_view>
#include <system_error>
#include <vector>

namespace stdnet::inline STDNET_CONFIG_NAMESPACE::tls {

// The kind of private key of an identity (#52): ECDSA P-256 (every engine), RSA of 2048 bits or
// more (OpenSSL, mbedTLS) and Ed25519 (OpenSSL).
enum class key_type : std::uint8_t { none, ecdsa_p256, rsa, ed25519 };

// A P-256 key that never leaves a secure element, an HSM or a TPM (#52): the signer signs a
// SHA-256 digest with ECDSA and writes r || s (32 bytes each, big-endian), or returns false. The
// handshake calls it synchronously, on the thread that drives the connection, once per handshake
// that presents the identity: it should not block for long. The built-in engine only.
using p256_signer = std::function<bool(std::span<const std::byte, 32> digest, std::span<std::byte, 64> signature)>;

namespace detail {

inline constexpr std::array<byte, 7> ec_public_key_oid{0x2a, 0x86, 0x48, 0xce, 0x3d, 2, 1};
inline constexpr std::array<byte, 8> prime256v1_oid{0x2a, 0x86, 0x48, 0xce, 0x3d, 3, 1, 7};
inline constexpr std::array<byte, 3> ed25519_oid{0x2b, 0x65, 0x70}; // 1.3.101.112

struct identity {
    std::vector<byte> certificate_message; // the TLS Certificate handshake message, built once
    std::vector<byte> leaf;                // DER of the leaf certificate
    secret<> key{};                        // ECDSA P-256
    key_type type = key_type::ecdsa_p256;
    std::vector<byte> key_der; // RSA, Ed25519: the PKCS#8 PrivateKeyInfo, for the engine's library
    p256_signer signer;        // a P-256 key held in hardware: `key` is unused
    identity() = default;
    identity(const identity&) = delete;
    identity& operator=(const identity&) = delete;
    ~identity() { wipe(key_der.data(), key_der.size()); }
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

// An INTEGER's magnitude (leading zeros removed); empty for a negative or malformed one.
inline view unsigned_integer(view value) noexcept {
    if (value.empty() || (value[0] & 0x80)) return {};
    while (value.size() > 1 && value[0] == 0) value = value.subspan(1);
    return value;
}

// A private key of any supported type (#52).
struct parsed_key {
    key_type type = key_type::none;
    secret<> ec{};          // ECDSA P-256
    std::vector<byte> der;  // RSA, Ed25519: PKCS#8 PrivateKeyInfo
    view rsa_modulus() const noexcept {
        reader info{der};
        reader body{info.der(0x30)};
        body.der(2);
        body.der(0x30);
        reader key_der{body.der(4)};
        reader key{key_der.der(0x30)};
        key.der(2); // version
        return unsigned_integer(key.der(2));
    }
    ~parsed_key() { wipe(der.data(), der.size()); }
};

// RSAPrivateKey (PKCS#1): version 0, then n, e, d, p, q, dp, dq, qinv. Checks the structure.
inline bool rsa_private_key(view input) noexcept {
    reader source{input};
    reader key{source.der(0x30)};
    const auto version = key.der(2);
    if (!source.end() || version.size() != 1 || version[0] != 0) return false;
    for (unsigned i = 0; i != 8; ++i)
        if (unsigned_integer(key.der(2)).empty()) return false;
    return key.end();
}

// A PKCS#8 PrivateKeyInfo, a SEC 1 ECPrivateKey or a PKCS#1 RSAPrivateKey, told apart by their
// structure (#52). A PKCS#1 key is rewrapped as PKCS#8, the form the engines' libraries read.
inline bool parse_private_key(view input, parsed_key& out) {
    reader source{input};
    reader body{source.der(0x30)};
    if (!source.end()) return false;
    const auto version = body.der(2);
    if (!body.ok() || version.size() != 1 || body.empty()) return false;
    if (version[0] == 1) { // SEC 1
        out.type = key_type::ecdsa_p256;
        return private_key(input, false, out.ec);
    }
    if (version[0] != 0) return false;
    if (body.remaining[0] == 2) { // PKCS#1: n follows the version
        if (!rsa_private_key(input)) return false;
        constexpr std::array<byte, 15> algorithm{0x30, 0x0d, 0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x01, 0x05, 0x00};
        const auto put_length = [](std::vector<byte>& v, std::size_t n) {
            if (n < 128) {
                v.push_back(static_cast<byte>(n));
            } else if (n < 256) {
                v.insert(v.end(), {0x81, static_cast<byte>(n)});
            } else if (n < 65536) {
                v.insert(v.end(), {0x82, static_cast<byte>(n >> 8), static_cast<byte>(n)});
            } else {
                v.insert(v.end(), {0x83, static_cast<byte>(n >> 16), static_cast<byte>(n >> 8), static_cast<byte>(n)});
            }
        };
        std::vector<byte> inner{0x02, 0x01, 0x00};
        inner.insert(inner.end(), algorithm.begin(), algorithm.end());
        inner.push_back(0x04);
        put_length(inner, input.size());
        inner.insert(inner.end(), input.begin(), input.end());
        out.der.clear();
        out.der.push_back(0x30);
        put_length(out.der, inner.size());
        out.der.insert(out.der.end(), inner.begin(), inner.end());
        wipe(inner.data(), inner.size());
        out.type = key_type::rsa;
        return true;
    }
    reader algorithm{body.der(0x30)};
    const auto oid = algorithm.der(6);
    if (std::ranges::equal(oid, ec_public_key_oid)) {
        out.type = key_type::ecdsa_p256;
        return private_key(input, true, out.ec);
    }
    const auto key = body.der(4); // attributes and a public key may follow
    if (!body.ok()) return false;
    if (std::ranges::equal(oid, rsa::rsa_encryption_oid)) {
        if (!algorithm.der(5).empty() || !algorithm.end() || !rsa_private_key(key)) return false;
        out.type = key_type::rsa;
    } else if (std::ranges::equal(oid, ed25519_oid)) {
        reader seed{key};
        if (!algorithm.end() || seed.der(4).size() != 32 || !seed.end()) return false;
        out.type = key_type::ed25519;
    } else {
        return false;
    }
    out.der.assign(input.begin(), input.end());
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

// Decrypts an EncryptedPrivateKeyInfo (PKCS#8 with PBES2, #52) into a PKCS#8, SEC 1 or PKCS#1 key.
// The built-in engine has no decryption of its own: the configured engine's library decrypts
// (OpenSSL or mbedTLS, called directly), else the one whose engine header the program includes
// (registered during dynamic initialisation).
using key_decryptor = bool (*)(view encrypted, std::string_view passphrase, std::vector<byte>& out);
inline key_decryptor& encrypted_key_decryptor() noexcept {
    static key_decryptor decryptor = nullptr;
    return decryptor;
}
inline key_decryptor configured_key_decryptor() noexcept {
#if STDNET_TLS_ENGINE_ID == 2
    return &openssl_decrypt_key;
#elif STDNET_TLS_ENGINE_ID == 3
    return &mbedtls_decrypt_key;
#else
    return encrypted_key_decryptor();
#endif
}

// The label of the first PEM block ("PRIVATE KEY", "EC PRIVATE KEY", ...), empty if none.
inline std::string_view pem_label(std::string_view text) noexcept {
    constexpr std::string_view begin = "-----BEGIN ";
    const auto start = text.find_first_not_of(" \r\n\t");
    if (start == text.npos || !text.substr(start).starts_with(begin)) return {};
    const auto label = text.substr(start + begin.size());
    const auto end = label.find("-----");
    return end == label.npos ? std::string_view{} : label.substr(0, end);
}

// ECDSA P-256 signature of an identity (#52): its key, or its hardware signer (r || s, DER-encoded
// here). False if the signer fails.
inline bool sign_with(const identity& id, const digest& message_hash, der_signature& out) {
    if (!id.signer) {
        out = sign(id.key, message_hash);
        return true;
    }
    std::array<std::byte, 64> rs{};
    if (!id.signer(std::as_bytes(std::span<const byte, 32>(message_hash)), std::span<std::byte, 64>(rs))) return false;
    std::array<byte, 32> r, s;
    std::memcpy(r.data(), rs.data(), 32);
    std::memcpy(s.data(), rs.data() + 32, 32);
    out = der_encode_signature(r, s);
    return true;
}

// The certificate's key matches the private key: the P-256 point of the scalar, or the RSA modulus
// (#52). An Ed25519 pair is checked by the engine that loads it (no Ed25519 arithmetic here): the
// certificate must carry an Ed25519 key.
inline bool key_matches(view certificate, const parsed_key& key) {
    const auto info = certificate_public_key(certificate);
    if (key.type == key_type::ecdsa_p256) {
        auto scalar = decode(key.ec);
        if (!p256_order::valid_scalar(scalar)) {
            wipe(scalar.data(), sizeof(scalar));
            return false;
        }
        const auto [x, y] = p256_base(scalar);
        wipe(scalar.data(), sizeof(scalar));
        std::array<byte, 64> point;
        std::ranges::copy(encode(x), point.begin());
        std::ranges::copy(encode(y), point.begin() + 32);
        return std::ranges::equal(p256_public_key(info), point);
    }
    reader spki{info};
    reader algorithm{spki.der(0x30)};
    const auto oid = algorithm.der(6);
    const auto bits = spki.der(3);
    if (!spki.end() || bits.size() < 2 || bits[0] != 0) return false;
    if (key.type == key_type::ed25519) return std::ranges::equal(oid, ed25519_oid) && algorithm.end() && bits.size() == 33;
    if (key.type != key_type::rsa || !std::ranges::equal(oid, rsa::rsa_encryption_oid)) return false;
    reader public_der{bits.subspan(1)};
    reader public_key{public_der.der(0x30)};
    const auto n = unsigned_integer(public_key.der(2));
    if (!public_key.ok() || n.empty() || 8 * n.size() - static_cast<std::size_t>(std::countl_zero(static_cast<unsigned char>(n[0]))) < 2048)
        return false; // RSA keys of 2048 bits and more
    return std::ranges::equal(n, key.rsa_modulus());
}

// With a signer (a key held in hardware), the key is not checked here: from_signer has checked a
// signature of the signer against the leaf's key.
inline std::shared_ptr<const identity> make_identity(std::span<const std::vector<byte>> chain, parsed_key& key, std::error_code& ec,
                                                     p256_signer signer = {}) {
    ec = make_error_code(errc::invalid_credentials);
    if (chain.empty() || chain.size() > 16 || key.type == key_type::none) return nullptr;
    if (!signer && !key_matches(chain.front(), key)) return nullptr;
    auto result = std::make_shared<identity>();
    result->type = key.type;
    result->key = key.ec;
    result->key_der = std::move(key.der);
    result->signer = std::move(signer);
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
    // From PEM text: a chain of CERTIFICATE blocks (leaf first) and one PRIVATE KEY (PKCS#8: P-256,
    // RSA or Ed25519, #52), EC PRIVATE KEY (SEC 1) or RSA PRIVATE KEY (PKCS#1) block, or an
    // ENCRYPTED PRIVATE KEY (PKCS#8, PBES2) with its passphrase, which needs the OpenSSL or mbedTLS
    // engine's header (it decrypts with that library). Whitespace around blocks is accepted;
    // anything else is refused.
    static credentials from_pem(std::string_view chain_pem, std::string_view key_pem, std::error_code& ec) {
        return from_pem(chain_pem, key_pem, {}, ec);
    }
    static credentials from_pem(std::string_view chain_pem, std::string_view key_pem, std::string_view passphrase,
                                std::error_code& ec) {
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
        const auto label = detail::pem_label(key_pem);
        if (label != "PRIVATE KEY" && label != "EC PRIVATE KEY" && label != "RSA PRIVATE KEY" && label != "ENCRYPTED PRIVATE KEY")
            return {};
        const std::string type(label);
        if (!detail::pem_block(key_pem, type, key, found) || !found) return {};
        if (key_pem.find_first_not_of(" \r\n\t") != key_pem.npos) return {}; // extra key material
        detail::parsed_key parsed;
        if (type == "ENCRYPTED PRIVATE KEY") {
            const auto decrypt = detail::configured_key_decryptor();
            std::vector<detail::byte> plain;
            detail::wipe_on_exit erase_plain{plain};
            if (!decrypt || passphrase.empty() || !decrypt(key, passphrase, plain) || !detail::parse_private_key(plain, parsed)) return {};
        } else if (!detail::parse_private_key(key, parsed)) {
            return {};
        }
        return credentials(detail::make_identity(chain, parsed, ec));
    }
#if defined(__cpp_exceptions) || defined(_CPPUNWIND) // the throwing overloads need exceptions
    static credentials from_pem(std::string_view chain_pem, std::string_view key_pem) {
        std::error_code ec;
        auto c = from_pem(chain_pem, key_pem, ec);
        if (ec) throw std::system_error(ec, "tls::credentials::from_pem");
        return c;
    }
    static credentials from_pem(std::string_view chain_pem, std::string_view key_pem, std::string_view passphrase) {
        std::error_code ec;
        auto c = from_pem(chain_pem, key_pem, passphrase, ec);
        if (ec) throw std::system_error(ec, "tls::credentials::from_pem");
        return c;
    }
#endif

    // A P-256 key held in hardware (#52): the chain (PEM, leaf first) and a signer. The signer is
    // called once here, on a fixed digest, and its signature checked with the leaf's key: a signer
    // of another key is refused (invalid_credentials). The built-in engine only.
    static credentials from_signer(std::string_view chain_pem, p256_signer signer, std::error_code& ec) {
        ec = make_error_code(errc::invalid_credentials);
        std::vector<std::vector<detail::byte>> chain;
        bool found = true;
        if (!signer || chain_pem.size() > detail::max_credential_bytes) return {};
        while (found) {
            std::vector<detail::byte> certificate;
            if (!detail::pem_block(chain_pem, "CERTIFICATE", certificate, found)) return {};
            if (found) chain.push_back(std::move(certificate));
        }
        if (chain.empty() || chain.size() > 16) return {};
        const auto point = detail::p256_public_key(detail::certificate_public_key(chain.front()));
        if (point.size() != 64) return {};
        const auto probe = detail::hash(detail::bytes("stdnet: a probe of the hardware signer"));
        std::array<std::byte, 64> rs{};
        if (!signer(std::as_bytes(std::span<const detail::byte, 32>(probe)), std::span<std::byte, 64>(rs))) return {};
        std::array<detail::byte, 32> r, s;
        std::memcpy(r.data(), rs.data(), 32);
        std::memcpy(s.data(), rs.data() + 32, 32);
        const auto signature = detail::der_encode_signature(r, s);
        if (!detail::verify_signature(std::span<const detail::byte, 64>(point.data(), 64), probe, signature.span())) return {};
        detail::parsed_key hardware;
        hardware.type = key_type::ecdsa_p256; // no scalar: the signer holds it
        return credentials(detail::make_identity(chain, hardware, ec, std::move(signer)));
    }
#if defined(__cpp_exceptions) || defined(_CPPUNWIND) // the throwing overloads need exceptions
    static credentials from_signer(std::string_view chain_pem, p256_signer signer) {
        std::error_code ec;
        auto c = from_signer(chain_pem, std::move(signer), ec);
        if (ec) throw std::system_error(ec, "tls::credentials::from_signer");
        return c;
    }
#endif

    // From DER: the certificates (leaf first) and a PKCS#8, SEC 1 or PKCS#1 private key.
    static credentials from_der(std::span<const std::span<const std::byte>> chain, std::span<const std::byte> key,
                                std::error_code& ec) {
        std::vector<std::vector<detail::byte>> certificates;
        for (auto c : chain) {
            const auto* p = reinterpret_cast<const detail::byte*>(c.data());
            certificates.emplace_back(p, p + c.size());
        }
        const detail::view key_der{reinterpret_cast<const detail::byte*>(key.data()), key.size()};
        detail::parsed_key parsed;
        if (!detail::parse_private_key(key_der, parsed)) {
            ec = make_error_code(errc::invalid_credentials);
            return {};
        }
        return credentials(detail::make_identity(certificates, parsed, ec));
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
    // The kind of key (#52); none for empty credentials.
    key_type key() const noexcept { return identity_ ? identity_->type : key_type::none; }
    // Whether the key is held in hardware, behind a signer (#52).
    bool hardware_signer() const noexcept { return identity_ && static_cast<bool>(identity_->signer); }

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
