// SPDX-License-Identifier: Apache-2.0 WITH LLVM-exception
// [net.tls] -- RSA signature verification (RFC 8017) for the built-in engine (#51): RSASSA-PSS with
// SHA-256 and MGF1-SHA-256 (rsa_pss_rsae_sha256, the CertificateVerify of an RSA server) and
// RSASSA-PKCS1-v1_5 with SHA-256 (rsa_pkcs1_sha256, the signatures of certificates).
//
// Verification handles public data only (the key, the message, the signature), so this code is
// not constant time. It never allocates: moduli of 2048 to 4096 bits, in fixed arrays of 32-bit
// limbs, and a Montgomery exponentiation with the public exponent.
#pragma once

#include "wire.hpp"

#include <algorithm>
#include <array>
#include <bit>
#include <cstddef>
#include <cstdint>

namespace stdnet::inline STDNET_CONFIG_NAMESPACE::tls::detail::rsa {

inline constexpr std::size_t min_bits = 2048, max_bits = 4096;
inline constexpr std::size_t max_limbs = max_bits / 32, max_bytes = max_bits / 8;
using limbs = std::array<std::uint32_t, max_limbs>;

// 1.2.840.113549.1.1.1
inline constexpr std::array<byte, 9> rsa_encryption_oid{0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x01};

struct public_key {
    limbs n{};             // the modulus, little-endian limbs
    limbs rr{};            // R^2 mod n, R = 2^(32 * size)
    std::size_t size = 0;  // limbs in use
    std::size_t bits = 0;  // of the modulus
    std::uint32_t e = 0;   // the public exponent
    std::uint32_t n0 = 0;  // -n^-1 mod 2^32
    std::size_t bytes() const noexcept { return (bits + 7) / 8; }
};

namespace impl {

inline int compare(const std::uint32_t* a, const std::uint32_t* b, std::size_t size) noexcept {
    for (std::size_t i = size; i-- != 0;)
        if (a[i] != b[i]) return a[i] < b[i] ? -1 : 1;
    return 0;
}
inline void subtract(std::uint32_t* a, const std::uint32_t* b, std::size_t size) noexcept {
    std::uint64_t borrow = 0;
    for (std::size_t i = 0; i != size; ++i) {
        const auto d = std::uint64_t{a[i]} - b[i] - borrow;
        a[i] = static_cast<std::uint32_t>(d);
        borrow = d >> 63;
    }
}

// out = a * b / R mod n (CIOS). a, b < n.
inline void multiply(const public_key& k, const std::uint32_t* a, const std::uint32_t* b, std::uint32_t* out) noexcept {
    const auto s = k.size;
    std::array<std::uint32_t, max_limbs + 2> t{};
    for (std::size_t i = 0; i != s; ++i) {
        std::uint64_t carry = 0;
        for (std::size_t j = 0; j != s; ++j) {
            carry += std::uint64_t{a[j]} * b[i] + t[j];
            t[j] = static_cast<std::uint32_t>(carry);
            carry >>= 32;
        }
        carry += t[s];
        t[s] = static_cast<std::uint32_t>(carry);
        t[s + 1] = static_cast<std::uint32_t>(carry >> 32);
        const std::uint32_t m = t[0] * k.n0;
        carry = (std::uint64_t{m} * k.n[0] + t[0]) >> 32;
        for (std::size_t j = 1; j != s; ++j) {
            carry += std::uint64_t{m} * k.n[j] + t[j];
            t[j - 1] = static_cast<std::uint32_t>(carry);
            carry >>= 32;
        }
        carry += t[s];
        t[s - 1] = static_cast<std::uint32_t>(carry);
        t[s] = t[s + 1] + static_cast<std::uint32_t>(carry >> 32);
    }
    // t < 2n: one subtraction over the modulus' limbs; its borrow cancels t[s] when it is set.
    if (t[s] != 0 || compare(t.data(), k.n.data(), s) >= 0) subtract(t.data(), k.n.data(), s);
    for (std::size_t i = 0; i != s; ++i) out[i] = t[i];
}

// Big-endian bytes into limbs; false if they do not fit in `size` limbs.
inline bool load(view bytes, std::uint32_t* out, std::size_t size) noexcept {
    for (std::size_t i = 0; i != size; ++i) out[i] = 0;
    for (std::size_t i = 0; i != bytes.size(); ++i) {
        const std::size_t position = bytes.size() - 1 - i; // from the least significant byte
        if (position / 4 >= size) {
            if (bytes[i] != 0) return false;
            continue;
        }
        out[position / 4] |= std::uint32_t{bytes[i]} << (8 * (position % 4));
    }
    return true;
}

} // namespace impl

// RSAPublicKey from the contents of a SubjectPublicKeyInfo (as certificate_public_key returns
// them: rsaEncryption with NULL parameters, then the BIT STRING). False for another
// algorithm, a malformed key, a modulus outside 2048..4096 bits or even, or an exponent that is
// even, below 3 or above 2^32 - 1.
inline bool parse(view public_key_info, public_key& out) noexcept {
    reader spki{public_key_info};
    reader algorithm{spki.der(0x30)};
    const auto bits = spki.der(3);
    if (!spki.end() || !std::ranges::equal(algorithm.der(6), rsa_encryption_oid)) return false;
    const auto parameters = algorithm.der(5);
    if (!algorithm.end() || !parameters.empty() || bits.size() < 2 || bits[0] != 0) return false;
    reader key_der{bits.subspan(1)};
    reader key{key_der.der(0x30)};
    auto modulus = key.der(2);
    auto exponent = key.der(2);
    if (!key_der.end() || !key.end() || modulus.empty() || exponent.empty()) return false;
    if ((modulus[0] & 0x80) || (exponent[0] & 0x80)) return false; // negative
    while (!modulus.empty() && modulus[0] == 0) modulus = modulus.subspan(1);
    while (!exponent.empty() && exponent[0] == 0) exponent = exponent.subspan(1);
    if (modulus.empty() || modulus.size() > max_bytes || exponent.empty() || exponent.size() > 4) return false;
    out = {};
    out.bits = 8 * modulus.size() - static_cast<std::size_t>(std::countl_zero(static_cast<unsigned char>(modulus[0])));
    if (out.bits < min_bits || out.bits > max_bits || (modulus.back() & 1) == 0) return false;
    out.size = (out.bits + 31) / 32;
    impl::load(modulus, out.n.data(), out.size);
    for (const byte b : exponent) out.e = out.e << 8 | b;
    if (out.e < 3 || (out.e & 1) == 0) return false;
    std::uint32_t inverse = 1; // n[0]^-1 mod 2^32 (Newton)
    for (unsigned i = 0; i != 5; ++i) inverse *= 2u - out.n[0] * inverse;
    out.n0 = 0u - inverse;
    // R^2 mod n: 1 doubled 64 * size times modulo n.
    out.rr[0] = 1;
    for (std::size_t i = 0; i != 64 * out.size; ++i) {
        std::uint32_t carry = 0;
        for (std::size_t j = 0; j != out.size; ++j) {
            const std::uint32_t next = out.rr[j] >> 31;
            out.rr[j] = out.rr[j] << 1 | carry;
            carry = next;
        }
        if (carry || impl::compare(out.rr.data(), out.n.data(), out.size) >= 0) impl::subtract(out.rr.data(), out.n.data(), out.size);
    }
    return true;
}

// s^e mod n, big-endian, out.size() == key.bytes(). False if the signature is not key.bytes()
// long or not below n (RFC 8017 §5.2.2).
inline bool public_operation(const public_key& key, view signature, std::span<byte> out) noexcept {
    if (signature.size() != key.bytes() || out.size() != key.bytes()) return false;
    limbs s{}, base{}, acc{}, one{};
    if (!impl::load(signature, s.data(), key.size) || impl::compare(s.data(), key.n.data(), key.size) >= 0) return false;
    impl::multiply(key, s.data(), key.rr.data(), base.data()); // s R
    acc = base;
    for (int i = 31 - std::countl_zero(key.e); i-- > 0;) {
        impl::multiply(key, acc.data(), acc.data(), acc.data());
        if ((key.e >> i) & 1) impl::multiply(key, acc.data(), base.data(), acc.data());
    }
    one[0] = 1;
    impl::multiply(key, acc.data(), one.data(), acc.data()); // out of Montgomery form
    for (std::size_t i = 0; i != out.size(); ++i) {
        const std::size_t position = out.size() - 1 - i;
        out[i] = static_cast<byte>(acc[position / 4] >> (8 * (position % 4)));
    }
    return true;
}

// RSASSA-PSS-VERIFY (RFC 8017 §8.1.2, §9.1.2) with SHA-256, MGF1-SHA-256 and a 32-byte salt (the
// salt length RFC 8446 §4.2.3 requires for rsa_pss_rsae_sha256).
inline bool verify_pss(const public_key& key, const digest& message_hash, view signature) noexcept {
    std::array<byte, max_bytes> m{};
    const auto k = key.bytes();
    if (!public_operation(key, signature, std::span(m).first(k))) return false;
    const std::size_t em_bits = key.bits - 1, em_len = (em_bits + 7) / 8;
    view em = view(m).first(k);
    if (em_len < k) { // modBits - 1 is a multiple of 8: the leading byte is zero
        if (em[0] != 0) return false;
        em = em.subspan(1);
    }
    constexpr std::size_t h_len = 32, s_len = 32;
    if (em_len < h_len + s_len + 2 || em[em_len - 1] != 0xbc) return false;
    const std::size_t db_len = em_len - h_len - 1;
    const auto masked = em.first(db_len);
    const auto h = em.subspan(db_len, h_len);
    const unsigned top_bits = static_cast<unsigned>(8 * em_len - em_bits);
    if (top_bits != 0 && (masked[0] >> (8 - top_bits)) != 0) return false;
    std::array<byte, max_bytes> db{};
    for (std::uint32_t counter = 0, done = 0; done < db_len; ++counter) { // MGF1
        sha256 g;
        g.update(h);
        const std::array<byte, 4> c{static_cast<byte>(counter >> 24), static_cast<byte>(counter >> 16), static_cast<byte>(counter >> 8),
                                    static_cast<byte>(counter)};
        g.update(c);
        const auto block = g.result();
        for (std::size_t i = 0; i != block.size() && done < db_len; ++i, ++done) db[done] = masked[done] ^ block[i];
    }
    if (top_bits != 0) db[0] &= static_cast<byte>(0xff >> top_bits);
    const std::size_t ps_len = em_len - h_len - s_len - 2;
    for (std::size_t i = 0; i != ps_len; ++i)
        if (db[i] != 0) return false;
    if (db[ps_len] != 1) return false;
    sha256 check;
    check.update(std::array<byte, 8>{});
    check.update(message_hash);
    check.update(view(db).subspan(db_len - s_len, s_len));
    return std::ranges::equal(check.result(), h);
}

// RSASSA-PKCS1-V1_5-VERIFY (RFC 8017 §8.2.2) with SHA-256: the encoding is rebuilt and compared
// whole (DigestInfo with NULL parameters).
inline bool verify_pkcs1(const public_key& key, const digest& message_hash, view signature) noexcept {
    constexpr std::array<byte, 19> digest_info{0x30, 0x31, 0x30, 0x0d, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01,
                                               0x65, 0x03, 0x04, 0x02, 0x01, 0x05, 0x00, 0x04, 0x20};
    std::array<byte, max_bytes> m{};
    const auto k = key.bytes();
    if (!public_operation(key, signature, std::span(m).first(k))) return false;
    const std::size_t t_len = digest_info.size() + message_hash.size();
    if (k < t_len + 11) return false;
    if (m[0] != 0 || m[1] != 1) return false;
    const std::size_t ps_end = k - t_len - 1;
    for (std::size_t i = 2; i != ps_end; ++i)
        if (m[i] != 0xff) return false;
    return m[ps_end] == 0 && std::ranges::equal(view(m).subspan(ps_end + 1, digest_info.size()), digest_info) &&
           std::ranges::equal(view(m).subspan(k - message_hash.size(), message_hash.size()), message_hash);
}

} // namespace stdnet::inline STDNET_CONFIG_NAMESPACE::tls::detail::rsa
