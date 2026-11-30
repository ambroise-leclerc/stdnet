// SPDX-License-Identifier: Apache-2.0 WITH LLVM-exception
// [net.tls] -- AES-128-GCM (FIPS 197, NIST SP 800-38D) for TLS_AES_128_GCM_SHA256 (#50), constant
// time without tables.
//
// AES is bitsliced on 32-bit words, two blocks at a time (the structure of BearSSL's aes_ct: the
// Boyar-Peralta S-box circuit, 113 gates, and the orthogonalisation that moves bits into place):
// no secret-indexed table, no branch on data, no multiplication. GHASH multiplies in GF(2^128)
// bit by bit with masks (Shoup's tables would be indexed by secret-dependent values). Both are
// slower than table-based code and than AES-NI / PCLMULQDQ, which a later change may add behind
// the same functions; the record layer's throughput with this suite is therefore lower than with
// ChaCha20-Poly1305, which stays the built-in engine's first choice. No allocation, no exception.
#pragma once

#include "field.hpp"

#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
#include <span>

namespace stdnet::inline STDNET_CONFIG_NAMESPACE::tls::detail {

namespace aes {

inline std::uint32_t load32le(const byte* p) noexcept {
    return std::uint32_t{p[0]} | std::uint32_t{p[1]} << 8 | std::uint32_t{p[2]} << 16 | std::uint32_t{p[3]} << 24;
}
inline void store32le(byte* p, std::uint32_t x) noexcept {
    p[0] = static_cast<byte>(x);
    p[1] = static_cast<byte>(x >> 8);
    p[2] = static_cast<byte>(x >> 16);
    p[3] = static_cast<byte>(x >> 24);
}

// The S-box on eight bitsliced words (Boyar-Peralta).
inline void sbox(std::uint32_t* q) noexcept {
    const std::uint32_t x0 = q[7], x1 = q[6], x2 = q[5], x3 = q[4], x4 = q[3], x5 = q[2], x6 = q[1], x7 = q[0];
    // Top linear transformation.
    const std::uint32_t y14 = x3 ^ x5, y13 = x0 ^ x6, y9 = x0 ^ x3, y8 = x0 ^ x5, t0 = x1 ^ x2, y1 = t0 ^ x7, y4 = y1 ^ x3,
                        y12 = y13 ^ y14, y2 = y1 ^ x0, y5 = y1 ^ x6, y3 = y5 ^ y8, t1 = x4 ^ y12, y15 = t1 ^ x5, y20 = t1 ^ x1,
                        y6 = y15 ^ x7, y10 = y15 ^ t0, y11 = y20 ^ y9, y7 = x7 ^ y11, y17 = y10 ^ y11, y19 = y10 ^ y8,
                        y16 = t0 ^ y11, y21 = y13 ^ y16, y18 = x0 ^ y16;
    // Non-linear section.
    const std::uint32_t t2 = y12 & y15, t3 = y3 & y6, t4 = t3 ^ t2, t5 = y4 & x7, t6 = t5 ^ t2, t7 = y13 & y16, t8 = y5 & y1,
                        t9 = t8 ^ t7, t10 = y2 & y7, t11 = t10 ^ t7, t12 = y9 & y11, t13 = y14 & y17, t14 = t13 ^ t12,
                        t15 = y8 & y10, t16 = t15 ^ t12, t17 = t4 ^ t14, t18 = t6 ^ t16, t19 = t9 ^ t14, t20 = t11 ^ t16,
                        t21 = t17 ^ y20, t22 = t18 ^ y19, t23 = t19 ^ y21, t24 = t20 ^ y18;
    const std::uint32_t t25 = t21 ^ t22, t26 = t21 & t23, t27 = t24 ^ t26, t28 = t25 & t27, t29 = t28 ^ t22, t30 = t23 ^ t24,
                        t31 = t22 ^ t26, t32 = t31 & t30, t33 = t32 ^ t24, t34 = t23 ^ t33, t35 = t27 ^ t33, t36 = t24 & t35,
                        t37 = t36 ^ t34, t38 = t27 ^ t36, t39 = t29 & t38, t40 = t25 ^ t39;
    const std::uint32_t t41 = t40 ^ t37, t42 = t29 ^ t33, t43 = t29 ^ t40, t44 = t33 ^ t37, t45 = t42 ^ t41;
    const std::uint32_t z0 = t44 & y15, z1 = t37 & y6, z2 = t33 & x7, z3 = t43 & y16, z4 = t40 & y1, z5 = t29 & y7, z6 = t42 & y11,
                        z7 = t45 & y17, z8 = t41 & y10, z9 = t44 & y12, z10 = t37 & y3, z11 = t33 & y4, z12 = t43 & y13,
                        z13 = t40 & y5, z14 = t29 & y2, z15 = t42 & y9, z16 = t45 & y14, z17 = t41 & y8;
    // Bottom linear transformation.
    const std::uint32_t t46 = z15 ^ z16, t47 = z10 ^ z11, t48 = z5 ^ z13, t49 = z9 ^ z10, t50 = z2 ^ z12, t51 = z2 ^ z5,
                        t52 = z7 ^ z8, t53 = z0 ^ z3, t54 = z6 ^ z7, t55 = z16 ^ z17, t56 = z12 ^ t48, t57 = t50 ^ t53,
                        t58 = z4 ^ t46, t59 = z3 ^ t54, t60 = t46 ^ t57, t61 = z14 ^ t57, t62 = t52 ^ t58, t63 = t49 ^ t58,
                        t64 = z4 ^ t59, t65 = t61 ^ t62, t66 = z1 ^ t63;
    const std::uint32_t s0 = t59 ^ t63, s6 = t56 ^ ~t62, s7 = t48 ^ ~t60, t67 = t64 ^ t65, s3 = t53 ^ t66, s4 = t51 ^ t66,
                        s5 = t47 ^ t65, s1 = t64 ^ ~s3, s2 = t55 ^ ~t67;
    q[7] = s0;
    q[6] = s1;
    q[5] = s2;
    q[4] = s3;
    q[3] = s4;
    q[2] = s5;
    q[1] = s6;
    q[0] = s7;
}

// Moves the bits between the natural and the bitsliced representations (an involution).
inline void ortho(std::uint32_t* q) noexcept {
    const auto swap = [](std::uint32_t& x, std::uint32_t& y, std::uint32_t low, std::uint32_t high, unsigned s) {
        const std::uint32_t a = x, b = y;
        x = (a & low) | ((b & low) << s);
        y = ((a & high) >> s) | (b & high);
    };
    for (unsigned i = 0; i != 8; i += 2) swap(q[i], q[i + 1], 0x55555555u, 0xAAAAAAAAu, 1);
    swap(q[0], q[2], 0x33333333u, 0xCCCCCCCCu, 2);
    swap(q[1], q[3], 0x33333333u, 0xCCCCCCCCu, 2);
    swap(q[4], q[6], 0x33333333u, 0xCCCCCCCCu, 2);
    swap(q[5], q[7], 0x33333333u, 0xCCCCCCCCu, 2);
    for (unsigned i = 0; i != 4; ++i) swap(q[i], q[i + 4], 0x0F0F0F0Fu, 0xF0F0F0F0u, 4);
}

inline std::uint32_t sub_word(std::uint32_t x) noexcept {
    std::array<std::uint32_t, 8> q;
    q.fill(x);
    ortho(q.data());
    sbox(q.data());
    ortho(q.data());
    return q[0];
}

inline void shift_rows(std::uint32_t* q) noexcept {
    for (unsigned i = 0; i != 8; ++i) {
        const std::uint32_t x = q[i];
        q[i] = (x & 0x000000FFu) | ((x & 0x0000FC00u) >> 2) | ((x & 0x00000300u) << 6) | ((x & 0x00F00000u) >> 4) |
               ((x & 0x000F0000u) << 4) | ((x & 0xC0000000u) >> 6) | ((x & 0x3F000000u) << 2);
    }
}

inline std::uint32_t rotr16(std::uint32_t x) noexcept { return (x << 16) | (x >> 16); }

inline void mix_columns(std::uint32_t* q) noexcept {
    std::array<std::uint32_t, 8> r;
    for (unsigned i = 0; i != 8; ++i) r[i] = (q[i] >> 8) | (q[i] << 24);
    const std::array<std::uint32_t, 8> o{q[0], q[1], q[2], q[3], q[4], q[5], q[6], q[7]};
    q[0] = o[7] ^ r[7] ^ r[0] ^ rotr16(o[0] ^ r[0]);
    q[1] = o[0] ^ r[0] ^ o[7] ^ r[7] ^ r[1] ^ rotr16(o[1] ^ r[1]);
    q[2] = o[1] ^ r[1] ^ r[2] ^ rotr16(o[2] ^ r[2]);
    q[3] = o[2] ^ r[2] ^ o[7] ^ r[7] ^ r[3] ^ rotr16(o[3] ^ r[3]);
    q[4] = o[3] ^ r[3] ^ o[7] ^ r[7] ^ r[4] ^ rotr16(o[4] ^ r[4]);
    q[5] = o[4] ^ r[4] ^ r[5] ^ rotr16(o[5] ^ r[5]);
    q[6] = o[5] ^ r[5] ^ r[6] ^ rotr16(o[6] ^ r[6]);
    q[7] = o[6] ^ r[6] ^ r[7] ^ rotr16(o[7] ^ r[7]);
}

// The expanded round keys of AES-128, bitsliced (11 rounds x 8 words).
class key128 {
public:
    explicit key128(std::span<const byte, 16> key) noexcept {
        constexpr std::array<std::uint32_t, 10> rcon{0x01, 0x02, 0x04, 0x08, 0x10, 0x20, 0x40, 0x80, 0x1B, 0x36};
        std::array<std::uint32_t, 88> skey{}; // 44 words, each twice
        std::uint32_t tmp = 0;
        for (unsigned i = 0; i != 4; ++i) {
            tmp = load32le(key.data() + 4 * i);
            skey[2 * i] = skey[2 * i + 1] = tmp;
        }
        for (unsigned i = 4, j = 0, k = 0; i != 44; ++i) {
            if (j == 0) {
                tmp = (tmp << 24) | (tmp >> 8);
                tmp = sub_word(tmp) ^ rcon[k];
            }
            tmp ^= skey[2 * (i - 4)];
            skey[2 * i] = skey[2 * i + 1] = tmp;
            if (++j == 4) {
                j = 0;
                ++k;
            }
        }
        for (unsigned i = 0; i != 44; i += 4) ortho(skey.data() + 2 * i);
        for (unsigned i = 0; i != 44; ++i) {
            const std::uint32_t compressed = (skey[2 * i] & 0x55555555u) | (skey[2 * i + 1] & 0xAAAAAAAAu);
            const std::uint32_t x = compressed & 0x55555555u, y = compressed & 0xAAAAAAAAu;
            round_[2 * i] = x | (x << 1);
            round_[2 * i + 1] = y | (y >> 1);
        }
        wipe(skey.data(), sizeof(skey));
        wipe(&tmp, sizeof(tmp));
    }
    key128(const key128&) = delete;
    key128& operator=(const key128&) = delete;
    ~key128() { wipe(round_.data(), sizeof(round_)); }

    // Encrypts two blocks in place.
    void encrypt2(std::span<byte, 16> a, std::span<byte, 16> b) const noexcept {
        std::array<std::uint32_t, 8> q;
        for (unsigned i = 0; i != 4; ++i) {
            q[2 * i] = load32le(a.data() + 4 * i);
            q[2 * i + 1] = load32le(b.data() + 4 * i);
        }
        ortho(q.data());
        add_round_key(q.data(), 0);
        for (unsigned round = 1; round != 10; ++round) {
            sbox(q.data());
            shift_rows(q.data());
            mix_columns(q.data());
            add_round_key(q.data(), round);
        }
        sbox(q.data());
        shift_rows(q.data());
        add_round_key(q.data(), 10);
        ortho(q.data());
        for (unsigned i = 0; i != 4; ++i) {
            store32le(a.data() + 4 * i, q[2 * i]);
            store32le(b.data() + 4 * i, q[2 * i + 1]);
        }
        wipe(q.data(), sizeof(q));
    }

private:
    void add_round_key(std::uint32_t* q, unsigned round) const noexcept {
        for (unsigned i = 0; i != 8; ++i) q[i] ^= round_[8 * round + i];
    }
    std::array<std::uint32_t, 88> round_{};
};

} // namespace aes

// GF(2^128) as GCM defines it (bit-reflected), constant time: 128 masked steps.
struct ghash {
    std::uint64_t h_hi, h_lo; // H, big-endian halves
    std::uint64_t y_hi = 0, y_lo = 0;

    explicit ghash(std::span<const byte, 16> h) noexcept : h_hi(load_be(h.data())), h_lo(load_be(h.data() + 8)) {}
    ~ghash() {
        wipe(&h_hi, sizeof(h_hi));
        wipe(&h_lo, sizeof(h_lo));
        wipe(&y_hi, sizeof(y_hi));
        wipe(&y_lo, sizeof(y_lo));
    }

    static std::uint64_t load_be(const byte* p) noexcept {
        std::uint64_t x = 0;
        for (unsigned i = 0; i != 8; ++i) x = x << 8 | p[i];
        return x;
    }
    static void store_be(byte* p, std::uint64_t x) noexcept {
        for (unsigned i = 0; i != 8; ++i) p[i] = static_cast<byte>(x >> (56 - 8 * i));
    }

    // Y = (Y xor X) * H, on 32-bit words (w[0] the most significant) with 32-bit masks from
    // selection_mask, opaque to the optimiser. With 64-bit words, GCC builds a mask duplicated in
    // both halves, or 0xE1... & (0 - bit), with a multiplication: a UMULL, which terminates early on
    // the Cortex-M3 (tests/embedded found it).
    void block(const byte* x) noexcept {
        const std::uint64_t x_hi = y_hi ^ load_be(x), x_lo = y_lo ^ load_be(x + 8);
        const std::array<std::uint32_t, 4> in{static_cast<std::uint32_t>(x_hi >> 32), static_cast<std::uint32_t>(x_hi),
                                              static_cast<std::uint32_t>(x_lo >> 32), static_cast<std::uint32_t>(x_lo)};
        std::array<std::uint32_t, 4> z{}, v{static_cast<std::uint32_t>(h_hi >> 32), static_cast<std::uint32_t>(h_hi),
                                           static_cast<std::uint32_t>(h_lo >> 32), static_cast<std::uint32_t>(h_lo)};
        for (unsigned i = 0; i != 128; ++i) {
            const std::uint32_t take = selection_mask((in[i / 32] >> (31 - i % 32)) & 1);
            for (unsigned k = 0; k != 4; ++k) z[k] ^= v[k] & take;
            const std::uint32_t carry = selection_mask(v[3] & 1);
            v[3] = (v[3] >> 1) | (v[2] << 31);
            v[2] = (v[2] >> 1) | (v[1] << 31);
            v[1] = (v[1] >> 1) | (v[0] << 31);
            v[0] = (v[0] >> 1) ^ (0xE1000000u & carry);
        }
        y_hi = std::uint64_t{z[0]} << 32 | z[1];
        y_lo = std::uint64_t{z[2]} << 32 | z[3];
        wipe(z.data(), sizeof(z));
        wipe(v.data(), sizeof(v));
    }
    // Absorbs data, zero-padded to a block.
    void update(std::span<const byte> data) noexcept {
        while (data.size() >= 16) {
            block(data.data());
            data = data.subspan(16);
        }
        if (!data.empty()) {
            std::array<byte, 16> last{};
            std::ranges::copy(data, last.begin());
            block(last.data());
        }
    }
};

// AES-128-GCM with a 96-bit nonce (NIST SP 800-38D), in place.
class aes128_gcm {
public:
    explicit aes128_gcm(std::span<const byte, 16> key) noexcept : key_(key) {
        std::array<byte, 16> zero{}, unused{};
        key_.encrypt2(std::span(h_), std::span(unused));
        (void)zero;
    }
    ~aes128_gcm() { wipe(h_.data(), h_.size()); }

    // Encrypts `data` and returns the tag over `aad` and the ciphertext.
    std::array<byte, 16> seal(std::span<const byte, 12> nonce, std::span<const byte> aad, std::span<byte> data) const noexcept {
        ctr(nonce, data);
        return tag(nonce, aad, data);
    }
    // Checks the tag (constant time), then decrypts; false if it does not match (data untouched).
    bool open(std::span<const byte, 12> nonce, std::span<const byte> aad, std::span<byte> data, std::span<const byte> expected) const noexcept {
        const auto t = tag(nonce, aad, data);
        if (!equal_secret(t, expected)) return false;
        ctr(nonce, data);
        return true;
    }

private:
    // Counter mode from block 2 (block 1 encrypts the tag), two blocks at a time.
    void ctr(std::span<const byte, 12> nonce, std::span<byte> data) const noexcept {
        std::uint32_t counter = 2;
        while (!data.empty()) {
            std::array<byte, 16> a{}, b{};
            std::ranges::copy(nonce, a.begin());
            std::ranges::copy(nonce, b.begin());
            for (unsigned i = 0; i != 4; ++i) {
                a[12 + i] = static_cast<byte>(counter >> (24 - 8 * i));
                b[12 + i] = static_cast<byte>((counter + 1) >> (24 - 8 * i));
            }
            key_.encrypt2(std::span(a), std::span(b));
            const auto n = std::min<std::size_t>(32, data.size());
            for (std::size_t i = 0; i != n; ++i) data[i] ^= i < 16 ? a[i] : b[i - 16];
            data = data.subspan(n);
            counter += 2;
            wipe(a.data(), a.size());
            wipe(b.data(), b.size());
        }
    }
    std::array<byte, 16> tag(std::span<const byte, 12> nonce, std::span<const byte> aad, std::span<const byte> ciphertext) const noexcept {
        ghash g{std::span<const byte, 16>(h_)};
        g.update(aad);
        g.update(ciphertext);
        std::array<byte, 16> lengths{};
        ghash::store_be(lengths.data(), static_cast<std::uint64_t>(aad.size()) * 8);
        ghash::store_be(lengths.data() + 8, static_cast<std::uint64_t>(ciphertext.size()) * 8);
        g.block(lengths.data());
        std::array<byte, 16> j0{}, unused{};
        std::ranges::copy(nonce, j0.begin());
        j0[15] = 1;
        key_.encrypt2(std::span(j0), std::span(unused));
        std::array<byte, 16> out;
        ghash::store_be(out.data(), g.y_hi);
        ghash::store_be(out.data() + 8, g.y_lo);
        for (unsigned i = 0; i != 16; ++i) out[i] ^= j0[i];
        return out;
    }

    aes::key128 key_;
    std::array<byte, 16> h_{}; // E(K, 0)
};

} // namespace stdnet::inline STDNET_CONFIG_NAMESPACE::tls::detail
