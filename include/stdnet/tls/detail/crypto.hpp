// SPDX-License-Identifier: Apache-2.0 WITH LLVM-exception
// [net.tls] -- ChaCha20-Poly1305 (RFC 8439), SHA-256, HMAC, HKDF-Expand-Label (RFC 8446 §7.1) and
// ECDSA P-256 signing with a deterministic nonce (RFC 6979).
//
// Extracted from WebFront's built-in TLS. No allocation, no exception.
#pragma once

#include "field.hpp"

#include <algorithm>
#include <bit>
#include <initializer_list>
#include <string_view>

namespace stdnet::inline STDNET_CONFIG_NAMESPACE::tls::detail {

using view = std::span<const byte>;

inline view bytes(std::string_view s) noexcept { return {reinterpret_cast<const byte*>(s.data()), s.size()}; }

// Fixed-capacity byte vector used to build handshake messages without allocating.
template <std::size_t Capacity>
class bounded_buffer {
public:
    bool put(std::size_t value, unsigned count) noexcept {
        if (count > Capacity - size_) return fail();
        while (count) data_[size_++] = static_cast<byte>(value >> (8 * --count));
        return true;
    }
    bool append(view v) noexcept {
        if (v.size() > Capacity - size_) return fail();
        std::ranges::copy(v, data_.begin() + static_cast<std::ptrdiff_t>(size_));
        size_ += v.size();
        return true;
    }
    // Length-prefixed vector (RFC 8446 §3.4).
    bool vector(view v, unsigned width) noexcept { return put(v.size(), width) && append(v); }
    view span() const noexcept { return {data_.data(), size_}; }
    std::size_t size() const noexcept { return size_; }
    bool ok() const noexcept { return ok_; }
    byte* data() noexcept { return data_.data(); }
    void clear() noexcept { size_ = 0, ok_ = true; }
    ~bounded_buffer() { wipe(data_.data(), data_.size()); }

private:
    bool fail() noexcept { return ok_ = false; }
    std::array<byte, Capacity> data_{};
    std::size_t size_ = 0;
    bool ok_ = true;
};

// ---- ChaCha20-Poly1305 (RFC 8439)

inline std::uint32_t load_little(const byte* data) noexcept {
    std::uint32_t word = 0;
    for (unsigned i = 0; i != 4; ++i) word |= std::uint32_t{data[i]} << (8 * i);
    return word;
}

using nonce = std::array<byte, 12>;
using tag = std::array<byte, 16>;

inline std::array<byte, 64> chacha_block(const digest& key, const nonce& iv, std::uint32_t counter) noexcept {
    // RFC 8439 section 2.3. The first four words encode the fixed ChaCha constant.
    std::array<std::uint32_t, 16> input{0x61707865, 0x3320646e, 0x79622d32, 0x6b206574};
    for (std::size_t i = 0; i != 8; ++i) input[4 + i] = load_little(key.data() + 4 * i);
    input[12] = counter;
    for (std::size_t i = 0; i != 3; ++i) input[13 + i] = load_little(iv.data() + 4 * i);
    auto state = input;
    const auto mix = [&state](unsigned w, unsigned x, unsigned y, unsigned z) {
        state[w] += state[x];
        state[z] = std::rotl(state[z] ^ state[w], 16);
        state[y] += state[z];
        state[x] = std::rotl(state[x] ^ state[y], 12);
        state[w] += state[x];
        state[z] = std::rotl(state[z] ^ state[w], 8);
        state[y] += state[z];
        state[x] = std::rotl(state[x] ^ state[y], 7);
    };
    for (unsigned round = 0; round != 10; ++round) {
        for (unsigned i = 0; i != 4; ++i) mix(i, 4 + i, 8 + i, 12 + i);
        for (unsigned i = 0; i != 4; ++i) mix(i, 4 + (i + 1) % 4, 8 + (i + 2) % 4, 12 + (i + 3) % 4);
    }
    std::array<byte, 64> stream;
    for (std::size_t i = 0; i != state.size(); ++i) {
        const auto word = state[i] + input[i];
        for (unsigned j = 0; j != 4; ++j) stream[4 * i + j] = static_cast<byte>(word >> (8 * j));
    }
    wipe(input.data(), sizeof(input));
    wipe(state.data(), sizeof(state));
    return stream;
}

inline void chacha_xor(const digest& key, const nonce& iv, std::span<byte> payload) noexcept {
    for (std::uint32_t counter = 1; !payload.empty(); ++counter) {
        auto stream = chacha_block(key, iv, counter);
        const auto count = std::min(payload.size(), stream.size());
        for (std::size_t i = 0; i != count; ++i) payload[i] ^= stream[i];
        wipe(stream.data(), stream.size());
        payload = payload.subspan(count);
    }
}

using poly_limbs = std::array<std::uint64_t, 5>;
inline constexpr std::uint64_t poly_mask = (1u << 26) - 1;

inline void carry_poly(poly_limbs& value) noexcept {
    for (std::size_t i = 0; i != 4; ++i) {
        value[i + 1] += value[i] >> 26;
        value[i] &= poly_mask;
    }
    const auto carry = value[4] >> 26;
    value[0] += carry + value_barrier(carry << 2); // 5 * carry, without a multiplication (multiply_wide)
    value[4] &= poly_mask;
}

inline void reduce_poly(poly_limbs& value) noexcept {
    // The multiplication carried twice. Limb 0 can still have at most one carry. If it propagates
    // all the way around, the final fold leaves limb 0 at most nine.
    carry_poly(value);
    carry_poly(value);
    auto reduced = value;
    reduced[0] += 5;
    for (std::size_t i = 0; i != 4; ++i) {
        reduced[i + 1] += reduced[i] >> 26;
        reduced[i] &= poly_mask;
    }
    const auto mask = std::uint64_t{0} - (reduced[4] >> 26);
    reduced[4] &= poly_mask;
    for (std::size_t i = 0; i != value.size(); ++i) value[i] ^= (value[i] ^ reduced[i]) & mask;
    wipe(reduced.data(), sizeof(reduced));
}

// RFC 8439 sections 2.5 and 2.8.1. The radix makes the carry from limb 4 worth five in limb 0,
// since 2^130 is congruent to five modulo the prime.
inline tag poly_tag(const digest& key, const nonce& iv, view aad, view ciphertext) noexcept {
    constexpr auto low = poly_mask;
    const auto unpack = [](const byte* data) -> poly_limbs {
        return {load_little(data) & low, (load_little(data + 3) >> 2) & low, (load_little(data + 6) >> 4) & low,
                (load_little(data + 9) >> 6) & low, load_little(data + 12) >> 8};
    };
    auto one_time_key = chacha_block(key, iv, 0);
    for (const auto i : {3u, 7u, 11u, 15u}) one_time_key[i] &= 15;
    for (const auto i : {4u, 8u, 12u}) one_time_key[i] &= 252;
    auto r = unpack(one_time_key.data());
    poly_limbs r5; // 5r: the radix makes the products that wrap around worth five times more
    for (std::size_t i = 0; i != 5; ++i) r5[i] = r[i] + value_barrier(r[i] << 2);
    poly_limbs h{};
    const auto absorb = [&](const byte* data) {
        const auto m = unpack(data);
        for (std::size_t i = 0; i != 5; ++i) h[i] += m[i];
        h[4] += 1u << 24;
        poly_limbs product{};
        for (std::size_t i = 0; i != 5; ++i)
            for (std::size_t j = 0; j != 5; ++j) {
                // No division (a Cortex-M UDIV takes an operand-dependent time); limbs below 2^32.
                const auto k = i + j;
                product[k < 5 ? k : k - 5] += multiply_wide(static_cast<std::uint32_t>(h[i]), static_cast<std::uint32_t>(k < 5 ? r[j] : r5[j]));
            }
        h = product;
        carry_poly(h);
        carry_poly(h); // the first carry leaves only limb 0 potentially wide
    };
    for (auto data : {aad, ciphertext}) {
        while (data.size() >= 16) {
            absorb(data.data());
            data = data.subspan(16);
        }
        if (!data.empty()) {
            tag padded{};
            std::ranges::copy(data, padded.begin());
            absorb(padded.data());
        }
    }
    tag lengths;
    for (unsigned i = 0; i != 8; ++i) {
        lengths[i] = static_cast<byte>(std::uint64_t{aad.size()} >> (8 * i));
        lengths[i + 8] = static_cast<byte>(std::uint64_t{ciphertext.size()} >> (8 * i));
    }
    absorb(lengths.data());
    reduce_poly(h);

    tag result;
    unsigned pad_carry = 0;
    // Byte i of the tag starts at bit 8i: limb 8i / 26, offset 8i % 26 (computed at compile time).
    static constexpr auto split = [] {
        std::array<std::array<unsigned char, 2>, 16> s{};
        for (unsigned i = 0; i != s.size(); ++i) s[i] = {static_cast<unsigned char>(8 * i / 26), static_cast<unsigned char>(8 * i % 26)};
        return s;
    }();
    for (unsigned i = 0; i != result.size(); ++i) {
        const unsigned index = split[i][0], offset = split[i][1];
        const auto pair = h[index] | (index < 4 ? h[index + 1] << 26 : 0);
        pad_carry += static_cast<byte>(pair >> offset) + unsigned{one_time_key[16 + i]};
        result[i] = static_cast<byte>(pad_carry);
        pad_carry >>= 8;
    }
    wipe(one_time_key.data(), one_time_key.size());
    wipe(r.data(), sizeof(r));
    wipe(r5.data(), sizeof(r5));
    wipe(h.data(), sizeof(h));
    return result;
}

// ---- SHA-256, HMAC, HKDF

class sha256 {
public:
    void update(view data) noexcept {
        length_ += data.size();
        while (!data.empty()) {
            const auto count = std::min(data.size(), block_.size() - used_);
            std::copy_n(data.begin(), count, block_.begin() + static_cast<std::ptrdiff_t>(used_));
            used_ += count;
            data = data.subspan(count);
            if (used_ == block_.size()) {
                compress();
                used_ = 0;
            }
        }
    }

    // The digest of the data so far; the object can keep absorbing (transcript hashes).
    digest result() const noexcept {
        auto copy = *this;
        std::array<byte, 128> tail{0x80};
        const auto count = (used_ < 56 ? 64u : 128u) - used_;
        for (unsigned i = 0; i != 8; ++i) tail[count - 1 - i] = static_cast<byte>((length_ * 8) >> (8 * i));
        copy.update(view(tail).first(count));
        digest out;
        for (unsigned i = 0; i != out.size(); ++i) out[i] = static_cast<byte>(copy.state_[i / 4] >> (24 - 8 * (i % 4)));
        return out;
    }

    ~sha256() { wipe(this, sizeof(*this)); }

private:
    void compress() noexcept {
        static constexpr std::uint32_t constants[]{
            0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5, 0xd807aa98,
            0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174, 0xe49b69c1, 0xefbe4786,
            0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da, 0x983e5152, 0xa831c66d, 0xb00327c8,
            0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967, 0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13,
            0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85, 0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819,
            0xd6990624, 0xf40e3585, 0x106aa070, 0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a,
            0x5b9cca4f, 0x682e6ff3, 0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7,
            0xc67178f2};
        auto [a, b, c, d, e, f, g, h] = state_;
        std::array<std::uint32_t, 16> words;
        for (unsigned i = 0; i != 64; ++i) {
            auto& word = words[i % 16];
            if (i < 16) {
                word = 0;
                for (unsigned j = 0; j != 4; ++j) word = (word << 8) | block_[4 * i + j];
            } else {
                const auto x = words[(i - 15) % 16], y = words[(i - 2) % 16];
                word += words[(i - 7) % 16] + (std::rotr(x, 7) ^ std::rotr(x, 18) ^ (x >> 3)) +
                        (std::rotr(y, 17) ^ std::rotr(y, 19) ^ (y >> 10));
            }
            const auto t1 = h + (std::rotr(e, 6) ^ std::rotr(e, 11) ^ std::rotr(e, 25)) + ((e & f) ^ (~e & g)) + constants[i] + word;
            const auto t2 = (std::rotr(a, 2) ^ std::rotr(a, 13) ^ std::rotr(a, 22)) + ((a & b) ^ (a & c) ^ (b & c));
            h = g;
            g = f;
            f = e;
            e = d + t1;
            d = c;
            c = b;
            b = a;
            a = t1 + t2;
        }
        const std::array final{a, b, c, d, e, f, g, h};
        for (unsigned i = 0; i != state_.size(); ++i) state_[i] += final[i];
        wipe(words.data(), sizeof(words));
    }

    std::array<std::uint32_t, 8> state_{0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19};
    std::array<byte, 64> block_{};
    std::uint64_t length_ = 0;
    std::size_t used_ = 0;
};

inline digest hash(view data = {}) noexcept {
    sha256 sha;
    sha.update(data);
    return sha.result();
}

// Precondition: key.size() <= 64. Every HMAC key of the TLS suite and of RFC 6979 fits in one
// SHA-256 block (they are digests).
inline digest hmac(view key, std::initializer_list<view> chunks) noexcept {
    std::array<byte, 64> pad;
    pad.fill(0x36);
    for (std::size_t i = 0; i != key.size() && i != pad.size(); ++i) pad[i] ^= key[i];
    sha256 inner, outer;
    inner.update(pad);
    for (const auto chunk : chunks) inner.update(chunk);
    for (auto& b : pad) b ^= 0x36 ^ 0x5c;
    outer.update(pad);
    auto inner_digest = inner.result();
    outer.update(inner_digest);
    wipe(pad.data(), pad.size());
    wipe(inner_digest.data(), inner_digest.size());
    return outer.result();
}

// RFC 8446 section 7.1. Precondition: label.size() <= 12, context.size() <= 32, size <= 32 (one
// HKDF block, which is all TLS 1.3 with SHA-256 needs).
inline digest expand_label(view key, std::string_view label, view context = {}, unsigned size = 32) noexcept {
    bounded_buffer<64> info;
    info.put(size, 2);
    info.put(6 + label.size(), 1);
    info.append(bytes("tls13 "));
    info.append(bytes(label));
    info.vector(context, 1);
    info.put(1, 1); // HKDF block number
    return hmac(key, {info.span()});
}

template <std::size_t Size = 32>
struct secret : std::array<byte, Size> {
    ~secret() { wipe(this->data(), Size); }
};

// ECDSA P-256 signature of a SHA-256 digest, DER-encoded (at most 72 bytes), RFC 6979 nonce.
// Precondition: key is a valid scalar (checked when the credentials are loaded).
struct der_signature {
    std::array<byte, 72> data;
    std::size_t size;
    view span() const noexcept { return {data.data(), size}; }
};

// ECDSA-Sig-Value { r INTEGER, s INTEGER } from the big-endian r and s (minimal INTEGERs).
inline der_signature der_encode_signature(std::span<const byte, 32> r, std::span<const byte, 32> s) noexcept {
    der_signature out{{0x30, 0}, 2};
    for (view value : {view(r), view(s)}) {
        while (value.size() > 1 && value.front() == 0) value = value.subspan(1);
        const bool prefix = value.front() >= 128;
        out.data[out.size++] = 2;
        out.data[out.size++] = static_cast<byte>(value.size() + prefix);
        if (prefix) out.data[out.size++] = 0;
        std::ranges::copy(value, out.data.begin() + static_cast<std::ptrdiff_t>(out.size));
        out.size += value.size();
    }
    out.data[1] = static_cast<byte>(out.size - 2);
    return out;
}

inline der_signature sign(std::span<const byte, 32> key, const digest& message_hash) noexcept {
    using F = p256_order;
    struct erase {
        integer& value;
        ~erase() { wipe(value.data(), sizeof(value)); }
    };
    auto scalar = decode(key);
    erase erase_scalar{scalar};
    scalar = F::enter(scalar);
    const auto reduced = encode(F::reduce(decode(message_hash)));
    const auto z = F::enter(decode(reduced));
    secret<> v, mac{};
    v.fill(1);
    const std::array<byte, 1> zero{0}, one{1};
    mac = {hmac(mac, {v, zero, key, reduced})};
    v = {hmac(mac, {v})};
    mac = {hmac(mac, {v, one, key, reduced})};
    v = {hmac(mac, {v})};
    for (;;) {
        v = {hmac(mac, {v})};
        auto k = decode(v);
        erase erase_nonce{k};
        // A candidate outside [1, n - 1] is rejected (probability 2^-32): that it was is public.
        bool valid = F::valid_scalar(k);
        STDNET_TLS_DECLASSIFY(&valid, sizeof(valid));
        if (valid) {
            auto x = F::reduce(p256_base(k)[0]);
            STDNET_TLS_DECLASSIFY(&x, sizeof(x)); // r: part of the signature
            auto sum = F::add(z, F::multiply(F::enter(x), scalar));
            erase erase_sum{sum};
            auto y = F::leave(F::multiply(F::invert(F::enter(k)), sum));
            erase erase_result{y};
            STDNET_TLS_DECLASSIFY(&y, sizeof(y)); // s: part of the signature
            if (nonzero(x) && nonzero(y)) {
                const auto r = encode(x), s = encode(y);
                return der_encode_signature(r, s);
            }
        }
        mac = {hmac(mac, {v, zero})};
        v = {hmac(mac, {v})};
    }
}

// ---- ECDSA P-256 verification (FIPS 186-5 §6.4.2)
//
// Every input is public (the peer's key, the transcript hash, the signature): this code is not
// constant time and does not need to be.

namespace p256_verify_detail {

using F = p256_field;

inline bool equal(const integer& a, const integer& b) noexcept { return a == b; }

inline p256_point twice(const p256_point& p) noexcept {
    if (!nonzero(p.z)) return p;
    const auto y2 = F::square(p.y), z2 = F::square(p.z);
    const auto xy2 = F::multiply(p.x, y2);
    auto s = F::add(xy2, xy2);
    s = F::add(s, s);
    const auto slope = F::multiply(F::sub(p.x, z2), F::add(p.x, z2));
    const auto m = F::add(F::add(slope, slope), slope); // a = -3
    const auto x = F::sub(F::square(m), F::add(s, s));
    auto y4 = F::square(y2);
    for (unsigned i = 0; i != 3; ++i) y4 = F::add(y4, y4);
    const auto yz = F::multiply(p.y, p.z);
    return {x, F::sub(F::multiply(m, F::sub(s, x)), y4), F::add(yz, yz)};
}

inline p256_point add(const p256_point& p, const p256_point& q) noexcept {
    if (!nonzero(p.z)) return q;
    if (!nonzero(q.z)) return p;
    const auto pz2 = F::square(p.z), qz2 = F::square(q.z);
    const auto u1 = F::multiply(p.x, qz2), u2 = F::multiply(q.x, pz2);
    const auto s1 = F::multiply(p.y, F::multiply(qz2, q.z)), s2 = F::multiply(q.y, F::multiply(pz2, p.z));
    if (equal(u1, u2)) return equal(s1, s2) ? twice(p) : p256_point{};
    const auto h = F::sub(u2, u1), r = F::sub(s2, s1);
    const auto h2 = F::square(h), h3 = F::multiply(h2, h);
    const auto v = F::multiply(u1, h2);
    const auto x = F::sub(F::sub(F::square(r), h3), F::add(v, v));
    return {x, F::sub(F::multiply(r, F::sub(v, x)), F::multiply(s1, h3)), F::multiply(F::multiply(p.z, q.z), h)};
}

inline constexpr integer curve_b{0x27d2604b, 0x3bce3c3e, 0xcc53b0f6, 0x651d06b0,
                                 0x769886bc, 0xb3ebbd55, 0xaa3a93e7, 0x5ac635d8};
inline constexpr integer base_x{0xd898c296, 0xf4a13945, 0x2deb33a0, 0x77037d81,
                                0x63a440f2, 0xf8bce6e5, 0xe12c4247, 0x6b17d1f2};
inline constexpr integer base_y{0x37bf51f5, 0xcbb64068, 0x6b315ece, 0x2bce3357,
                                0x7c0f9e16, 0x8ee7eb4a, 0xfe1a7f9b, 0x4fe342e2};
inline constexpr integer field_modulus{0xffffffff, 0xffffffff, 0xffffffff, 0, 0, 0, 1, 0xffffffff};

} // namespace p256_verify_detail

// Whether (x, y) is a point of P-256: both coordinates below p and y^2 = x^3 - 3x + b. The point is
// public (a peer's key or key share).
inline bool p256_on_curve(const integer& x, const integer& y) noexcept {
    namespace v = p256_verify_detail;
    using F = p256_field;
    integer ignored;
    if (!F::subtract(ignored, x, v::field_modulus) || !F::subtract(ignored, y, v::field_modulus)) return false;
    const auto mx = F::enter(x), my = F::enter(y);
    const auto x3 = F::multiply(F::square(mx), mx);
    const auto three_x = F::add(F::add(mx, mx), mx);
    return v::equal(F::square(my), F::add(F::sub(x3, three_x), F::enter(v::curve_b)));
}

// ECDHE on secp256r1 (RFC 8446 §4.2.8.2, SEC 1 §3.3.1, #51): a key share is the uncompressed point
// 04 || x || y, the shared secret the x coordinate of kQ. The scalar is secret, kQ runs in
// constant time; the peer's point is public and checked on the curve first.
inline constexpr std::size_t p256_share_size = 65;

// The key share of scalar k (precondition: 0 < k < n).
inline std::array<byte, p256_share_size> p256_share(const integer& k) noexcept {
    const auto point = p256_base(k);
    std::array<byte, p256_share_size> out{4};
    std::ranges::copy(encode(point[0]), out.begin() + 1);
    std::ranges::copy(encode(point[1]), out.begin() + 33);
    return out;
}

// The shared secret with the peer's key share; false if it is not a point of the curve.
inline bool p256_ecdh(const integer& k, view peer, digest& out) noexcept {
    if (peer.size() != p256_share_size || peer[0] != 4) return false;
    const auto qx = decode(peer.subspan(1).first<32>()), qy = decode(peer.subspan(33).first<32>());
    if (!p256_on_curve(qx, qy)) return false;
    const auto shared = p256_multiply(k, qx, qy);
    out = encode(shared[0]);
    // P-256 has a prime order: kQ is infinity only for k = 0 mod n, which the caller excludes.
    return true;
}

// Verifies the ECDSA P-256 signature (r, s) of a SHA-256 digest with the uncompressed public key
// x || y (64 bytes). Refuses points off the curve and r or s outside [1, n - 1]. The DER form is
// parsed by verify_signature (wire.hpp).
inline bool verify(std::span<const byte, 64> public_key, const digest& message_hash, const integer& r,
                   const integer& s) noexcept {
    namespace v = p256_verify_detail;
    using F = p256_field;
    using N = p256_order;
    if (!N::valid_scalar(r) || !N::valid_scalar(s)) return false;

    const auto qx = decode(public_key.first<32>()), qy = decode(public_key.last<32>());
    if (!p256_on_curve(qx, qy)) return false;
    const p256_point q{F::enter(qx), F::enter(qy), F::enter({1})};

    const auto e = N::enter(N::reduce(decode(message_hash)));
    const auto w = N::invert(N::enter(s));
    const auto u1 = N::leave(N::multiply(e, w)), u2 = N::leave(N::multiply(N::enter(r), w));

    const p256_point g{F::enter(v::base_x), F::enter(v::base_y), F::enter({1})};
    const auto gq = v::add(g, q);
    p256_point acc;
    for (unsigned i = 256; i-- != 0;) {
        acc = v::twice(acc);
        const auto b1 = bit(u1, i), b2 = bit(u2, i);
        if (b1 && b2) acc = v::add(acc, gq);
        else if (b1) acc = v::add(acc, g);
        else if (b2) acc = v::add(acc, q);
    }
    if (!nonzero(acc.z)) return false;
    const auto inverse = F::invert(acc.z);
    const auto x = F::leave(F::multiply(acc.x, F::square(inverse)));
    return v::equal(N::reduce(x), r);
}

} // namespace stdnet::inline STDNET_CONFIG_NAMESPACE::tls::detail
