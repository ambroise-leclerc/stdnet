// SPDX-License-Identifier: Apache-2.0 WITH LLVM-exception
// [net.tls] -- finite field arithmetic, elliptic curves (X25519, P-256) and secret-safe helpers.
//
// Extracted from WebFront's built-in TLS (WebFront #631, ADR-024). The code works on fixed-size
// arrays, never allocates and never throws. Operations on secrets run in constant time: branches
// and memory addresses never depend on a secret (checked with Valgrind on the host and with QEMU
// traces on Cortex-M, see docs/TLS.md, "Constant time").
#pragma once

#include "../../detail/config_macros.hpp"

#include <array>
#include <cstddef>
#include <cstdint>
#include <span>

// Marks a value computed from secrets as public: its disclosure is intended (a signature, the
// outcome of a MAC check, a rejected nonce candidate). Nothing by default; the constant-time check
// (tests/tls_constant_time.cpp) defines it to tell Valgrind that the value may drive branches.
#if !defined(STDNET_TLS_DECLASSIFY)
#define STDNET_TLS_DECLASSIFY(address, size) ((void)(address), (void)(size))
#endif

namespace stdnet::inline STDNET_CONFIG_NAMESPACE::tls::detail {

using byte = std::uint8_t;
using digest = std::array<byte, 32>;

inline void wipe(void* data, std::size_t size) noexcept {
    auto* out = static_cast<volatile byte*>(data);
    while (size--) *out++ = 0;
}

// Comparison whose duration does not depend on the contents. Its outcome is public.
inline bool equal_secret(std::span<const byte> a, std::span<const byte> b) noexcept {
    if (a.size() != b.size()) return false;
    unsigned difference = 0;
    for (std::size_t i = 0; i != a.size(); ++i) difference |= unsigned{a[i]} ^ b[i];
    const bool equal = ((difference - 1) >> 8 & 1) != 0; // difference == 0, without a branch
    STDNET_TLS_DECLASSIFY(&equal, sizeof(equal));
    return equal;
}

using integer = std::array<std::uint32_t, 8>; // eight little-endian limbs

inline integer decode(std::span<const byte, 32> bytes, bool little_endian = false) noexcept {
    integer result{};
    for (std::size_t i = 0; i != bytes.size(); ++i)
        result[i / 4] |= std::uint32_t{bytes[little_endian ? i : 31 - i]} << (8 * (i % 4));
    return result;
}

inline digest encode(const integer& value, bool little_endian = false) noexcept {
    digest result;
    for (std::size_t i = 0; i != result.size(); ++i)
        result[little_endian ? i : 31 - i] = static_cast<byte>(value[i / 4] >> (8 * (i % 4)));
    return result;
}

inline std::uint32_t bit(const integer& value, unsigned index) noexcept { return (value[index / 32] >> (index % 32)) & 1u; }

inline std::uint32_t nonzero(const integer& value) noexcept {
    std::uint32_t combined = 0;
    for (auto word : value) combined |= word;
    return (combined | (0u - combined)) >> 31;
}

constexpr std::uint32_t selection_mask(std::uint32_t choice) noexcept {
    if consteval {
        return 0u - choice;
    } else {
        // Keep the mask opaque: Clang can otherwise select an input pointer and read through it,
        // making the memory address depend on the secret bit.
        const volatile std::uint32_t mask = 0u - choice;
        return mask;
    }
}

// The value, hidden from the optimiser: it cannot recombine the expression around it (GCC turns
// x + (x << 2) into x * 5, a long multiplication on a 32-bit target).
template <class T>
constexpr T value_barrier(T value) noexcept {
    if consteval {
        return value;
    } else {
#if defined(__GNUC__) || defined(__clang__)
        asm("" : "+r"(value));
#endif
        return value;
    }
}

// a * b, in a time that does not depend on a and b. The Cortex-M0/M0+ (ARMv6-M) and M23
// (ARMv8-M Baseline) have no long multiplication, and libgcc's __aeabi_lmul branches on its
// operands; the Cortex-M3's UMULL/UMLAL terminate early on small operands. There, four 16 x 16-bit
// MUL, which take a fixed time, form the product (tests/embedded: QEMU traces and the instructions
// of every secret function). Elsewhere (Cortex-M4, M7, M33, the hosted CPUs) the long multiply
// takes a fixed time.
constexpr std::uint64_t multiply_wide(std::uint32_t a, std::uint32_t b) noexcept {
#if defined(__ARM_ARCH_6M__) || defined(__ARM_ARCH_7M__) || defined(__ARM_ARCH_8M_BASE__)
    const std::uint32_t al = a & 0xffff, ah = a >> 16, bl = b & 0xffff, bh = b >> 16;
    const std::uint32_t ll = al * bl, lh = al * bh, hl = ah * bl, hh = ah * bh;
    const std::uint32_t middle = (ll >> 16) + (lh & 0xffff) + (hl & 0xffff);
    const std::uint32_t low = (ll & 0xffff) | (middle << 16);
    const std::uint32_t high = hh + (lh >> 16) + (hl >> 16) + (middle >> 16);
    return std::uint64_t{high} << 32 | low;
#else
    return std::uint64_t{a} * b;
#endif
}

// choice ? second : first, without a branch.
constexpr integer select(const integer& first, const integer& second, std::uint32_t choice) noexcept {
    const auto mask = selection_mask(choice);
    integer result;
    for (std::size_t i = 0; i != result.size(); ++i) result[i] = first[i] ^ ((first[i] ^ second[i]) & mask);
    return result;
}

// Arithmetic modulo a 256-bit prime. Values are in Montgomery form between enter() and leave().
template <integer Modulus>
struct field {
    static constexpr std::uint32_t subtract(integer& out, const integer& a, const integer& b) noexcept {
        std::uint64_t borrow = 0;
        for (std::size_t i = 0; i != out.size(); ++i) {
            const auto difference = std::uint64_t{a[i]} - b[i] - borrow;
            out[i] = static_cast<std::uint32_t>(difference);
            borrow = difference >> 63;
        }
        return static_cast<std::uint32_t>(borrow);
    }

    static constexpr integer reduce(const integer& a, std::uint32_t high = 0) noexcept {
        integer reduced;
        const auto borrow = subtract(reduced, a, Modulus);
        return select(reduced, a, borrow & (1u ^ high));
    }

    static constexpr integer add(const integer& a, const integer& b) noexcept {
        integer sum;
        std::uint64_t carry = 0;
        for (std::size_t i = 0; i != sum.size(); ++i) {
            carry += std::uint64_t{a[i]} + b[i];
            sum[i] = static_cast<std::uint32_t>(carry);
            carry >>= 32;
        }
        return reduce(sum, static_cast<std::uint32_t>(carry));
    }

    static integer sub(const integer& a, const integer& b) noexcept {
        integer difference;
        const auto mask = 0u - subtract(difference, a, b);
        std::uint64_t carry = 0;
        for (std::size_t i = 0; i != difference.size(); ++i) {
            carry += std::uint64_t{difference[i]} + (Modulus[i] & mask);
            difference[i] = static_cast<std::uint32_t>(carry);
            carry >>= 32;
        }
        return difference;
    }

    static integer multiply(const integer& a, const integer& b) noexcept {
        constexpr std::size_t limbs = Modulus.size();
        std::array<std::uint32_t, limbs + 2> work{};
        for (const auto digit : a) {
            std::uint64_t carry = 0;
            for (std::size_t j = 0; j != limbs; ++j) {
                carry += multiply_wide(digit, b[j]) + work[j];
                work[j] = static_cast<std::uint32_t>(carry);
                carry >>= 32;
            }
            carry += work[limbs];
            work[limbs] = static_cast<std::uint32_t>(carry);
            work[limbs + 1] = static_cast<std::uint32_t>(carry >> 32);

            // Cancel the low limb by adding a multiple of the modulus, then divide by 2^32.
            const auto multiple = work[0] * negative_inverse;
            carry = (multiply_wide(multiple, Modulus[0]) + work[0]) >> 32;
            for (std::size_t j = 1; j != limbs; ++j) {
                carry += multiply_wide(multiple, Modulus[j]) + work[j];
                work[j - 1] = static_cast<std::uint32_t>(carry);
                carry >>= 32;
            }
            carry += work[limbs];
            work[limbs - 1] = static_cast<std::uint32_t>(carry);
            work[limbs] = work[limbs + 1] + static_cast<std::uint32_t>(carry >> 32);
        }
        integer result;
        for (std::size_t i = 0; i != limbs; ++i) result[i] = work[i];
        return reduce(result, work[limbs]);
    }

    static integer square(const integer& a) noexcept { return multiply(a, a); }
    static integer enter(const integer& a) noexcept { return multiply(a, radix_squared); }
    static integer leave(const integer& a) noexcept { return multiply(a, {1}); }

    static integer invert(const integer& a) noexcept {
        // Fermat's little theorem. The exponent depends only on the public modulus.
        constexpr auto exponent = [] {
            auto value = Modulus;
            value[0] -= 2;
            return value;
        }();
        auto power = enter({1});
        for (unsigned i = 256; i-- != 0;) {
            power = square(power);
            if (bit(exponent, i)) power = multiply(power, a);
        }
        return power;
    }

    // 0 < value < Modulus
    static bool valid_scalar(const integer& value) noexcept {
        integer ignored;
        return (subtract(ignored, value, Modulus) & nonzero(value)) != 0;
    }

private:
    static constexpr auto negative_inverse = [] {
        std::uint32_t inverse = 1;
        for (unsigned i = 0; i != 5; ++i) inverse *= 2u - Modulus[0] * inverse;
        return 0u - inverse;
    }();

    static constexpr auto radix_squared = [] {
        integer n{1};
        for (unsigned i = 0; i != 512; ++i) n = add(n, n);
        return n;
    }();
};

// RFC 7748 section 5. The affine input is little endian and its top bit is ignored.
inline digest x25519(std::span<const byte, 32> scalar, std::span<const byte, 32> peer) noexcept {
    using F = field<integer{0xffffffed, 0xffffffff, 0xffffffff, 0xffffffff, 0xffffffff, 0xffffffff, 0xffffffff, 0x7fffffff}>;
    auto k = decode(scalar, true);
    k[0] &= ~7u;
    k[7] = (k[7] & 0x3fffffffu) | 0x40000000u;
    auto coordinate = decode(peer, true);
    coordinate[7] &= 0x7fffffffu;
    const auto u = F::enter(F::reduce(coordinate));
    const auto a24 = F::enter({121665});
    auto x = F::enter({1}), z = integer{}, next_x = u, next_z = x;
    const auto swap = [](integer& a, integer& b, std::uint32_t choice) {
        const auto old = a;
        a = select(a, b, choice);
        b = select(b, old, choice);
    };
    std::uint32_t previous = 0;
    for (unsigned i = 255; i-- != 0;) {
        const auto current = bit(k, i);
        swap(x, next_x, previous ^ current);
        swap(z, next_z, previous ^ current);
        previous = current;
        const auto sum = F::add(x, z), difference = F::sub(x, z);
        const auto sum_squared = F::square(sum), difference_squared = F::square(difference);
        const auto delta = F::sub(sum_squared, difference_squared);
        const auto left = F::multiply(F::sub(next_x, next_z), sum);
        const auto right = F::multiply(F::add(next_x, next_z), difference);
        next_x = F::square(F::add(left, right));
        next_z = F::multiply(u, F::square(F::sub(left, right)));
        x = F::multiply(sum_squared, difference_squared);
        z = F::multiply(delta, F::add(sum_squared, F::multiply(a24, delta)));
    }
    wipe(k.data(), sizeof(k));
    const auto affine = F::multiply(select(x, next_x, previous), F::invert(select(z, next_z, previous)));
    return encode(F::leave(affine), true);
}

using p256_field = field<integer{0xffffffff, 0xffffffff, 0xffffffff, 0, 0, 0, 1, 0xffffffff}>;
using p256_order = field<integer{0xfc632551, 0xf3b9cac2, 0xa7179e84, 0xbce6faad, 0xffffffff, 0xffffffff, 0, 0xffffffff}>;

struct p256_point {
    integer x{}, y{}, z{}; // Jacobian coordinates. z == 0 represents infinity.
};

// Computes kP with a fixed schedule (double and add always), selecting the next Jacobian point
// with masks: the time depends on neither k nor P. P is affine (x, y), on the curve, not
// infinity. The exceptional additions are selected with masks too: the accumulator at infinity
// (it becomes P), equal to P (2P), or to -P (z = 0, infinity). Returns the affine coordinates
// (x, y), (0, 0) for infinity.
inline std::array<integer, 2> p256_multiply(const integer& k, const integer& px, const integer& py) noexcept {
    using F = p256_field;
    const p256_point base{F::enter(px), F::enter(py), F::enter({1})};
    const auto choose = [](const p256_point& a, const p256_point& b, std::uint32_t choice) {
        return p256_point{select(a.x, b.x, choice), select(a.y, b.y, choice), select(a.z, b.z, choice)};
    };
    const auto twice = [](const p256_point& point) {
        const auto y2 = F::square(point.y), z2 = F::square(point.z);
        const auto xy2 = F::multiply(point.x, y2);
        auto s = F::add(xy2, xy2);
        s = F::add(s, s);
        const auto slope = F::multiply(F::sub(point.x, z2), F::add(point.x, z2));
        const auto m = F::add(F::add(slope, slope), slope); // a = -3
        const auto x = F::sub(F::square(m), F::add(s, s));
        auto y4 = F::square(y2);
        for (unsigned i = 0; i != 3; ++i) y4 = F::add(y4, y4);
        const auto yz = F::multiply(point.y, point.z);
        return p256_point{x, F::sub(F::multiply(m, F::sub(s, x)), y4), F::add(yz, yz)};
    };
    const auto double_base = twice(base);
    p256_point acc;
    for (unsigned i = 256; i-- != 0;) {
        const auto doubled = twice(acc);
        const auto z2 = F::square(doubled.z);
        const auto h = F::sub(F::multiply(base.x, z2), doubled.x);
        const auto r = F::sub(F::multiply(base.y, F::multiply(z2, doubled.z)), doubled.y);
        const auto h2 = F::square(h), h3 = F::multiply(h2, h);
        const auto v = F::multiply(doubled.x, h2);
        const auto x = F::sub(F::sub(F::square(r), h3), F::add(v, v));
        const p256_point sum{x, F::sub(F::multiply(r, F::sub(v, x)), F::multiply(doubled.y, h3)), F::multiply(doubled.z, h)};
        const auto same = (1u ^ nonzero(h)) & (1u ^ nonzero(r));
        const auto candidate = choose(choose(sum, double_base, same), base, 1u ^ nonzero(doubled.z));
        acc = choose(doubled, candidate, bit(k, i));
    }
    const auto inverse = F::invert(acc.z), inverse_squared = F::square(inverse);
    return {F::leave(F::multiply(acc.x, inverse_squared)), F::leave(F::multiply(acc.y, F::multiply(inverse_squared, inverse)))};
}

// SEC 2 section 2.4.2: kG.
inline std::array<integer, 2> p256_base(const integer& k) noexcept {
    return p256_multiply(k, {0xd898c296, 0xf4a13945, 0x2deb33a0, 0x77037d81, 0x63a440f2, 0xf8bce6e5, 0xe12c4247, 0x6b17d1f2},
                         {0x37bf51f5, 0xcbb64068, 0x6b315ece, 0x2bce3357, 0x7c0f9e16, 0x8ee7eb4a, 0xfe1a7f9b, 0x4fe342e2});
}

} // namespace stdnet::inline STDNET_CONFIG_NAMESPACE::tls::detail
