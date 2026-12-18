// SPDX-License-Identifier: Apache-2.0 WITH LLVM-exception
// The field arithmetic of the built-in engine (include/stdnet/tls/detail/field.hpp) against fiat-crypto's, whose code
// is generated with a machine-checked proof of its correctness (#55, docs/TLS-AUDIT.md): P-256's field and order,
// whose Montgomery form is the same (R = 2^256), limb for limb; Curve25519's field on canonical values. Edge values,
// then pseudo-random ones (a fixed seed unless one is given).
//
//   stdnet_fiat_tests [count [seed]]
#include <stdnet/tls/detail/field.hpp>

#include <array>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <random>
#include <vector>

namespace d = stdnet::tls::detail;

extern "C" {
void stdnet_fiat_p256_mul(std::uint64_t out[4], const std::uint64_t a[4], const std::uint64_t b[4]);
void stdnet_fiat_p256_square(std::uint64_t out[4], const std::uint64_t a[4]);
void stdnet_fiat_p256_add(std::uint64_t out[4], const std::uint64_t a[4], const std::uint64_t b[4]);
void stdnet_fiat_p256_sub(std::uint64_t out[4], const std::uint64_t a[4], const std::uint64_t b[4]);
void stdnet_fiat_p256_to_montgomery(std::uint64_t out[4], const std::uint64_t a[4]);
void stdnet_fiat_p256_from_montgomery(std::uint64_t out[4], const std::uint64_t a[4]);
void stdnet_fiat_p256_scalar_mul(std::uint64_t out[4], const std::uint64_t a[4], const std::uint64_t b[4]);
void stdnet_fiat_p256_scalar_square(std::uint64_t out[4], const std::uint64_t a[4]);
void stdnet_fiat_p256_scalar_add(std::uint64_t out[4], const std::uint64_t a[4], const std::uint64_t b[4]);
void stdnet_fiat_p256_scalar_sub(std::uint64_t out[4], const std::uint64_t a[4], const std::uint64_t b[4]);
void stdnet_fiat_p256_scalar_to_montgomery(std::uint64_t out[4], const std::uint64_t a[4]);
void stdnet_fiat_p256_scalar_from_montgomery(std::uint64_t out[4], const std::uint64_t a[4]);
void stdnet_fiat_25519_mul(std::uint8_t out[32], const std::uint8_t a[32], const std::uint8_t b[32]);
void stdnet_fiat_25519_square(std::uint8_t out[32], const std::uint8_t a[32]);
void stdnet_fiat_25519_add(std::uint8_t out[32], const std::uint8_t a[32], const std::uint8_t b[32]);
void stdnet_fiat_25519_sub(std::uint8_t out[32], const std::uint8_t a[32], const std::uint8_t b[32]);
}

namespace {

using p256_field = d::p256_field;
using p256_order = d::p256_order;
constexpr d::integer p25519{0xffffffed, 0xffffffff, 0xffffffff, 0xffffffff, 0xffffffff, 0xffffffff, 0xffffffff, 0x7fffffff};
using f25519 = d::field<p25519>; // the field of x25519 in field.hpp

int failures = 0;
std::uint64_t compared = 0;

using wide = std::array<std::uint64_t, 4>;
wide to_wide(const d::integer& a) {
    wide w;
    for (std::size_t i = 0; i != 4; ++i) w[i] = std::uint64_t{a[2 * i]} | std::uint64_t{a[2 * i + 1]} << 32;
    return w;
}
std::array<std::uint8_t, 32> to_bytes(const d::integer& a) {
    std::array<std::uint8_t, 32> b;
    for (std::size_t i = 0; i != 32; ++i) b[i] = static_cast<std::uint8_t>(a[i / 4] >> (8 * (i % 4)));
    return b;
}

void report(const char* what, const d::integer& a, const d::integer& b) {
    if (++failures > 10) return;
    std::printf("%s differs for\n  a =", what);
    for (std::size_t i = 8; i-- != 0;) std::printf(" %08x", a[i]);
    std::printf("\n  b =");
    for (std::size_t i = 8; i-- != 0;) std::printf(" %08x", b[i]);
    std::printf("\n");
}

bool less(const d::integer& a, const d::integer& m) {
    for (std::size_t i = 8; i-- != 0;)
        if (a[i] != m[i]) return a[i] < m[i];
    return false;
}
// A value below m: random limbs, reduced by subtracting m while it is not.
d::integer below(std::mt19937_64& rng, const d::integer& m) {
    d::integer v;
    for (auto& limb : v) limb = static_cast<std::uint32_t>(rng());
    // Some values with whole limbs of zeros or ones, where carries and borrows run long.
    const auto shape = rng() % 8;
    if (shape == 0) v[rng() % 8] = 0;
    if (shape == 1) v[rng() % 8] = 0xffffffff;
    if (shape == 2) v.fill(0xffffffff);
    while (!less(v, m)) {
        std::uint64_t borrow = 0;
        for (std::size_t i = 0; i != 8; ++i) {
            const auto x = std::uint64_t{v[i]} - m[i] - borrow;
            v[i] = static_cast<std::uint32_t>(x);
            borrow = x >> 63;
        }
    }
    return v;
}
d::integer minus(const d::integer& m, std::uint32_t k) {
    d::integer v = m;
    std::uint64_t borrow = k;
    for (auto& limb : v) {
        const auto x = std::uint64_t{limb} - borrow;
        limb = static_cast<std::uint32_t>(x);
        borrow = x >> 63;
    }
    return v;
}
std::vector<d::integer> edges(const d::integer& m) {
    std::vector<d::integer> e{{0}, {1}, {2}, minus(m, 1), minus(m, 2)};
    d::integer half = m; // (m - 1) / 2
    for (std::size_t i = 0; i != 8; ++i) half[i] = half[i] >> 1 | (i + 1 < 8 ? half[i + 1] << 31 : 0);
    e.push_back(half);
    d::integer top{};
    top[7] = 0x80000000;
    if (less(top, m)) e.push_back(top);
    d::integer low_ones{};
    low_ones.fill(0xffffffff);
    low_ones[7] = 0;
    e.push_back(low_ones);
    return e;
}

// P-256's field or order: stdnet and fiat-crypto in the same Montgomery form.
template <class F, auto mul, auto square, auto add, auto sub, auto to_montgomery, auto from_montgomery>
void montgomery(const char* name, const d::integer& m, std::mt19937_64& rng, std::uint64_t count) {
    auto check = [&](const d::integer& a, const d::integer& b) {
        const wide wa = to_wide(a), wb = to_wide(b);
        wide r;
        mul(r.data(), wa.data(), wb.data());
        if (to_wide(F::multiply(a, b)) != r) report(name, a, b);
        square(r.data(), wa.data());
        if (to_wide(F::square(a)) != r) report(name, a, a);
        add(r.data(), wa.data(), wb.data());
        if (to_wide(F::add(a, b)) != r) report(name, a, b);
        sub(r.data(), wa.data(), wb.data());
        if (to_wide(F::sub(a, b)) != r) report(name, a, b);
        to_montgomery(r.data(), wa.data());
        if (to_wide(F::enter(a)) != r) report(name, a, a);
        from_montgomery(r.data(), wa.data());
        if (to_wide(F::leave(a)) != r) report(name, a, a);
        compared += 6;
    };
    const auto e = edges(m);
    for (const auto& a : e)
        for (const auto& b : e) check(a, b);
    for (std::uint64_t i = 0; i != count; ++i) check(below(rng, m), below(rng, m));
    // Inversion (Fermat): a * a^-1 is one, in Montgomery form, by fiat-crypto's multiplication.
    const wide one_wide{1, 0, 0, 0};
    wide one;
    to_montgomery(one.data(), one_wide.data());
    for (std::uint64_t i = 0; i != count / 100 + 1; ++i) {
        const auto a = i == 0 ? d::integer{1} : below(rng, m);
        if (!d::nonzero(a)) continue;
        const wide wa = to_wide(a), inverse = to_wide(F::invert(a));
        wide r;
        mul(r.data(), wa.data(), inverse.data());
        if (r != one) report(name, a, a);
        ++compared;
    }
}

// Curve25519's field: stdnet's Montgomery form entered and left around each operation, against fiat-crypto's
// canonical results.
void curve25519(std::mt19937_64& rng, std::uint64_t count) {
    auto check = [](const d::integer& a, const d::integer& b) {
        const auto ba = to_bytes(a), bb = to_bytes(b);
        std::array<std::uint8_t, 32> r;
        const auto ma = f25519::enter(a), mb = f25519::enter(b);
        stdnet_fiat_25519_mul(r.data(), ba.data(), bb.data());
        if (to_bytes(f25519::leave(f25519::multiply(ma, mb))) != r) report("curve25519 multiply", a, b);
        stdnet_fiat_25519_square(r.data(), ba.data());
        if (to_bytes(f25519::leave(f25519::square(ma))) != r) report("curve25519 square", a, a);
        stdnet_fiat_25519_add(r.data(), ba.data(), bb.data());
        if (to_bytes(f25519::add(a, b)) != r) report("curve25519 add", a, b);
        stdnet_fiat_25519_sub(r.data(), ba.data(), bb.data());
        if (to_bytes(f25519::sub(a, b)) != r) report("curve25519 subtract", a, b);
        compared += 4;
    };
    const auto e = edges(p25519);
    for (const auto& a : e)
        for (const auto& b : e) check(a, b);
    for (std::uint64_t i = 0; i != count; ++i) check(below(rng, p25519), below(rng, p25519));
    // Inversion: a * a^-1 = 1, the product by fiat-crypto.
    std::array<std::uint8_t, 32> one{1};
    for (std::uint64_t i = 0; i != count / 100 + 1; ++i) {
        const auto a = i == 0 ? d::integer{1} : below(rng, p25519);
        if (!d::nonzero(a)) continue;
        const auto inverse = to_bytes(f25519::leave(f25519::invert(f25519::enter(a))));
        std::array<std::uint8_t, 32> r;
        const auto ba = to_bytes(a);
        stdnet_fiat_25519_mul(r.data(), ba.data(), inverse.data());
        if (r != one) report("curve25519 invert", a, a);
        ++compared;
    }
}

} // namespace

int main(int argc, char** argv) {
    const std::uint64_t count = argc > 1 ? std::strtoull(argv[1], nullptr, 10) : 200000;
    const std::uint64_t seed = argc > 2 ? std::strtoull(argv[2], nullptr, 10) : 55;
    std::mt19937_64 rng(seed);
    montgomery<p256_field, &stdnet_fiat_p256_mul, &stdnet_fiat_p256_square, &stdnet_fiat_p256_add, &stdnet_fiat_p256_sub,
               &stdnet_fiat_p256_to_montgomery, &stdnet_fiat_p256_from_montgomery>(
        "P-256 field", d::integer{0xffffffff, 0xffffffff, 0xffffffff, 0, 0, 0, 1, 0xffffffff}, rng, count);
    montgomery<p256_order, &stdnet_fiat_p256_scalar_mul, &stdnet_fiat_p256_scalar_square, &stdnet_fiat_p256_scalar_add,
               &stdnet_fiat_p256_scalar_sub, &stdnet_fiat_p256_scalar_to_montgomery, &stdnet_fiat_p256_scalar_from_montgomery>(
        "P-256 order", d::integer{0xfc632551, 0xf3b9cac2, 0xa7179e84, 0xbce6faad, 0xffffffff, 0xffffffff, 0, 0xffffffff}, rng, count);
    curve25519(rng, count);
    std::printf("%llu results compared with fiat-crypto (seed %llu): %s\n", static_cast<unsigned long long>(compared),
                static_cast<unsigned long long>(seed), failures == 0 ? "all equal" : "DIFFERENCES");
    return failures == 0 ? 0 : 1;
}
