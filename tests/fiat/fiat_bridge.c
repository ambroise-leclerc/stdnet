/* SPDX-License-Identifier: Apache-2.0 WITH LLVM-exception
 * The field arithmetic of fiat-crypto (github.com/mit-plv/fiat-crypto, fiat-c/src: code generated with a machine-
 * checked proof of its correctness, MIT OR Apache-2.0 OR BSD-1-Clause) behind plain functions, for test_fiat.cpp
 * (#55). The generated files are not in this repository: STDNET_FIAT_CRYPTO_DIR names the directory that holds
 * p256_64.c, p256_scalar_64.c and curve25519_64.c (the CI job tls fetches them at a pinned commit). */
#include <stdint.h>

#include "p256_64.c"
#include "p256_scalar_64.c"
#include "curve25519_64.c"

/* P-256's field and order: Montgomery form with R = 2^256, four 64-bit limbs, fully reduced. */
void stdnet_fiat_p256_mul(uint64_t out[4], const uint64_t a[4], const uint64_t b[4]) { fiat_p256_mul(out, a, b); }
void stdnet_fiat_p256_square(uint64_t out[4], const uint64_t a[4]) { fiat_p256_square(out, a); }
void stdnet_fiat_p256_add(uint64_t out[4], const uint64_t a[4], const uint64_t b[4]) { fiat_p256_add(out, a, b); }
void stdnet_fiat_p256_sub(uint64_t out[4], const uint64_t a[4], const uint64_t b[4]) { fiat_p256_sub(out, a, b); }
void stdnet_fiat_p256_to_montgomery(uint64_t out[4], const uint64_t a[4]) { fiat_p256_to_montgomery(out, a); }
void stdnet_fiat_p256_from_montgomery(uint64_t out[4], const uint64_t a[4]) { fiat_p256_from_montgomery(out, a); }

void stdnet_fiat_p256_scalar_mul(uint64_t out[4], const uint64_t a[4], const uint64_t b[4]) { fiat_p256_scalar_mul(out, a, b); }
void stdnet_fiat_p256_scalar_square(uint64_t out[4], const uint64_t a[4]) { fiat_p256_scalar_square(out, a); }
void stdnet_fiat_p256_scalar_add(uint64_t out[4], const uint64_t a[4], const uint64_t b[4]) { fiat_p256_scalar_add(out, a, b); }
void stdnet_fiat_p256_scalar_sub(uint64_t out[4], const uint64_t a[4], const uint64_t b[4]) { fiat_p256_scalar_sub(out, a, b); }
void stdnet_fiat_p256_scalar_to_montgomery(uint64_t out[4], const uint64_t a[4]) { fiat_p256_scalar_to_montgomery(out, a); }
void stdnet_fiat_p256_scalar_from_montgomery(uint64_t out[4], const uint64_t a[4]) { fiat_p256_scalar_from_montgomery(out, a); }

/* Curve25519's field: unsaturated limbs, canonical little-endian bytes in and out (values below 2^255 - 19). */
void stdnet_fiat_25519_mul(uint8_t out[32], const uint8_t a[32], const uint8_t b[32]) {
    fiat_25519_tight_field_element x, y, r;
    fiat_25519_from_bytes(x, a);
    fiat_25519_from_bytes(y, b);
    fiat_25519_carry_mul(r, x, y);
    fiat_25519_to_bytes(out, r);
}
void stdnet_fiat_25519_square(uint8_t out[32], const uint8_t a[32]) {
    fiat_25519_tight_field_element x, r;
    fiat_25519_from_bytes(x, a);
    fiat_25519_carry_square(r, x);
    fiat_25519_to_bytes(out, r);
}
void stdnet_fiat_25519_add(uint8_t out[32], const uint8_t a[32], const uint8_t b[32]) {
    fiat_25519_tight_field_element x, y, r;
    fiat_25519_loose_field_element sum;
    fiat_25519_from_bytes(x, a);
    fiat_25519_from_bytes(y, b);
    fiat_25519_add(sum, x, y);
    fiat_25519_carry(r, sum);
    fiat_25519_to_bytes(out, r);
}
void stdnet_fiat_25519_sub(uint8_t out[32], const uint8_t a[32], const uint8_t b[32]) {
    fiat_25519_tight_field_element x, y, r;
    fiat_25519_loose_field_element difference;
    fiat_25519_from_bytes(x, a);
    fiat_25519_from_bytes(y, b);
    fiat_25519_sub(difference, x, y);
    fiat_25519_carry(r, difference);
    fiat_25519_to_bytes(out, r);
}
