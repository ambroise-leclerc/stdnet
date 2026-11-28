// SPDX-License-Identifier: Apache-2.0 WITH LLVM-exception
// Valgrind check (#33) that the private inputs of the two scalar multiplications never drive a
// branch or a memory address: they are marked undefined, and Memcheck reports any conditional
// jump or address that depends on them. Run under `valgrind --error-exitcode=1`.
#include <stdnet/tls/detail/field.hpp>

#include <valgrind/memcheck.h>

namespace d = stdnet::tls::detail;

namespace {
[[gnu::noinline]] auto run_p256(const d::integer& k) { return d::p256_base(k); }
[[gnu::noinline]] auto run_x25519(const d::digest& k) { return d::x25519(k, d::digest{9}); }
} // namespace

int main(int argc, char**) {
    d::integer scalar{static_cast<std::uint32_t>(argc), 0xbce6faad, 0x01010101};
    d::digest key{static_cast<d::byte>(argc), 0xab, 0x1e, 0xff, 0xc2};
    for (unsigned i = 0; i != 10; ++i) {
        scalar[2] ^= 1u << i;
        key[i] ^= static_cast<d::byte>(1 + i);
        VALGRIND_MAKE_MEM_UNDEFINED(scalar.data(), sizeof(scalar));
        VALGRIND_MAKE_MEM_UNDEFINED(key.data(), sizeof(key));
        auto point = run_p256(scalar);
        auto public_key = run_x25519(key);
        VALGRIND_MAKE_MEM_DEFINED(scalar.data(), sizeof(scalar));
        VALGRIND_MAKE_MEM_DEFINED(key.data(), sizeof(key));
        VALGRIND_MAKE_MEM_DEFINED(point.data(), sizeof(point));
        VALGRIND_MAKE_MEM_DEFINED(public_key.data(), sizeof(public_key));
        if (!d::nonzero(point[0]) || d::equal_secret(public_key, d::digest{})) return 1;
    }
}
