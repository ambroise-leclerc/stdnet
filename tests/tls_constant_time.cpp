// SPDX-License-Identifier: Apache-2.0 WITH LLVM-exception
// Valgrind check (#33) that the secrets of the built-in engine never drive a branch or a memory
// address: they are marked undefined, and Memcheck reports any conditional jump or address that
// depends on them. Covers the two scalar multiplications, ECDSA signing (the long-term key and the
// RFC 6979 nonce), HKDF and record protection with secret traffic keys and secret plaintext (the
// tag check and the removal of the padding included), and the comparisons of secrets. The values
// the engine discloses on purpose (a signature, the outcome of a MAC check, the content type and
// length of a record) go through STDNET_TLS_DECLASSIFY. Run under `valgrind --error-exitcode=1`.
//
// The same operations are checked on Cortex-M by tests/embedded/run.py (QEMU traces).
#include <valgrind/memcheck.h>

#define STDNET_TLS_DECLASSIFY(address, size) VALGRIND_MAKE_MEM_DEFINED(address, size)

#include <stdnet/tls/detail/crypto.hpp>
#include <stdnet/tls/detail/wire.hpp>

#include <array>

namespace d = stdnet::tls::detail;

namespace {

template <class T>
void secret(T& value) {
    VALGRIND_MAKE_MEM_UNDEFINED(&value, sizeof(value));
}
template <class T>
void reveal(T& value) {
    VALGRIND_MAKE_MEM_DEFINED(&value, sizeof(value));
}

[[gnu::noinline]] auto run_p256(const d::integer& k) { return d::p256_base(k); }
// ECDHE on secp256r1 (#51): a secret scalar times a public point.
[[gnu::noinline]] bool run_p256_ecdh(const d::integer& k, d::view peer, d::digest& shared) { return d::p256_ecdh(k, peer, shared); }
[[gnu::noinline]] auto run_x25519(const d::digest& k) { return d::x25519(k, d::digest{9}); }
[[gnu::noinline]] auto run_sign(const d::digest& key, const d::digest& message) { return d::sign(key, message); }

// Seals a secret plaintext with secret keys, then opens it: HKDF-Expand-Label, ChaCha20,
// Poly1305, the tag comparison and the padding scan.
[[gnu::noinline]] bool run_record(const d::digest& traffic_secret, std::array<d::byte, 5 + 64 + 17>& record, unsigned suite) {
    d::traffic sender, receiver;
    sender.use_suite(suite); // ChaCha20-Poly1305, or AES-128-GCM (bitsliced AES, masked GHASH, #50)
    receiver.use_suite(suite);
    sender.install(traffic_secret);
    receiver.install(traffic_secret);
    std::size_t size = 0;
    if (sender.seal(d::application_data, record, 40, size) != d::no_error) return false; // 40 bytes of content
    d::byte type = 0;
    std::size_t plain = 0;
    const auto e = receiver.open(d::view(record).first(5), std::span(record).subspan(5, size - 5), type, plain);
    return e == d::no_error && type == d::application_data && plain == 40;
}

} // namespace

int main(int argc, char**) {
    d::integer scalar{static_cast<std::uint32_t>(argc), 0xbce6faad, 0x01010101};
    d::digest key{static_cast<d::byte>(argc), 0xab, 0x1e, 0xff, 0xc2};
    d::digest signing_key{0x26, 0xb2, 0x5d, 0x45, 0x75, 0x97, 0xa7, 0xb0, 0x46, 0x3f, 0x96, 0x20, 0xf6, 0x66, 0xdd, 0x10,
                          0xaa, 0x2c, 0x43, 0x73, 0xa5, 0x05, 0x96, 0x7c, 0x7c, 0x8d, 0x70, 0x92, 0x2a, 0x2d, 0x6e, 0xce};
    for (unsigned i = 0; i != 10; ++i) {
        scalar[2] ^= 1u << i;
        key[i] ^= static_cast<d::byte>(1 + i);
        secret(scalar);
        secret(key);
        auto point = run_p256(scalar);
        auto public_key = run_x25519(key);
        static const auto peer = d::p256_share(d::integer{0x12345678, 0x9abcdef0, 7}); // public
        d::digest shared{};
        const bool agreed = run_p256_ecdh(scalar, peer, shared);
        reveal(shared);
        if (!agreed || !d::nonzero(d::decode(shared))) return 5;
        reveal(scalar);
        reveal(key);
        reveal(point);
        reveal(public_key);
        if (!d::nonzero(point[0]) || d::equal_secret(public_key, d::digest{})) return 1;
    }
    for (unsigned i = 0; i != 3; ++i) {
        signing_key[31] ^= static_cast<d::byte>(i << 4);
        const d::digest message = d::hash(d::view(signing_key).first(i + 1));
        secret(signing_key);
        auto signature = run_sign(signing_key, message);
        reveal(signing_key);
        reveal(signature); // already public (declassified r and s)
        if (signature.size < 8) return 2;
    }
    for (const unsigned suite : {d::suite, d::aes_suite}) {
        d::digest traffic_secret = key;
        std::array<d::byte, 5 + 64 + 17> record{};
        for (std::size_t i = 0; i != 40; ++i) record[5 + i] = static_cast<d::byte>(i * 3 + 1);
        secret(traffic_secret);
        secret(record);
        const bool ok = run_record(traffic_secret, record, suite);
        if (!ok) return 3;
    }
    {
        d::digest a = key, b = key;
        b[7] ^= 1;
        secret(a);
        secret(b);
        if (d::equal_secret(a, b)) return 4; // the outcome is public, not the position of the difference
    }
}
