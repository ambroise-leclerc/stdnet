// SPDX-License-Identifier: Apache-2.0 WITH LLVM-exception
// Constant-time check of the built-in engine's secret operations on Cortex-M (#33 phase 3), run
// under QEMU by run.py. Each operation runs twice, on two different secrets, between calls to
// ct_mark(); QEMU logs every translation block it executes (-d exec,nochain), and run.py requires
// the two runs to execute the same sequence of blocks: no branch depends on a secret in the Thumb
// code the compiler produced. run.py also lists the variable-time instructions (division, and
// the long multiplications of the Cortex-M3) of every executed function.
//
// The inputs are read through volatile pointers so that the compiler cannot specialise the code
// for them; the outputs are folded into a checksum that main() reports.
#include <stdnet/tls/credentials.hpp>
#include <stdnet/tls/detail/crypto.hpp>
#include <stdnet/tls/detail/wire.hpp>

#include "semihosting.hpp"

#include <array>
#include <cstring>
#include <string_view>
#include <vector>

namespace d = stdnet::tls::detail;

extern "C" [[gnu::noinline]] void ct_mark() { asm volatile("" ::: "memory"); }

namespace {

std::uint32_t checksum = 0;

void fold(const void* data, std::size_t size) {
    const auto* p = static_cast<const unsigned char*>(data);
    for (std::size_t i = 0; i != size; ++i) checksum = (checksum ^ p[i]) * 16777619u;
}

template <class T>
T opaque(const T& value) {
    T copy;
    const volatile unsigned char* source = reinterpret_cast<const volatile unsigned char*>(&value);
    auto* target = reinterpret_cast<unsigned char*>(&copy);
    for (std::size_t i = 0; i != sizeof(T); ++i) target[i] = source[i];
    return copy;
}

// Two secrets for each operation. The two signing keys give signatures of the same DER layout
// (r and s of 32 bytes without a sign byte), which is public and may shape the encoding.
constexpr d::digest secret_a{0x26, 0xb2, 0x5d, 0x45, 0x75, 0x97, 0xa7, 0xb0, 0x46, 0x3f, 0x96, 0x20, 0xf6, 0x66, 0xdd, 0x10,
                             0xaa, 0x2c, 0x43, 0x73, 0xa5, 0x05, 0x96, 0x7c, 0x7c, 0x8d, 0x70, 0x92, 0x2a, 0x2d, 0x6e, 0xce};
constexpr d::digest secret_b{0x25, 0x94, 0xb6, 0xa9, 0x2e, 0xbf, 0xb1, 0xc3, 0x31, 0x2d, 0xeb, 0x7d, 0x01, 0xc0, 0x15, 0xfb,
                             0x95, 0xe9, 0xfb, 0xe9, 0xbd, 0x7b, 0xc6, 0xb5, 0x27, 0xaf, 0x07, 0x81, 0x3e, 0xc7, 0xb9, 0x10};

[[gnu::noinline]] void run_x25519(const d::digest& scalar) {
    const auto shared = d::x25519(opaque(scalar), d::digest{9});
    fold(shared.data(), shared.size());
}

[[gnu::noinline]] void run_p256_base(const d::digest& scalar) {
    const auto point = d::p256_base(d::decode(opaque(scalar)));
    fold(point.data(), sizeof(point));
}

// ECDHE on secp256r1 (#51): a secret scalar times a public point, the same in both runs and
// computed before them (a function-local static would be initialised in the first run only).
std::array<d::byte, d::p256_share_size> ecdh_peer{};

[[gnu::noinline]] void run_p256_ecdh(const d::digest& scalar) {
    const auto& peer = ecdh_peer;
    d::digest shared{};
    if (!d::p256_ecdh(d::decode(opaque(scalar)), peer, shared)) embedded::exit(9);
    fold(shared.data(), shared.size());
}

[[gnu::noinline]] void run_sign(const d::digest& key) {
    d::digest message{};
    for (unsigned i = 0; i != 32; ++i) message[i] = static_cast<d::byte>(i * 7 + 1);
    const auto signature = d::sign(opaque(key), message);
    fold(signature.data.data(), signature.size);
}

// Record protection with secret traffic keys and secret plaintext: HKDF, ChaCha20, Poly1305, the
// tag comparison and the removal of the padding.
[[gnu::noinline]] void run_record(const d::digest& secret) {
    d::traffic sender, receiver;
    const auto key = opaque(secret);
    sender.install(key);
    receiver.install(key);
    std::array<d::byte, 5 + 100 + 17> record{};
    for (std::size_t i = 0; i != 100; ++i) record[5 + i] = static_cast<d::byte>(key[i % 32] ^ i);
    std::size_t size = 0;
    if (sender.seal(d::application_data, record, 100, size) != d::no_error) embedded::exit(4);
    d::byte type = 0;
    std::size_t plain = 0;
    if (receiver.open(d::view(record).first(5), std::span(record).subspan(5, size - 5), type, plain) != d::no_error) embedded::exit(5);
    fold(record.data(), record.size());
}

// The same with TLS_AES_128_GCM_SHA256 (#50): the bitsliced AES key schedule and rounds, the
// masked GHASH, the tag comparison and the padding.
[[gnu::noinline]] void run_record_aes(const d::digest& secret) {
    d::traffic sender, receiver;
    sender.use_suite(d::aes_suite);
    receiver.use_suite(d::aes_suite);
    const auto key = opaque(secret);
    sender.install(key);
    receiver.install(key);
    std::array<d::byte, 5 + 100 + 17> record{};
    for (std::size_t i = 0; i != 100; ++i) record[5 + i] = static_cast<d::byte>(key[i % 32] ^ i);
    std::size_t size = 0;
    if (sender.seal(d::application_data, record, 100, size) != d::no_error) embedded::exit(7);
    d::byte type = 0;
    std::size_t plain = 0;
    if (receiver.open(d::view(record).first(5), std::span(record).subspan(5, size - 5), type, plain) != d::no_error) embedded::exit(8);
    fold(record.data(), record.size());
}

// The Finished check: a comparison of secrets whose outcome is public.
[[gnu::noinline]] void run_compare(const d::digest& secret) {
    const auto a = opaque(secret);
    auto b = a;
    b[31] ^= 1;
    const bool same = d::equal_secret(a, b);
    fold(&same, 1);
}

// The base64 decoding of a PEM private key (same layout, different digits).
[[gnu::noinline]] void run_pem(const d::digest& secret) {
    std::string text = "-----BEGIN PRIVATE KEY-----\n";
    constexpr std::string_view alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    const auto key = opaque(secret);
    for (std::size_t i = 0; i != 64; ++i) text += alphabet[(key[i % 32] >> (i & 1 ? 2 : 0)) & 63];
    text += "\n-----END PRIVATE KEY-----\n";
    std::string_view source = text;
    std::vector<d::byte> decoded;
    bool found = false;
    if (!d::pem_block(source, "PRIVATE KEY", decoded, found) || !found) embedded::exit(6);
    fold(decoded.data(), decoded.size());
}

template <class Fn>
void twice(Fn fn) {
    ct_mark();
    fn(secret_a);
    ct_mark();
    fn(secret_b);
}

} // namespace

int main() {
    ecdh_peer = d::p256_share(d::integer{0x12345678, 0x9abcdef0, 7}); // public, before any measured run
    run_pem(secret_b); // warms the allocator up: both measured runs then find the same free blocks
    twice(run_x25519);
    twice(run_p256_base);
    twice(run_p256_ecdh);
    twice(run_sign);
    twice(run_record);
    twice(run_record_aes);
    twice(run_compare);
    twice(run_pem);
    ct_mark();
    embedded::print_number("checksum ", checksum);
    return 0;
}
