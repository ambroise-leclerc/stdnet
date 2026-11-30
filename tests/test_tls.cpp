// SPDX-License-Identifier: Apache-2.0 WITH LLVM-exception
// TLS (#33): primitives against RFC vectors, the RFC 8448 key schedule, parser refusals, record
// protection, credentials, and the server engine driven without I/O. Ported from WebFront.
#include "check.hpp"
#include "driver.hpp"

#include <network>

#include <algorithm>
#include <cstdio>
#include <fstream>
#include <sstream>
#include <string>
#include <string_view>
#include <vector>

namespace tls = stdnet::tls;
namespace d = stdnet::tls::detail;
using bytes_t = std::vector<d::byte>;
using d::view;

namespace {

bytes_t hex(std::string_view text) {
    constexpr std::string_view digits = "0123456789abcdef";
    bytes_t result;
    for (std::size_t i = 0; i + 1 < text.size(); i += 2)
        result.push_back(static_cast<d::byte>(digits.find(text[i]) * 16 + digits.find(text[i + 1])));
    return result;
}

bool eq(view a, view b) { return std::ranges::equal(a, b); }

// RFC 8448 section 3: the client's first flight.
bytes_t trace_hello() {
    return hex("010000c00303cb34ecb1e78163ba1c38c6dacb196a6dffa21a8d9912ec18a2ef6283024dece70000061301130313020100"
               "00910000000b0009000006736572766572ff01000100000a00140012001d0017001800190100010101020103010400230000"
               "003300260024001d002099381de560e4bd43d23d8e435a7dbafeb3c06e51c13cae4d5413691e529aaf2c002b0003020304"
               "000d0020001e040305030603020308040805080604010501060102010402050206020202002d00020101001c00024001");
}

std::string read_file(const std::string& path) {
    std::ifstream f(path, std::ios::binary);
    std::stringstream ss;
    ss << f.rdbuf();
    return ss.str();
}

const std::string fixtures = STDNET_TEST_FIXTURES;

tls::credentials test_identity() {
    return tls::credentials::from_pem(read_file(fixtures + "/cert.pem"), read_file(fixtures + "/key.pem"));
}

// A record header followed by the payload.
bytes_t record(d::byte type, view payload) {
    bytes_t r{type, 3, 3, static_cast<d::byte>(payload.size() >> 8), static_cast<d::byte>(payload.size())};
    r.insert(r.end(), payload.begin(), payload.end());
    return r;
}

template <class E>
void feed(E& e, view data) {
    while (!data.empty()) {
        auto room = e.receive_buffer();
        if (room.empty()) return;
        auto n = std::min(room.size(), data.size());
        std::memcpy(room.data(), data.data(), n);
        e.received(n);
        data = data.subspan(n);
    }
}

template <class E>
bytes_t drain(E& e) {
    bytes_t out;
    for (auto b = e.send_buffer(); !b.empty(); b = e.send_buffer()) {
        auto* p = reinterpret_cast<const d::byte*>(b.data());
        out.insert(out.end(), p, p + b.size());
        e.sent(b.size());
    }
    return out;
}

std::shared_ptr<const tls::engine_config> config(std::vector<std::string> alpn = {}) {
    auto c = std::make_shared<tls::engine_config>();
    c->identity = test_identity();
    c->alpn = std::move(alpn);
    return c;
}

} // namespace

TEST("tls: SHA-256, HMAC and HKDF match FIPS 180 and RFC 5869 A.1") {
    CHECK(eq(d::hash(d::bytes("abc")), hex("ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad")));
    const auto salt = hex("000102030405060708090a0b0c");
    const auto info = hex("f0f1f2f3f4f5f6f7f8f9");
    const bytes_t input(22, 0x0b);
    const auto key = d::hmac(salt, {input});
    CHECK(eq(key, hex("077709362c2e32df0ddc3f0dc47bba6390b6c73bb50f9c3122ec844ad7c2b3e5")));
    const auto first = d::hmac(key, {info, std::array<d::byte, 1>{1}});
    const auto second = d::hmac(key, {first, info, std::array<d::byte, 1>{2}});
    const auto expected = hex("3cb25f25faacd57a90434f64d0362f2a2d2d0a90cf1a5a4c5db02d56ecc4c5bf34007208d5b887185865");
    CHECK(eq(first, view(expected).first(32)));
    CHECK(eq(view(second).first(10), view(expected).subspan(32)));
}

TEST("tls: X25519 matches RFC 7748 section 6.1") {
    const auto scalar = hex("77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a");
    const auto peer = hex("de9edb7d7b7dc1b4d35b61c2ece435373f8343c85b78674dadfc7e146f882b4f");
    const auto secret = view(scalar).first<32>();
    CHECK(eq(d::x25519(secret, d::digest{9}), hex("8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a")));
    CHECK(eq(d::x25519(secret, view(peer).first<32>()), hex("4a5d9d5ba4ce2de1728e3bf480350f25e07e21c947d19e3376f09b3c1e161742")));
}

TEST("tls: the P-256 signature matches RFC 6979 A.2.5") {
    const auto scalar = hex("c9afa9d845ba75166b5c215767b1d6934e50c3db36e89b127b8a622b120f6721");
    const auto signature = d::sign(view(scalar).first<32>(), d::hash(d::bytes("sample")));
    CHECK(eq(signature.span(), hex("3046022100efd48b2aacb6a8fd1140dd9cd45e81d69d2c877b56aaf991c34d0ea84eaf3716"
                                   "022100f7cb1c942d657c41d436c7a1b6e29f65f3e900dbb9aff4064dc4ab2f843acda8")));
}

TEST("tls: bitsliced AES-128 matches FIPS 197 appendix C.1 (#50)") {
    const auto key = hex("000102030405060708090a0b0c0d0e0f");
    d::aes::key128 k(std::span<const d::byte, 16>(key.data(), 16));
    auto a = hex("00112233445566778899aabbccddeeff");
    auto b = hex("00000000000000000000000000000000");
    k.encrypt2(std::span<d::byte, 16>(a.data(), 16), std::span<d::byte, 16>(b.data(), 16));
    CHECK(eq(a, hex("69c4e0d86a7b0430d8cdb78070b4c55a")));
    // The second lane: AES-128 of the zero block under that key.
    CHECK(eq(b, hex("c6a13b37878f5b826f4f8162a1c8d879")));
}

TEST("tls: an AES-128-GCM key asks for an update after 2^24 records, ChaCha20-Poly1305 does not (#50)") {
    const auto secret = hex("0102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f20");
    for (const unsigned suite : {d::aes_suite, d::suite}) {
        d::traffic sender, receiver;
        sender.use_suite(suite);
        receiver.use_suite(suite);
        sender.install(secret);
        receiver.install(secret);
        sender.advance(d::traffic::aes_record_limit - 1);
        receiver.advance(d::traffic::aes_record_limit - 1);
        CHECK(!sender.needs_update());
        std::array<d::byte, 5 + 4 + 17> record{};
        std::size_t size = 0;
        REQUIRE(sender.seal(d::application_data, record, 4, size) == d::no_error); // the last record of this key
        d::byte type = 0;
        std::size_t plain = 0;
        CHECK(receiver.open(d::view(record).first(5), std::span(record).subspan(5, size - 5), type, plain) == d::no_error);
        CHECK(sender.needs_update() == (suite == d::aes_suite));
        sender.install(secret); // a new key: its own count
        CHECK(!sender.needs_update() && sender.sequence() == 0);
    }
}

TEST("tls: AES-128-GCM matches the GCM specification's test cases 2, 3 and 4 (#50)") {
    struct vector {
        const char *key, *iv, *plaintext, *aad, *ciphertext, *tag;
    };
    const vector vectors[] = {
        {"00000000000000000000000000000000", "000000000000000000000000", "00000000000000000000000000000000", "",
         "0388dace60b6a392f328c2b971b2fe78", "ab6e47d42cec13bdf53a67b21257bddf"},
        {"feffe9928665731c6d6a8f9467308308", "cafebabefacedbaddecaf888",
         "d9313225f88406e5a55909c5aff5269a86a7a9531534f7da2e4c303d8a318a721c3c0c95956809532fcf0e2449a6b525b16aedf5aa0de657ba637b391aafd255",
         "",
         "42831ec2217774244b7221b784d0d49ce3aa212f2c02a4e035c17e2329aca12e21d514b25466931c7d8f6a5aac84aa051ba30b396a0aac973d58e091473f5985",
         "4d5c2af327cd64a62cf35abd2ba6fab4"},
        {"feffe9928665731c6d6a8f9467308308", "cafebabefacedbaddecaf888",
         "d9313225f88406e5a55909c5aff5269a86a7a9531534f7da2e4c303d8a318a721c3c0c95956809532fcf0e2449a6b525b16aedf5aa0de657ba637b39",
         "feedfacedeadbeeffeedfacedeadbeefabaddad2",
         "42831ec2217774244b7221b784d0d49ce3aa212f2c02a4e035c17e2329aca12e21d514b25466931c7d8f6a5aac84aa051ba30b396a0aac973d58e091",
         "5bc94fbc3221a5db94fae95ae7121a47"},
    };
    for (const auto& v : vectors) {
        const auto key = hex(v.key), iv = hex(v.iv), aad = hex(v.aad);
        d::aes128_gcm gcm(std::span<const d::byte, 16>(key.data(), 16));
        auto data = hex(v.plaintext);
        const auto t = gcm.seal(std::span<const d::byte, 12>(iv.data(), 12), aad, data);
        CHECK(eq(data, hex(v.ciphertext)));
        CHECK(eq(t, hex(v.tag)));
        CHECK(gcm.open(std::span<const d::byte, 12>(iv.data(), 12), aad, data, t));
        CHECK(eq(data, hex(v.plaintext)));
        auto tampered = hex(v.ciphertext);
        tampered[0] ^= 1;
        CHECK(!gcm.open(std::span<const d::byte, 12>(iv.data(), 12), aad, tampered, t));
        CHECK(eq(tampered.data() ? view(tampered).subspan(1) : view{}, view(hex(v.ciphertext)).subspan(1))); // untouched
    }
}

TEST("tls: a ticket's binding follows the name and what authenticates the listener (#49)") {
    namespace tls = stdnet::tls;
    tls::engine_config psk_only;
    psk_only.psk = {"device-17", std::vector<std::byte>(32, std::byte{0x17})};
    d::digest a{}, b{}, c{}, e{};
    REQUIRE(d::ticket_binding(psk_only, "Device.Example.", a)); // a PSK-only listener still issues tickets
    REQUIRE(d::ticket_binding(psk_only, "device.example", b));
    CHECK(a == b); // the name, without case or trailing dot
    REQUIRE(d::ticket_binding(psk_only, "other.example", c));
    CHECK(a != c);
    psk_only.psk.key[0] = std::byte{0x18}; // a new PSK: earlier tickets do not resume
    REQUIRE(d::ticket_binding(psk_only, "device.example", e));
    CHECK(a != e);
    CHECK(!d::ticket_binding(tls::engine_config{}, "device.example", a)); // nothing authenticates it
    // A certificate and a PSK: rotating either one changes the binding.
    tls::engine_config both;
    both.identity = test_identity();
    both.psk = {"device-17", std::vector<std::byte>(32, std::byte{0x17})};
    REQUIRE(d::ticket_binding(both, "localhost", a));
    both.psk.key[0] = std::byte{0x18};
    REQUIRE(d::ticket_binding(both, "localhost", b));
    CHECK(a != b);
    both.identity = tls::credentials::from_pem(read_file(fixtures + "/other-cert.pem"), read_file(fixtures + "/other-key.pem"));
    REQUIRE(d::ticket_binding(both, "localhost", c));
    CHECK(b != c);
}

TEST("tls: RSA-PSS and PKCS#1 v1.5 verification match Wycheproof's vectors (#51)") {
    std::istringstream vectors(read_file(fixtures + "/wycheproof_rsa.txt"));
    std::string line;
    d::rsa::public_key key;
    bool key_ok = false;
    std::size_t checked = 0, keys = 0;
    while (std::getline(vectors, line)) {
        if (line.empty() || line[0] == '#') continue;
        std::istringstream fields(line);
        std::string kind;
        fields >> kind;
        if (kind == "key") {
            std::string der;
            fields >> der;
            const auto spki = hex(der);
            d::reader outer{spki};
            key_ok = d::rsa::parse(outer.der(0x30), key); // the contents of the SubjectPublicKeyInfo
            CHECK(key_ok);
            ++keys;
            continue;
        }
        std::string id, result, message, signature;
        fields >> id >> result >> message >> signature;
        REQUIRE(key_ok);
        const auto m = message == "-" ? bytes_t{} : hex(message);
        const auto sig = signature == "-" ? bytes_t{} : hex(signature);
        const auto h = d::hash(m);
        const bool ok = kind == "pss" ? d::rsa::verify_pss(key, h, sig) : d::rsa::verify_pkcs1(key, h, sig);
        if (result != "a" && ok != (result == "v")) {
            std::printf("  %s tcId %s: expected %s\n", kind.c_str(), id.c_str(), result == "v" ? "valid" : "invalid");
            CHECK(ok == (result == "v"));
        }
        ++checked;
    }
    CHECK(keys >= 4);
    CHECK(checked > 700);
}

TEST("tls: RSA public keys outside 2048..4096 bits, with an even modulus or exponent, are refused (#51)") {
    // SubjectPublicKeyInfo { rsaEncryption NULL, BIT STRING { RSAPublicKey { n, e } } }
    const auto spki = [](const bytes_t& n, const bytes_t& e) {
        const auto der = [](d::byte tag, const bytes_t& content) {
            bytes_t out{tag};
            if (content.size() < 128) {
                out.push_back(static_cast<d::byte>(content.size()));
            } else {
                out.push_back(0x82);
                out.push_back(static_cast<d::byte>(content.size() >> 8));
                out.push_back(static_cast<d::byte>(content.size()));
            }
            out.insert(out.end(), content.begin(), content.end());
            return out;
        };
        auto integers = der(2, n);
        const auto exponent = der(2, e);
        integers.insert(integers.end(), exponent.begin(), exponent.end());
        auto bits = der(0x30, integers);
        bits.insert(bits.begin(), 0);
        bytes_t algorithm = hex("06092a864886f70d0101010500");
        auto body = der(0x30, algorithm);
        const auto key = der(3, bits);
        body.insert(body.end(), key.begin(), key.end());
        return body; // the contents of the SubjectPublicKeyInfo, as certificate_public_key returns it
    };
    const auto modulus = [](std::size_t bits, bool odd) {
        bytes_t n((bits + 7) / 8 + 1, 0xa5); // a leading zero keeps the INTEGER positive
        n[0] = 0;
        n[1] = static_cast<d::byte>(0xff >> ((8 - bits % 8) % 8));
        n.back() = odd ? 0x01 : 0x02;
        return n;
    };
    d::rsa::public_key key;
    const bytes_t f4{0x01, 0x00, 0x01};
    CHECK(d::rsa::parse(spki(modulus(2048, true), f4), key) && key.bits == 2048 && key.e == 65537);
    CHECK(d::rsa::parse(spki(modulus(4096, true), f4), key) && key.bits == 4096);
    CHECK(!d::rsa::parse(spki(modulus(2047, true), f4), key));        // too short
    CHECK(!d::rsa::parse(spki(modulus(4097, true), f4), key));        // too long
    CHECK(!d::rsa::parse(spki(modulus(2048, false), f4), key));       // even modulus
    CHECK(!d::rsa::parse(spki(modulus(2048, true), {0x02}), key));    // even exponent
    CHECK(!d::rsa::parse(spki(modulus(2048, true), {0x01}), key));    // exponent 1
    CHECK(!d::rsa::parse(spki(modulus(2048, true), hex("0100000001")), key)); // above 2^32 - 1
    // An ECDSA P-256 key is not an RSA key.
    const auto identity = test_identity();
    const auto leaf = identity.leaf_certificate();
    const auto ec = d::certificate_public_key(view(reinterpret_cast<const d::byte*>(leaf.data()), leaf.size()));
    REQUIRE(!ec.empty());
    CHECK(!d::rsa::parse(ec, key));
}

TEST("tls: P-256 ECDH matches RFC 5903 section 8.1 (#51)") {
    const auto scalar = [](const char* text) {
        const auto b = hex(text);
        return d::decode(std::span<const d::byte, 32>(b.data(), 32));
    };
    const auto i = scalar("c88f01f510d9ac3f70a292daa2316de544e9aab8afe84049c62a9c57862d1433");
    const auto r = scalar("c6ef9c5d78ae012a011164acb397ce2088685d8f06bf9be0b283ab46476bee53");
    const auto gi = hex("04dad0b65394221cf9b051e1feca5787d098dfe637fc90b9ef945d0c377258118052"
                        "71a0461cdb8252d61f1c456fa3e59ab1f45b33accf5f58389e0577b8990bb3");
    const auto gr = hex("04d12dfb5289c8d4f81208b70270398c342296970a0bccb74c736fc7554494bf63"
                        "56fbf3ca366cc23e8157854c13c58d6aac23f046ada30f8353e74f33039872ab");
    const auto gir = hex("d6840f6b42f6edafd13116e0e12565202fef8e9ece7dce03812464d04b9442de");
    CHECK(eq(d::p256_share(i), gi));
    CHECK(eq(d::p256_share(r), gr));
    d::digest a{}, b{};
    REQUIRE(d::p256_ecdh(i, gr, a));
    REQUIRE(d::p256_ecdh(r, gi, b));
    CHECK(eq(a, gir) && eq(b, gir));
    // Shares that are not points of the curve are refused: y changed, compressed form, x >= p.
    auto bad = gr;
    bad[64] ^= 1;
    CHECK(!d::p256_ecdh(i, bad, a));
    bad = gr;
    bad[0] = 2;
    CHECK(!d::p256_ecdh(i, view(bad).first(33), a));
    CHECK(!d::p256_ecdh(i, bad, a));
    bad.assign(65, 0xff);
    bad[0] = 4;
    CHECK(!d::p256_ecdh(i, bad, a));
}

TEST("tls: zero-length Handshake and Alert records are unexpected_message, application data is not refused by its header (#53)") {
    d::record_header_info info;
    for (const bool encrypted : {false, true}) {
        CHECK(d::parse_record_header(hex("1603030000"), encrypted, info) == tls::errc::unexpected_message);
        CHECK(d::parse_record_header(hex("1503030000"), encrypted, info) == tls::errc::unexpected_message);
    }
    CHECK(d::parse_record_header(hex("1703030000"), false, info) == d::no_error); // the engine says unexpected_message
    CHECK(d::parse_record_header(hex("1703030000"), true, info) == tls::errc::decode_error); // no room for a tag
}

TEST("tls: signature_algorithms may be left out of a ClientHello that offers a PSK, not otherwise (#53)") {
    auto h = trace_hello();
    const auto at = std::ranges::search(h, hex("000d0020001e"));
    REQUIRE(!at.empty());
    const auto offset = static_cast<std::size_t>(at.begin() - h.begin());
    h.erase(h.begin() + static_cast<std::ptrdiff_t>(offset), h.begin() + static_cast<std::ptrdiff_t>(offset + 4 + 0x20));
    h[1] = static_cast<d::byte>((h.size() - 4) >> 16);
    h[2] = static_cast<d::byte>((h.size() - 4) >> 8);
    h[3] = static_cast<d::byte>(h.size() - 4);
    h[49] = static_cast<d::byte>((h.size() - 51) >> 8);
    h[50] = static_cast<d::byte>(h.size() - 51);
    d::client_hello parsed;
    CHECK(d::parse_client_hello(h, false, parsed) == tls::errc::missing_extension); // no PSK: required
}

TEST("tls: a ClientHello may carry any number of unknown extensions, but no type twice (#53)") {
    const auto with = [](const bytes_t& extra) {
        auto h = trace_hello();
        h.insert(h.end(), extra.begin(), extra.end());
        h[1] = static_cast<d::byte>((h.size() - 4) >> 16);
        h[2] = static_cast<d::byte>((h.size() - 4) >> 8);
        h[3] = static_cast<d::byte>(h.size() - 4);
        h[49] = static_cast<d::byte>((h.size() - 51) >> 8);
        h[50] = static_cast<d::byte>(h.size() - 51);
        return h;
    };
    d::client_hello parsed;
    bytes_t many;
    for (unsigned i = 0; i != 200; ++i) // tlsfuzzer's large-number-of-extensions sends a thousand
        many.insert(many.end(), {static_cast<d::byte>((1000 + i) >> 8), static_cast<d::byte>(1000 + i), 0, 1, 0x42});
    CHECK(d::parse_client_hello(with(many), false, parsed) == d::no_error);
    CHECK(d::parse_client_hello(with(hex("03e8000003e80000")), false, parsed) == tls::errc::illegal_parameter); // unknown, twice
    CHECK(d::parse_client_hello(with(hex("03e8000007e80000")), false, parsed) == d::no_error); // same bucket (mod 1024), distinct
    CHECK(d::parse_client_hello(with(hex("001c00024001")), false, parsed) == tls::errc::illegal_parameter); // record_size_limit again
}

// A reference for the field arithmetic (#55): schoolbook multiplication and bit-by-bit reduction,
// as plain as possible, to check the Montgomery code of field.hpp on random and edge inputs.
namespace field_reference {
using limbs = std::array<std::uint32_t, 9>; // 288 bits: a value below 2p, during the reduction
bool less(const limbs& a, const d::integer& m) {
    if (a[8] != 0) return false;
    for (std::size_t i = 8; i-- != 0;)
        if (a[i] != m[i]) return a[i] < m[i];
    return false;
}
void subtract(limbs& a, const d::integer& m) {
    std::int64_t borrow = 0;
    for (std::size_t i = 0; i != 9; ++i) {
        const std::int64_t v = std::int64_t{a[i]} - (i < 8 ? m[i] : 0) - borrow;
        a[i] = static_cast<std::uint32_t>(v);
        borrow = v < 0;
    }
}
// (a * b) mod m
d::integer multiply(const d::integer& a, const d::integer& b, const d::integer& m) {
    std::array<std::uint32_t, 16> product{};
    for (std::size_t i = 0; i != 8; ++i) {
        std::uint64_t carry = 0;
        for (std::size_t j = 0; j != 8; ++j) {
            carry += std::uint64_t{a[i]} * b[j] + product[i + j];
            product[i + j] = static_cast<std::uint32_t>(carry);
            carry >>= 32;
        }
        product[i + 8] = static_cast<std::uint32_t>(carry);
    }
    limbs r{};
    for (std::size_t bit = 512; bit-- != 0;) {
        std::uint32_t carry = (product[bit / 32] >> (bit % 32)) & 1;
        for (auto& limb : r) {
            const std::uint32_t next = limb >> 31;
            limb = limb << 1 | carry;
            carry = next;
        }
        if (!less(r, m)) subtract(r, m);
    }
    d::integer out;
    std::copy_n(r.begin(), 8, out.begin());
    return out;
}
d::integer reduce(d::integer a, const d::integer& m) { return multiply(a, d::integer{1}, m); }
} // namespace field_reference

template <class F>
void check_field(const d::integer& modulus) {
    namespace ref = field_reference;
    std::uint32_t state = 0x2545f491;
    const auto next = [&] {
        d::integer v;
        for (auto& limb : v) {
            state ^= state << 13;
            state ^= state >> 17;
            state ^= state << 5;
            limb = state;
        }
        return ref::reduce(v, modulus);
    };
    auto minus_one = modulus;
    minus_one[0] -= 1;
    std::vector<d::integer> values{d::integer{}, d::integer{1}, d::integer{2}, minus_one};
    for (int i = 0; i != 200; ++i) values.push_back(next());
    for (std::size_t i = 0; i != values.size(); ++i) {
        const auto& a = values[i];
        const auto& b = values[(i * 7 + 3) % values.size()];
        const auto ma = F::enter(a), mb = F::enter(b);
        CHECK(F::leave(ma) == a);
        CHECK(F::leave(F::multiply(ma, mb)) == ref::multiply(a, b, modulus));
        CHECK(F::leave(F::square(ma)) == ref::multiply(a, a, modulus));
        // a + b and a - b against the reference through (a + b) * 1 and b + (a - b) = a.
        const auto sum = F::leave(F::add(ma, mb)), difference = F::leave(F::sub(ma, mb));
        CHECK(ref::reduce(sum, modulus) == sum);
        CHECK(F::leave(F::add(F::enter(difference), mb)) == a);
        CHECK(F::leave(F::sub(F::enter(sum), mb)) == a);
        if (d::nonzero(a)) CHECK(F::leave(F::multiply(F::invert(ma), ma)) == d::integer{1});
    }
}

TEST("tls: field arithmetic matches a schoolbook reference for P-256 (field and order) and Curve25519 (#55)") {
    check_field<d::p256_field>(d::integer{0xffffffff, 0xffffffff, 0xffffffff, 0, 0, 0, 1, 0xffffffff});
    check_field<d::p256_order>(d::integer{0xfc632551, 0xf3b9cac2, 0xa7179e84, 0xbce6faad, 0xffffffff, 0xffffffff, 0, 0xffffffff});
    using curve25519 = d::field<d::integer{0xffffffed, 0xffffffff, 0xffffffff, 0xffffffff, 0xffffffff, 0xffffffff, 0xffffffff, 0x7fffffff}>;
    check_field<curve25519>(d::integer{0xffffffed, 0xffffffff, 0xffffffff, 0xffffffff, 0xffffffff, 0xffffffff, 0xffffffff, 0x7fffffff});
}

TEST("tls: ChaCha20-Poly1305 matches RFC 8439 section 2.8.2") {
    const auto key = hex("808182838485868788898a8b8c8d8e8f909192939495969798999a9b9c9d9e9f");
    const auto nonce = hex("070000004041424344454647");
    const auto aad = hex("50515253c0c1c2c3c4c5c6c7");
    const auto message = d::bytes("Ladies and Gentlemen of the class of '99: If I could offer you only one tip for the future, sunscreen would be it.");
    d::digest secret;
    d::nonce iv;
    std::ranges::copy(key, secret.begin());
    std::ranges::copy(nonce, iv.begin());
    bytes_t ciphertext(message.begin(), message.end());
    d::chacha_xor(secret, iv, ciphertext);
    CHECK(eq(ciphertext, hex("d31a8d34648e60db7b86afbc53ef7ec2a4aded51296e08fea9e2b5a736ee62d63dbea45e8ca9671282fafb69da92728b"
                             "1a71de0a9e060b2905d6a5b67ecd3b3692ddbd7f2d778b8c9803aee328091b58fab324e4fad675945585808b4831d7bc"
                             "3ff4def08e4b7a9de576d26586cec64b6116")));
    CHECK(eq(d::poly_tag(secret, iv, aad, ciphertext), hex("1ae10b594f09e26a7e902ecbd0600691")));
}

TEST("tls: Poly1305 reduction handles a carry around bit 130") {
    constexpr auto max = d::poly_mask;
    d::poly_limbs predecessor{max - 5, max, max, max, max};
    const auto unchanged = predecessor;
    d::reduce_poly(predecessor);
    CHECK(predecessor == unchanged);
    d::poly_limbs prime{max - 4, max, max, max, max};
    d::reduce_poly(prime);
    CHECK(prime == d::poly_limbs{});
    d::poly_limbs wide{max + 1, max, max, max, max};
    d::reduce_poly(wide);
    CHECK((wide == d::poly_limbs{5, 0, 0, 0, 0}));
}

TEST("tls: handshake traffic secrets match the RFC 8448 trace") {
    const auto hello = trace_hello();
    const auto server = hex("020000560303a6af06a4121860dc5e6e60249cd34c95930c8ac5cb1434dac155772ed3e2692800130100002e"
                            "00330024001d0020c9828876112095fe66762bdbf7c672e156d6cc253b833df1dd69b1b04e751f0f002b00020304");
    d::client_hello parsed;
    REQUIRE(d::parse_client_hello(hello, false, parsed) == d::no_error);
    const auto scalar = hex("b1580eeadf6dd589b8ef4f2d5652578cc810e9980191ec8d058308cea216a21e");
    const auto shared = d::x25519(view(scalar).first<32>(), parsed.share.first<32>());
    d::sha256 transcript;
    transcript.update(hello);
    transcript.update(server);
    const auto early = d::hmac(d::zeros, {d::zeros});
    const auto salt = d::expand_label(early, "derived", d::hash());
    const auto secret = d::hmac(salt, {shared});
    CHECK(eq(d::expand_label(secret, "c hs traffic", transcript.result()),
             hex("b3eddb126e067f35a780b3abf45e2d8f3b1a950738f52e9600746a0e27a55a21")));
    CHECK(eq(d::expand_label(secret, "s hs traffic", transcript.result()),
             hex("b67b7d690cc16c4e75e54213cb2d37b4e9c912bcded9105d42befd59d391ad38")));
}

TEST("tls: invalid ClientHellos are refused with the right alert") {
    const auto hello = trace_hello();
    d::client_hello parsed;
    for (std::size_t size = 0; size < hello.size(); ++size)
        CHECK(d::parse_client_hello(view(hello).first(size), false, parsed) != d::no_error);
    auto h = hello;
    h[5] = 2; // legacy_version
    CHECK(d::parse_client_hello(h, false, parsed) == tls::errc::protocol_version);
    h[5] = 3;
    h[42] = 2; // TLS_AES_256_GCM_SHA384 instead of AES-128-GCM
    h[44] = 2; // and instead of ChaCha20-Poly1305: no suite of the built-in engine (#50)
    CHECK(d::parse_client_hello(h, false, parsed) == tls::errc::handshake_failure);
    h[42] = 1; // AES-128-GCM alone is enough
    CHECK(d::parse_client_hello(h, false, parsed) == d::no_error);

    h = hello;
    const auto signature_algorithms = std::ranges::search(h, hex("000d0020001e"));
    REQUIRE(!signature_algorithms.empty());
    *signature_algorithms.begin() = 0xfe; // an unknown extension of the same length
    CHECK(d::parse_client_hello(h, false, parsed) == tls::errc::missing_extension);

    // A PSK offer requires key-exchange modes, and early data is forbidden on retry.
    h = hello;
    const auto modes = hex("002d00020101");
    const auto match = std::ranges::search(h, modes);
    REQUIRE(!match.empty());
    h.erase(match.begin(), match.end());
    const auto psk = hex("002a00000029002c000700010100000000002120");
    h.insert(h.end(), psk.begin(), psk.end());
    h.resize(h.size() + 32);
    const auto lengths = [&] {
        h[3] = static_cast<d::byte>(h.size() - 4);
        h[50] = static_cast<d::byte>(h.size() - 51);
    };
    lengths();
    CHECK(d::parse_client_hello(h, false, parsed) == tls::errc::missing_extension);
    h.insert(h.begin() + 51, modes.begin(), modes.end());
    lengths();
    CHECK(d::parse_client_hello(h, false, parsed) == d::no_error && parsed.early_data);
    CHECK(d::parse_client_hello(h, true, parsed) == tls::errc::illegal_parameter);
}

TEST("tls: ALPN selects the server's first protocol that the client offers") {
    const auto offered = hex("0002683208687474702f312e31"); // h2, http/1.1
    const std::vector<std::string> server{"http/1.1", "h2"};
    CHECK(d::select_alpn(view(offered), server) == 0);
    const std::vector<std::string> other{"spdy/3"};
    CHECK(d::select_alpn(view(offered), other) == -1);
}

TEST("tls: record protection refuses oversized records and corrupted tags, accepts padding") {
    d::record_header_info info;
    CHECK(d::parse_record_header(hex("1703034101"), true, info) == tls::errc::record_overflow);
    CHECK(d::parse_record_header(hex("1703020011"), true, info) == tls::errc::protocol_version);
    CHECK(d::parse_record_header(hex("1603030000"), false, info) == tls::errc::unexpected_message); // RFC 8446 §5.1 (#53)

    d::traffic sender, receiver;
    sender.install(d::zeros);
    receiver.install(d::zeros);
    bytes_t r(5 + 1 + 17);
    r[5] = 0x70;
    std::size_t size = 0;
    REQUIRE(sender.seal(d::application_data, r, 1, size) == d::no_error && size == r.size());
    bytes_t payload(r.begin() + 5, r.end());
    payload.back() ^= 1;
    d::byte type = 0;
    std::size_t plain = 0;
    CHECK(receiver.open(view(r).first(5), payload, type, plain) == tls::errc::bad_record_mac);
    payload.back() ^= 1;
    CHECK(receiver.open(view(r).first(5), payload, type, plain) == d::no_error);
    CHECK(type == d::application_data && plain == 1 && payload[0] == 0x70);

    // Padding follows the inner type; the whole TLSInnerPlaintext (content, type, padding) is at most
    // 2^14 + 1 bytes (RFC 8446 §5.4), or the reduced record_size_limit (RFC 8449).
    const auto key = d::expand_label(d::zeros, "key");
    d::nonce iv;
    std::ranges::copy_n(d::expand_label(d::zeros, "iv", {}, 12).begin(), iv.size(), iv.begin());
    std::size_t limit = d::max_plaintext;
    const auto open = [&](std::size_t content, std::size_t padding, std::size_t& out) {
        bytes_t p(content + 1 + padding, 0);
        p[content] = d::application_data;
        bytes_t header{d::application_data, 3, 3, static_cast<d::byte>((p.size() + 16) >> 8), static_cast<d::byte>(p.size() + 16)};
        d::chacha_xor(key, iv, p);
        const auto t = d::poly_tag(key, iv, header, p);
        p.insert(p.end(), t.begin(), t.end());
        d::traffic rx;
        rx.install(d::zeros);
        d::byte ty = 0;
        const auto e = rx.open(header, p, ty, out, limit);
        CHECK(e != d::no_error || ty == d::application_data);
        return e;
    };
    std::size_t out = 0;
    CHECK(open(d::max_plaintext, 0, out) == d::no_error && out == d::max_plaintext);
    CHECK(open(d::max_plaintext, 1, out) == tls::errc::record_overflow); // 2^14 + 2: no padding past 2^14 + 1 (#53)
    CHECK(open(d::max_plaintext - 8, 8, out) == d::no_error && out == d::max_plaintext - 8);
    CHECK(open(d::max_plaintext - 8, 9, out) == tls::errc::record_overflow); // tlsfuzzer's record-layer-limits
    CHECK(open(10, 200, out) == d::no_error && out == 10);
    CHECK(open(0, 0, out) == d::no_error && out == 0);
    CHECK(open(d::max_plaintext + 1, 0, out) == tls::errc::record_overflow);
    limit = 1023; // a record_size_limit of 1024
    CHECK(open(1023, 0, out) == d::no_error && out == 1023);
    CHECK(open(1000, 23, out) == d::no_error && out == 1000);
    CHECK(open(1000, 24, out) == tls::errc::record_overflow);

    // The sequence number never wraps.
    d::nonce n{};
    CHECK(d::record_nonce(n, UINT64_MAX - 1));
    d::nonce m{};
    CHECK(!d::record_nonce(m, UINT64_MAX));
}

TEST("tls: credentials load PKCS#8 and SEC 1 keys and refuse mismatches") {
    const auto chain = read_file(fixtures + "/cert.pem");
    std::error_code ec;
    auto pkcs8 = tls::credentials::from_pem(chain, read_file(fixtures + "/key.pem"), ec);
    CHECK(!ec && pkcs8);
    auto sec1 = tls::credentials::from_pem(chain, read_file(fixtures + "/key-sec1.pem"), ec);
    CHECK(!ec && sec1);
    CHECK(d::equal_secret(pkcs8.native()->key, sec1.native()->key));
    CHECK(!pkcs8.leaf_certificate().empty());
    auto files = tls::credentials::from_pem_files(fixtures + "/cert.pem", fixtures + "/key.pem", ec);
    CHECK(!ec && files);

    tls::credentials::from_pem(chain, "-----BEGIN EC PRIVATE KEY-----\nAAAA????\n-----END EC PRIVATE KEY-----\n", ec);
    CHECK(ec == tls::errc::invalid_credentials);
    tls::credentials::from_pem("", read_file(fixtures + "/key.pem"), ec);
    CHECK(ec == tls::errc::invalid_credentials);
    tls::credentials::from_pem(chain + "garbage", read_file(fixtures + "/key.pem"), ec);
    CHECK(ec == tls::errc::invalid_credentials);

    // A key that does not match the leaf: flip one bit of the SEC 1 scalar (DER).
    std::string key_text = read_file(fixtures + "/key-sec1.pem");
    std::string_view source = key_text;
    std::vector<d::byte> der;
    bool found = false;
    REQUIRE(d::pem_block(source, "EC PRIVATE KEY", der, found) && found);
    d::reader outer{der};
    d::reader key{outer.der(0x30)};
    key.der(2);
    const auto scalar = key.der(4);
    der[static_cast<std::size_t>(scalar.data() - der.data())] ^= 1;
    std::vector<std::vector<d::byte>> leaf_only;
    std::string_view c = chain;
    std::vector<d::byte> leaf;
    REQUIRE(d::pem_block(c, "CERTIFICATE", leaf, found) && found);
    leaf_only.push_back(leaf);
    d::parsed_key parsed;
    REQUIRE(d::parse_private_key(der, parsed)); // a valid SEC 1 key, of another point
    CHECK(!d::make_identity(leaf_only, parsed, ec) && ec == tls::errc::invalid_credentials);
    bool threw = false;
    try {
        tls::credentials::from_pem("", "");
    } catch (const std::system_error& e) {
        threw = e.code() == tls::errc::invalid_credentials;
    }
    CHECK(threw);
}

TEST("tls: error codes carry the alert values") {
    std::error_code ec = tls::errc::no_application_protocol;
    CHECK(ec.value() == 120 && ec.category() == tls::tls_category());
    CHECK(ec.message() == "TLS alert: no_application_protocol");
    CHECK(std::error_code(tls::errc::handshake_timeout).value() >= 256);
}

TEST("tls engine: answers the RFC 8448 ClientHello with a ServerHello and an encrypted flight") {
    tls::builtin_engine e(config({"http/1.1"}));
    e.set_role(tls::role::server);
    CHECK(e.write_buffer().empty()); // no data before the handshake
    feed(e, record(d::handshake_record, trace_hello()));
    CHECK(!e.failed());
    const auto out = drain(e);
    REQUIRE(out.size() > 5 + 4);
    CHECK(out[0] == d::handshake_record && out[5] == 2); // ServerHello
    const std::size_t hello_size = 5 + (std::size_t{out[3]} << 8 | out[4]);
    // The trace's session ID is empty: no compatibility change_cipher_spec, protected records follow.
    REQUIRE(out.size() > hello_size);
    CHECK(out[hello_size] == d::application_data);
    CHECK(!e.handshake_complete());
    // A wrong client Finished: decrypt_error is not even reachable without the keys, so a record
    // that does not authenticate is a bad_record_mac.
    feed(e, record(d::application_data, bytes_t(40, 0x55)));
    CHECK(e.failed() && e.error() == tls::errc::bad_record_mac);
    const auto alert = drain(e);
    CHECK(!alert.empty() && alert[0] == d::application_data); // protected alert
}

TEST("tls engine: refusals produce a plaintext alert") {
    {
        tls::builtin_engine e(config({"spdy/3"})); // the trace offers no ALPN: accepted
        e.set_role(tls::role::server);
        feed(e, record(d::handshake_record, trace_hello()));
        CHECK(!e.failed());
    }
    {
        tls::builtin_engine e(config());
        e.set_role(tls::role::server);
        feed(e, record(d::application_data, bytes_t(20, 1))); // before any ClientHello
        CHECK(e.failed() && e.error() == tls::errc::unexpected_message);
        CHECK(eq(drain(e), hex("1503030002020a")));
    }
    {
        tls::builtin_engine e(config());
        e.set_role(tls::role::server);
        feed(e, record(d::change_cipher_spec, hex("01"))); // not before the first ClientHello
        CHECK(e.failed() && e.error() == tls::errc::unexpected_message);
        CHECK(eq(drain(e), hex("1503030002020a")));
    }
    {
        tls::builtin_engine e(config());
        e.set_role(tls::role::server);
        auto h = trace_hello();
        h[5] = 2;
        feed(e, record(d::handshake_record, h));
        CHECK(e.error() == tls::errc::protocol_version);
        CHECK(eq(drain(e), hex("15030300020246")));
    }
    {
        tls::builtin_engine e(config());
        e.set_role(tls::role::server);
        feed(e, hex("1603034101")); // oversized plaintext record
        CHECK(e.error() == tls::errc::record_overflow);
    }
    {
        tls::builtin_engine e(config());
        e.set_role(tls::role::server);
        feed(e, view(record(d::handshake_record, trace_hello())).first(50));
        e.received_eof();
        CHECK(e.error() == tls::errc::truncated_stream);
        CHECK(drain(e).empty()); // the transport is gone: no alert
    }
    {
        // The random source fails: internal_error (80) is sent.
        auto c = std::make_shared<tls::engine_config>(*config());
        c->random = [](std::span<std::byte>) noexcept { return false; };
        tls::builtin_engine e(c);
        e.set_role(tls::role::server);
        feed(e, record(d::handshake_record, trace_hello()));
        CHECK(e.error() == tls::errc::entropy_unavailable);
        CHECK(eq(drain(e), hex("15030300020250")));
    }
    {
        tls::builtin_engine e(nullptr);
        e.set_role(tls::role::server);
        CHECK(e.error() == tls::errc::no_local_identity);
    }
}

TEST("tls engine: server_engine keeps the phase 1 behaviour, its role fixed at construction") {
    tls::server_engine e(config());
    CHECK(!e.receive_buffer().empty() && e.role() == tls::role::server);
    CHECK(!e.set_role(tls::role::client) && e.set_role(tls::role::server));
    feed(e, record(d::handshake_record, trace_hello()));
    CHECK(!e.failed() && !drain(e).empty());
    tls::server_engine none(nullptr);
    CHECK(none.error() == tls::errc::no_local_identity);
    // Through tls::stream: a client handshake is not supported.
    stdnet::io_context ctx;
    using stdnet::ip::tcp;
    tcp::acceptor acc(ctx, tcp::endpoint(stdnet::ip::address_v4::loopback(), 0));
    tcp::socket socket(ctx);
    socket.connect(acc.local_endpoint());
    tls::stream<tcp::socket, tls::server_engine> s(std::move(socket), config());
    auto r = test::run(ctx, tls::async_handshake(s, tls::role::client));
    CHECK(r.error && *r.error == stdnet::error::not_supported);
}

TEST("tls engine: a ClientHello fragmented over records, one byte each") {
    tls::builtin_engine e(config());
    e.set_role(tls::role::server);
    const auto hello = trace_hello();
    for (auto b : hello) feed(e, record(d::handshake_record, view(&b, 1)));
    CHECK(!e.failed());
    CHECK(!drain(e).empty());
}

// The RFC 8448 ClientHello with its x25519 key share replaced by `group`'s (#51).
bytes_t hello_with_share(unsigned group, const bytes_t& key) {
    auto h = trace_hello();
    const auto share = std::ranges::search(h, hex("003300260024001d0020"));
    if (share.empty()) return {}; // the caller's handshake then fails
    const auto at = static_cast<std::size_t>(share.begin() - h.begin());
    const std::size_t entry = 2 + 2 + key.size();
    bytes_t extension{0, 0x33, static_cast<d::byte>((entry + 2) >> 8), static_cast<d::byte>(entry + 2), static_cast<d::byte>(entry >> 8),
                      static_cast<d::byte>(entry), static_cast<d::byte>(group >> 8), static_cast<d::byte>(group),
                      static_cast<d::byte>(key.size() >> 8), static_cast<d::byte>(key.size())};
    extension.insert(extension.end(), key.begin(), key.end());
    h.erase(h.begin() + static_cast<std::ptrdiff_t>(at), h.begin() + static_cast<std::ptrdiff_t>(at + 10 + 32));
    h.insert(h.begin() + static_cast<std::ptrdiff_t>(at), extension.begin(), extension.end());
    h[1] = static_cast<d::byte>((h.size() - 4) >> 16);
    h[2] = static_cast<d::byte>((h.size() - 4) >> 8);
    h[3] = static_cast<d::byte>(h.size() - 4);
    const auto extensions_at = std::size_t{49}; // after version, random, session, suites, compression
    h[extensions_at] = static_cast<d::byte>((h.size() - extensions_at - 2) >> 8);
    h[extensions_at + 1] = static_cast<d::byte>(h.size() - extensions_at - 2);
    return h;
}

TEST("tls engine: a ClientHello with a share only for a group the server lacks gets a HelloRetryRequest") {
    bytes_t p384(97, 0x11); // secp384r1, which the RFC 8448 ClientHello lists after x25519 and secp256r1
    p384[0] = 4;
    tls::builtin_engine e(config());
    e.set_role(tls::role::server);
    feed(e, record(d::handshake_record, hello_with_share(24, p384)));
    REQUIRE(!e.failed());
    const auto out = drain(e);
    REQUIRE(out.size() > 5 + 6 + 32);
    CHECK(out[5] == 2 && eq(view(out).subspan(5 + 6, 32), d::retry_random));
    // The HelloRetryRequest asks for x25519, the server's first group the client supports.
    CHECK(!std::ranges::search(out, hex("003300020" "01d")).empty());
    CHECK(!e.handshake_complete());
}

TEST("tls engine: a secp256r1 share is accepted, and refused off the curve (#51)") {
    const auto gi = hex("04dad0b65394221cf9b051e1feca5787d098dfe637fc90b9ef945d0c377258118052"
                        "71a0461cdb8252d61f1c456fa3e59ab1f45b33accf5f58389e0577b8990bb3");
    {
        tls::builtin_engine e(config());
        e.set_role(tls::role::server);
        feed(e, record(d::handshake_record, hello_with_share(23, gi)));
        REQUIRE(!e.failed());
        const auto out = drain(e);
        REQUIRE(out.size() > 5 + 6 + 32);
        CHECK(out[5] == 2 && !eq(view(out).subspan(5 + 6, 32), d::retry_random)); // a ServerHello
        CHECK(!std::ranges::search(out, hex("0033004500170041" "04")).empty());    // its secp256r1 share
    }
    auto off = gi;
    off[64] ^= 1;
    tls::builtin_engine e(config());
    e.set_role(tls::role::server);
    feed(e, record(d::handshake_record, hello_with_share(23, off)));
    CHECK(e.failed() && e.error() == tls::errc::illegal_parameter);
}

TEST("tls: ECDSA P-256 verification accepts the RFC 6979 A.2.5 signatures and nothing else") {
    std::array<d::byte, 64> key;
    const auto x = hex("60fed4ba255a9d31c961eb74c6356d68c049b8923b61fa6ce669622e60f29fb6");
    const auto y = hex("7903fe1008b8bc99a41ae9e95628bc64f2f1b20c2d7e9f5177a3c294d4462299");
    std::ranges::copy(x, key.begin());
    std::ranges::copy(y, key.begin() + 32);
    const auto sample = hex("3046022100efd48b2aacb6a8fd1140dd9cd45e81d69d2c877b56aaf991c34d0ea84eaf3716"
                            "022100f7cb1c942d657c41d436c7a1b6e29f65f3e900dbb9aff4064dc4ab2f843acda8");
    const auto test = hex("3045022100f1abb023518351cd71d881567b1ea663ed3efcf6c5132b354f28d3b0b7d38367"
                          "0220019f4113742a2b14bd25926b49c649155f267e60d3814b4c0cc84250e46f0083");
    CHECK(d::verify_signature(key, d::hash(d::bytes("sample")), sample));
    CHECK(d::verify_signature(key, d::hash(d::bytes("test")), test));
    CHECK(!d::verify_signature(key, d::hash(d::bytes("test")), sample));   // another message
    auto bad = sample;
    bad[10] ^= 1;
    CHECK(!d::verify_signature(key, d::hash(d::bytes("sample")), bad));    // another r
    auto other_key = key;
    other_key[63] ^= 1;                                                    // off the curve
    CHECK(!d::verify_signature(other_key, d::hash(d::bytes("sample")), sample));
    // Signing then verifying with the fixture key.
    const auto scalar = hex("c9afa9d845ba75166b5c215767b1d6934e50c3db36e89b127b8a622b120f6721");
    const auto own = d::sign(view(scalar).first<32>(), d::hash(d::bytes("stdnet")));
    CHECK(d::verify_signature(key, d::hash(d::bytes("stdnet")), own.span()));
    // r = 0, a non-minimal INTEGER, trailing bytes, a negative INTEGER.
    CHECK(!d::verify_signature(key, d::hash(d::bytes("sample")), hex("3006020100020101")));
    auto padded = hex("3047022200");
    padded.insert(padded.end(), sample.begin() + 5, sample.end());
    CHECK(!d::verify_signature(key, d::hash(d::bytes("sample")), padded));
    auto trailing = sample;
    trailing.push_back(0);
    CHECK(!d::verify_signature(key, d::hash(d::bytes("sample")), trailing));
    CHECK(!d::verify_signature(key, d::hash(d::bytes("sample")), hex("3006020180020101"))); // r < 0
}

TEST("tls: a certificate loads from PEM and DER and exposes its public key") {
    std::error_code ec;
    auto c = tls::certificate::from_pem(read_file(fixtures + "/cert.pem"), ec);
    REQUIRE(!ec && c);
    const auto id = test_identity();
    CHECK(std::ranges::equal(c.der(), id.leaf_certificate()));
    CHECK(!c.public_key_info().empty());
    auto again = tls::certificate::from_der(c.der(), ec);
    CHECK(!ec && std::ranges::equal(again.public_key_info(), c.public_key_info()));
    auto other = tls::certificate::from_pem(read_file(fixtures + "/other-cert.pem"));
    CHECK(!std::ranges::equal(other.public_key_info(), c.public_key_info()));
    tls::certificate::from_pem(read_file(fixtures + "/cert.pem") + read_file(fixtures + "/other-cert.pem"), ec);
    CHECK(ec == tls::errc::invalid_credentials); // exactly one certificate
    tls::certificate::from_pem("", ec);
    CHECK(ec == tls::errc::invalid_credentials);
    const std::array<std::byte, 3> junk{std::byte{0x30}, std::byte{1}, std::byte{0}};
    tls::certificate::from_der(junk, ec);
    CHECK(ec == tls::errc::invalid_credentials);
    CHECK(!tls::certificate{});
}

TEST("tls: all_from_pem loads a bundle, ignoring the text outside CERTIFICATE blocks (#41)") {
    const auto cert = read_file(fixtures + "/cert.pem");
    const auto other = read_file(fixtures + "/other-cert.pem");
    const auto ca = read_file(fixtures + "/ca-cert.pem");
    std::error_code ec;
    // A bundle as distributions ship them: comments, then blocks; another block type is skipped.
    const std::string bundle = "# Issuer: CN=stdnet test\n" + cert + "\n# second\n" + other +
                               "-----BEGIN X509 CRL-----\nAAAA\n-----END X509 CRL-----\n" + ca + "trailing text";
    const auto all = tls::certificate::all_from_pem(bundle, ec);
    REQUIRE(!ec && all.size() == 3);
    CHECK(std::ranges::equal(all[0].der(), tls::certificate::from_pem(cert).der()));
    CHECK(std::ranges::equal(all[1].der(), tls::certificate::from_pem(other).der()));
    CHECK(std::ranges::equal(all[2].der(), tls::certificate::from_pem(ca).der()));
    CHECK(tls::certificate::all_from_pem(cert, ec).size() == 1 && !ec);
    // Refusals: no block, a malformed block, an unterminated block, a block that is not a certificate.
    CHECK(tls::certificate::all_from_pem("# only comments\n", ec).empty() && ec == tls::errc::invalid_credentials);
    CHECK(tls::certificate::all_from_pem("", ec).empty() && ec == tls::errc::invalid_credentials);
    CHECK(tls::certificate::all_from_pem(cert + "-----BEGIN CERTIFICATE-----\n!!!!\n-----END CERTIFICATE-----\n", ec).empty() &&
          ec == tls::errc::invalid_credentials);
    CHECK(tls::certificate::all_from_pem(cert + "-----BEGIN CERTIFICATE-----\nMIIB\n", ec).empty() &&
          ec == tls::errc::invalid_credentials);
    CHECK(tls::certificate::all_from_pem("-----BEGIN CERTIFICATE-----\nMAMCAQA=\n-----END CERTIFICATE-----\n", ec).empty() &&
          ec == tls::errc::invalid_credentials);
    // The size limit is the bundle's, larger than the one of a single certificate.
    std::string large(tls::certificate::max_bundle_bytes - cert.size(), '#');
    CHECK(tls::certificate::all_from_pem(large + cert, ec).size() == 1 && !ec);
    CHECK(tls::certificate::all_from_pem(large + cert + "#", ec).empty() && ec == tls::errc::invalid_credentials);
    // From a file.
    const auto from_file = tls::certificate::all_from_pem_file(fixtures + "/ca-cert.pem", ec);
    CHECK(!ec && from_file.size() == 1);
    CHECK(tls::certificate::all_from_pem_file(fixtures + "/missing.pem", ec).empty() && ec == tls::errc::invalid_credentials);
#if defined(__cpp_exceptions) || defined(_CPPUNWIND)
    bool threw = false;
    try {
        (void)tls::certificate::all_from_pem("nothing");
    } catch (const std::system_error& e) {
        threw = e.code() == tls::errc::invalid_credentials;
    }
    CHECK(threw);
#endif
}

TEST("tls: system_trust_anchors returns the platform's roots (#42)") {
    // Every hosted CI machine has a trust store (the ROOT store on Windows, a bundle elsewhere).
    std::error_code ec;
    const auto roots = tls::system_trust_anchors(ec);
    CHECK(!ec);
    CHECK(!roots.empty()); // SSL_CERT_FILE may name a small private bundle
    CHECK(std::ranges::all_of(roots, [](const tls::certificate& c) { return c && !c.public_key_info().empty(); }));
#if !defined(_WIN32)
    // SSL_CERT_FILE names the bundle to use, as with OpenSSL; a missing file is ignored.
    const auto with = [](const std::string& value, auto&& body) {
        const char* old = std::getenv("SSL_CERT_FILE");
        const std::string saved = old ? old : "";
        ::setenv("SSL_CERT_FILE", value.c_str(), 1);
        body();
        if (old) ::setenv("SSL_CERT_FILE", saved.c_str(), 1);
        else ::unsetenv("SSL_CERT_FILE");
    };
    with(fixtures + "/ca-cert.pem", [&] {
        const auto one = tls::system_trust_anchors(ec);
        CHECK(!ec && one.size() == 1);
        CHECK(one.size() == 1 && std::ranges::equal(one[0].der(), tls::certificate::from_pem(read_file(fixtures + "/ca-cert.pem")).der()));
    });
    with(fixtures + "/no-such-file.pem", [&] { CHECK(tls::system_trust_anchors(ec).size() == roots.size() && !ec); });
    // A root stdnet cannot parse is skipped, not the whole bundle (unlike all_from_pem).
    const auto mixed = std::filesystem::temp_directory_path() / "stdnet-mixed-bundle.pem";
    {
        std::ofstream out(mixed, std::ios::binary);
        out << "-----BEGIN CERTIFICATE-----\nMAMCAQA=\n-----END CERTIFICATE-----\n"   // not a certificate
            << "-----BEGIN CERTIFICATE-----\n!!!!\n-----END CERTIFICATE-----\n"       // not base64
            << read_file(fixtures + "/ca-cert.pem");
    }
    with(mixed.string(), [&] {
        const auto one = tls::system_trust_anchors(ec);
        CHECK(!ec && one.size() == 1);
    });
    std::filesystem::remove(mixed);
#endif
    // Explicit distrust (Windows' Disallowed store): not a test certificate; on Windows, every
    // certificate of the Disallowed store.
    CHECK(!d::system_distrusts(tls::certificate::from_pem(read_file(fixtures + "/cert.pem")).der()));
#if defined(_WIN32)
    const d::store_handle disallowed{CertOpenSystemStoreW(0, L"Disallowed")};
    if (PCCERT_CONTEXT c = disallowed.handle ? CertEnumCertificatesInStore(disallowed.handle, nullptr) : nullptr) {
        CHECK(d::system_distrusts(std::as_bytes(std::span(c->pbCertEncoded, c->cbCertEncoded))));
        CertFreeCertificateContext(c);
    }
#endif
}

#if defined(_WIN32)
TEST("tls: Web PKI with Windows' chain engine, exclusive trust anchors (#42)") {
    const auto leaf = tls::certificate::from_pem(read_file(fixtures + "/ca-leaf-cert.pem"));
    const std::array<std::span<const std::byte>, 1> chain{leaf.der()};
    const std::vector<tls::certificate> root{tls::certificate::from_pem(read_file(fixtures + "/ca-cert.pem"))};
    const std::vector<tls::certificate> other{tls::certificate::from_pem(read_file(fixtures + "/cert.pem"))};
    CHECK(d::windows_web_pki(chain, "localhost", root) == d::no_error);
    CHECK(d::windows_web_pki(chain, "127.0.0.1", root) == d::no_error);
    CHECK(d::windows_web_pki(chain, "example.com", root) == tls::errc::certificate_unknown);
    CHECK(d::windows_web_pki(chain, "localhost", other) == tls::errc::unknown_ca);
    CHECK(d::windows_web_pki(chain, "localhost", {}) == tls::errc::unknown_ca); // not a system root
    CHECK(d::windows_web_pki(chain, "", root) == tls::errc::no_trust_policy);
}
#endif

namespace {

std::shared_ptr<tls::engine_config> client_config(std::vector<std::string> alpn = {}, const char* pin = "/cert.pem") {
    auto c = std::make_shared<tls::engine_config>();
    if (pin) c->pinned_certificates.push_back(tls::certificate::from_pem(read_file(fixtures + pin)));
    c->alpn = std::move(alpn);
    c->server_name = "localhost";
    return c;
}

// Moves bytes between two engines until neither has anything to send. `tamper` may change the
// bytes going from the server to the client.
template <class C, class S, class Tamper>
void pump(C& client, S& server, Tamper tamper) {
    for (bool moved = true; moved;) {
        moved = false;
        if (auto out = drain(client); !out.empty()) {
            feed(server, out);
            moved = true;
        }
        if (auto out = drain(server); !out.empty()) {
            tamper(out);
            feed(client, out);
            moved = true;
        }
    }
}
template <class C, class S>
void pump(C& client, S& server) {
    pump(client, server, [](bytes_t&) {});
}

template <class E>
void write(E& e, std::string_view text) {
    auto room = e.write_buffer();
    REQUIRE(room.size() >= text.size());
    std::memcpy(room.data(), text.data(), text.size());
    e.commit(text.size());
}
template <class E>
std::string read(E& e) {
    auto data = e.read_buffer();
    std::string text(reinterpret_cast<const char*>(data.data()), data.size());
    e.consume(data.size());
    return text;
}

} // namespace

TEST("tls engine: a client and a server complete a handshake with a pinned certificate") {
    tls::builtin_engine client(client_config({"h2", "http/1.1"}));
    tls::builtin_engine server(config({"http/1.1", "h2"}));
    CHECK(client.set_role(tls::role::client) && server.set_role(tls::role::server));
    CHECK(!client.set_role(tls::role::server) && client.set_role(tls::role::client)); // fixed once
    pump(client, server);
    REQUIRE(client.handshake_complete() && server.handshake_complete());
    CHECK(client.alpn() == "http/1.1" && server.alpn() == "http/1.1"); // the server's order wins
    REQUIRE(client.peer_certificates().size() == 1);
    CHECK(std::ranges::equal(client.peer_certificates()[0], test_identity().leaf_certificate()));
    CHECK(server.peer_certificates().empty());

    write(client, "ping");
    pump(client, server);
    CHECK(read(server) == "ping");
    write(server, "pong");
    pump(client, server);
    CHECK(read(client) == "pong");

    client.shutdown();
    pump(client, server);
    CHECK(server.peer_closed() && client.close_sent());
    server.shutdown();
    pump(client, server);
    CHECK(client.peer_closed());
}

TEST("tls engine: the client sends SNI for a DNS name only") {
    for (const char* name : {"localhost", "127.0.0.1", "::1", "example.com."}) {
        auto c = client_config();
        c->server_name = name;
        tls::builtin_engine client(c);
        client.set_role(tls::role::client);
        const auto hello = drain(client);
        const std::string text(hello.begin(), hello.end());
        const bool dns = name[0] != '1' && name[0] != ':';
        std::string expected = name;
        if (expected.back() == '.') expected.pop_back();
        CHECK((text.find(expected) != std::string::npos) == dns);
        CHECK(text.find("example.com.") == std::string::npos);
    }
}

TEST("tls engine: a pin that does not match the server fails with unknown_ca") {
    tls::builtin_engine client(client_config({}, "/other-cert.pem"));
    tls::builtin_engine server(config());
    client.set_role(tls::role::client);
    server.set_role(tls::role::server);
    pump(client, server);
    CHECK(client.failed() && client.error() == tls::errc::unknown_ca);
    CHECK(server.failed() && server.error() == tls::errc::unknown_ca); // the alert reached it
}

TEST("tls engine: without a pin or a trust verification a client does not start") {
    auto c = client_config({}, nullptr);
    tls::builtin_engine client(c);
    CHECK(client.set_role(tls::role::client));
    CHECK(client.failed() && client.error() == tls::errc::no_trust_policy);
    CHECK(drain(client).empty());
}

TEST("tls engine: the trust decision is asked once the server is authenticated") {
    for (bool accept : {true, false}) {
        auto c = client_config({}, nullptr);
        c->verify_trust = [](const tls::trust_request&) { return stdnet::ex::just(true); };
        tls::builtin_engine client(c);
        tls::builtin_engine server(config());
        client.set_role(tls::role::client);
        server.set_role(tls::role::server);
        pump(client, server);
        REQUIRE(client.trust_pending());
        CHECK(!client.handshake_complete() && !client.wants_input());
        CHECK(client.peer_certificates().size() == 1);
        client.verified(accept);
        pump(client, server);
        if (accept) {
            CHECK(client.handshake_complete() && server.handshake_complete());
        } else {
            CHECK(client.error() == tls::errc::certificate_unknown);
            CHECK(server.error() == tls::errc::certificate_unknown);
        }
    }
}

TEST("tls engine: a client refuses a tampered server flight") {
    // Any change to the server's protected flight fails its authentication.
    for (std::size_t offset : {std::size_t{200}, std::size_t{300}, std::size_t{400}}) {
        tls::builtin_engine client(client_config());
        tls::builtin_engine server(config());
        client.set_role(tls::role::client);
        server.set_role(tls::role::server);
        bool done = false;
        pump(client, server, [&](bytes_t& out) {
            if (!done && out.size() > offset) {
                out[offset] ^= 1;
                done = true;
            }
        });
        CHECK(client.failed() && !client.handshake_complete());
        CHECK(!server.handshake_complete());
    }
}

TEST("tls engine: a client answers a HelloRetryRequest with a cookie, once") {
    // HelloRetryRequest echoing the client's session ID, with the given extensions after
    // supported_versions.
    const auto retry = [](const bytes_t& client_hello, const bytes_t& extensions) {
        const view session = view(client_hello).subspan(5 + 4 + 2 + 32 + 1, 32);
        bytes_t all = hex("002b00020304"); // supported_versions
        all.insert(all.end(), extensions.begin(), extensions.end());
        bytes_t hello{2, 0, 0, 0, 3, 3};
        hello.insert(hello.end(), d::retry_random.begin(), d::retry_random.end());
        hello.push_back(32);
        hello.insert(hello.end(), session.begin(), session.end());
        const auto tail = hex("130300");
        hello.insert(hello.end(), tail.begin(), tail.end());
        hello.push_back(static_cast<d::byte>(all.size() >> 8));
        hello.push_back(static_cast<d::byte>(all.size()));
        hello.insert(hello.end(), all.begin(), all.end());
        hello[3] = static_cast<d::byte>(hello.size() - 4);
        return record(d::handshake_record, hello);
    };
    const auto cookie = hex("002c000a0008c0dec0dec0dec0de");
    {
        tls::builtin_engine client(client_config());
        client.set_role(tls::role::client);
        const auto first = drain(client);
        feed(client, retry(first, cookie));
        REQUIRE(!client.failed());
        const auto second = drain(client);
        // change_cipher_spec (compatibility mode), then the second ClientHello.
        REQUIRE(second.size() > 6 + first.size());
        CHECK(eq(view(second).first(6), hex("140303000101")));
        const view hello2 = view(second).subspan(6);
        CHECK(eq(hello2.subspan(5 + 4, 2 + 32 + 1 + 32), view(first).subspan(5 + 4, 2 + 32 + 1 + 32))); // same random, session
        CHECK(std::ranges::search(hello2, hex("c0dec0dec0dec0de")).size() == 8);
        CHECK(hello2.size() == first.size() + 4 + 2 + 8);
        feed(client, retry(first, cookie)); // a second HelloRetryRequest
        CHECK(client.error() == tls::errc::illegal_parameter);
    }
    auto with_share = hex("00330002001d");
    with_share.insert(with_share.end(), cookie.begin(), cookie.end());
    for (const auto& extensions : {hex(""), with_share}) {
        // No cookie: nothing would change; a key share: x25519 was already offered with one.
        tls::builtin_engine client(client_config());
        client.set_role(tls::role::client);
        const auto first = drain(client);
        feed(client, retry(first, extensions));
        CHECK(client.error() == tls::errc::illegal_parameter);
    }
}

TEST("tls engine: a client refuses a TLS 1.2 ServerHello and a wrong session echo") {
    // ServerHello: version, a zero random, an empty session ID, the suite, no compression, then
    // the given extensions.
    const auto server_hello = [](const bytes_t& extensions) {
        bytes_t hello{2, 0, 0, 0, 3, 3};
        hello.resize(hello.size() + 32);
        const auto tail = hex("00130300");
        hello.insert(hello.end(), tail.begin(), tail.end());
        hello.push_back(static_cast<d::byte>(extensions.size() >> 8));
        hello.push_back(static_cast<d::byte>(extensions.size()));
        hello.insert(hello.end(), extensions.begin(), extensions.end());
        hello[3] = static_cast<d::byte>(hello.size() - 4);
        return hello;
    };
    // No supported_versions: a TLS 1.2 server.
    {
        tls::builtin_engine client(client_config());
        client.set_role(tls::role::client);
        drain(client);
        feed(client, record(d::handshake_record, server_hello(hex("ff01000100"))));
        CHECK(client.error() == tls::errc::protocol_version);
    }
    // TLS 1.3, but the client's (non-empty) session ID is not echoed.
    {
        tls::builtin_engine client(client_config());
        client.set_role(tls::role::client);
        drain(client);
        auto extensions = hex("002b0002030400330024001d0020"); // supported_versions, key_share
        extensions.resize(extensions.size() + 32, 0x09);
        feed(client, record(d::handshake_record, server_hello(extensions)));
        CHECK(client.error() == tls::errc::illegal_parameter);
    }
}

int main(int argc, char** argv) { return check::run_all(argc, argv); }

namespace {

// The sizes of the records in `wire` (TLSCiphertext lengths).
std::vector<std::size_t> record_sizes(view wire) {
    std::vector<std::size_t> sizes;
    while (wire.size() >= 5) {
        const std::size_t size = std::size_t{wire[3]} << 8 | wire[4];
        sizes.push_back(size);
        wire = wire.subspan(std::min(wire.size(), 5 + size));
    }
    return sizes;
}

} // namespace

TEST("tls: the ClientHello's record_size_limit is parsed and checked (RFC 8449)") {
    const auto with_limit = [](unsigned limit) {
        auto h = trace_hello(); // ends with record_size_limit 0x4001
        h[h.size() - 2] = static_cast<d::byte>(limit >> 8);
        h[h.size() - 1] = static_cast<d::byte>(limit);
        return h;
    };
    d::client_hello hello;
    CHECK(d::parse_client_hello(with_limit(0x4001), false, hello) == d::no_error && hello.record_size_limit == 0x4001);
    CHECK(d::parse_client_hello(with_limit(64), false, hello) == d::no_error && hello.record_size_limit == 64);
    CHECK(d::parse_client_hello(with_limit(63), false, hello) == tls::errc::illegal_parameter);
    CHECK(d::parse_client_hello(with_limit(0xffff), false, hello) == d::no_error); // capped by the server

    d::record_header_info info;
    CHECK(d::parse_record_header(hex("1703030211"), true, info, 512 + 17) == d::no_error);
    CHECK(d::parse_record_header(hex("1703030212"), true, info, 512 + 17) == tls::errc::record_overflow);
    CHECK(d::parse_record_header(hex("1603030800"), false, info, 2048) == d::no_error); // unprotected
    // A ClientHello of 3 KiB (post-quantum key shares) reaches a server with a small record limit.
    static_assert(tls::basic_builtin_engine<512, 4096>::max_input_record >= 4096);
}

TEST("tls engine: record_size_limit shrinks the records sent to a constrained peer (RFC 8449)") {
    using small_engine = tls::basic_builtin_engine<512, 4096>;
    static_assert(tls::engine<small_engine>);
    static_assert(small_engine::input_capacity < 5000 && small_engine::output_capacity < 1000);
    const std::string big(3000, 'x');
    const auto check_records = [](view wire, std::size_t limit) {
        const auto sizes = record_sizes(wire);
        CHECK(!sizes.empty());
        for (auto size : sizes) CHECK(size <= limit + 1 + 16);
    };
    {
        // A constrained server: the client learns its limit from EncryptedExtensions.
        tls::builtin_engine client(client_config({"http/1.1"}));
        small_engine server(config({"http/1.1"}));
        client.set_role(tls::role::client);
        server.set_role(tls::role::server);
        pump(client, server);
        REQUIRE(client.handshake_complete() && server.handshake_complete());
        std::size_t written = 0;
        bytes_t wire;
        while (written != big.size()) {
            auto room = client.write_buffer();
            REQUIRE(!room.empty());
            CHECK(room.size() <= 512);
            const auto n = std::min(room.size(), big.size() - written);
            std::memcpy(room.data(), big.data() + written, n);
            client.commit(n);
            written += n;
            const auto out = drain(client);
            wire.insert(wire.end(), out.begin(), out.end());
        }
        check_records(wire, 512);
        std::string received;
        for (view rest = wire; !rest.empty() || !server.read_buffer().empty();) {
            if (auto r = read(server); !r.empty()) {
                received += r;
                continue;
            }
            auto room = server.receive_buffer();
            REQUIRE(!room.empty());
            const auto n = std::min(room.size(), rest.size());
            std::memcpy(room.data(), rest.data(), n);
            server.received(n);
            rest = rest.subspan(n);
        }
        CHECK(received == big);
        CHECK(!server.failed());
    }
    {
        // A constrained client: the server's flight (Certificate included) and its data respect
        // the client's limit.
        small_engine client(client_config());
        tls::builtin_engine server(config());
        client.set_role(tls::role::client);
        server.set_role(tls::role::server);
        feed(server, drain(client));
        const auto flight = drain(server);
        auto encrypted = view(flight);
        while (encrypted.size() >= 5 && encrypted[0] != d::application_data) encrypted = encrypted.subspan(5 + (std::size_t{encrypted[3]} << 8 | encrypted[4]));
        check_records(encrypted, 512);
        feed(client, flight);
        pump(client, server);
        REQUIRE(client.handshake_complete() && server.handshake_complete());
        auto room = server.write_buffer();
        CHECK(room.size() == 512);
    }
    {
        // Unprotected records are not subject to the limit: a 3 KiB ClientHello (here padded
        // with the padding extension, as post-quantum key shares make it) is answered.
        auto hello = trace_hello();
        std::size_t at = 4 + 2 + 32;
        at += 1 + hello[at];                                    // session id
        at += 2 + (std::size_t{hello[at]} << 8 | hello[at + 1]); // cipher suites
        at += 1 + hello[at];                                    // compression methods
        constexpr std::size_t padding = 2900;
        const std::size_t extensions = (std::size_t{hello[at]} << 8 | hello[at + 1]) + 4 + padding;
        hello[at] = static_cast<d::byte>(extensions >> 8);
        hello[at + 1] = static_cast<d::byte>(extensions);
        hello.insert(hello.begin() + static_cast<std::ptrdiff_t>(at + 2),
                     {0, 21, static_cast<d::byte>(padding >> 8), static_cast<d::byte>(padding)});
        hello.insert(hello.begin() + static_cast<std::ptrdiff_t>(at + 6), padding, 0);
        const std::size_t body = hello.size() - 4;
        hello[1] = static_cast<d::byte>(body >> 16);
        hello[2] = static_cast<d::byte>(body >> 8);
        hello[3] = static_cast<d::byte>(body);
        small_engine server(config());
        server.set_role(tls::role::server);
        feed(server, record(d::handshake_record, hello));
        CHECK(!server.failed());
        CHECK(!drain(server).empty()); // ServerHello and the encrypted flight
    }
    {
        // A peer that ignores the limit: a protected record beyond it is record_overflow.
        small_engine client(client_config());
        tls::builtin_engine server(config());
        client.set_role(tls::role::client);
        server.set_role(tls::role::server);
        pump(client, server);
        REQUIRE(client.handshake_complete());
        auto oversized = hex("1703030212"); // 512 + 1 + 17 bytes: one byte beyond the limit
        oversized.resize(5 + 0x212);
        feed(client, oversized);
        CHECK(client.failed() && client.error() == tls::errc::record_overflow);
    }
}

static_assert(stdnet::byte_stream<stdnet::ip::tcp::socket>);
static_assert(stdnet::byte_stream<tls::stream<stdnet::ip::tcp::socket>>);
static_assert(stdnet::byte_stream<stdnet::connection>);


namespace {
// A connected loopback pair: (server side, client side).
std::pair<stdnet::ip::tcp::socket, stdnet::ip::tcp::socket> socket_pair(stdnet::io_context& ctx) {
    using stdnet::ip::tcp;
    tcp::acceptor acc(ctx, tcp::endpoint(stdnet::ip::address_v4::loopback(), 0));
    tcp::socket client(ctx);
    client.connect(acc.local_endpoint());
    return {acc.accept(), std::move(client)};
}
} // namespace

TEST("tls stream: an immediate completion is not delayed by the handshake deadline") {
    stdnet::io_context ctx;
    using namespace std::chrono_literals;
    {
        auto [server, client] = socket_pair(ctx);
        tls::stream<stdnet::ip::tcp::socket> s(std::move(server), nullptr); // no identity
        const auto start = std::chrono::steady_clock::now();
        auto r = test::run(ctx, tls::async_handshake(s, tls::role::server, 30s));
        CHECK(r.error && *r.error == tls::errc::no_local_identity);
        CHECK(std::chrono::steady_clock::now() - start < 5s);
    }
    {
        // A client with no way to authenticate the server fails at once (no pin, no trust
        // verification, and no name for the engines that validate with the Web PKI).
        auto [server, client] = socket_pair(ctx);
        auto c = client_config({}, nullptr);
        c->server_name.clear();
        tls::stream<stdnet::ip::tcp::socket> s(std::move(client), c);
        const auto start = std::chrono::steady_clock::now();
        auto r = test::run(ctx, tls::async_handshake(s, tls::role::client, 30s));
        CHECK(r.error && *r.error == tls::errc::no_trust_policy);
        CHECK(std::chrono::steady_clock::now() - start < 5s);
        // The role is fixed by the first handshake.
        auto again = test::run(ctx, tls::async_handshake(s, tls::role::server, 30s));
        CHECK(again.error && *again.error == stdnet::error::not_supported);
    }
}

TEST("tls stream: a stop requested before start completes with set_stopped, not inside start()") {
    stdnet::io_context ctx;
    auto [server, client] = socket_pair(ctx);
    tls::stream<stdnet::ip::tcp::socket> s(std::move(server), config());
    using sndr = decltype(tls::async_handshake(s, tls::role::server, std::chrono::seconds(30)));
    test::outcome<test::values_of<sndr>> out;
    stdnet::ex::inplace_stop_source stop;
    stop.request_stop();
    auto op = stdnet::ex::connect(tls::async_handshake(s, tls::role::server, std::chrono::seconds(30)),
                                  test::receiver<test::values_of<sndr>>{&out, stop.get_token()});
    stdnet::ex::start(op);
    CHECK(!out.done); // deferred to the io_context (SPEC D3)
    test::drive_until(ctx, [&] { return out.done; });
    CHECK(out.stopped);
}

TEST("tls listener: destroying a secure listener completes a pending async_accept") {
    stdnet::io_context ctx;
    auto params = stdnet::security_parameters{}.local_identity(test_identity());
    auto l = std::make_unique<stdnet::listener>(
        ctx, stdnet::preconnection(stdnet::local_endpoint().with_address(stdnet::ip::address_v4::loopback()), {}, params));
    CHECK(l->secure());
    test::running accept(stdnet::async_accept(*l));
    l.reset(); // the waiter is posted; the listener state must outlive its completion
    test::drive_until(ctx, [&] { return accept.out.done; });
    CHECK(accept.out.error && *accept.out.error == std::errc::operation_canceled);
}

TEST("tls listener: a secure listener needs a local identity") {
    stdnet::io_context ctx;
    std::error_code ec;
    stdnet::listener l(ctx, stdnet::preconnection(stdnet::local_endpoint().with_address(stdnet::ip::address_v4::loopback())), ec);
    CHECK(ec == tls::errc::no_local_identity);
}

namespace {
// The concept requires every operation the adaptors use: a type missing one does not model it.
struct incomplete_engine {
    std::span<std::byte> receive_buffer() noexcept;
    void received(std::size_t) noexcept;
    void received_eof() noexcept;
    std::span<const std::byte> send_buffer() noexcept;
    void sent(std::size_t) noexcept;
    std::span<const std::byte> read_buffer() noexcept;
    void consume(std::size_t) noexcept;
    std::span<std::byte> write_buffer() noexcept;
    void commit(std::size_t) noexcept;
    void shutdown() noexcept;
    bool handshake_complete() const noexcept;
    bool peer_closed() const noexcept;
    bool failed() const noexcept;
    std::error_code error() const noexcept;
    std::string_view alpn() const noexcept;
    tls::role role() const noexcept;
    bool wants_input() const noexcept;
    bool set_role(tls::role) noexcept;
    bool trust_pending() const noexcept;
    void verified(bool) noexcept;
    std::span<const std::span<const std::byte>> peer_certificates() const noexcept;
    // close_sent() missing
};
static_assert(!tls::engine<incomplete_engine>);
static_assert(tls::engine<tls::builtin_engine>);
} // namespace

namespace {

// A client and a server tls::stream over a loopback pair, both driven by `ctx`.
struct stream_pair {
    using stream_type = tls::stream<stdnet::ip::tcp::socket>;
    std::optional<stream_type> server, client;
    stream_pair(stdnet::io_context& ctx, std::shared_ptr<const tls::engine_config> client_cfg) {
        auto [s, c] = socket_pair(ctx);
        server.emplace(std::move(s), config({"http/1.1"}));
        client.emplace(std::move(c), std::move(client_cfg));
    }
};

} // namespace

TEST("tls stream: a client handshake with a pinned certificate, data both ways, close_notify") {
    stdnet::io_context ctx;
    using namespace std::chrono_literals;
    stream_pair p(ctx, client_config({"http/1.1"}));
    test::running server_hs(tls::async_handshake(*p.server, tls::role::server, 10s));
    test::running client_hs(tls::async_handshake(*p.client, tls::role::client, 10s));
    REQUIRE(test::drive_until(ctx, [&] { return server_hs.out.done && client_hs.out.done; }));
    REQUIRE(server_hs.out.value && client_hs.out.value);
    CHECK(p.client->alpn() == "http/1.1");
    CHECK(std::ranges::equal(p.client->peer_certificate(), test_identity().leaf_certificate()));

    std::string request = "GET / HTTP/1.1\r\n\r\n";
    char buf[64] = {};
    test::running receive(stdnet::async_receive(*p.server, stdnet::buffer(buf)));
    auto sent = test::run(ctx, stdnet::async_send(*p.client, stdnet::buffer(std::string_view(request))));
    CHECK(sent.value && std::get<0>(*sent.value) == request.size());
    REQUIRE(test::drive_until(ctx, [&] { return receive.out.done; }));
    REQUIRE(receive.out.value);
    CHECK(std::string_view(buf, std::get<0>(*receive.out.value)) == request);

    test::running eof(stdnet::async_receive(*p.server, stdnet::buffer(buf)));
    auto closed = test::run(ctx, tls::async_shutdown(*p.client));
    CHECK(closed.value.has_value());
    REQUIRE(test::drive_until(ctx, [&] { return eof.out.done; }));
    CHECK(eof.out.value && std::get<0>(*eof.out.value) == 0); // close_notify: authenticated end
}

TEST("tls stream: the trust-verification sender accepts, rejects, or is stopped by the deadline") {
    using namespace std::chrono_literals;
    {
        stdnet::io_context ctx;
        auto c = client_config({}, nullptr);
        std::string seen_name;
        std::size_t seen_chain = 0;
        c->verify_trust = [&](const tls::trust_request& r) {
            // Decided later, on the io_context: the request is still valid then.
            return stdnet::async_resume_after(ctx.get_scheduler(), std::chrono::milliseconds(1)) |
                   stdnet::ex::then([&] {
                       seen_name = r.server_name;
                       seen_chain = r.certificates.size();
                       return std::ranges::equal(r.certificates.front(), test_identity().leaf_certificate());
                   });
        };
        stream_pair p(ctx, c);
        test::running server_hs(tls::async_handshake(*p.server, tls::role::server, 10s));
        test::running client_hs(tls::async_handshake(*p.client, tls::role::client, 10s));
        REQUIRE(test::drive_until(ctx, [&] { return server_hs.out.done && client_hs.out.done; }));
        CHECK(client_hs.out.value && server_hs.out.value);
        CHECK(seen_name == "localhost" && seen_chain == 1);
    }
    {
        stdnet::io_context ctx;
        auto c = client_config({}, nullptr);
        c->verify_trust = [](const tls::trust_request&) { return stdnet::ex::just(false); };
        stream_pair p(ctx, c);
        test::running server_hs(tls::async_handshake(*p.server, tls::role::server, 10s));
        test::running client_hs(tls::async_handshake(*p.client, tls::role::client, 10s));
        REQUIRE(test::drive_until(ctx, [&] { return server_hs.out.done && client_hs.out.done; }));
        CHECK(client_hs.out.error && *client_hs.out.error == tls::errc::certificate_unknown);
        // mbedTLS reports a plaintext alert received after its Finished as bad_record_mac.
        CHECK(server_hs.out.error && (STDNET_TLS_ENGINE_ID == 3 || *server_hs.out.error == tls::errc::certificate_unknown));
    }
    {
        // A verification that only ends when stopped: the client's deadline stops it.
        stdnet::io_context ctx;
        auto c = client_config({}, nullptr);
        c->verify_trust = [&ctx](const tls::trust_request&) {
            return stdnet::async_resume_after(ctx.get_scheduler(), std::chrono::hours(1)) |
                   stdnet::ex::then([] { return true; });
        };
        stream_pair p(ctx, c);
        test::running server_hs(tls::async_handshake(*p.server, tls::role::server, 10s));
        const auto start = std::chrono::steady_clock::now();
        test::running client_hs(tls::async_handshake(*p.client, tls::role::client, 300ms));
        REQUIRE(test::drive_until(ctx, [&] { return client_hs.out.done; }));
        CHECK(client_hs.out.error && *client_hs.out.error == tls::errc::handshake_timeout);
        CHECK(std::chrono::steady_clock::now() - start < 5s);
        p.client.reset(); // the server sees the end of the transport
        REQUIRE(test::drive_until(ctx, [&] { return server_hs.out.done; }));
        CHECK(server_hs.out.error.has_value());
    }
}

TEST("taps: initiate with security connects to a secure listener and authenticates it") {
    stdnet::io_context ctx;
    using namespace std::chrono_literals;
    auto listening = stdnet::security_parameters{}.local_identity(test_identity()).alpn({"h2", "http/1.1"});
    auto owned = std::make_unique<stdnet::listener>(
        ctx, stdnet::preconnection(stdnet::local_endpoint().with_address(stdnet::ip::address_v4::loopback()),
                                   stdnet::transport_properties::reliable_stream(), listening));
    auto& l = *owned;
    const auto port = l.local_port();
    const auto pin = tls::certificate::from_pem(read_file(fixtures + "/cert.pem"));
    const auto remote = stdnet::remote_endpoint().with_hostname("localhost").with_port(port);

    {
        test::running accepted(stdnet::async_accept(l));
        auto sp = stdnet::security_parameters{}.pinned_server_certificate({pin}).alpn({"http/1.1"});
        auto r = test::run(ctx, stdnet::initiate(ctx.get_scheduler(),
                                                 stdnet::preconnection(remote, stdnet::transport_properties::reliable_stream(), sp)));
        REQUIRE(r.value);
        auto& c = std::get<0>(*r.value);
        CHECK(c.secure() && c.alpn() == "http/1.1");
        CHECK(std::ranges::equal(c.peer_certificate(), pin.der()));
        REQUIRE(test::drive_until(ctx, [&] { return accepted.out.done; }));
        REQUIRE(accepted.out.value);
        auto& s = std::get<0>(*accepted.out.value);
        CHECK(s.secure() && s.alpn() == "http/1.1");
        // What was negotiated (#45), on both sides of the TAPS connection.
        CHECK(c.negotiated_version() == tls::protocol_version::tls1_3 && s.negotiated_version() == tls::protocol_version::tls1_3);
        CHECK(c.negotiated_cipher_suite() != tls::cipher_suite::none);
        CHECK(c.negotiated_cipher_suite() == s.negotiated_cipher_suite());

        char buf[16] = {};
        test::running receive(stdnet::async_receive(s, stdnet::buffer(buf)));
        auto sent = test::run(ctx, stdnet::async_send(c, stdnet::buffer(std::string_view("hello"))));
        CHECK(sent.value.has_value());
        REQUIRE(test::drive_until(ctx, [&] { return receive.out.done; }));
        CHECK(receive.out.value && std::string_view(buf, std::get<0>(*receive.out.value)) == "hello");
        c.close();
        test::running eof(stdnet::async_receive(s, stdnet::buffer(buf)));
        REQUIRE(test::drive_until(ctx, [&] { return eof.out.done; }));
        CHECK(eof.out.value && std::get<0>(*eof.out.value) == 0);
    }
    {
        // Secure by default: no pin, no trust verification and no name to validate with the Web
        // PKI (OpenSSL and mbedTLS engines), nothing is sent.
        const auto by_address = stdnet::remote_endpoint().with_address(stdnet::ip::address_v4::loopback()).with_port(port);
        auto r = test::run(ctx, stdnet::initiate(ctx.get_scheduler(), stdnet::preconnection(by_address)));
        CHECK(r.error && *r.error == tls::errc::no_trust_policy);
    }
    {
        // A pin of another key: the server is not trusted.
        auto other = tls::certificate::from_pem(read_file(fixtures + "/other-cert.pem"));
        auto sp = stdnet::security_parameters{}.pinned_server_certificate({other}).handshake_timeout(5s);
        auto r = test::run(ctx, stdnet::initiate(ctx.get_scheduler(), stdnet::preconnection(remote, {}, sp)));
        CHECK(r.error && *r.error == tls::errc::unknown_ca);
    }
    {
        // The trust-verification sender, through the TAPS security parameters.
        int asked = 0;
        auto sp = stdnet::security_parameters{}.trust_verification([&](const tls::trust_request& req) {
            ++asked;
            return stdnet::ex::just(req.server_name == "localhost");
        });
        test::running accepted(stdnet::async_accept(l));
        auto r = test::run(ctx, stdnet::initiate(ctx.get_scheduler(), stdnet::preconnection(remote, {}, sp)));
        CHECK(r.value.has_value() && asked == 1);
        REQUIRE(test::drive_until(ctx, [&] { return accepted.out.done; }));
    }
    {
        // Restrictions the engine cannot honour (#45): not_supported before connecting.
        auto sp = stdnet::security_parameters{}.pinned_server_certificate({pin}).signature_algorithms(
            {static_cast<tls::signature_scheme>(0xfefe)}); // a scheme no engine knows
        std::error_code ec;
        CHECK(!stdnet::preconnection(remote, {}, sp).select(ec) && ec == stdnet::error::not_supported);
        auto r = test::run(ctx, stdnet::initiate(ctx.get_scheduler(), stdnet::preconnection(remote, {}, sp)));
        CHECK(r.error && *r.error == stdnet::error::not_supported);
        auto listening_sp = stdnet::security_parameters{}.local_identity(test_identity()).signature_algorithms(
            {static_cast<tls::signature_scheme>(0xfefe)});
        stdnet::listener refused(ctx, stdnet::preconnection(stdnet::local_endpoint().with_address(stdnet::ip::address_v4::loopback()),
                                                            {}, listening_sp),
                                 ec);
        CHECK(ec == stdnet::error::not_supported);
    }
    {
        // Restrictions it honours: the TLS 1.3 suite every engine of the TAPS layer has.
        auto sp = stdnet::security_parameters{}.pinned_server_certificate({pin}).allowed_protocols(
            {tls::protocol_version::tls1_3});
        test::running accepted(stdnet::async_accept(l));
        auto r = test::run(ctx, stdnet::initiate(ctx.get_scheduler(), stdnet::preconnection(remote, {}, sp)));
        REQUIRE(r.value.has_value());
        CHECK(std::get<0>(*r.value).negotiated_version() == tls::protocol_version::tls1_3);
        REQUIRE(test::drive_until(ctx, [&] { return accepted.out.done; }));
    }
    // The listener's internal operations complete on the context: run it once the listener is gone.
    owned.reset();
    ctx.run_for(std::chrono::milliseconds(200));
}

TEST("taps: session resumption and an external PSK through the security parameters (#46)") {
    stdnet::io_context ctx;
    using namespace std::chrono_literals;
    const auto loopback = stdnet::local_endpoint().with_address(stdnet::ip::address_v4::loopback());
    const auto pin = tls::certificate::from_pem(read_file(fixtures + "/cert.pem"));
    // A server that issues tickets, a client that keeps them: the second connection resumes.
    tls::session_cache server_cache, client_cache;
    auto owned = std::make_unique<stdnet::listener>(
        ctx, stdnet::preconnection(loopback, {}, stdnet::security_parameters{}.local_identity(test_identity()).session_cache(server_cache)));
    const auto remote = stdnet::remote_endpoint().with_hostname("localhost").with_port(owned->local_port());
    for (int round = 0; round != 2; ++round) {
        test::running accepted(stdnet::async_accept(*owned));
        auto sp = stdnet::security_parameters{}.pinned_server_certificate({pin}).session_cache(client_cache);
        auto r = test::run(ctx, stdnet::initiate(ctx.get_scheduler(), stdnet::preconnection(remote, {}, sp)));
        REQUIRE(r.value);
        auto& c = std::get<0>(*r.value);
        REQUIRE(test::drive_until(ctx, [&] { return accepted.out.done; }));
        REQUIRE(accepted.out.value);
        auto& s = std::get<0>(*accepted.out.value);
        CHECK(c.resumed() == (round == 1) && s.resumed() == (round == 1));
        // The ticket travels after the handshake: the client reads it with the data.
        char buf[8] = {};
        test::running receive(stdnet::async_receive(c, stdnet::buffer(buf)));
        CHECK(test::run(ctx, stdnet::async_send(s, stdnet::buffer(std::string_view("t")))).value.has_value());
        REQUIRE(test::drive_until(ctx, [&] { return receive.out.done; }));
        CHECK(receive.out.value && std::get<0>(*receive.out.value) == 1);
        if (round == 0) CHECK(client_cache.size() >= 1);
    }
    // An external PSK: a listener without a certificate, a client without a pin.
    const tls::pre_shared_key psk{"sensor-3", std::vector<std::byte>(32, std::byte{0x42})};
    auto psk_listener = std::make_unique<stdnet::listener>(
        ctx, stdnet::preconnection(loopback, {}, stdnet::security_parameters{}.pre_shared_key(psk)));
    {
        test::running accepted(stdnet::async_accept(*psk_listener));
        const auto to = stdnet::remote_endpoint().with_hostname("localhost").with_port(psk_listener->local_port());
        auto r = test::run(ctx, stdnet::initiate(ctx.get_scheduler(),
                                                 stdnet::preconnection(to, {}, stdnet::security_parameters{}.pre_shared_key(psk))));
        REQUIRE(r.value);
        CHECK(std::get<0>(*r.value).resumed() && std::get<0>(*r.value).peer_certificate().empty());
        REQUIRE(test::drive_until(ctx, [&] { return accepted.out.done; }));
        CHECK(accepted.out.value.has_value());
    }
    owned.reset();
    psk_listener.reset();
    ctx.run_for(std::chrono::milliseconds(200));
}

TEST("taps: a listener that requires client certificates (#48)") {
    stdnet::io_context ctx;
    using namespace std::chrono_literals;
    const auto loopback = stdnet::local_endpoint().with_address(stdnet::ip::address_v4::loopback());
    const auto pin = tls::certificate::from_pem(read_file(fixtures + "/cert.pem"));
    const auto client_cert = tls::certificate::from_pem(read_file(fixtures + "/other-cert.pem"));
    const auto client_id = tls::credentials::from_pem(read_file(fixtures + "/other-cert.pem"), read_file(fixtures + "/other-key.pem"));
    auto owned = std::make_unique<stdnet::listener>(
        ctx, stdnet::preconnection(loopback, {},
                                   stdnet::security_parameters{}
                                       .local_identity(test_identity())
                                       .client_authentication(tls::client_authentication::require)
                                       .pinned_client_certificate({client_cert})
                                       .handshake_timeout(5s)));
    const auto remote = stdnet::remote_endpoint().with_hostname("localhost").with_port(owned->local_port());
    {
        test::running accepted(stdnet::async_accept(*owned));
        auto sp = stdnet::security_parameters{}.pinned_server_certificate({pin}).local_identity(client_id);
        auto r = test::run(ctx, stdnet::initiate(ctx.get_scheduler(), stdnet::preconnection(remote, {}, sp)));
        REQUIRE(r.value);
        REQUIRE(test::drive_until(ctx, [&] { return accepted.out.done; }));
        REQUIRE(accepted.out.value);
        auto& s = std::get<0>(*accepted.out.value);
        CHECK(std::ranges::equal(s.peer_certificate(), client_cert.der())); // the client's certificate
        char buf[8] = {};
        test::running receive(stdnet::async_receive(s, stdnet::buffer(buf)));
        CHECK(test::run(ctx, stdnet::async_send(std::get<0>(*r.value), stdnet::buffer(std::string_view("hi")))).value.has_value());
        REQUIRE(test::drive_until(ctx, [&] { return receive.out.done; }));
        CHECK(receive.out.value && std::string_view(buf, std::get<0>(*receive.out.value)) == "hi");
    }
    {
        // No certificate: the listener drops the connection, async_accept waits for another one,
        // and the client learns it from the server's alert.
        test::running accepted(stdnet::async_accept(*owned));
        auto sp = stdnet::security_parameters{}.pinned_server_certificate({pin});
        auto r = test::run(ctx, stdnet::initiate(ctx.get_scheduler(), stdnet::preconnection(remote, {}, sp)));
        if (r.value) {
            char buf[8];
            auto failed = test::run(ctx, stdnet::async_receive(std::get<0>(*r.value), stdnet::buffer(buf)));
            CHECK(failed.error.has_value());
        }
        CHECK(!test::drive_until(ctx, [&] { return accepted.out.done; }, 300ms));
        accepted.stop.request_stop();
        test::drive_until(ctx, [&] { return accepted.out.done; });
    }
    {
        // Asking for client certificates with nothing to check them: refused.
        std::error_code ec;
        stdnet::listener refused(ctx, stdnet::preconnection(loopback, {},
                                                            stdnet::security_parameters{}
                                                                .local_identity(test_identity())
                                                                .client_authentication(tls::client_authentication::request)),
                                 ec);
        CHECK(ec == tls::errc::no_trust_policy);
    }
    owned.reset();
    ctx.run_for(std::chrono::milliseconds(200));
}

TEST("taps: a listener refuses at once an identity its engine cannot present (#52)") {
    stdnet::io_context ctx;
    const auto loopback = stdnet::local_endpoint().with_address(stdnet::ip::address_v4::loopback());
    const auto rsa = tls::credentials::from_pem(read_file(fixtures + "/rsa-cert.pem"), read_file(fixtures + "/rsa-key.pem"));
    REQUIRE(rsa.key() == tls::key_type::rsa);
    std::error_code ec;
    try {
        stdnet::listener l(ctx, stdnet::preconnection(loopback, {}, stdnet::security_parameters{}.local_identity(rsa)));
    } catch (const std::system_error& e) {
        ec = e.code();
    }
    if (tls::default_engine::supports_credentials(rsa)) CHECK(!ec); // OpenSSL, mbedTLS
    else CHECK(ec == tls::errc::invalid_credentials);              // the built-in engine
}

TEST("taps: identities by server name, and a listener renewed while it runs (#49)") {
    stdnet::io_context ctx;
    using namespace std::chrono_literals;
    const auto loopback = stdnet::local_endpoint().with_address(stdnet::ip::address_v4::loopback());
    const auto cert = tls::certificate::from_pem(read_file(fixtures + "/cert.pem"));
    const auto other_cert = tls::certificate::from_pem(read_file(fixtures + "/other-cert.pem"));
    const auto other_id = tls::credentials::from_pem(read_file(fixtures + "/other-cert.pem"), read_file(fixtures + "/other-key.pem"));
    // Named identities without credentials cannot serve anything: refused at listen().
    bool refused_empty = false;
    try {
        stdnet::listener empty(ctx, stdnet::preconnection(loopback, {}, stdnet::security_parameters{}.local_identity("localhost", tls::credentials{})));
    } catch (const std::system_error& e) {
        refused_empty = e.code() == tls::errc::no_local_identity;
    }
    CHECK(refused_empty);
    // Only a named identity: "localhost".
    auto owned = std::make_unique<stdnet::listener>(
        ctx, stdnet::preconnection(loopback, {}, stdnet::security_parameters{}.local_identity("localhost", test_identity())));
    const auto remote = stdnet::remote_endpoint().with_hostname("localhost").with_port(owned->local_port());
    const auto connect = [&](const tls::certificate& pin) {
        test::running accepted(stdnet::async_accept(*owned));
        auto r = test::run(ctx, stdnet::initiate(ctx.get_scheduler(),
                                                 stdnet::preconnection(remote, {}, stdnet::security_parameters{}
                                                                                       .pinned_server_certificate({pin})
                                                                                       .handshake_timeout(5s))));
        std::optional<stdnet::connection> server;
        if (r.value && test::drive_until(ctx, [&] { return accepted.out.done; }, 5s) && accepted.out.value)
            server.emplace(std::move(std::get<0>(*accepted.out.value)));
        else {
            accepted.stop.request_stop();
            test::drive_until(ctx, [&] { return accepted.out.done; });
        }
        return std::pair{std::move(r), std::move(server)};
    };
    auto [first, first_server] = connect(cert);
    REQUIRE(first.value && first_server);
    CHECK(first_server->requested_server_name() == "localhost");
    CHECK(std::get<0>(*first.value).requested_server_name() == "localhost");
    // Renewed: another identity for every name. New connections get it, the first one keeps its keys.
    owned->renew(other_id);
    auto [second, second_server] = connect(other_cert);
    CHECK(second.value.has_value() && second_server.has_value());
    auto [refused, refused_server] = connect(cert); // the old certificate is not served any more
    CHECK(!refused.value && refused.error && *refused.error == tls::errc::unknown_ca);
    char buf[8] = {};
    test::running receive(stdnet::async_receive(*first_server, stdnet::buffer(buf)));
    CHECK(test::run(ctx, stdnet::async_send(std::get<0>(*first.value), stdnet::buffer(std::string_view("old")))).value.has_value());
    REQUIRE(test::drive_until(ctx, [&] { return receive.out.done; }));
    CHECK(receive.out.value && std::string_view(buf, std::get<0>(*receive.out.value)) == "old");
    bool threw = false;
    try {
        owned->renew({});
    } catch (const std::system_error& e) {
        threw = e.code() == tls::errc::no_local_identity;
    }
    CHECK(threw);
    owned.reset();
    ctx.run_for(std::chrono::milliseconds(200));
}
