// SPDX-License-Identifier: Apache-2.0 WITH LLVM-exception
// TLS (#33): primitives against RFC vectors, the RFC 8448 key schedule, parser refusals, record
// protection, credentials, and the server engine driven without I/O. Ported from WebFront.
#include "check.hpp"

#include <network>

#include <algorithm>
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

void feed(tls::server_engine& e, view data) {
    while (!data.empty()) {
        auto room = e.receive_buffer();
        if (room.empty()) return;
        auto n = std::min(room.size(), data.size());
        std::memcpy(room.data(), data.data(), n);
        e.received(n);
        data = data.subspan(n);
    }
}

bytes_t drain(tls::server_engine& e) {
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
    h[44] = 2; // TLS_AES_256_GCM_SHA384 instead of ChaCha20-Poly1305
    CHECK(d::parse_client_hello(h, false, parsed) == tls::errc::handshake_failure);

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
    CHECK(d::parse_record_header(hex("1603030000"), false, info) == tls::errc::decode_error);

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

    // Padding follows the inner type; the content limit applies once it is removed.
    const auto key = d::expand_label(d::zeros, "key");
    d::nonce iv;
    std::ranges::copy_n(d::expand_label(d::zeros, "iv", {}, 12).begin(), iv.size(), iv.begin());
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
        return rx.open(header, p, ty, out);
    };
    std::size_t out = 0;
    CHECK(open(d::max_plaintext, 1, out) == d::no_error && out == d::max_plaintext);
    CHECK(open(10, 200, out) == d::no_error && out == 10);
    CHECK(open(d::max_plaintext + 1, 0, out) == tls::errc::record_overflow);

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
    CHECK(!d::make_identity(leaf_only, der, false, ec) && ec == tls::errc::invalid_credentials);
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
    tls::server_engine e(config({"http/1.1"}));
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
        tls::server_engine e(config({"spdy/3"})); // the trace offers no ALPN: accepted
        feed(e, record(d::handshake_record, trace_hello()));
        CHECK(!e.failed());
    }
    {
        tls::server_engine e(config());
        feed(e, record(d::application_data, bytes_t(20, 1))); // before any ClientHello
        CHECK(e.failed() && e.error() == tls::errc::unexpected_message);
        CHECK(eq(drain(e), hex("1503030002020a")));
    }
    {
        tls::server_engine e(config());
        feed(e, record(d::change_cipher_spec, hex("01"))); // not before the first ClientHello
        CHECK(e.failed() && e.error() == tls::errc::unexpected_message);
        CHECK(eq(drain(e), hex("1503030002020a")));
    }
    {
        tls::server_engine e(config());
        auto h = trace_hello();
        h[5] = 2;
        feed(e, record(d::handshake_record, h));
        CHECK(e.error() == tls::errc::protocol_version);
        CHECK(eq(drain(e), hex("15030300020246")));
    }
    {
        tls::server_engine e(config());
        feed(e, hex("1603034101")); // oversized plaintext record
        CHECK(e.error() == tls::errc::record_overflow);
    }
    {
        tls::server_engine e(config());
        feed(e, view(record(d::handshake_record, trace_hello())).first(50));
        e.received_eof();
        CHECK(e.error() == tls::errc::truncated_stream);
        CHECK(drain(e).empty()); // the transport is gone: no alert
    }
    {
        tls::server_engine e(nullptr);
        CHECK(e.error() == tls::errc::no_local_identity);
    }
}

TEST("tls engine: a ClientHello fragmented over records, one byte each") {
    tls::server_engine e(config());
    const auto hello = trace_hello();
    for (auto b : hello) feed(e, record(d::handshake_record, view(&b, 1)));
    CHECK(!e.failed());
    CHECK(!drain(e).empty());
}

TEST("tls engine: a ClientHello without an x25519 share gets a HelloRetryRequest") {
    // Replace the x25519 key share by a secp256r1 one of 65 bytes.
    auto h = trace_hello();
    const auto share = std::ranges::search(h, hex("003300260024001d0020"));
    REQUIRE(!share.empty());
    const auto at = static_cast<std::size_t>(share.begin() - h.begin());
    bytes_t p256 = hex("0033004700450017004104");
    p256.resize(p256.size() + 64, 0x11);
    h.erase(h.begin() + static_cast<std::ptrdiff_t>(at), h.begin() + static_cast<std::ptrdiff_t>(at + 10 + 32));
    h.insert(h.begin() + static_cast<std::ptrdiff_t>(at), p256.begin(), p256.end());
    h[3] = static_cast<d::byte>(h.size() - 4);
    h[49] = static_cast<d::byte>((h.size() - 51) >> 8);
    h[50] = static_cast<d::byte>(h.size() - 51);
    tls::server_engine e(config());
    feed(e, record(d::handshake_record, h));
    REQUIRE(!e.failed());
    const auto out = drain(e);
    REQUIRE(out.size() > 5 + 6 + 32);
    CHECK(out[5] == 2 && eq(view(out).subspan(5 + 6, 32), d::retry_random));
    CHECK(!e.handshake_complete());
}

int main(int argc, char** argv) { return check::run_all(argc, argv); }

static_assert(stdnet::byte_stream<stdnet::ip::tcp::socket>);
static_assert(stdnet::byte_stream<tls::stream<stdnet::ip::tcp::socket>>);
static_assert(stdnet::byte_stream<stdnet::connection>);

#include "driver.hpp"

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
        // The built-in engine is server-only: a client handshake is not supported.
        auto [server, client] = socket_pair(ctx);
        tls::stream<stdnet::ip::tcp::socket> s(std::move(client), config());
        const auto start = std::chrono::steady_clock::now();
        auto r = test::run(ctx, tls::async_handshake(s, tls::role::client, 30s));
        CHECK(r.error && *r.error == stdnet::error::not_supported);
        CHECK(std::chrono::steady_clock::now() - start < 5s);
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
    // close_sent() missing
};
static_assert(!tls::engine<incomplete_engine>);
static_assert(tls::engine<tls::server_engine>);
} // namespace
