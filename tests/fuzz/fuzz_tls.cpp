// SPDX-License-Identifier: Apache-2.0 WITH LLVM-exception
// libFuzzer target of the TLS parsers and of the engine (#33): the ClientHello parser, record
// headers and protection, ECDSA verification, and the whole engine, as a server and as a client,
// fed with arbitrary bytes in arbitrary fragments. Nothing may read out of bounds, leak, or crash.
//
//   clang++ -fsanitize=fuzzer,address,undefined ...; ./fuzz_tls corpus/ -max_total_time=60
#include <network>

#include <cstdint>
#include <cstring>
#include <fstream>
#include <iterator>
#include <memory>
#include <sstream>

namespace tls = stdnet::tls;
namespace d = stdnet::tls::detail;

namespace {
std::shared_ptr<const tls::engine_config> make_config() {
    auto read = [](const char* path) {
        std::ifstream f(path, std::ios::binary);
        std::stringstream ss;
        ss << f.rdbuf();
        return ss.str();
    };
    auto c = std::make_shared<tls::engine_config>();
    c->identity = tls::credentials::from_pem(read(STDNET_FUZZ_FIXTURES "/cert.pem"), read(STDNET_FUZZ_FIXTURES "/key.pem"));
    c->alpn = {"http/1.1"};
    // The server also accepts an external PSK and tickets (#46): the pre_shared_key parsing, the
    // binder check and the ticket decryption are reached by the inputs.
    c->psk = {"fuzz", std::vector<std::byte>(32, std::byte{0x24})};
    static const tls::session_cache cache;
    c->sessions = cache.native();
    // Deterministic randomness: the fuzzer must be reproducible.
    c->random = [](std::span<std::byte> out) noexcept {
        std::memset(out.data(), 0x42, out.size());
        return true;
    };
    return c;
}
// A client that pins the fixture certificate and also asks a trust verification.
std::shared_ptr<const tls::engine_config> make_client_config() {
    std::ifstream f(STDNET_FUZZ_FIXTURES "/cert.pem", std::ios::binary);
    std::stringstream ss;
    ss << f.rdbuf();
    auto c = std::make_shared<tls::engine_config>(*make_config());
    c->identity = {};
    c->identity = make_config()->identity; // presented if the input asks for a certificate (#47)
    c->psk = {};        // the deterministic ClientHello of the corpus: no PSK offered,
    c->sessions = {};   // no psk_key_exchange_modes
    c->server_name = "localhost";
    c->pinned_certificates = {tls::certificate::from_pem(ss.str())};
    c->verify_trust = [](const tls::trust_request&) { return stdnet::ex::just(true); };
    return c;
}
} // namespace

template <class Engine>
void drive(const std::uint8_t* data, std::size_t size, const std::shared_ptr<const tls::engine_config>& config,
           const std::shared_ptr<const tls::engine_config>& client);

extern "C" int LLVMFuzzerTestOneInput(const std::uint8_t* data, std::size_t size) {
    static const auto config = make_config();
    const d::view input(data, size);

    d::client_hello hello;
    (void)d::parse_client_hello(input, false, hello);
    (void)d::parse_client_hello(input, true, hello);
    d::record_header_info info;
    if (size >= 5 && d::parse_record_header(input.first(5), true, info) == d::no_error && info.type == d::application_data &&
        info.size == size - 5) {
        d::traffic t;
        t.install(d::zeros);
        std::vector<d::byte> payload(input.begin() + 5, input.end());
        d::byte type = 0;
        std::size_t plain = 0;
        (void)t.open(input.first(5), payload, type, plain);
    }
    std::vector<std::vector<d::byte>> chain{std::vector<d::byte>(input.begin(), input.end())};
    std::error_code ec;
    d::parsed_key parsed; // any key type (#52)
    if (d::parse_private_key(input, parsed)) (void)d::make_identity(chain, parsed, ec);
    // PEM bundles (#41): text with CERTIFICATE blocks anywhere.
    (void)tls::certificate::all_from_pem(std::string_view(reinterpret_cast<const char*>(data), size), ec);

    std::array<std::uint8_t, 64> key{};
    std::copy_n(data, std::min(size, key.size()), key.begin());
    (void)d::verify_signature(key, d::hash(input), input);

    // RSA (#51): the input as the contents of a SubjectPublicKeyInfo, and as a signature (padded to
    // the modulus) under the RSA fixture's key, both schemes. P-256: the input as the peer's share.
    d::rsa::public_key rsa;
    (void)d::rsa::parse(input, rsa);
    static const d::rsa::public_key fixture_rsa = [] {
        d::rsa::public_key k;
        std::error_code e;
        std::ifstream f(std::string(STDNET_FUZZ_FIXTURES) + "/rsa-cert.pem", std::ios::binary);
        const std::string pem((std::istreambuf_iterator<char>(f)), std::istreambuf_iterator<char>());
        const auto certificates = tls::certificate::all_from_pem(pem, e);
        if (!certificates.empty()) {
            const auto info = certificates[0].public_key_info();
            (void)d::rsa::parse(d::view(reinterpret_cast<const d::byte*>(info.data()), info.size()), k);
        }
        return k;
    }();
    if (fixture_rsa.size != 0) {
        std::array<d::byte, d::rsa::max_bytes> signature{};
        std::copy_n(data, std::min(size, fixture_rsa.bytes()), signature.begin());
        const auto s = d::view(signature).first(fixture_rsa.bytes());
        (void)d::rsa::verify_pss(fixture_rsa, d::hash(input), s);
        (void)d::rsa::verify_pkcs1(fixture_rsa, d::hash(input), s);
    }
    d::digest shared{};
    (void)d::p256_ecdh(d::integer{3}, input, shared);

    // The engine in both roles, with the default record limits and with small ones (RFC 8449),
    // fed in fragments whose sizes come from the first byte; a pending trust decision is taken
    // from the input.
    static const auto client = make_client_config();
    drive<tls::builtin_engine>(data, size, config, client);
    drive<tls::basic_builtin_engine<512, 4096>>(data, size, config, client);
    return 0;
}

template <class Engine>
void drive(const std::uint8_t* data, std::size_t size, const std::shared_ptr<const tls::engine_config>& config,
           const std::shared_ptr<const tls::engine_config>& client) {
    for (const auto role : {tls::role::server, tls::role::client}) {
        auto engine = std::make_unique<Engine>(role == tls::role::server ? config : client);
        engine->set_role(role);
        const std::size_t step = size ? 1 + data[0] % 64 : 1;
        for (std::size_t at = 0; at < size && !engine->failed();) {
            while (!engine->send_buffer().empty()) engine->sent(engine->send_buffer().size());
            if (engine->trust_pending()) engine->verified(data[at] & 1);
            auto room = engine->receive_buffer();
            if (room.empty()) break;
            const auto n = std::min({room.size(), step, size - at});
            std::memcpy(room.data(), data + at, n);
            engine->received(n);
            at += n;
            if (auto r = engine->read_buffer(); !r.empty()) engine->consume(r.size());
        }
        engine->received_eof();
        (void)engine->peer_certificates();
    }
}
