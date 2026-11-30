// SPDX-License-Identifier: Apache-2.0 WITH LLVM-exception
// TLS engines (#33 phase 3): every engine against every engine, driven without I/O through the
// tls::engine concept only (what the adaptors use): handshake, ALPN, data both ways, close_notify,
// truncation, pinning, the trust decision, and Web PKI validation for the engines that do it.
// The OpenSSL and mbedTLS engines are tested when the libraries are found (STDNET_TEST_OPENSSL,
// STDNET_TEST_MBEDTLS).
#include "check.hpp"

#include <network>
#if defined(STDNET_TEST_OPENSSL)
#include <stdnet/tls/openssl.hpp>
#endif
#if defined(STDNET_TEST_MBEDTLS)
#include <stdnet/tls/mbedtls.hpp>
#endif
#if defined(_WIN32)
#define STDNET_TEST_SCHANNEL 1 // Schannel is part of the system (#43)
#include <stdnet/tls/schannel.hpp>
#endif

#include <cstring>
#include <tuple>
#include <deque>
#include <fstream>
#include <memory>
#include <sstream>
#include <string>
#include <string_view>
#include <type_traits>
#include <vector>

namespace tls = stdnet::tls;

namespace {

const std::string fixtures = STDNET_TEST_FIXTURES;
namespace d = stdnet::tls::detail;

std::string read_file(const std::string& path) {
    std::ifstream f(path, std::ios::binary);
    std::stringstream ss;
    ss << f.rdbuf();
    return ss.str();
}

tls::certificate pem_certificate(const char* name) { return tls::certificate::from_pem(read_file(fixtures + name)); }

std::shared_ptr<tls::engine_config> server_config(std::vector<std::string> alpn = {}, const char* cert = "/cert.pem",
                                                  const char* key = "/key.pem") {
    auto c = std::make_shared<tls::engine_config>();
    c->identity = tls::credentials::from_pem(read_file(fixtures + cert), read_file(fixtures + key));
    c->alpn = std::move(alpn);
    return c;
}

std::shared_ptr<tls::engine_config> client_config(std::vector<std::string> alpn = {}, const char* pin = "/cert.pem") {
    auto c = std::make_shared<tls::engine_config>();
    if (pin) c->pinned_certificates.push_back(pem_certificate(pin));
    c->alpn = std::move(alpn);
    c->server_name = "localhost";
    return c;
}

// The identity of a client (#47, #48): the second fixture identity.
tls::credentials client_identity() {
    return tls::credentials::from_pem(read_file(fixtures + "/other-cert.pem"), read_file(fixtures + "/other-key.pem"));
}

template <class E>
std::vector<std::byte> drain(E& e) {
    std::vector<std::byte> out;
    for (auto b = e.send_buffer(); !b.empty(); b = e.send_buffer()) {
        out.insert(out.end(), b.begin(), b.end());
        e.sent(b.size());
    }
    return out;
}

template <class E>
void feed(E& e, std::span<const std::byte> data) {
    while (!data.empty()) {
        auto room = e.receive_buffer();
        if (room.empty()) return;
        const auto n = std::min(room.size(), data.size());
        std::memcpy(room.data(), data.data(), n);
        e.received(n);
        data = data.subspan(n);
    }
}

// Moves bytes both ways until neither engine has anything to send.
template <class C, class S>
void pump(C& client, S& server) {
    for (bool moved = true; moved;) {
        moved = false;
        if (auto out = drain(client); !out.empty()) {
            feed(server, out);
            moved = true;
        }
        if (auto out = drain(server); !out.empty()) {
            feed(client, out);
            moved = true;
        }
    }
}

// Moves bytes both ways, one byte at a time: every message and record arrives in fragments.
template <class C, class S>
void pump_bytewise(C& client, S& server) {
    for (bool moved = true; moved;) {
        moved = false;
        for (auto out = drain(client); const auto b : out) {
            feed(server, std::span(&b, 1));
            moved = true;
        }
        for (auto out = drain(server); const auto b : out) {
            feed(client, std::span(&b, 1));
            moved = true;
        }
    }
}

template <class E>
std::string receive_text(E& e) {
    std::string text;
    for (auto data = e.read_buffer(); !data.empty(); data = e.read_buffer()) {
        text.append(reinterpret_cast<const char*>(data.data()), data.size());
        e.consume(data.size());
    }
    return text;
}

// Sends the whole text, one record at a time, and returns what the other side received.
template <class From, class To>
std::string transfer(From& from, To& to, std::string_view text) {
    std::string received;
    while (!text.empty()) {
        auto room = from.write_buffer();
        if (room.empty()) return received + "<no room to write>";
        const auto n = std::min(room.size(), text.size());
        std::memcpy(room.data(), text.data(), n);
        from.commit(n);
        text.remove_prefix(n);
        auto wire = drain(from);
        for (std::span<const std::byte> rest = wire; !rest.empty();) {
            received += receive_text(to);
            auto space = to.receive_buffer();
            if (space.empty()) return received + "<no room to receive>";
            const auto m = std::min(space.size(), rest.size());
            std::memcpy(space.data(), rest.data(), m);
            to.received(m);
            rest = rest.subspan(m);
        }
        received += receive_text(to);
    }
    return received;
}

template <class S>
constexpr bool mbedtls_server =
#if defined(STDNET_TEST_MBEDTLS)
    std::is_same_v<S, tls::mbedtls_engine>;
#else
    false;
#endif

template <class C, class S>
void handshake_data_close() {
    C client(client_config({"h2", "http/1.1"}));
    S server(server_config({"http/1.1", "h2"}));
    REQUIRE(client.set_role(tls::role::client) && server.set_role(tls::role::server));
    CHECK(!client.set_role(tls::role::server));
    pump(client, server);
    REQUIRE(client.handshake_complete() && server.handshake_complete());
    CHECK(client.alpn() == "http/1.1" && server.alpn() == "http/1.1"); // the server's order wins
    // What was negotiated (#45): TLS 1.3, the same suite on both sides, a group (when known).
    CHECK(client.negotiated_version() == tls::protocol_version::tls1_3);
    CHECK(server.negotiated_version() == tls::protocol_version::tls1_3);
    CHECK(client.negotiated_cipher_suite() != tls::cipher_suite::none);
    CHECK(client.negotiated_cipher_suite() == server.negotiated_cipher_suite());
    if (client.negotiated_group() != tls::named_group::none && server.negotiated_group() != tls::named_group::none)
        CHECK(client.negotiated_group() == server.negotiated_group());
    REQUIRE(client.peer_certificates().size() == 1);
    const auto identity = tls::credentials::from_pem(read_file(fixtures + "/cert.pem"), read_file(fixtures + "/key.pem"));
    CHECK(std::ranges::equal(client.peer_certificates()[0], identity.leaf_certificate()));

    const std::string big(40000, 'b'); // several records
    CHECK(transfer(client, server, big) == big);
    CHECK(transfer(server, client, "pong") == "pong");

    client.shutdown();
    pump(client, server);
    CHECK(client.close_sent());
    CHECK(server.read_buffer().empty() && server.peer_closed());
    server.shutdown();
    pump(client, server);
    CHECK(client.peer_closed());
    CHECK(!client.failed() && !server.failed());
    client.received_eof(); // after close_notify: the authenticated end, not a truncation
    CHECK(!client.failed());
}

// Records committed without draining the output in between: the engine offers no more room once
// its output is full (back pressure), and nothing is lost.
template <class C, class S>
void back_pressure() {
    C client(client_config());
    S server(server_config());
    client.set_role(tls::role::client);
    server.set_role(tls::role::server);
    pump(client, server);
    REQUIRE(client.handshake_complete() && server.handshake_complete());
    std::string sent;
    bool pressure = false;
    for (int i = 0; i != 64; ++i) {
        auto room = client.write_buffer();
        if (room.empty()) {
            pressure = true; // bounded output: about one record waits for the transport at most
            break;
        }
        const auto n = std::min<std::size_t>(room.size(), 16000);
        std::memset(room.data(), 'a' + i % 26, n);
        sent.append(n, static_cast<char>('a' + i % 26));
        client.commit(n);
        CHECK(!client.failed());
    }
    CHECK(!client.failed());
    std::string received;
    for (auto wire = drain(client); !wire.empty(); wire = drain(client)) {
        for (std::span<const std::byte> rest = wire; !rest.empty() || !server.read_buffer().empty();) {
            received += receive_text(server);
            if (rest.empty()) break;
            auto space = server.receive_buffer();
            REQUIRE(!space.empty());
            const auto m = std::min(space.size(), rest.size());
            std::memcpy(space.data(), rest.data(), m);
            server.received(m);
            rest = rest.subspan(m);
        }
        received += receive_text(server);
    }
    CHECK(pressure);
    CHECK(received == sent);
    CHECK(!sent.empty());
}

// The handshake and the data, every byte delivered on its own.
template <class C, class S>
void fragmented() {
    C client(client_config({"http/1.1"}));
    S server(server_config({"http/1.1"}));
    client.set_role(tls::role::client);
    server.set_role(tls::role::server);
    pump_bytewise(client, server);
    REQUIRE(client.handshake_complete() && server.handshake_complete());
    auto room = client.write_buffer();
    REQUIRE(room.size() >= 5);
    std::memcpy(room.data(), "hello", 5);
    client.commit(5);
    pump_bytewise(client, server);
    CHECK(receive_text(server) == "hello");
    room = server.write_buffer();
    REQUIRE(room.size() >= 5);
    std::memcpy(room.data(), "world", 5);
    server.commit(5);
    pump_bytewise(client, server);
    CHECK(receive_text(client) == "world");
    CHECK(!client.failed() && !server.failed());
}

// Both sides restricted to what every engine of the pair honours (#45): the handshake uses it.
template <class C, class S>
void restricted() {
    const auto restrict = [](tls::engine_config& c) {
        c.protocols = {tls::protocol_version::tls1_3};
        c.cipher_suites = {tls::cipher_suite::chacha20_poly1305_sha256};
        c.groups = {tls::named_group::x25519};
        c.signature_algorithms = {tls::signature_scheme::ecdsa_secp256r1_sha256};
    };
    auto cc = client_config();
    auto sc = server_config();
    restrict(*cc);
    restrict(*sc);
    if (!C::supports(*cc) || !S::supports(*sc)) return; // an engine that refuses restrictions (Schannel)
    C client(cc);
    S server(sc);
    client.set_role(tls::role::client);
    server.set_role(tls::role::server);
    pump(client, server);
    REQUIRE(client.handshake_complete() && server.handshake_complete());
    CHECK(client.negotiated_cipher_suite() == tls::cipher_suite::chacha20_poly1305_sha256);
    CHECK(server.negotiated_cipher_suite() == tls::cipher_suite::chacha20_poly1305_sha256);
    if (client.negotiated_group() != tls::named_group::none) CHECK(client.negotiated_group() == tls::named_group::x25519);
    CHECK(transfer(client, server, "restricted") == "restricted");
    // AES-128-GCM (#50), the other suite every engine has: 40 KB both ways, then close_notify.
    auto ca = client_config();
    auto sa = server_config();
    ca->cipher_suites = sa->cipher_suites = {tls::cipher_suite::aes_128_gcm_sha256};
    if (!C::supports(*ca) || !S::supports(*sa)) return;
    C aes_client(ca);
    S aes_server(sa);
    aes_client.set_role(tls::role::client);
    aes_server.set_role(tls::role::server);
    pump(aes_client, aes_server);
    REQUIRE(aes_client.handshake_complete() && aes_server.handshake_complete());
    CHECK(aes_client.negotiated_cipher_suite() == tls::cipher_suite::aes_128_gcm_sha256);
    CHECK(aes_server.negotiated_cipher_suite() == tls::cipher_suite::aes_128_gcm_sha256);
    const std::string big(40000, 'g');
    CHECK(transfer(aes_client, aes_server, big) == big);
    CHECK(transfer(aes_server, aes_client, big) == big);
    aes_client.shutdown();
    pump(aes_client, aes_server);
    CHECK(aes_server.peer_closed() && !aes_server.failed());
}

// Session resumption (#46): a first full handshake leaves a ticket in the client's cache, the
// second handshake resumes it (no certificate), and the data flows; the ticket is used once.
template <class C, class S>
void resumption() {
    tls::session_cache client_cache, server_cache;
    auto cc = client_config({"http/1.1"});
    auto sc = server_config({"http/1.1"});
    cc->sessions = client_cache.native();
    sc->sessions = server_cache.native();
    const auto connect = [&](bool expect_resumed) {
        C client(cc);
        S server(sc);
        client.set_role(tls::role::client);
        server.set_role(tls::role::server);
        pump(client, server);
        REQUIRE(client.handshake_complete() && server.handshake_complete());
        CHECK(transfer(client, server, "ping") == "ping"); // the tickets arrive with the data
        CHECK(transfer(server, client, "pong") == "pong");
        CHECK(client.resumed() == expect_resumed && server.resumed() == expect_resumed);
        CHECK(client.alpn() == "http/1.1");
        CHECK(client.peer_certificates().size() <= 1);
        if (!client.peer_certificates().empty()) {
            const auto identity = tls::credentials::from_pem(read_file(fixtures + "/cert.pem"), read_file(fixtures + "/key.pem"));
            CHECK(std::ranges::equal(client.peer_certificates()[0], identity.leaf_certificate()));
        }
    };
    connect(false);
    REQUIRE(client_cache.size() >= 1);
    connect(true);
    // A cache emptied: a full handshake again.
    client_cache.clear();
    connect(false);
}

// An external PSK (#46): no certificate needed on either side, a wrong key fails.
template <class C, class S>
void external_psk() {
    tls::pre_shared_key psk{"device-17", std::vector<std::byte>(32, std::byte{0x5a})};
    auto cc = std::make_shared<tls::engine_config>();
    cc->psk = psk;
    cc->server_name = "localhost";
    auto sc = std::make_shared<tls::engine_config>();
    sc->psk = psk;
    CHECK(C::can_authenticate_server(*cc));
    {
        C client(cc);
        S server(sc);
        REQUIRE(client.set_role(tls::role::client) && server.set_role(tls::role::server));
        pump(client, server);
        REQUIRE(client.handshake_complete() && server.handshake_complete());
        CHECK(client.resumed() && server.resumed());
        CHECK(client.peer_certificates().empty());
        CHECK(transfer(client, server, "psk") == "psk");
    }
    {
        // No server name (an IP endpoint): the PSK alone authenticates.
        auto unnamed = std::make_shared<tls::engine_config>(*cc);
        unnamed->server_name.clear();
        CHECK(C::can_authenticate_server(*unnamed));
        C client(unnamed);
        S server(sc);
        client.set_role(tls::role::client);
        server.set_role(tls::role::server);
        pump(client, server);
        CHECK(client.handshake_complete() && server.handshake_complete() && client.resumed());
    }
    {
        auto wrong = std::make_shared<tls::engine_config>(*cc);
        wrong->psk.key = std::vector<std::byte>(32, std::byte{0xa5});
        C client(wrong);
        S server(sc);
        client.set_role(tls::role::client);
        server.set_role(tls::role::server);
        pump(client, server);
        CHECK(client.failed() && server.failed());
        // The binder does not verify: decrypt_error from the built-in server (OpenSSL's alert
        // depends on its version, mbedTLS's on its PSK callback; their handshakes fail all the same).
        if (std::is_same_v<S, tls::builtin_engine>) CHECK(server.error() == tls::errc::decrypt_error);
    }
    {
        // An unknown identity: the server, which has no certificate, cannot go on.
        auto other = std::make_shared<tls::engine_config>(*cc);
        other->psk.identity = "device-18";
        C client(other);
        S server(sc);
        client.set_role(tls::role::client);
        server.set_role(tls::role::server);
        pump(client, server);
        CHECK(client.failed() && server.failed());
        // handshake_failure from the built-in server; OpenSSL's alert depends on its version.
        if (std::is_same_v<S, tls::builtin_engine>) CHECK(server.error() == tls::errc::handshake_failure);
    }
}

// A server that asks for client certificates (#48), authenticated by a pin or by the sender.
template <class C, class S>
void server_asks_client_certificate() {
    const auto run = [](tls::client_authentication mode, bool present, const char* pin, bool sender, bool accept) {
        auto sc = server_config();
        sc->client_auth = mode;
        if (pin) sc->pinned_certificates = {pem_certificate(pin)};
        if (sender) sc->verify_trust = [](const tls::trust_request&) { return stdnet::ex::just(true); };
        auto cc = client_config();
        if (present) cc->identity = client_identity();
        CHECK(S::can_authenticate_client(*sc));
        auto client = std::make_unique<C>(cc);
        auto server = std::make_unique<S>(sc);
        client->set_role(tls::role::client);
        server->set_role(tls::role::server);
        pump(*client, *server);
        if (server->trust_pending()) {
            CHECK(server->peer_certificates().size() >= 1 &&
                  std::ranges::equal(server->peer_certificates()[0], client_identity().leaf_certificate()));
            server->verified(accept);
            pump(*client, *server);
        }
        return std::pair{std::move(client), std::move(server)};
    };
    using mode = tls::client_authentication;
    {
        auto [client, server] = run(mode::require, true, "/other-cert.pem", false, true);
        REQUIRE(client->handshake_complete() && server->handshake_complete());
        REQUIRE(server->peer_certificates().size() >= 1);
        CHECK(std::ranges::equal(server->peer_certificates()[0], client_identity().leaf_certificate()));
        CHECK(transfer(*client, *server, "mutual") == "mutual");
        CHECK(transfer(*server, *client, "tls") == "tls");
    }
    {
        auto [client, server] = run(mode::require, false, "/other-cert.pem", false, true); // no certificate
        CHECK(server->failed() && server->error() == tls::errc::certificate_required);
    }
    {
        auto [client, server] = run(mode::require, true, "/cert.pem", false, true); // another key pinned
        CHECK(server->failed() && !server->handshake_complete());
    }
    {
        auto [client, server] = run(mode::request, false, "/other-cert.pem", false, true); // asked, none: accepted
        CHECK(client->handshake_complete() && server->handshake_complete() && server->peer_certificates().empty());
    }
    for (const bool accept : {true, false}) { // the sender decides
        auto [client, server] = run(mode::require, true, nullptr, true, accept);
        if (accept) {
            CHECK(server->handshake_complete());
            CHECK(transfer(*client, *server, "trusted") == "trusted");
        } else {
            CHECK(server->failed() && server->error() == tls::errc::certificate_unknown);
        }
    }
}

// Several identities chosen by the client's server_name (#49).
template <class C, class S>
void sni_identities() {
    const auto server = tls::credentials::from_pem(read_file(fixtures + "/cert.pem"), read_file(fixtures + "/key.pem"));
    const auto other = client_identity(); // other.test
    const auto run = [&](const char* name, const char* pin, bool with_default) {
        auto sc = std::make_shared<tls::engine_config>();
        sc->identities = {{"localhost", server}, {"*.test", other}};
        if (with_default) sc->identity = server;
        auto cc = client_config({}, pin);
        cc->server_name = name;
        auto c = std::make_unique<C>(cc);
        auto s = std::make_unique<S>(sc);
        c->set_role(tls::role::client);
        s->set_role(tls::role::server);
        pump(*c, *s);
        return std::pair{std::move(c), std::move(s)};
    };
    {
        auto [c, s] = run("localhost", "/cert.pem", false);
        CHECK(c->handshake_complete() && s->handshake_complete());
        CHECK(s->requested_server_name() == "localhost" && c->requested_server_name() == "localhost");
    }
    {
        auto [c, s] = run("other.test", "/other-cert.pem", false); // the wildcard
        CHECK(c->handshake_complete() && s->handshake_complete());
        CHECK(s->requested_server_name() == "other.test");
    }
    {
        auto [c, s] = run("LocalHost", "/cert.pem", false); // ASCII case
        CHECK(c->handshake_complete() && s->handshake_complete());
    }
    {
        auto [c, s] = run("a.b.test", "/other-cert.pem", false); // one label only
        CHECK(s->failed() && s->error() == tls::errc::unrecognized_name);
    }
    {
        auto [c, s] = run("unknown.example", "/cert.pem", false);
        CHECK(s->failed() && s->error() == tls::errc::unrecognized_name);
        CHECK(c->failed());
    }
    {
        auto [c, s] = run("unknown.example", "/cert.pem", true); // the default identity
        CHECK(c->handshake_complete() && s->handshake_complete());
    }
    {
        auto [c, s] = run("127.0.0.1", "/cert.pem", false); // no server_name, no default identity
        CHECK(s->failed() && s->error() == tls::errc::unrecognized_name);
    }
    {
        auto [c, s] = run("127.0.0.1", "/cert.pem", true); // no server_name: the default identity
        CHECK(c->handshake_complete() && s->handshake_complete());
    }
}

template <class C, class S>
void truncation() {
    C client(client_config());
    S server(server_config());
    client.set_role(tls::role::client);
    server.set_role(tls::role::server);
    pump(client, server);
    REQUIRE(client.handshake_complete());
    client.received_eof(); // the transport ended without close_notify
    CHECK(client.failed() && client.error() == tls::errc::truncated_stream);
}

template <class C, class S>
void wrong_pin() {
    C client(client_config({}, "/other-cert.pem"));
    S server(server_config());
    client.set_role(tls::role::client);
    server.set_role(tls::role::server);
    pump(client, server);
    CHECK(client.failed() && client.error() == tls::errc::unknown_ca);
    CHECK(server.failed() || !server.handshake_complete());
}

template <class C, class S>
void no_common_alpn() {
    C client(client_config({"h2"}));
    S server(server_config({"http/1.1"}));
    client.set_role(tls::role::client);
    server.set_role(tls::role::server);
    pump(client, server);
    CHECK(server.failed() && server.error() == tls::errc::no_application_protocol);
    CHECK(client.failed() && client.error() == tls::errc::no_application_protocol);
}

template <class C, class S>
void trust_decision() {
    for (bool accept : {true, false}) {
        auto c = client_config({}, nullptr);
        c->verify_trust = [](const tls::trust_request&) { return stdnet::ex::just(true); };
        C client(c);
        S server(server_config());
        client.set_role(tls::role::client);
        server.set_role(tls::role::server);
        pump(client, server);
        REQUIRE(client.trust_pending());
        CHECK(!client.handshake_complete() && !server.handshake_complete());
        REQUIRE(client.peer_certificates().size() == 1);
        client.verified(accept);
        pump(client, server);
        if (accept) {
            CHECK(client.handshake_complete() && server.handshake_complete());
        } else {
            CHECK(client.failed() && client.error() == tls::errc::certificate_unknown);
            // The alert reached the server. mbedTLS reports a plaintext alert received after it
            // has sent its Finished as bad_record_mac.
            CHECK(server.failed());
            if (!mbedtls_server<S>) CHECK(server.error() == tls::errc::certificate_unknown);
        }
    }
}

template <class C>
void no_trust_policy() {
    auto c = client_config({}, nullptr);
    c->server_name = "."; // empty once normalised: nothing a Web PKI validation could check
    c->trust_anchors.push_back(pem_certificate("/ca-cert.pem"));
    CHECK(!C::can_authenticate_server(*c));
    c->server_name.clear();
    CHECK(!C::can_authenticate_server(*c));
    C client(c);
    CHECK(client.set_role(tls::role::client));
    CHECK(client.failed() && client.error() == tls::errc::no_trust_policy);
    CHECK(drain(client).empty());
}

// Web PKI: the server's chain validated against trust anchors, with its name.
template <class C, class S>
void web_pki() {
    const auto run = [](const char* name, const char* anchor) -> std::error_code {
        auto c = client_config({}, nullptr);
        c->server_name = name;
        c->trust_anchors.push_back(pem_certificate(anchor));
        CHECK(C::can_authenticate_server(*c));
        C client(c);
        S server(server_config({}, "/ca-leaf-cert.pem", "/ca-leaf-key.pem"));
        client.set_role(tls::role::client);
        server.set_role(tls::role::server);
        pump(client, server);
        return client.handshake_complete() ? std::error_code{} : client.error();
    };
    CHECK(!run("localhost", "/ca-cert.pem"));
    CHECK(!run("127.0.0.1", "/ca-cert.pem"));
    CHECK(run("example.com", "/ca-cert.pem") == tls::errc::certificate_unknown); // another name
    CHECK(run("localhost", "/cert.pem") == tls::errc::unknown_ca);            // another root
}

// A client with a name but neither pin, verifier nor anchors: Web PKI with the system's roots.
template <class C, class S>
void system_store_default() {
    auto c = client_config({}, nullptr);
    CHECK(C::can_authenticate_server(*c));
    C client(c);
    S server(server_config()); // self-signed: not in the system store
    client.set_role(tls::role::client);
    server.set_role(tls::role::server);
    pump(client, server);
    CHECK(client.failed() && client.error() == tls::errc::unknown_ca);
}

// Two listeners share a session cache (#48): the first lets clients in without a certificate and
// issues a ticket, the second requires one. The ticket must not let a client without a
// certificate into the second: it gets a full handshake and certificate_required.
template <class C, class S>
void no_ticket_across_client_auth() {
    tls::session_cache client_cache, server_cache;
    auto cc = client_config();
    cc->sessions = client_cache.native();
    if (!C::supports(*cc)) return; // a client without session resumption (Schannel)
    auto open = server_config();
    open->sessions = server_cache.native();
    auto strict = server_config();
    strict->sessions = server_cache.native();
    strict->client_auth = tls::client_authentication::require;
    strict->pinned_certificates = {pem_certificate("/other-cert.pem")};
    {
        C client(cc);
        S server(open);
        client.set_role(tls::role::client);
        server.set_role(tls::role::server);
        pump(client, server);
        REQUIRE(client.handshake_complete() && server.handshake_complete());
        CHECK(transfer(server, client, "ticket") == "ticket"); // the ticket arrives with the data
    }
    C client(cc);
    S server(strict);
    client.set_role(tls::role::client);
    server.set_role(tls::role::server);
    pump(client, server);
    CHECK(!server.handshake_complete() || !client.handshake_complete());
    CHECK(server.failed());
    CHECK(!server.resumed());
}

// A ticket is bound to the server_name it was issued for (#49). The client's cache keys tickets by
// name, so the test moves the cached session to another name, as a client could: the server must
// not resume it, whether the other name has another identity or none.
template <class C, class S>
void ticket_bound_to_name() {
    tls::session_cache client_cache, server_cache;
    const auto server = tls::credentials::from_pem(read_file(fixtures + "/cert.pem"), read_file(fixtures + "/key.pem"));
    auto sc = std::make_shared<tls::engine_config>();
    sc->identities = {{"localhost.", server}, {"*.test", client_identity()}}; // a trailing dot is the same name
    sc->sessions = server_cache.native();
    const auto connect = [&](const char* name, const char* pin) {
        auto cc = client_config({}, pin);
        cc->server_name = name;
        cc->sessions = client_cache.native();
        auto c = std::make_unique<C>(cc);
        auto s = std::make_unique<S>(sc);
        c->set_role(tls::role::client);
        s->set_role(tls::role::server);
        pump(*c, *s);
        if (c->handshake_complete() && s->handshake_complete()) CHECK(transfer(*s, *c, "t") == "t"); // tickets arrive
        return std::pair{std::move(c), std::move(s)};
    };
    {
        auto cc = client_config({}, "/cert.pem");
        cc->sessions = client_cache.native();
        if (!C::supports(*cc)) return; // a client without session resumption (Schannel)
    }
    const auto move_tickets = [&](const char* to) {
        auto& store = *client_cache.native();
        std::lock_guard lock(store.mutex);
        for (auto& session : store.sessions) session.server_name = to;
    };
    {
        auto [c, s] = connect("localhost", "/cert.pem");
        REQUIRE(c->handshake_complete() && s->handshake_complete());
        CHECK(s->requested_server_name() == "localhost");
    }
    if (client_cache.size() == 0) return; // a client that keeps its sessions itself (Schannel)
    {
        auto [c, s] = connect("localhost", "/cert.pem"); // same name: resumed
        REQUIRE(c->handshake_complete() && s->handshake_complete());
        CHECK(c->resumed() && s->resumed());
    }
    if (client_cache.size() == 0) return;
    move_tickets("other.test");
    {
        auto [c, s] = connect("other.test", "/other-cert.pem"); // another identity: a full handshake with it
        CHECK(!s->resumed());
        CHECK(c->handshake_complete() && s->handshake_complete());
    }
    move_tickets("unknown.example");
    {
        auto [c, s] = connect("unknown.example", "/cert.pem"); // no identity for it: refused
        CHECK(!s->resumed() && !s->handshake_complete());
    }
}

// A renewed certificate (listener::renew, #49) does not let a ticket of the previous one resume:
// the client authenticates the new certificate in a full handshake.
template <class C, class S>
void ticket_after_renewal() {
    tls::session_cache client_cache, server_cache;
    auto cc = client_config();
    cc->sessions = client_cache.native();
    cc->pinned_certificates.push_back(pem_certificate("/other-cert.pem")); // both certificates are trusted
    if (!C::supports(*cc)) return;
    auto before = server_config();
    before->sessions = server_cache.native();
    auto after = std::make_shared<tls::engine_config>(*before);
    after->identity = client_identity(); // the renewed certificate
    const auto connect = [&](const std::shared_ptr<tls::engine_config>& sc, bool expect_resumed) {
        C client(cc);
        S server(sc);
        client.set_role(tls::role::client);
        server.set_role(tls::role::server);
        pump(client, server);
        REQUIRE(client.handshake_complete() && server.handshake_complete());
        CHECK(transfer(server, client, "t") == "t");
        CHECK(server.resumed() == expect_resumed);
    };
    connect(before, false);
    if (client_cache.size() == 0) return; // a client that keeps its sessions itself (Schannel)
    connect(before, true);
    connect(after, false);
}

// A listener with a single identity still reports the client's server_name (#49).
template <class C, class S>
void server_name_with_default_identity() {
    auto cc = client_config();
    C client(cc);
    S server(server_config());
    client.set_role(tls::role::client);
    server.set_role(tls::role::server);
    pump(client, server);
    REQUIRE(client.handshake_complete() && server.handshake_complete());
    CHECK(server.requested_server_name() == client.requested_server_name());
    CHECK(!server.requested_server_name().empty());
}

// An IP literal is not sent as server_name (RFC 6066 §3): both sides report no name (#49).
template <class C, class S>
void server_name_ip_literal() {
    auto cc = client_config();
    cc->server_name = "127.0.0.1";
    C client(cc);
    S server(server_config());
    client.set_role(tls::role::client);
    server.set_role(tls::role::server);
    pump(client, server);
    REQUIRE(client.handshake_complete() && server.handshake_complete());
    CHECK(client.requested_server_name().empty());
    CHECK(server.requested_server_name().empty());
}

// secp256r1 key exchange (#51): both sides limited to it, then a server limited to it and a
// client with its default order (X25519 first): a HelloRetryRequest moves the client to P-256.
template <class C, class S>
void p256_key_exchange() {
    for (const bool both : {true, false}) {
        auto cc = client_config();
        auto sc = server_config();
        sc->groups = {tls::named_group::secp256r1};
        if (both) cc->groups = {tls::named_group::secp256r1};
        if (!C::supports(*cc) || !S::supports(*sc)) return; // an engine that refuses restrictions (Schannel)
        C client(cc);
        S server(sc);
        client.set_role(tls::role::client);
        server.set_role(tls::role::server);
        pump(client, server);
        REQUIRE(client.handshake_complete() && server.handshake_complete());
        if (client.negotiated_group() != tls::named_group::none) CHECK(client.negotiated_group() == tls::named_group::secp256r1);
        if (server.negotiated_group() != tls::named_group::none) CHECK(server.negotiated_group() == tls::named_group::secp256r1);
        CHECK(transfer(client, server, "p-256") == "p-256");
    }
}

// The configured group order is a preference (#51): secp256r1 first, then x25519, on both sides.
template <class C, class S>
void group_order() {
    auto cc = client_config();
    auto sc = server_config();
    cc->groups = sc->groups = {tls::named_group::secp256r1, tls::named_group::x25519};
    if (!C::supports(*cc) || !S::supports(*sc)) return;
    C client(cc);
    S server(sc);
    client.set_role(tls::role::client);
    server.set_role(tls::role::server);
    pump(client, server);
    REQUIRE(client.handshake_complete() && server.handshake_complete());
    if (client.negotiated_group() != tls::named_group::none) CHECK(client.negotiated_group() == tls::named_group::secp256r1);
    if (server.negotiated_group() != tls::named_group::none) CHECK(server.negotiated_group() == tls::named_group::secp256r1);
}

// A client that allows only RSA-PSS (#51) refuses a server with an ECDSA certificate: a scheme its
// configuration excludes is not accepted, even if the server uses it.
template <class C, class S>
void excluded_scheme_refused() {
    auto cc = client_config();
    cc->signature_algorithms = {tls::signature_scheme::rsa_pss_rsae_sha256};
    if (!C::supports(*cc)) return;
    C client(cc);
    S server(server_config());
    client.set_role(tls::role::client);
    server.set_role(tls::role::server);
    pump(client, server);
    CHECK(!client.handshake_complete());
    CHECK(client.failed() || server.failed());
}

// The key types of #52, loaded from the fixtures.
tls::credentials identity_of(const char* certificate, const char* key, std::string_view passphrase = {}) {
    std::error_code ec;
    auto c = tls::credentials::from_pem(read_file(fixtures + certificate), read_file(fixtures + key), passphrase, ec);
    return ec ? tls::credentials{} : c;
}

// A server with an RSA key (#52): every engine that supports the key serves it to every client
// (the built-in one verifies RSA-PSS since #51); the others refuse it when the role is set.
template <class C, class S>
void rsa_server() {
    const auto rsa = identity_of("/rsa-cert.pem", "/rsa-key.pem");
    REQUIRE(rsa && rsa.key() == tls::key_type::rsa);
    auto sc = std::make_shared<tls::engine_config>();
    sc->identity = rsa;
    auto cc = client_config({}, "/rsa-cert.pem");
    if (!S::supports_credentials(rsa)) {
        S server(sc);
        server.set_role(tls::role::server);
        CHECK(server.failed() && server.error() == tls::errc::invalid_credentials);
        return;
    }
    C client(cc);
    S server(sc);
    client.set_role(tls::role::client);
    server.set_role(tls::role::server);
    pump(client, server);
    REQUIRE(client.handshake_complete() && server.handshake_complete());
    REQUIRE(!client.peer_certificates().empty());
    CHECK(std::ranges::equal(client.peer_certificates()[0], rsa.leaf_certificate()));
    CHECK(transfer(client, server, "rsa") == "rsa");
}

// A P-256 key behind a hardware signer (#52): the built-in engine signs through it; the other
// engines refuse it.
template <class C, class S>
void hardware_signer() {
    const auto pem_key = read_file(fixtures + "/key.pem");
    const auto software = tls::credentials::from_pem(read_file(fixtures + "/cert.pem"), pem_key);
    const auto scalar = software.native()->key; // stands for the key inside the secure element
    int calls = 0;
    const auto signer = [scalar, &calls](std::span<const std::byte, 32> digest, std::span<std::byte, 64> rs) {
        ++calls;
        d::digest h;
        std::memcpy(h.data(), digest.data(), 32);
        const auto der = d::sign(scalar, h);
        d::reader input{der.span()};
        d::reader sequence{input.der(0x30)};
        d::integer r, s;
        if (!d::der_scalar(sequence.der(2), r) || !d::der_scalar(sequence.der(2), s)) return false;
        const auto rb = d::encode(r), sb = d::encode(s);
        std::memcpy(rs.data(), rb.data(), 32);
        std::memcpy(rs.data() + 32, sb.data(), 32);
        return true;
    };
    const auto held = tls::credentials::from_signer(read_file(fixtures + "/cert.pem"), signer);
    REQUIRE(held && held.hardware_signer() && held.key() == tls::key_type::ecdsa_p256);
    CHECK(calls == 1); // the probe
    auto sc = std::make_shared<tls::engine_config>();
    sc->identity = held;
    if (!S::supports_credentials(held)) {
        S server(sc);
        server.set_role(tls::role::server);
        CHECK(server.failed() && server.error() == tls::errc::invalid_credentials);
        return;
    }
    C client(client_config());
    S server(sc);
    client.set_role(tls::role::client);
    server.set_role(tls::role::server);
    pump(client, server);
    REQUIRE(client.handshake_complete() && server.handshake_complete());
    CHECK(calls == 2); // the server's CertificateVerify
    CHECK(transfer(server, client, "held") == "held");
}

// A server engine used directly (#48): client certificates asked for without pins, verifier or
// anchors is refused when the role is set, as listen() refuses it.
template <class C, class S>
void client_auth_without_policy() {
    for (const auto mode : {tls::client_authentication::request, tls::client_authentication::require}) {
        auto sc = server_config();
        sc->client_auth = mode;
        REQUIRE(!S::can_authenticate_client(*sc));
        S server(sc);
        server.set_role(tls::role::server);
        CHECK(server.failed() && server.error() == tls::errc::no_trust_policy);
    }
}

} // namespace

// Registers the tests of one client engine against one server engine.
template <class C, class S>
bool engine_pair(const char* label) {
    static std::deque<std::string> names; // test_case keeps the name's pointer
    const auto add = [&](const char* what, void (*fn)()) {
        names.push_back(std::string("tls engines ") + label + ": " + what);
        check::registry().push_back({names.back().c_str(), fn});
    };
    add("handshake, ALPN, data both ways and close_notify", &handshake_data_close<C, S>);
    add("the end of the transport without close_notify is a truncation", &truncation<C, S>);
    add("the handshake and the data delivered one byte at a time", &fragmented<C, S>);
    add("identities chosen by the client's server_name (#49)", &sni_identities<C, S>);
    add("allowed protocols, suites, groups and signature schemes honoured (#45)", &restricted<C, S>);
    add("records committed without draining the output: back pressure, nothing lost", &back_pressure<C, S>);
    add("a pin that does not match is unknown_ca", &wrong_pin<C, S>);
    add("no common ALPN protocol", &no_common_alpn<C, S>);
    add("the trust decision accepts or rejects the server", &trust_decision<C, S>);
    add("a ticket is resumed only under the server_name it was issued for (#49)", &ticket_bound_to_name<C, S>);
    add("a single identity still reports the client's server_name (#49)", &server_name_with_default_identity<C, S>);
    add("an IP literal is not a server_name (#49)", &server_name_ip_literal<C, S>);
    add("a ticket does not outlive a renewed certificate (#49)", &ticket_after_renewal<C, S>);
    add("secp256r1 key exchange, directly or after a HelloRetryRequest (#51)", &p256_key_exchange<C, S>);
    add("a signature scheme the client excludes is refused (#51)", &excluded_scheme_refused<C, S>);
    add("an RSA server, or a clear refusal of its key (#52)", &rsa_server<C, S>);
    add("a P-256 key behind a hardware signer, or a clear refusal (#52)", &hardware_signer<C, S>);
    add("the configured group order is a preference (#51)", &group_order<C, S>);
    add("a server asking for client certificates without a trust policy is refused (#48)", &client_auth_without_policy<C, S>);
    add("a ticket from a listener without client authentication does not skip it (#48)", &no_ticket_across_client_auth<C, S>);
    return true;
}

#define STDNET_ENGINE_PAIR(C, S, label) [[maybe_unused]] static const bool CHECK_CAT(pair_, __LINE__) = engine_pair<C, S>(label);

STDNET_ENGINE_PAIR(tls::builtin_engine, tls::builtin_engine, "builtin -> builtin")

TEST("tls engines builtin: RSA and Ed25519 identities are refused, as a server and as a client (#52)") {
    for (const auto& [certificate, key] : {std::pair{"/rsa-cert.pem", "/rsa-key.pem"}, std::pair{"/ed25519-cert.pem", "/ed25519-key.pem"}}) {
        const auto id = identity_of(certificate, key);
        REQUIRE(id);
        CHECK(!tls::builtin_engine::supports_credentials(id));
        auto sc = std::make_shared<tls::engine_config>();
        sc->identity = id;
        tls::builtin_engine server(sc);
        server.set_role(tls::role::server);
        CHECK(server.failed() && server.error() == tls::errc::invalid_credentials);
        auto cc = client_config();
        cc->identity = id;
        tls::builtin_engine client(cc);
        client.set_role(tls::role::client);
        CHECK(client.failed() && client.error() == tls::errc::invalid_credentials);
    }
}

TEST("tls credentials: key types, PKCS#1, and a signer that is not the certificate's (#52)") {
    CHECK(identity_of("/cert.pem", "/key.pem").key() == tls::key_type::ecdsa_p256);
    CHECK(identity_of("/rsa-cert.pem", "/rsa-key.pem").key() == tls::key_type::rsa);
    CHECK(identity_of("/rsa-cert.pem", "/rsa-key-pkcs1.pem").key() == tls::key_type::rsa); // RSA PRIVATE KEY
    CHECK(identity_of("/ed25519-cert.pem", "/ed25519-key.pem").key() == tls::key_type::ed25519);
    CHECK(!identity_of("/rsa-cert.pem", "/key.pem"));        // another key
    CHECK(!identity_of("/cert.pem", "/rsa-key.pem"));        // another key
    CHECK(!identity_of("/ed25519-cert.pem", "/rsa-key.pem")); // another key type
    const auto other = tls::credentials::from_pem(read_file(fixtures + "/other-cert.pem"), read_file(fixtures + "/other-key.pem"));
    const auto other_scalar = other.native()->key;
    std::error_code ec;
    const auto wrong = tls::credentials::from_signer(read_file(fixtures + "/cert.pem"), [other_scalar](std::span<const std::byte, 32> digest, std::span<std::byte, 64> rs) {
        d::digest h;
        std::memcpy(h.data(), digest.data(), 32);
        const auto der = d::sign(other_scalar, h);
        d::reader input{der.span()};
        d::reader sequence{input.der(0x30)};
        d::integer r, s;
        if (!d::der_scalar(sequence.der(2), r) || !d::der_scalar(sequence.der(2), s)) return false;
        const auto rb = d::encode(r), sb = d::encode(s);
        std::memcpy(rs.data(), rb.data(), 32);
        std::memcpy(rs.data() + 32, sb.data(), 32);
        return true;
    }, ec);
    CHECK(!wrong && ec == tls::errc::invalid_credentials);
    const auto failing = tls::credentials::from_signer(read_file(fixtures + "/cert.pem"), [](auto, auto) { return false; }, ec);
    CHECK(!failing && ec == tls::errc::invalid_credentials);
}

// Each library's decryptor, whichever registered first (#52).
[[maybe_unused]] void check_decryptor(d::key_decryptor decrypt) {
    for (const auto& [key, type] : {std::pair{"/key-encrypted.pem", tls::key_type::ecdsa_p256}, std::pair{"/rsa-key-encrypted.pem", tls::key_type::rsa}}) {
        const auto text = read_file(fixtures + key);
        std::string_view source = text;
        std::vector<d::byte> encrypted, plain;
        bool found = false;
        REQUIRE(d::pem_block(source, "ENCRYPTED PRIVATE KEY", encrypted, found) && found);
        REQUIRE(decrypt(encrypted, "stdnet-test", plain));
        d::parsed_key parsed;
        CHECK(d::parse_private_key(plain, parsed) && parsed.type == type);
        plain.clear();
        CHECK(!decrypt(encrypted, "wrong", plain));
    }
}
#if defined(STDNET_TEST_OPENSSL)
TEST("tls credentials: OpenSSL decrypts PBES2 keys (#52)") { check_decryptor(&d::openssl_decrypt_key); }
#endif
#if defined(STDNET_TEST_MBEDTLS)
TEST("tls credentials: mbedTLS decrypts PBES2 keys (#52)") { check_decryptor(&d::mbedtls_decrypt_key); }
#endif

TEST("tls credentials: an encrypted PKCS#8 key needs its passphrase and a library to decrypt it (#52)") {
    const bool decryptor = d::configured_key_decryptor() != nullptr; // the configured engine's library, or a registered one
    for (const auto& [certificate, key, type] : {std::tuple{"/cert.pem", "/key-encrypted.pem", tls::key_type::ecdsa_p256},
                                                 std::tuple{"/rsa-cert.pem", "/rsa-key-encrypted.pem", tls::key_type::rsa}}) {
        const auto good = identity_of(certificate, key, "stdnet-test");
        CHECK(static_cast<bool>(good) == decryptor);
        if (good) CHECK(good.key() == type);
        CHECK(!identity_of(certificate, key, "not the passphrase"));
        CHECK(!identity_of(certificate, key)); // no passphrase
    }
}

TEST("tls engines builtin: an identity with ECDSA excluded from the signature schemes is refused (#51)") {
    auto sc = server_config();
    sc->signature_algorithms = {tls::signature_scheme::rsa_pss_rsae_sha256};
    CHECK(!tls::builtin_engine::supports(*sc)); // it would have to sign with ECDSA anyway
    tls::builtin_engine server(sc);
    server.set_role(tls::role::server);
    CHECK(server.failed() && server.error() == tls::errc::unsupported_parameters);
    auto cc = client_config();
    cc->signature_algorithms = {tls::signature_scheme::rsa_pss_rsae_sha256};
    CHECK(tls::builtin_engine::supports(*cc)); // a client without a certificate verifies only
    cc->identity = client_identity();
    CHECK(!tls::builtin_engine::supports(*cc));
    // rsa_pkcs1_sha256 alone signs no TLS 1.3 CertificateVerify: no peer could be authenticated.
    auto pkcs1 = client_config();
    pkcs1->signature_algorithms = {tls::signature_scheme::rsa_pkcs1_sha256};
    CHECK(!tls::builtin_engine::supports(*pkcs1));
    pkcs1->signature_algorithms.push_back(tls::signature_scheme::rsa_pss_rsae_sha256);
    CHECK(tls::builtin_engine::supports(*pkcs1));
}
TEST("tls engines builtin -> builtin: a server asks for and checks client certificates (#48)") { server_asks_client_certificate<tls::builtin_engine, tls::builtin_engine>(); }
// A built-in server that asks for client certificates neither issues nor accepts tickets: the
// client authenticates on every connection, and its certificate is always the peer's.
template <class C>
void no_resumption_with_client_certificates() {
    tls::session_cache client_cache, server_cache;
    auto sc = server_config();
    sc->sessions = server_cache.native();
    sc->client_auth = tls::client_authentication::require;
    sc->pinned_certificates = {pem_certificate("/other-cert.pem")};
    auto cc = client_config();
    cc->sessions = client_cache.native();
    cc->identity = client_identity();
    for (int round = 0; round != 2; ++round) {
        C client(cc);
        tls::builtin_engine server(sc);
        client.set_role(tls::role::client);
        server.set_role(tls::role::server);
        pump(client, server);
        REQUIRE(client.handshake_complete() && server.handshake_complete());
        CHECK(transfer(server, client, "t") == "t");
        CHECK(!client.resumed() && !server.resumed());
        CHECK(server.peer_certificates().size() == 1);
    }
}
TEST("tls engines builtin -> builtin: no ticket when client certificates are asked for (#48)") { no_resumption_with_client_certificates<tls::builtin_engine>(); }
TEST("tls engines builtin: asking for client certificates needs a pin or a sender (#48)") {
    auto sc = server_config();
    sc->client_auth = tls::client_authentication::require;
    CHECK(!tls::builtin_engine::can_authenticate_client(*sc));
    tls::builtin_engine server(sc);
    CHECK(server.set_role(tls::role::server));
    CHECK(server.failed() && server.error() == tls::errc::no_trust_policy);
}
TEST("tls engines builtin -> builtin: session resumption with a session cache (#46)") { resumption<tls::builtin_engine, tls::builtin_engine>(); }
TEST("tls engines builtin -> builtin: an external PSK (#46)") { external_psk<tls::builtin_engine, tls::builtin_engine>(); }
TEST("tls engines builtin: a resumed session is checked against the current pins (#46)") {
    tls::session_cache cache, server_cache;
    auto cc = client_config();
    auto sc = server_config();
    cc->sessions = cache.native();
    sc->sessions = server_cache.native();
    {
        tls::builtin_engine client(cc);
        tls::builtin_engine server(sc);
        client.set_role(tls::role::client);
        server.set_role(tls::role::server);
        pump(client, server);
        CHECK(transfer(server, client, "t") == "t");
    }
    REQUIRE(cache.size() >= 1);
    auto other_pin = client_config({}, "/other-cert.pem"); // the pin changed since
    other_pin->sessions = cache.native();
    tls::builtin_engine client(other_pin);
    tls::builtin_engine server(sc);
    client.set_role(tls::role::client);
    server.set_role(tls::role::server);
    pump(client, server);
    CHECK(!client.resumed());
    CHECK(client.failed() && client.error() == tls::errc::unknown_ca); // a full handshake, and the new pin
}
TEST("tls engines builtin: a ticket from another cache is not accepted (#46)") {
    tls::session_cache client_cache, cache_a, cache_b;
    auto cc = client_config();
    cc->sessions = client_cache.native();
    auto sa = server_config();
    sa->sessions = cache_a.native();
    auto sb = server_config();
    sb->sessions = cache_b.native();
    {
        tls::builtin_engine client(cc);
        tls::builtin_engine server(sa);
        client.set_role(tls::role::client);
        server.set_role(tls::role::server);
        pump(client, server);
        CHECK(transfer(server, client, "t") == "t");
    }
    tls::builtin_engine client(cc);
    tls::builtin_engine server(sb); // other ticket keys: a full handshake
    client.set_role(tls::role::client);
    server.set_role(tls::role::server);
    pump(client, server);
    REQUIRE(client.handshake_complete());
    CHECK(!client.resumed() && !server.resumed());
}
TEST("tls engines builtin: no trust policy without a pin or a verifier") { no_trust_policy<tls::builtin_engine>(); }
TEST("tls engines builtin: restrictions it cannot honour are refused (#45)") {
    const auto refused = [](auto&& set) {
        auto c = client_config();
        set(*c);
        CHECK(!tls::builtin_engine::supports(*c));
        tls::builtin_engine client(c);
        CHECK(client.set_role(tls::role::client));
        CHECK(client.failed() && client.error() == tls::errc::unsupported_parameters);
        CHECK(drain(client).empty()); // nothing sent
    };
    refused([](tls::engine_config& c) { c.protocols = {tls::protocol_version::tls1_2}; });
    refused([](tls::engine_config& c) { c.cipher_suites = {tls::cipher_suite::aes_256_gcm_sha384}; });
    refused([](tls::engine_config& c) { c.groups = {tls::named_group::secp384r1}; });
    refused([](tls::engine_config& c) { c.signature_algorithms = {tls::signature_scheme::ed25519}; });
    auto ok = client_config();
    ok->protocols = {tls::protocol_version::tls1_2, tls::protocol_version::tls1_3}; // narrowing is fine
    ok->cipher_suites = {tls::cipher_suite::aes_128_gcm_sha256, tls::cipher_suite::chacha20_poly1305_sha256};
    CHECK(tls::builtin_engine::supports(*ok));
    CHECK(tls::name(tls::cipher_suite::chacha20_poly1305_sha256) == "TLS_CHACHA20_POLY1305_SHA256");
    CHECK(tls::name(tls::named_group::x25519) == "x25519");
}

#if defined(STDNET_TEST_OPENSSL)
// Client certificates (#47): an OpenSSL server that requires one (configured through its native
// handle; the TAPS listener asks for one with #48), and the DER of the certificate it received.
std::vector<std::byte> openssl_peer_der(const tls::openssl_engine& server) {
    X509* peer = SSL_get0_peer_certificate(server.native_handle());
    if (!peer) return {};
    std::vector<std::byte> der(static_cast<std::size_t>(i2d_X509(peer, nullptr)));
    auto* p = reinterpret_cast<unsigned char*>(der.data());
    i2d_X509(peer, &p);
    return der;
}
void require_client_certificate(tls::openssl_engine& server) {
    SSL_set_verify(server.native_handle(), SSL_VERIFY_PEER | SSL_VERIFY_FAIL_IF_NO_PEER_CERT, [](int, X509_STORE_CTX*) { return 1; });
}

template <class C>
void client_certificate_static() {
    auto cc = client_config();
    cc->identity = client_identity();
    C client(cc);
    tls::openssl_engine server(server_config());
    client.set_role(tls::role::client);
    server.set_role(tls::role::server);
    require_client_certificate(server);
    pump(client, server);
    REQUIRE(client.handshake_complete() && server.handshake_complete());
    CHECK(std::ranges::equal(openssl_peer_der(server), client_identity().leaf_certificate()));
    CHECK(transfer(client, server, "mtls") == "mtls");
    // Without an identity, a server that requires one refuses the handshake.
    C anonymous(client_config());
    tls::openssl_engine strict(server_config());
    anonymous.set_role(tls::role::client);
    strict.set_role(tls::role::server);
    require_client_certificate(strict);
    pump(anonymous, strict);
    CHECK(strict.failed() && anonymous.failed());
    CHECK(anonymous.error() == tls::errc::certificate_required);
}

template <class C>
void client_certificate_challenge() {
    for (const bool present : {true, false}) {
        auto cc = client_config();
        int asked = 0;
        cc->identity_challenge = [&asked](const tls::identity_request&) {
            ++asked;
            return stdnet::ex::just(client_identity());
        };
        C client(cc);
        tls::openssl_engine server(server_config());
        client.set_role(tls::role::client);
        server.set_role(tls::role::server);
        require_client_certificate(server);
        pump(client, server);
        REQUIRE(client.identity_pending());
        CHECK(!client.handshake_complete());
        const auto request = client.pending_identity_request();
        CHECK(request.server_name == "localhost");
        CHECK(std::ranges::find(request.signature_algorithms, tls::signature_scheme::ecdsa_secp256r1_sha256) !=
              request.signature_algorithms.end());
        client.provide_identity(present ? client_identity() : tls::credentials{});
        CHECK(!client.identity_pending());
        pump(client, server);
        if (present) {
            REQUIRE(client.handshake_complete() && server.handshake_complete());
            CHECK(std::ranges::equal(openssl_peer_der(server), client_identity().leaf_certificate()));
            CHECK(transfer(client, server, "chosen") == "chosen");
        } else {
            CHECK(server.failed() && client.failed()); // an empty Certificate: refused
        }
    }
    // A server that does not ask: the challenge is not asked either.
    auto cc = client_config();
    cc->identity_challenge = [](const tls::identity_request&) { return stdnet::ex::just(client_identity()); };
    C client(cc);
    tls::openssl_engine server(server_config());
    client.set_role(tls::role::client);
    server.set_role(tls::role::server);
    pump(client, server);
    CHECK(!client.identity_pending() && client.handshake_complete());
}

// The trust decision comes before the identity challenge, and a rejected server is never offered
// an identity (#47).
template <class C>
void trust_before_identity() {
    for (const bool accept : {true, false}) {
        auto cc = client_config({}, nullptr);
        cc->verify_trust = [](const tls::trust_request&) { return stdnet::ex::just(true); };
        cc->identity_challenge = [](const tls::identity_request&) { return stdnet::ex::just(client_identity()); };
        C client(cc);
        tls::openssl_engine server(server_config());
        client.set_role(tls::role::client);
        server.set_role(tls::role::server);
        require_client_certificate(server);
        pump(client, server);
        REQUIRE(client.trust_pending());
        CHECK(!client.identity_pending());
        client.verified(accept);
        pump(client, server);
        if (!accept) {
            CHECK(!client.identity_pending() && client.failed() && client.error() == tls::errc::certificate_unknown);
            CHECK(openssl_peer_der(server).empty());
            continue;
        }
        REQUIRE(client.identity_pending());
        client.provide_identity(client_identity());
        pump(client, server);
        REQUIRE(client.handshake_complete() && server.handshake_complete());
        CHECK(std::ranges::equal(openssl_peer_der(server), client_identity().leaf_certificate()));
    }
}

// A KeyUpdate(update_requested) from an OpenSSL server, delivered one byte at a time: the client
// installs the new keys, answers with its own KeyUpdate, and the data flows both ways after it.
template <class C>
void key_update_from_openssl() {
    C client(client_config());
    tls::openssl_engine server(server_config());
    client.set_role(tls::role::client);
    server.set_role(tls::role::server);
    pump(client, server);
    REQUIRE(client.handshake_complete() && server.handshake_complete());
    REQUIRE(SSL_key_update(server.native_handle(), SSL_KEY_UPDATE_REQUESTED) == 1);
    auto room = server.write_buffer();
    REQUIRE(room.size() >= 6);
    std::memcpy(room.data(), "update", 6);
    server.commit(6); // the KeyUpdate goes before this record
    pump_bytewise(client, server);
    CHECK(receive_text(client) == "update");
    CHECK(transfer(client, server, "after") == "after"); // with the client's new keys
    CHECK(transfer(server, client, "again") == "again");
    CHECK(!client.failed() && !server.failed());
}
// The answer to a KeyUpdate(update_requested) leaves without waiting for the application's next
// record (#53): a peer may wait for it before sending the rest of its request.
template <class C>
void key_update_answered_without_data() {
    C client(client_config());
    tls::openssl_engine server(server_config());
    client.set_role(tls::role::client);
    server.set_role(tls::role::server);
    pump(client, server);
    REQUIRE(client.handshake_complete() && server.handshake_complete());
    REQUIRE(SSL_key_update(server.native_handle(), SSL_KEY_UPDATE_REQUESTED) == 1);
    auto room = server.write_buffer();
    REQUIRE(room.size() >= 3);
    std::memcpy(room.data(), "GET", 3);
    server.commit(3);
    feed(client, drain(server));
    CHECK(receive_text(client) == "GET");
    CHECK(!drain(client).empty()); // the client's KeyUpdate, with no application data written
    CHECK(!client.failed());
}
STDNET_ENGINE_PAIR(tls::openssl_engine, tls::openssl_engine, "openssl -> openssl")
TEST("tls engines openssl -> openssl: an Ed25519 server (#52)") {
    const auto ed25519 = identity_of("/ed25519-cert.pem", "/ed25519-key.pem");
    REQUIRE(ed25519 && tls::openssl_engine::supports_credentials(ed25519));
    auto sc = std::make_shared<tls::engine_config>();
    sc->identity = ed25519;
    tls::openssl_engine client(client_config({}, "/ed25519-cert.pem"));
    tls::openssl_engine server(sc);
    client.set_role(tls::role::client);
    server.set_role(tls::role::server);
    pump(client, server);
    REQUIRE(client.handshake_complete() && server.handshake_complete());
    CHECK(transfer(client, server, "ed25519") == "ed25519");
}
STDNET_ENGINE_PAIR(tls::builtin_engine, tls::openssl_engine, "builtin -> openssl")
STDNET_ENGINE_PAIR(tls::openssl_engine, tls::builtin_engine, "openssl -> builtin")
TEST("tls engines openssl: no trust policy without a pin, a verifier or a name") { no_trust_policy<tls::openssl_engine>(); }
TEST("tls engines openssl -> builtin: Web PKI with trust anchors and the server's name") { web_pki<tls::openssl_engine, tls::builtin_engine>(); }
TEST("tls engines openssl -> openssl: a server asks for and checks client certificates (#48)") { server_asks_client_certificate<tls::openssl_engine, tls::openssl_engine>(); }
TEST("tls engines builtin -> openssl: a server asks for and checks client certificates (#48)") { server_asks_client_certificate<tls::builtin_engine, tls::openssl_engine>(); }
TEST("tls engines openssl -> builtin: a server asks for and checks client certificates (#48)") { server_asks_client_certificate<tls::openssl_engine, tls::builtin_engine>(); }
TEST("tls engines openssl -> builtin: no ticket when client certificates are asked for (#48)") { no_resumption_with_client_certificates<tls::openssl_engine>(); }
TEST("tls engines openssl -> openssl: a client certificate validated against trust anchors (#48)") {
    // The client's self-signed certificate as an anchor (the test CA's key was discarded, and its
    // leaf is a server certificate, refused for client authentication), or another anchor.
    for (const bool anchored : {true, false}) {
        auto sc = server_config();
        sc->client_auth = tls::client_authentication::require;
        sc->trust_anchors = {pem_certificate(anchored ? "/other-cert.pem" : "/ca-cert.pem")};
        auto cc = client_config();
        cc->identity = client_identity();
        tls::openssl_engine client(cc);
        tls::openssl_engine server(sc);
        client.set_role(tls::role::client);
        server.set_role(tls::role::server);
        pump(client, server);
        CHECK(server.handshake_complete() == anchored);
        if (!anchored) CHECK(server.failed() && server.error() == tls::errc::unknown_ca);
    }
    // The server certificate of the test CA: refused for client authentication (its purpose).
    auto sc = server_config();
    sc->client_auth = tls::client_authentication::require;
    sc->trust_anchors = {pem_certificate("/ca-cert.pem")};
    auto cc = client_config();
    cc->identity = tls::credentials::from_pem(read_file(fixtures + "/ca-leaf-cert.pem"), read_file(fixtures + "/ca-leaf-key.pem"));
    tls::openssl_engine client(cc);
    tls::openssl_engine server(sc);
    client.set_role(tls::role::client);
    server.set_role(tls::role::server);
    pump(client, server);
    CHECK(server.failed() && !server.handshake_complete());
}
TEST("tls engines openssl -> openssl: session resumption (#46)") { resumption<tls::openssl_engine, tls::openssl_engine>(); }
TEST("tls engines builtin -> openssl: session resumption (#46)") { resumption<tls::builtin_engine, tls::openssl_engine>(); }
TEST("tls engines openssl -> builtin: session resumption (#46)") { resumption<tls::openssl_engine, tls::builtin_engine>(); }
TEST("tls engines openssl -> openssl: an external PSK (#46)") { external_psk<tls::openssl_engine, tls::openssl_engine>(); }
TEST("tls engines builtin -> openssl: an external PSK (#46)") { external_psk<tls::builtin_engine, tls::openssl_engine>(); }
TEST("tls engines openssl -> builtin: an external PSK (#46)") { external_psk<tls::openssl_engine, tls::builtin_engine>(); }
TEST("tls engines builtin -> openssl: a KeyUpdate delivered one byte at a time") { key_update_from_openssl<tls::builtin_engine>(); }
TEST("tls engines builtin -> openssl: a requested KeyUpdate is answered before any data (#53)") { key_update_answered_without_data<tls::builtin_engine>(); }
TEST("tls engines openssl -> openssl: TLS 1.2 when both allow only it, suites and groups as restricted (#45)") {
    auto cc = client_config({"http/1.1"});
    auto sc = server_config({"http/1.1"});
    for (auto* c : {cc.get(), sc.get()}) {
        c->protocols = {tls::protocol_version::tls1_2};
        c->groups = {tls::named_group::secp256r1};
    }
    tls::openssl_engine client(cc);
    tls::openssl_engine server(sc);
    client.set_role(tls::role::client);
    server.set_role(tls::role::server);
    pump(client, server);
    REQUIRE(client.handshake_complete() && server.handshake_complete());
    CHECK(client.negotiated_version() == tls::protocol_version::tls1_2);
    CHECK(client.negotiated_group() == tls::named_group::secp256r1);
    CHECK(client.alpn() == "http/1.1");
    CHECK(transfer(client, server, "twelve") == "twelve");
    CHECK(transfer(server, client, "back") == "back");
}
TEST("tls engines openssl -> openssl: with TLS 1.2 allowed, the suites restrict TLS 1.2 too (#45)") {
    constexpr auto ecdhe_ecdsa_aes128_gcm = static_cast<tls::cipher_suite>(0xc02b); // a TLS 1.2 suite
    auto cc = client_config();
    auto sc = server_config();
    cc->protocols = sc->protocols = {tls::protocol_version::tls1_3, tls::protocol_version::tls1_2};
    cc->cipher_suites = {ecdhe_ecdsa_aes128_gcm}; // no TLS 1.3 suite: TLS 1.3 is disabled
    REQUIRE(tls::openssl_engine::supports(*cc));
    tls::openssl_engine client(cc);
    tls::openssl_engine server(sc);
    client.set_role(tls::role::client);
    server.set_role(tls::role::server);
    pump(client, server);
    REQUIRE(client.handshake_complete() && server.handshake_complete());
    CHECK(client.negotiated_version() == tls::protocol_version::tls1_2);
    CHECK(client.negotiated_cipher_suite() == ecdhe_ecdsa_aes128_gcm);
    // A TLS 1.2 suite that is not allowed is not negotiated: AES-256 only against AES-128 only.
    auto other = server_config();
    other->protocols = {tls::protocol_version::tls1_2};
    other->cipher_suites = {static_cast<tls::cipher_suite>(0xc02c)};
    tls::openssl_engine client2(cc);
    tls::openssl_engine server2(other);
    client2.set_role(tls::role::client);
    server2.set_role(tls::role::server);
    pump(client2, server2);
    CHECK(client2.failed() && server2.failed());
    // Unknown to OpenSSL, or a TLS 1.2 suite while only TLS 1.3 is allowed: refused by supports().
    auto unknown = client_config();
    unknown->cipher_suites = {static_cast<tls::cipher_suite>(0xfefe)};
    CHECK(!tls::openssl_engine::supports(*unknown));
    auto only13 = client_config();
    only13->cipher_suites = {ecdhe_ecdsa_aes128_gcm};
    CHECK(!tls::openssl_engine::supports(*only13));
    auto group = client_config();
    group->groups = {static_cast<tls::named_group>(0xfefe)};
    CHECK(!tls::openssl_engine::supports(*group));
}
TEST("tls engines openssl -> openssl: suites with nothing in common fail the handshake (#45)") {
    auto cc = client_config();
    auto sc = server_config();
    cc->cipher_suites = {tls::cipher_suite::aes_128_gcm_sha256};
    sc->cipher_suites = {tls::cipher_suite::aes_256_gcm_sha384};
    tls::openssl_engine client(cc);
    tls::openssl_engine server(sc);
    client.set_role(tls::role::client);
    server.set_role(tls::role::server);
    pump(client, server);
    CHECK(client.failed() && server.failed());
    CHECK(server.error() == tls::errc::handshake_failure);
}
TEST("tls engines builtin -> openssl: a server restricted to what the built-in client lacks (#45)") {
    auto sc = server_config();
    sc->cipher_suites = {tls::cipher_suite::aes_256_gcm_sha384}; // AES-128-GCM came with #50
    tls::builtin_engine client(client_config());
    tls::openssl_engine server(sc);
    client.set_role(tls::role::client);
    server.set_role(tls::role::server);
    pump(client, server);
    CHECK(client.failed() && client.error() == tls::errc::handshake_failure);
}
TEST("tls engines openssl -> openssl: a KeyUpdate delivered one byte at a time") { key_update_from_openssl<tls::openssl_engine>(); }
TEST("tls engines builtin -> openssl: a client certificate, the local identity (#47)") { client_certificate_static<tls::builtin_engine>(); }
TEST("tls engines openssl -> openssl: a client certificate, the local identity (#47)") { client_certificate_static<tls::openssl_engine>(); }
TEST("tls engines builtin -> openssl: the identity challenge chooses the client certificate (#47)") { client_certificate_challenge<tls::builtin_engine>(); }
TEST("tls engines openssl -> openssl: the identity challenge chooses the client certificate (#47)") { client_certificate_challenge<tls::openssl_engine>(); }
TEST("tls engines builtin -> openssl: the trust decision before the identity challenge (#47)") { trust_before_identity<tls::builtin_engine>(); }
TEST("tls engines openssl -> openssl: the trust decision before the identity challenge (#47)") { trust_before_identity<tls::openssl_engine>(); }
TEST("tls engines openssl: the system trust store is the default") { system_store_default<tls::openssl_engine, tls::builtin_engine>(); }
#endif

#if defined(STDNET_TEST_MBEDTLS)
STDNET_ENGINE_PAIR(tls::mbedtls_engine, tls::mbedtls_engine, "mbedtls -> mbedtls")
STDNET_ENGINE_PAIR(tls::builtin_engine, tls::mbedtls_engine, "builtin -> mbedtls")
STDNET_ENGINE_PAIR(tls::mbedtls_engine, tls::builtin_engine, "mbedtls -> builtin")
TEST("tls engines mbedtls: no trust policy without a pin, a verifier or trust anchors") {
    no_trust_policy<tls::mbedtls_engine>();
    auto c = client_config({}, nullptr); // a name but no anchors: mbedTLS has no system store
    CHECK(!tls::mbedtls_engine::can_authenticate_server(*c));
}
TEST("tls engines mbedtls -> mbedtls: a server asks for and checks client certificates (#48)") { server_asks_client_certificate<tls::mbedtls_engine, tls::mbedtls_engine>(); }
TEST("tls engines builtin -> mbedtls: a server asks for and checks client certificates (#48)") { server_asks_client_certificate<tls::builtin_engine, tls::mbedtls_engine>(); }
TEST("tls engines mbedtls -> builtin: a server asks for and checks client certificates (#48)") { server_asks_client_certificate<tls::mbedtls_engine, tls::builtin_engine>(); }
TEST("tls engines mbedtls -> mbedtls: session resumption (#46)") { resumption<tls::mbedtls_engine, tls::mbedtls_engine>(); }
TEST("tls engines builtin -> mbedtls: session resumption (#46)") { resumption<tls::builtin_engine, tls::mbedtls_engine>(); }
TEST("tls engines mbedtls -> builtin: session resumption (#46)") { resumption<tls::mbedtls_engine, tls::builtin_engine>(); }
TEST("tls engines mbedtls -> mbedtls: an external PSK (#46)") { external_psk<tls::mbedtls_engine, tls::mbedtls_engine>(); }
TEST("tls engines builtin -> mbedtls: an external PSK (#46)") { external_psk<tls::builtin_engine, tls::mbedtls_engine>(); }
TEST("tls engines mbedtls -> builtin: an external PSK (#46)") { external_psk<tls::mbedtls_engine, tls::builtin_engine>(); }
#if defined(STDNET_TEST_OPENSSL)
TEST("tls engines mbedtls -> openssl: a client certificate, the local identity (#47)") { client_certificate_static<tls::mbedtls_engine>(); }
#endif
TEST("tls engines mbedtls: no identity challenge (#47)") {
    auto c = client_config();
    c->identity_challenge = [](const tls::identity_request&) { return stdnet::ex::just(tls::credentials{}); };
    CHECK(!tls::mbedtls_engine::supports(*c));
}
TEST("tls engines mbedtls -> builtin: Web PKI with trust anchors and the server's name") { web_pki<tls::mbedtls_engine, tls::builtin_engine>(); }
#endif

#if defined(STDNET_TEST_OPENSSL) && defined(STDNET_TEST_MBEDTLS)
STDNET_ENGINE_PAIR(tls::openssl_engine, tls::mbedtls_engine, "openssl -> mbedtls")
STDNET_ENGINE_PAIR(tls::mbedtls_engine, tls::openssl_engine, "mbedtls -> openssl")
#endif

#if defined(STDNET_TEST_SCHANNEL)
// Schannel: client role only (#43). Schannel offers AES-GCM suites only, which the built-in engine
// has since #50, and the Schannel of Windows Server 2025 (the CI runners) needs secp256r1 from a
// server (#51); against the built-in engine and against OpenSSL.
STDNET_ENGINE_PAIR(tls::schannel_engine, tls::builtin_engine, "schannel -> builtin")
TEST("tls engines schannel -> builtin: Web PKI with trust anchors and the server's name") { web_pki<tls::schannel_engine, tls::builtin_engine>(); }
TEST("tls engines schannel -> builtin: the system trust store is the default") { system_store_default<tls::schannel_engine, tls::builtin_engine>(); }
TEST("tls engines schannel: no trust policy without a pin, a verifier or a name") { no_trust_policy<tls::schannel_engine>(); }
TEST("tls engines schannel: suites, groups and signature schemes cannot be restricted (#45)") {
    auto c = client_config();
    c->protocols = {tls::protocol_version::tls1_2, tls::protocol_version::tls1_3};
    CHECK(tls::schannel_engine::supports(*c));
    c->cipher_suites = {tls::cipher_suite::aes_128_gcm_sha256};
    CHECK(!tls::schannel_engine::supports(*c));
    tls::schannel_engine client(c);
    CHECK(client.set_role(tls::role::client));
    CHECK(client.failed() && client.error() == tls::errc::unsupported_parameters);
}
TEST("tls engines schannel: no client certificate (#47)") {
    auto c = client_config();
    c->identity = tls::credentials::from_pem(read_file(fixtures + "/other-cert.pem"), read_file(fixtures + "/other-key.pem"));
    CHECK(!tls::schannel_engine::supports(*c));
}
TEST("tls engines schannel: the server role is not supported") {
    tls::schannel_engine server(server_config());
    CHECK(!server.set_role(tls::role::server));
    CHECK(!server.failed() && !server.handshake_complete());
}
#if defined(STDNET_TEST_OPENSSL)
STDNET_ENGINE_PAIR(tls::schannel_engine, tls::openssl_engine, "schannel -> openssl")
TEST("tls engines schannel -> openssl: Web PKI with trust anchors and the server's name") { web_pki<tls::schannel_engine, tls::openssl_engine>(); }
TEST("tls engines schannel: the system trust store is the default") { system_store_default<tls::schannel_engine, tls::openssl_engine>(); }
TEST("tls engines schannel -> openssl: a KeyUpdate delivered one byte at a time") { key_update_from_openssl<tls::schannel_engine>(); }
TEST("tls engines schannel -> openssl: TLS 1.2 when both allow only it (#45)") {
    auto cc = client_config();
    auto sc = server_config();
    cc->protocols = sc->protocols = {tls::protocol_version::tls1_2};
    tls::schannel_engine client(cc);
    tls::openssl_engine server(sc);
    client.set_role(tls::role::client);
    server.set_role(tls::role::server);
    pump(client, server);
    REQUIRE(client.handshake_complete() && server.handshake_complete());
    CHECK(client.negotiated_version() == tls::protocol_version::tls1_2);
    CHECK(client.negotiated_cipher_suite() == server.negotiated_cipher_suite());
    CHECK(transfer(client, server, "twelve") == "twelve");
}
#endif
#endif

int main(int argc, char** argv) { return check::run_all(argc, argv); }
