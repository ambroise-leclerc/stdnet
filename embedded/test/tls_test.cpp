// SPDX-License-Identifier: Apache-2.0 WITH LLVM-exception
// Host test of TLS over the BSD-sockets backend of the embedded profile (#6): a server and a client
// stream of stdnet_embedded/tls.hpp, with the engine of the build (the built-in one, or mbedTLS or
// OpenSSL in their CI jobs), over real loopback sockets polled by one context.
#include <stdnet/tls/default_engine.hpp>
#include <stdnet_embedded/bsd.hpp>
#include <stdnet_embedded/tls.hpp>

#include <stdnet_embedded/w5500.hpp>
#include <stdnet_embedded/websocket.hpp>

#include "../examples/https_status_bsd.hpp"
#include "mock_w5500.hpp"

#include <unistd.h>

#include <cstdio>
#include <cstring>
#include <fstream>
#include <memory>
#include <sstream>
#include <string>
#include <vector>

namespace sk = stdnet::embedded;
namespace bs = stdnet::embedded::bsd;
namespace et = stdnet::embedded::tls;
namespace tls = stdnet::tls;

using engine = tls::default_engine;
using stream = et::stream<engine, bs::context, bs::connection>;

static int failures = 0;
#define CHECK(c)                                                                                   \
    do {                                                                                           \
        if (!(c)) {                                                                                \
            std::printf("%s:%d: CHECK(%s) failed\n", __FILE__, __LINE__, #c);                      \
            ++failures;                                                                            \
        }                                                                                          \
    } while (0)

struct outcome {
    int kind = 0; // 1 value, 2 stopped, 3 error
    sk::errc err{};
    std::uint16_t n = 0;
};
struct outcome_receiver {
    outcome* o;
    sk::stop_token token{};
    void set_value() noexcept { o->kind = 1; }
    void set_value(std::uint16_t n) noexcept {
        o->kind = 1;
        o->n = n;
    }
    void set_error(sk::errc e) noexcept {
        o->kind = 3;
        o->err = e;
    }
    void set_stopped() noexcept { o->kind = 2; }
    sk::stop_token get_stop_token() const noexcept { return token; }
};

static std::string read_file(const std::string& name) {
    std::ifstream f(std::string(STDNET_TEST_FIXTURES) + "/" + name, std::ios::binary);
    std::stringstream ss;
    ss << f.rdbuf();
    return ss.str();
}

template <class F>
static bool until(bs::context& ctx, F done) {
    for (int i = 0; i != 200000 && !done(); ++i) {
        if (ctx.poll() == 0) ::usleep(20);
    }
    return done();
}

struct pair_of_streams {
    bs::context ctx;
    bs::listener l;
    bs::connection server_sock, client_sock;
    std::unique_ptr<stream> server, client;

    // A connected pair of sockets, and a stream on each with these configurations.
    bool open(std::shared_ptr<const tls::engine_config> server_config, std::shared_ptr<const tls::engine_config> client_config) {
        if (!l.listen(0)) return false;
        outcome oa, oc;
        auto acc = sk::connect(bs::async_accept(ctx, l, server_sock), outcome_receiver{&oa});
        auto con = sk::connect(bs::async_connect(ctx, client_sock, 0x7F000001u, l.port()), outcome_receiver{&oc});
        acc.start();
        con.start();
        if (!until(ctx, [&] { return oa.kind != 0 && oc.kind != 0; }) || oa.kind != 1 || oc.kind != 1) return false;
        server = std::make_unique<stream>(ctx, server_sock, std::move(server_config), tls::role::server);
        client = std::make_unique<stream>(ctx, client_sock, std::move(client_config), tls::role::client);
        return server->role_accepted() && client->role_accepted();
    }
    ~pair_of_streams() {
        if (server_sock.fd >= 0) ::close(server_sock.fd);
        if (client_sock.fd >= 0) ::close(client_sock.fd);
        l.close();
    }
};

static std::shared_ptr<tls::engine_config> server_config() {
    auto c = std::make_shared<tls::engine_config>();
    std::error_code ec;
    c->identity = tls::credentials::from_pem(read_file("cert.pem"), read_file("key.pem"), ec);
    CHECK(!ec);
    c->alpn = {"http/1.1"};
    return c;
}
static std::shared_ptr<tls::engine_config> client_config(const char* pinned) {
    auto c = std::make_shared<tls::engine_config>();
    std::error_code ec;
    c->pinned_certificates.push_back(tls::certificate::from_pem(read_file(pinned), ec));
    CHECK(!ec);
    c->server_name = "localhost";
    c->alpn = {"http/1.1"};
    return c;
}

// Handshake, a message each way, a message larger than a record, close_notify and the end of stream.
static void test_exchange() {
    pair_of_streams p;
    CHECK(p.open(server_config(), client_config("cert.pem")));
    outcome hs, hc;
    auto server_hs = sk::connect(et::async_handshake(*p.server), outcome_receiver{&hs});
    auto client_hs = sk::connect(et::async_handshake(*p.client), outcome_receiver{&hc});
    server_hs.start();
    client_hs.start();
    CHECK(until(p.ctx, [&] { return hs.kind != 0 && hc.kind != 0; }));
    CHECK(hs.kind == 1 && hc.kind == 1);
    CHECK(p.client->engine().alpn() == "http/1.1");

    // A request, then an answer larger than a record (16 KiB): several records, several sends.
    const std::string request = "GET /status HTTP/1.1\r\nHost: esp32\r\n\r\n";
    std::uint8_t in[512];
    outcome sent, got;
    auto snd = sk::connect(et::async_send(*p.client, reinterpret_cast<const std::uint8_t*>(request.data()),
                                          static_cast<std::uint16_t>(request.size())),
                           outcome_receiver{&sent});
    auto rcv = sk::connect(et::async_receive(*p.server, in, sizeof in), outcome_receiver{&got});
    snd.start();
    rcv.start();
    CHECK(until(p.ctx, [&] { return sent.kind != 0 && got.kind != 0; }));
    CHECK(sent.kind == 1 && sent.n == request.size());
    CHECK(got.kind == 1 && std::string(reinterpret_cast<char*>(in), got.n) == request);

    std::vector<std::uint8_t> answer(60000);
    for (std::size_t i = 0; i != answer.size(); ++i) answer[i] = static_cast<std::uint8_t>(i * 7);
    outcome big;
    auto big_send = sk::connect(et::async_send(*p.server, answer.data(), static_cast<std::uint16_t>(answer.size())),
                                outcome_receiver{&big});
    big_send.start();
    std::vector<std::uint8_t> received;
    while (received.size() < answer.size()) {
        outcome part;
        auto r = sk::connect(et::async_receive(*p.client, in, sizeof in), outcome_receiver{&part});
        r.start();
        if (!until(p.ctx, [&] { return part.kind != 0; }) || part.kind != 1 || part.n == 0) break;
        received.insert(received.end(), in, in + part.n);
    }
    CHECK(until(p.ctx, [&] { return big.kind != 0; }));
    CHECK(big.kind == 1 && big.n == answer.size());
    CHECK(received == answer);

    // The client closes: close_notify, then its socket; the server reads the end of stream.
    outcome closed, eof;
    auto cl = sk::connect(et::async_close(*p.client), outcome_receiver{&closed});
    auto end = sk::connect(et::async_receive(*p.server, in, sizeof in), outcome_receiver{&eof});
    cl.start();
    end.start();
    CHECK(until(p.ctx, [&] { return closed.kind != 0 && eof.kind != 0; }));
    CHECK(closed.kind == 1 && p.client_sock.fd == -1);
    CHECK(eof.kind == 1 && eof.n == 0);
    outcome server_closed;
    auto scl = sk::connect(et::async_close(*p.server), outcome_receiver{&server_closed});
    scl.start();
    CHECK(until(p.ctx, [&] { return server_closed.kind != 0; }));
    CHECK(server_closed.kind == 1 && p.server_sock.fd == -1);
}

// Full duplex: on each side a receive is pending while a send of 30 000 bytes runs; each side reads all
// of what the other sent, intact (one of the two operations writes at a time, the other waits).
static void test_full_duplex() {
    pair_of_streams p;
    CHECK(p.open(server_config(), client_config("cert.pem")));
    outcome hs, hc;
    auto server_hs = sk::connect(et::async_handshake(*p.server), outcome_receiver{&hs});
    auto client_hs = sk::connect(et::async_handshake(*p.client), outcome_receiver{&hc});
    server_hs.start();
    client_hs.start();
    CHECK(until(p.ctx, [&] { return hs.kind != 0 && hc.kind != 0; }) && hs.kind == 1 && hc.kind == 1);
    struct side {
        stream* s;
        std::vector<std::uint8_t> out, in;
        std::uint8_t buf[700];
        outcome sent, part;
    } a{p.client.get(), {}, {}, {}, {}, {}}, b{p.server.get(), {}, {}, {}, {}, {}};
    a.out.resize(30000);
    b.out.resize(30000);
    for (std::size_t i = 0; i != 30000; ++i) {
        a.out[i] = static_cast<std::uint8_t>(i * 3);
        b.out[i] = static_cast<std::uint8_t>(i * 5 + 1);
    }
    auto send_a = sk::connect(et::async_send(*a.s, a.out.data(), 30000), outcome_receiver{&a.sent});
    auto send_b = sk::connect(et::async_send(*b.s, b.out.data(), 30000), outcome_receiver{&b.sent});
    using receive_op = decltype(sk::connect(et::async_receive(*a.s, a.buf, sizeof a.buf), outcome_receiver{}));
    sk::manual<receive_op> recv_a, recv_b;
    auto receive = [](sk::manual<receive_op>& slot, side& x) {
        x.part = {};
        slot.emplace([&] { return sk::connect(et::async_receive(*x.s, x.buf, sizeof x.buf), outcome_receiver{&x.part}); }).start();
    };
    receive(recv_a, a);
    receive(recv_b, b);
    send_a.start();
    send_b.start();
    for (int i = 0; i != 400000 && (a.in.size() < 30000 || b.in.size() < 30000 || a.sent.kind == 0 || b.sent.kind == 0); ++i) {
        if (p.ctx.poll() == 0) ::usleep(10);
        for (side* x : {&a, &b}) {
            if (x->part.kind == 1 && x->part.n != 0) {
                x->in.insert(x->in.end(), x->buf, x->buf + x->part.n);
                if (x->in.size() < 30000) receive(x == &a ? recv_a : recv_b, *x);
                else x->part = {};
            }
        }
    }
    CHECK(a.sent.kind == 1 && b.sent.kind == 1);
    CHECK(a.in == b.out);
    CHECK(b.in == a.out);
}

// A client that pins another certificate refuses the server: both ends fail with tls_failure.
static void test_wrong_pin() {
    pair_of_streams p;
    CHECK(p.open(server_config(), client_config("other-cert.pem")));
    outcome hs, hc;
    auto server_hs = sk::connect(et::async_handshake(*p.server), outcome_receiver{&hs});
    auto client_hs = sk::connect(et::async_handshake(*p.client), outcome_receiver{&hc});
    server_hs.start();
    client_hs.start();
    CHECK(until(p.ctx, [&] { return hs.kind != 0 && hc.kind != 0; }));
    CHECK(hc.kind == 3 && hc.err == sk::errc::tls_failure && p.client->engine().failed());
    CHECK(hs.kind == 3 && hs.err == sk::errc::tls_failure);
}

// A handshake whose peer never answers is cancelled by its stop token.
static void test_stop() {
    pair_of_streams p;
    CHECK(p.open(server_config(), client_config("cert.pem")));
    sk::stop_source stop;
    outcome hs;
    auto server_hs = sk::connect(et::async_handshake(*p.server), outcome_receiver{&hs, stop.get_token()});
    server_hs.start(); // the client never starts: no ClientHello
    for (int i = 0; i != 20; ++i) p.ctx.poll();
    CHECK(hs.kind == 0);
    stop.request_stop();
    CHECK(until(p.ctx, [&] { return hs.kind != 0; }));
    CHECK(hs.kind == 2);
}

// The status page over TLS: two requests in a row, each read to close_notify, then a client that fails
// its handshake, after which the server still answers. The client has its own context; both are polled.
static void test_https_status() {
    https_status_bsd::app<engine> app(server_config());
    CHECK(app.start(0));
    bs::context cctx;
    auto run = [&](auto done) {
        for (int i = 0; i != 200000 && !done(); ++i) {
            const auto busy = app.poll() + cctx.poll();
            if (busy == 0) ::usleep(20);
        }
        return done();
    };
    // Returns the page, or "" if the handshake failed.
    auto fetch = [&](const char* pinned) {
        bs::connection sock;
        outcome connected;
        auto con = sk::connect(bs::async_connect(cctx, sock, 0x7F000001u, app.port()), outcome_receiver{&connected});
        con.start();
        CHECK(run([&] { return connected.kind != 0; }) && connected.kind == 1);
        auto client = std::make_unique<stream>(cctx, sock, client_config(pinned), tls::role::client);
        outcome hs;
        auto handshake = sk::connect(et::async_handshake(*client), outcome_receiver{&hs});
        handshake.start();
        CHECK(run([&] { return hs.kind != 0; }));
        std::string page;
        if (hs.kind == 1) {
            static constexpr std::string_view request = "GET / HTTP/1.0\r\n\r\n";
            outcome sent;
            auto snd = sk::connect(et::async_send(*client, reinterpret_cast<const std::uint8_t*>(request.data()),
                                                  static_cast<std::uint16_t>(request.size())),
                                   outcome_receiver{&sent});
            snd.start();
            CHECK(run([&] { return sent.kind != 0; }) && sent.kind == 1);
            for (;;) {
                std::uint8_t in[64];
                outcome part;
                auto r = sk::connect(et::async_receive(*client, in, sizeof in), outcome_receiver{&part});
                r.start();
                if (!run([&] { return part.kind != 0; }) || part.kind != 1 || part.n == 0) break; // 0: close_notify
                page.append(reinterpret_cast<char*>(in), part.n);
            }
        }
        if (sock.fd >= 0) ::close(sock.fd);
        return page;
    };
    for (int round = 1; round <= 2; ++round) {
        app.tick();
        const std::string page = fetch("cert.pem");
        CHECK(page.rfind("HTTP/1.0 200 OK", 0) == 0);
        CHECK(page.find("requests " + std::to_string(round) + "\n") != std::string::npos);
    }
    CHECK(fetch("other-cert.pem").empty()); // the client refuses the server
    const std::string after = fetch("cert.pem");
    CHECK(after.find("requests 3\n") != std::string::npos);
    CHECK(app.served() == 3);
}

// The same stream over the W5500 backend, against the chip model: the server's records go to the chip in
// pieces of at most its 2 KiB transmit buffer. The client is an engine driven by hand on the network side.
static void test_w5500() {
    namespace w5 = stdnet::embedded::w5500;
    mock_w5500 chip;
    w5::device<mock_w5500> dev(chip);
    w5::context<mock_w5500> ctx(dev);
    const std::uint8_t mac[6] = {2, 0, 0, 0, 0, 1}, ip[4] = {10, 0, 0, 2}, gw[4] = {10, 0, 0, 1}, mask[4] = {255, 255, 255, 0};
    CHECK(dev.begin(mac, ip, gw, mask));
    std::uint8_t id = 0;
    using w5_stream = et::stream<engine, w5::context<mock_w5500>, std::uint8_t>;
    auto server = std::make_unique<w5_stream>(ctx, id, server_config(), tls::role::server);
    auto client = std::make_unique<engine>(client_config("cert.pem"));
    client->set_role(tls::role::client);
    // The network: what the client engine sends arrives at the chip, what the chip sent reaches the client.
    auto network = [&] {
        for (int i = 0; i != 8; ++i) ctx.poll();
        for (auto out = client->send_buffer(); !out.empty(); out = client->send_buffer()) {
            const auto n = std::min<std::size_t>(out.size(), 1024);
            chip.client_send(0, std::string(reinterpret_cast<const char*>(out.data()), n));
            client->sent(n);
            for (int i = 0; i != 8; ++i) ctx.poll();
        }
        std::string in = chip.client_receive(0);
        while (!in.empty()) {
            auto room = client->receive_buffer();
            const auto n = std::min(room.size(), in.size());
            std::memcpy(room.data(), in.data(), n);
            client->received(n);
            in.erase(0, n);
        }
    };
    outcome accepted, hs;
    auto acc = sk::connect(w5::async_accept(ctx, id, 443), outcome_receiver{&accepted});
    acc.start();
    for (int i = 0; i != 8; ++i) ctx.poll();
    chip.connect_client(0);
    for (int i = 0; i != 8 && accepted.kind == 0; ++i) ctx.poll();
    CHECK(accepted.kind == 1);
    auto handshake = sk::connect(et::async_handshake(*server), outcome_receiver{&hs});
    handshake.start();
    for (int i = 0; i != 50 && !(hs.kind != 0 && client->handshake_complete()); ++i) network();
    CHECK(hs.kind == 1 && client->handshake_complete());

    // 6000 bytes: a record larger than the chip's transmit buffer.
    std::vector<std::uint8_t> data(6000);
    for (std::size_t i = 0; i != data.size(); ++i) data[i] = static_cast<std::uint8_t>(i * 13);
    outcome sent;
    auto snd = sk::connect(et::async_send(*server, data.data(), static_cast<std::uint16_t>(data.size())), outcome_receiver{&sent});
    snd.start();
    std::vector<std::uint8_t> got;
    for (int i = 0; i != 50 && (sent.kind == 0 || got.size() < data.size()); ++i) {
        network();
        const auto in = client->read_buffer();
        got.insert(got.end(), reinterpret_cast<const std::uint8_t*>(in.data()), reinterpret_cast<const std::uint8_t*>(in.data()) + in.size());
        client->consume(in.size());
    }
    CHECK(sent.kind == 1 && sent.n == data.size());
    CHECK(got == data);

    // The client's close_notify: the server reads the end of stream.
    std::uint8_t buf[64];
    outcome eof;
    auto rcv = sk::connect(et::async_receive(*server, buf, sizeof buf), outcome_receiver{&eof});
    rcv.start();
    client->shutdown();
    for (int i = 0; i != 20 && eof.kind == 0; ++i) network();
    CHECK(eof.kind == 1 && eof.n == 0);
}

// A send that waits for the transfer of a receive (which is flushing the engine's output) and whose stop
// is requested meanwhile completes stopped once that transfer ends. The send is empty: on resuming it has
// no transfer of its own that the backend could stop, only the check of the operation itself.
static void test_stop_while_waiting() {
    pair_of_streams p;
    CHECK(p.open(server_config(), client_config("cert.pem")));
    outcome hs, hc;
    auto server_hs = sk::connect(et::async_handshake(*p.server), outcome_receiver{&hs});
    auto client_hs = sk::connect(et::async_handshake(*p.client), outcome_receiver{&hc});
    server_hs.start();
    client_hs.start();
    CHECK(until(p.ctx, [&] { return hs.kind != 0 && hc.kind != 0; }) && hs.kind == 1 && hc.kind == 1);
    // Output pending in the engine: the receive, started first, writes it.
    auto room = p.server->engine().write_buffer();
    room[0] = std::byte{'x'};
    p.server->engine().commit(1);
    std::uint8_t in[16];
    const std::uint8_t out[1] = {'y'};
    outcome received, sent;
    sk::stop_source stop;
    auto rcv = sk::connect(et::async_receive(*p.server, in, sizeof in), outcome_receiver{&received});
    auto snd = sk::connect(et::async_send(*p.server, out, 0), outcome_receiver{&sent, stop.get_token()});
    rcv.start(); // takes the writing turn
    snd.start(); // waits for it
    CHECK(sent.kind == 0);
    stop.request_stop();
    CHECK(until(p.ctx, [&] { return sent.kind != 0; }));
    CHECK(sent.kind == 2);
}

// WebSocket over the TLS stream (wss://): the server's connection runs on a secure_stream; the client writes its
// upgrade and a masked frame through its own TLS stream, and reads the 101 and the echo.
static void test_websocket_over_tls() {
    namespace ws = stdnet::embedded::websocket;
    pair_of_streams p;
    CHECK(p.open(server_config(), client_config("cert.pem")));
    using secure = ws::secure_stream<stream>;
    ws::connection<secure, 512> conn(secure{p.server.get()});
    auto server = et::async_handshake(*p.server)
                | sk::let_value([&] { return ws::async_read_request(conn); })
                | sk::let_value([&](ws::request r) { return sk::check(r == ws::request::upgrade, sk::errc::not_supported); })
                | sk::let_value([&] { return ws::async_upgrade(conn); })
                | sk::let_value([&] { return ws::async_receive(conn); })
                | sk::let_value([&](std::uint16_t n) { return ws::async_send(conn, conn.message().data(), n, ws::opcode::text); });
    outcome served, hc;
    auto server_op = sk::connect(server, outcome_receiver{&served});
    auto client_hs = sk::connect(et::async_handshake(*p.client), outcome_receiver{&hc});
    server_op.start();
    client_hs.start();
    CHECK(until(p.ctx, [&] { return hc.kind != 0; }) && hc.kind == 1);
    // The upgrade, then a masked text frame "secure", in one write.
    std::string out = "GET / HTTP/1.1\r\nHost: part\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n"
                      "Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\n\r\n";
    const char key[4] = {1, 2, 3, 4};
    out += "\x81\x86";
    out.append(key, 4);
    for (int i = 0; i != 6; ++i) out += static_cast<char>("secure"[i] ^ key[i & 3]);
    outcome sent;
    auto snd = sk::connect(et::async_send(*p.client, reinterpret_cast<const std::uint8_t*>(out.data()), static_cast<std::uint16_t>(out.size())),
                           outcome_receiver{&sent});
    snd.start();
    std::string in;
    const std::string echo = "\x81\x06secure";
    while (in.find(echo) == std::string::npos) {
        std::uint8_t buf[256];
        outcome part;
        auto r = sk::connect(et::async_receive(*p.client, buf, sizeof buf), outcome_receiver{&part});
        r.start();
        if (!until(p.ctx, [&] { return part.kind != 0; }) || part.kind != 1 || part.n == 0) break;
        in.append(reinterpret_cast<char*>(buf), part.n);
    }
    CHECK(in.starts_with("HTTP/1.1 101 Switching Protocols\r\n"));
    CHECK(in.find("Sec-WebSocket-Accept: s3pPLMBiTxaQ9kYGzzhZRbK+xOo=\r\n") != std::string::npos);
    CHECK(in.ends_with(echo));
    CHECK(until(p.ctx, [&] { return served.kind != 0; }) && served.kind == 1 && served.n == 6);
}

int main() {
    test_exchange();
    test_full_duplex();
    test_wrong_pin();
    test_stop();
    test_stop_while_waiting();
    test_https_status();
    test_w5500();
    test_websocket_over_tls();
    if (failures == 0) std::printf("all passed\n");
    return failures == 0 ? 0 : 1;
}
