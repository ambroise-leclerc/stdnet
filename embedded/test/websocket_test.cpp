// SPDX-License-Identifier: Apache-2.0 WITH LLVM-exception
// Host test of the WebSocket server (stdnet_embedded/websocket.hpp) and of the WebFront peer (webfront.hpp) of the
// embedded profile (#6), over the BSD-sockets backend and real loopback sockets. The client is written here, frame
// by frame: the opening handshake, masked frames, fragmentation, ping, close, protocol errors, and WebFront's
// handshake, calls and pushes.
#include <arpa/inet.h>
#include <netinet/in.h>
#include <sys/socket.h>
#include <unistd.h>

#include <cstdio>
#include <cstring>
#include <string>
#include <vector>

#include "../examples/webfront_bsd.hpp"

namespace sk = stdnet::embedded;
namespace bs = stdnet::embedded::bsd;
namespace ws = stdnet::embedded::websocket;
namespace wf = stdnet::embedded::webfront;

static int failures = 0;
#define CHECK(c)                                                                                   \
    do {                                                                                           \
        if (!(c)) {                                                                                \
            std::printf("%s:%d: CHECK(%s) failed\n", __FILE__, __LINE__, #c);                      \
            ++failures;                                                                            \
        }                                                                                          \
    } while (0)

// ------------------------------------------------------------------------------------------ a client

// A blocking client socket; `pump` runs the server between reads.
struct client {
    int fd = -1;
    std::string in; // received, not consumed
    template <class Pump>
    client(std::uint16_t port, Pump pump) {
        fd = ::socket(AF_INET, SOCK_STREAM, 0);
        sockaddr_in a{};
        a.sin_family = AF_INET;
        a.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
        a.sin_port = htons(port);
        CHECK(::connect(fd, reinterpret_cast<sockaddr*>(&a), sizeof a) == 0);
        pump();
    }
    ~client() {
        if (fd >= 0) ::close(fd);
    }
    void send(const std::string& s) { CHECK(::send(fd, s.data(), s.size(), 0) == static_cast<ssize_t>(s.size())); }
    // Runs the server until `done(in)` or the peer closed; false if it never happened.
    template <class Pump, class Done>
    bool until(Pump pump, Done done) {
        for (int i = 0; i != 200000; ++i) {
            if (done()) return true;
            pump();
            char buf[4096];
            const ssize_t n = ::recv(fd, buf, sizeof buf, MSG_DONTWAIT);
            if (n > 0) in.append(buf, static_cast<std::size_t>(n));
            else if (n == 0) return done();
            else ::usleep(20);
        }
        return done();
    }
    template <class Pump>
    bool closed(Pump pump) {
        for (int i = 0; i != 200000; ++i) {
            pump();
            char buf[256];
            const ssize_t n = ::recv(fd, buf, sizeof buf, MSG_DONTWAIT);
            if (n == 0) return true;
            if (n > 0) in.append(buf, static_cast<std::size_t>(n));
            else ::usleep(20);
        }
        return false;
    }
};

// A frame from the client: masked, as RFC 6455 requires.
static std::string frame(std::uint8_t opcode, const std::string& payload, bool fin = true, bool masked = true) {
    std::string f;
    f += static_cast<char>((fin ? 0x80 : 0) | opcode);
    const std::uint8_t mask_bit = masked ? 0x80 : 0;
    if (payload.size() < 126) {
        f += static_cast<char>(mask_bit | payload.size());
    } else if (payload.size() < 65536) {
        f += static_cast<char>(mask_bit | 126);
        f += static_cast<char>(payload.size() >> 8);
        f += static_cast<char>(payload.size() & 0xff);
    } else {
        f += static_cast<char>(mask_bit | 127);
        for (int i = 7; i >= 0; --i) f += static_cast<char>((payload.size() >> (8 * i)) & 0xff);
    }
    const char key[4] = {0x12, 0x34, 0x56, 0x78};
    if (masked) f.append(key, 4);
    for (std::size_t i = 0; i != payload.size(); ++i) f += static_cast<char>(payload[i] ^ (masked ? key[i & 3] : 0));
    return f;
}

struct server_frame {
    std::uint8_t opcode = 0;
    bool fin = false;
    std::string payload;
};
// Takes a whole (unmasked) server frame from `in`; false if there is none yet.
static bool take_frame(std::string& in, server_frame& f) {
    if (in.size() < 2) return false;
    const auto b0 = static_cast<std::uint8_t>(in[0]), b1 = static_cast<std::uint8_t>(in[1]);
    std::size_t len = b1 & 0x7f, head = 2;
    if (len == 126) {
        if (in.size() < 4) return false;
        len = static_cast<std::size_t>(static_cast<std::uint8_t>(in[2])) << 8 | static_cast<std::uint8_t>(in[3]);
        head = 4;
    }
    CHECK((b1 & 0x80) == 0); // the server does not mask
    if (in.size() < head + len) return false;
    f.fin = b0 & 0x80;
    f.opcode = b0 & 0x0f;
    f.payload = in.substr(head, len);
    in.erase(0, head + len);
    return true;
}

static std::string upgrade_request(const char* protocols) {
    std::string r = "GET /chat HTTP/1.1\r\nHost: part\r\nUpgrade: websocket\r\nConnection: keep-alive, Upgrade\r\n"
                    "Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\n";
    if (protocols) r += std::string("Sec-WebSocket-Protocol: ") + protocols + "\r\n";
    return r + "\r\n";
}

// ------------------------------------------------------------------------------------------ an echo server

// Accept, upgrade, echo every message with its type until the client closes; and again.
using echo_stream = ws::plain_stream<bs::context, bs::connection>;
struct echo_state {
    bs::context ctx;
    bs::listener l;
    bs::connection sock;
    ws::connection<echo_stream, 2048> conn{echo_stream{&ctx, &sock}, "WebFront_0.1"};
    sk::errc last_error{};
};
static auto serve_echo(echo_state& e) {
    auto echo = ws::async_receive(e.conn)
              | sk::let_value([&e](std::uint16_t n) {
                    return ws::async_send(e.conn, e.conn.message().data(), n,
                                          e.conn.closed() ? ws::opcode::none : e.conn.message_is_text() ? ws::opcode::text : ws::opcode::binary);
                })
              | sk::repeat_until([&e](std::uint16_t) { return e.conn.closed(); });
    return bs::async_accept(e.ctx, e.l, e.sock)
         | sk::let_value([&e] { return ws::async_read_request(e.conn); })
         | sk::let_value([](ws::request r) { return sk::check(r == ws::request::upgrade, sk::errc::not_supported); })
         | sk::let_value([&e] { return ws::async_upgrade(e.conn); })
         | sk::let_value([echo] { return echo; })
         | sk::upon_error([&e](sk::errc x) { e.last_error = x; })
         | sk::let_value([&e] { return ws::async_close(e.conn); })
         | sk::repeat_until([] { return false; });
}
struct echo_server : echo_state {
    decltype(sk::connect(serve_echo(std::declval<echo_state&>()), sk::ignore_receiver{})) op;
    echo_server() : op(sk::connect(serve_echo(*this), sk::ignore_receiver{})) {
        CHECK(l.listen(0));
        op.start();
    }
    ~echo_server() { l.close(); }
    void pump() { ctx.poll(); }
};

static void test_accept_key() {
    char out[28];
    ws::detail::accept_key("dGhlIHNhbXBsZSBub25jZQ==", out); // RFC 6455 §1.3
    CHECK(std::string_view(out, 28) == "s3pPLMBiTxaQ9kYGzzhZRbK+xOo=");
}

static void test_echo() {
    echo_server e;
    auto pump = [&] { e.pump(); };
    client c(e.l.port(), pump);
    c.send(upgrade_request("chat, WebFront_0.1"));
    CHECK(c.until(pump, [&] { return c.in.find("\r\n\r\n") != std::string::npos; }));
    const auto head_end = c.in.find("\r\n\r\n") + 4;
    const std::string head = c.in.substr(0, head_end);
    c.in.erase(0, head_end);
    CHECK(head.starts_with("HTTP/1.1 101 Switching Protocols\r\n"));
    CHECK(head.find("Sec-WebSocket-Accept: s3pPLMBiTxaQ9kYGzzhZRbK+xOo=\r\n") != std::string::npos);
    CHECK(head.find("Sec-WebSocket-Protocol: WebFront_0.1\r\n") != std::string::npos);
    server_frame f;
    auto next = [&] { return c.until(pump, [&] { return take_frame(c.in, f); }); };

    c.send(frame(1, "hello"));
    CHECK(next() && f.opcode == 1 && f.fin && f.payload == "hello");
    // an empty message is a message, not the end
    c.send(frame(2, "") + frame(1, "after"));
    CHECK(next() && f.opcode == 2 && f.payload.empty());
    CHECK(next() && f.opcode == 1 && f.payload == "after");
    // a message in three frames, with a ping between two of them
    c.send(frame(2, "abc", false) + frame(0, "def", false) + frame(9, "ping!") + frame(0, "ghi"));
    CHECK(next() && f.opcode == 10 && f.payload == "ping!");
    CHECK(next() && f.opcode == 2 && f.payload == "abcdefghi");
    // a 16-bit length, in two TCP writes
    const std::string big(1500, 'z');
    const std::string big_frame = frame(2, big);
    c.send(big_frame.substr(0, 700));
    for (int i = 0; i != 50; ++i) e.pump();
    c.send(big_frame.substr(700));
    CHECK(next() && f.opcode == 2 && f.payload == big);
    // the client closes: the server answers with the status, then closes the connection
    c.send(frame(8, std::string("\x03\xe8", 2)));
    CHECK(next() && f.opcode == 8 && f.payload == std::string("\x03\xe8", 2));
    CHECK(c.closed(pump));
}

static void test_protocol_errors() {
    echo_server e;
    auto pump = [&] { e.pump(); };
    server_frame f;
    {
        client c(e.l.port(), pump); // an unmasked frame: close 1002
        c.send(upgrade_request(nullptr));
        CHECK(c.until(pump, [&] { return c.in.find("\r\n\r\n") != std::string::npos; }));
        CHECK(c.in.find("Sec-WebSocket-Protocol") == std::string::npos); // none offered, none agreed
        c.in.erase(0, c.in.find("\r\n\r\n") + 4);
        c.send(frame(1, "x", true, false));
        CHECK(c.until(pump, [&] { return take_frame(c.in, f); }) && f.opcode == 8 && f.payload == std::string("\x03\xea", 2));
        CHECK(c.closed(pump));
        CHECK(e.last_error == sk::errc::not_supported);
    }
    // Close frames that break the protocol (1002), a reason and a text message that are not UTF-8 (1007).
    const std::pair<std::string, std::string> invalid[] = {
        {frame(8, std::string("\x03", 1)), std::string("\x03\xea", 2)},             // a one-byte status
        {frame(8, std::string("\x03\xed", 2)), std::string("\x03\xea", 2)},         // 1005, which no peer sends
        {frame(8, std::string("\x03\xe8\xc0\xaf", 4)), std::string("\x03\xef", 2)}, // an overlong reason
        {frame(1, std::string("ok\xed\xa0\x80", 5)), std::string("\x03\xef", 2)},    // a surrogate in a text message
        {std::string("\x82\xfe\x00\x03\0\0\0\0abc", 11), std::string("\x03\xea", 2)},  // 3 bytes in the 16-bit form
    };
    for (const auto& [sent, status] : invalid) {
        client c(e.l.port(), pump);
        c.send(upgrade_request(nullptr));
        CHECK(c.until(pump, [&] { return c.in.find("\r\n\r\n") != std::string::npos; }));
        c.in.erase(0, c.in.find("\r\n\r\n") + 4);
        c.send(frame(1, "caf\xc3\xa9") + sent); // valid UTF-8 first: echoed
        CHECK(c.until(pump, [&] { return take_frame(c.in, f); }) && f.opcode == 1 && f.payload == "caf\xc3\xa9");
        CHECK(c.until(pump, [&] { return take_frame(c.in, f); }) && f.opcode == 8 && f.payload == status);
        CHECK(c.closed(pump));
    }
    {
        client c(e.l.port(), pump); // a reserved control opcode (0xB): close 1002
        c.send(upgrade_request(nullptr));
        CHECK(c.until(pump, [&] { return c.in.find("\r\n\r\n") != std::string::npos; }));
        c.in.erase(0, c.in.find("\r\n\r\n") + 4);
        c.send(frame(0xB, "x"));
        CHECK(c.until(pump, [&] { return take_frame(c.in, f); }) && f.opcode == 8 && f.payload == std::string("\x03\xea", 2));
        CHECK(c.closed(pump));
        CHECK(e.last_error == sk::errc::not_supported);
    }
    {
        client c(e.l.port(), pump); // a message larger than the connection's capacity: close 1009
        c.send(upgrade_request(nullptr));
        CHECK(c.until(pump, [&] { return c.in.find("\r\n\r\n") != std::string::npos; }));
        c.in.erase(0, c.in.find("\r\n\r\n") + 4);
        c.send(frame(2, std::string(1500, 'a'), false) + frame(0, std::string(1500, 'b')));
        CHECK(c.until(pump, [&] { return take_frame(c.in, f); }) && f.opcode == 8 && f.payload == std::string("\x03\xf1", 2));
        CHECK(c.closed(pump));
        CHECK(e.last_error == sk::errc::message_size);
    }
    {
        client c(e.l.port(), pump); // a fragment, then a continuation whose 64-bit length is near 2^32: close 1009
        c.send(upgrade_request(nullptr));
        CHECK(c.until(pump, [&] { return c.in.find("\r\n\r\n") != std::string::npos; }));
        c.in.erase(0, c.in.find("\r\n\r\n") + 4);
        std::string huge("\x00\xff", 2);
        huge += std::string("\0\0\0\0\xff\xff\xff\xfe", 8) + std::string("\x12\x34\x56\x78", 4) + "payload";
        c.send(frame(2, "abc", false) + huge);
        CHECK(c.until(pump, [&] { return take_frame(c.in, f); }) && f.opcode == 8 && f.payload == std::string("\x03\xf1", 2));
        CHECK(c.closed(pump));
        CHECK(e.last_error == sk::errc::message_size);
    }
    {
        client c(e.l.port(), pump); // not an upgrade
        c.send("POST / HTTP/1.1\r\n\r\n");
        CHECK(c.closed(pump));
    }
}

// ------------------------------------------------------------------------------------------ the WebFront peer

static void add(void*, const wf::arguments& a, wf::result& out) noexcept {
    if (a[0].k != wf::value::kind::number || a[1].k != wf::value::kind::number) return out.fail("demo.type", "add takes two numbers");
    out.set(a[0].n + a[1].n);
}
static void greet(void*, const wf::arguments& a, wf::result& out) noexcept {
    static char text[64];
    const int n = std::snprintf(text, sizeof text, "hello %.*s", static_cast<int>(a[0].s.size()), a[0].s.data());
    out.set(std::string_view(text, static_cast<std::size_t>(n)));
}
static void nothing(void*, const wf::arguments&, wf::result&) noexcept {}
static constexpr wf::binding functions[] = {{"add", &add}, {"greet", &greet}, {"nothing", &nothing}};

static std::string call_message(std::uint32_t id, const std::string& values, std::uint8_t count) {
    std::string m(12, '\0');
    m[0] = 3;
    m[1] = static_cast<char>(count);
    std::memcpy(m.data() + 4, &id, 4);
    const auto size = static_cast<std::uint32_t>(values.size());
    std::memcpy(m.data() + 8, &size, 4);
    return m + values;
}
static std::string small_string(const std::string& s) { return std::string{4, static_cast<char>(s.size())} + s; }
static std::string number(double d) {
    std::string n(9, '\3');
    std::memcpy(n.data() + 1, &d, 8);
    return n;
}

static void test_webfront_peer() {
    const std::string script = "/* WebFront.js */";
    webfront_bsd::app<3> app({webfront_bsd::page, {reinterpret_cast<const std::uint8_t*>(script.data()), script.size()}}, functions);
    CHECK(app.start(0));
    auto pump = [&] { app.poll(); };
    auto get = [&](const char* path) {
        client c(app.port(), pump);
        c.send(std::string("GET ") + path + " HTTP/1.1\r\nHost: part\r\n\r\n");
        CHECK(c.closed(pump));
        return c.in;
    };
    const std::string page = get("/");
    CHECK(page.starts_with("HTTP/1.1 200 OK\r\n") && page.find("text/html") != std::string::npos && page.ends_with(webfront_bsd::page));
    const std::string js = get("/WebFront.js");
    CHECK(js.find("text/javascript") != std::string::npos && js.ends_with(script));
    CHECK(get("/favicon.ico").starts_with("HTTP/1.1 404 Not Found\r\n"));

    client c(app.port(), pump);
    c.send(upgrade_request("WebFront_0.1"));
    CHECK(c.until(pump, [&] { return c.in.find("\r\n\r\n") != std::string::npos; }));
    CHECK(c.in.find("Sec-WebSocket-Protocol: WebFront_0.1") != std::string::npos);
    c.in.erase(0, c.in.find("\r\n\r\n") + 4);
    server_frame f;
    auto next = [&] { return c.until(pump, [&] { return take_frame(c.in, f); }); };
    CHECK(app.notify("tick", 1) == 0); // no page linked yet
    // WebFront's handshake: the page's endianness, then its page id; the acknowledgement carries the part's.
    c.send(frame(2, std::string("\0\0", 2) + std::string(32, 'a')));
    CHECK(next() && f.opcode == 2 && f.payload == std::string("\1\0", 2));
    CHECK(app.linked() == 1);
    // add(2, 3) answers 5
    c.send(frame(2, call_message(7, small_string("add") + number(2) + number(3), 3)));
    CHECK(next() && f.payload.size() == 12 + 9 && f.payload[0] == 4 && f.payload[1] == 1 && f.payload[12] == 3);
    double sum = 0;
    std::uint32_t id = 0;
    std::memcpy(&id, f.payload.data() + 4, 4);
    std::memcpy(&sum, f.payload.data() + 13, 8);
    CHECK(id == 7 && sum == 5);
    // greet("ESP32") answers a string
    c.send(frame(2, call_message(8, small_string("greet") + small_string("ESP32"), 2)));
    CHECK(next() && f.payload.substr(12) == small_string("hello ESP32"));
    // nothing() answers no value
    c.send(frame(2, call_message(9, small_string("nothing"), 1)));
    CHECK(next() && f.payload.size() == 12 && f.payload[1] == 0);
    // the function's own exception, an unknown function, an argument outside the subset (a tuple)
    c.send(frame(2, call_message(10, small_string("add") + small_string("x"), 2)));
    CHECK(next() && f.payload[1] == 1 && f.payload[12] == 6 && f.payload.substr(14, 9) == "demo.type");
    c.send(frame(2, call_message(11, small_string("missing"), 1)));
    CHECK(next() && f.payload[12] == 6 && f.payload.substr(14, 17) == "webfront.notFound");
    c.send(frame(2, call_message(12, small_string("add") + std::string("\x12\x00", 2), 2)));
    CHECK(next() && f.payload[12] == 6 && f.payload.substr(14, 18) == "webfront.malformed");
    // a call with id 0 is not answered; a text message is ignored; the next call is
    c.send(frame(2, call_message(0, small_string("add") + number(1) + number(1), 3)) + frame(1, "text") +
           frame(2, call_message(13, small_string("nothing"), 1)));
    CHECK(next() && f.payload.size() == 12);
    std::memcpy(&id, f.payload.data() + 4, 4);
    CHECK(id == 13);
    // the part calls the page's function tick(42): call id 0, no answer expected
    CHECK(app.notify("tick", 42) == 1);
    CHECK(next() && f.payload[0] == 3 && f.payload[1] == 2);
    std::memcpy(&id, f.payload.data() + 4, 4);
    CHECK(id == 0 && f.payload.substr(12) == small_string("tick") + number(42));
    // the page leaves
    c.send(frame(8, ""));
    CHECK(next() && f.opcode == 8);
    CHECK(c.closed(pump));
    for (int i = 0; i != 20; ++i) app.poll();
    CHECK(app.linked() == 0);
}

// A client that leaves abruptly (a reset) while its WebSocket is open: the server's close frame cannot be written,
// the transport is closed anyway, and the only slot serves the next client.
static void test_slot_after_reset() {
    const std::string script = "/* WebFront.js */";
    webfront_bsd::app<1> app({webfront_bsd::page, {reinterpret_cast<const std::uint8_t*>(script.data()), script.size()}}, functions);
    CHECK(app.start(0));
    auto pump = [&] { app.poll(); };
    for (int round = 0; round != 3; ++round) {
        client c(app.port(), pump);
        c.send(upgrade_request("WebFront_0.1"));
        CHECK(c.until(pump, [&] { return c.in.find("\r\n\r\n") != std::string::npos; }));
        c.in.erase(0, c.in.find("\r\n\r\n") + 4);
        c.send(frame(2, std::string("\0\0", 2)));
        server_frame f;
        CHECK(c.until(pump, [&] { return take_frame(c.in, f); }) && f.payload == std::string("\1\0", 2));
        const linger reset{1, 0};
        ::setsockopt(c.fd, SOL_SOCKET, SO_LINGER, &reset, sizeof reset);
        ::close(c.fd); // RST
        c.fd = -1;
        for (int i = 0; i != 200; ++i) {
            app.poll();
            ::usleep(50);
        }
    }
    client c(app.port(), pump);
    c.send("GET / HTTP/1.1\r\nHost: part\r\n\r\n");
    CHECK(c.closed(pump));
    CHECK(c.in.starts_with("HTTP/1.1 200 OK\r\n"));
}

int main() {
    test_accept_key();
    test_echo();
    test_protocol_errors();
    test_webfront_peer();
    test_slot_after_reset();
    if (failures == 0) std::printf("all passed\n");
    return failures == 0 ? 0 : 1;
}
