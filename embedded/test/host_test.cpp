// Host tests of the embedded spike (#1): the sender kernel, and the sender and callback echo
// servers against the W5500 model. The same sources are cross-built for AVR by tools/footprint.py.
#include <cstdio>
#include <string>

#include "../examples/echo_callback.hpp"
#include "../examples/http_client.hpp"
#include "../examples/http_status.hpp"
#include "../examples/echo_sender.hpp"
#include <stdnet_embedded/dns.hpp>
#include "mock_w5500.hpp"

namespace sk = stdnet::embedded;

static int failures = 0;
#define CHECK(c)                                                                                   \
    do {                                                                                           \
        if (!(c)) {                                                                                \
            std::printf("%s:%d: CHECK(%s) failed\n", __FILE__, __LINE__, #c);                      \
            ++failures;                                                                            \
        }                                                                                          \
    } while (0)

// ---------------------------------------------------------------------------------- kernel

struct int_receiver {
    int* out;
    bool* done;
    void set_value(int v) noexcept { *out = v; *done = true; }
    void set_error(sk::errc) noexcept { *out = -1; *done = true; }
    void set_stopped() noexcept { *out = -2; *done = true; }
};

// Senders that complete synchronously with an error or a stop request.
struct failing {
    using value_type = int;
    bool stop;
    template <class R>
    struct op {
        R r;
        bool stop;
        void start() noexcept {
            if (stop) r.set_stopped();
            else r.set_error(sk::errc::connection_reset);
        }
    };
    template <class R>
    op<R> connect(R r) const { return {r, stop}; }
};
struct del_receiver2 {
    void** slot;
    void (*del)(void*);
    void set_value() noexcept {}
    void set_error(sk::errc) noexcept { del(*slot); }
    void set_stopped() noexcept { del(*slot); }
};

static void test_kernel() {
    int out = 0;
    bool done = false;
    // just | then | let_value
    auto s = sk::just(20) | sk::then([](int v) { return v + 1; }) | sk::let_value([](int v) { return sk::just(v * 2); });
    auto op = sk::connect(s, int_receiver{&out, &done});
    op.start();
    CHECK(done && out == 42);

    // a handler that takes its argument by reference (the value lives in the operation state)
    auto byref = sk::just(20) | sk::let_value([](int& v) { return sk::just(v + 1); });
    auto byref_op = sk::connect(byref, int_receiver{&out, &done});
    done = false;
    byref_op.start();
    CHECK(done && out == 21);

    // repeat_until runs a synchronous sender in a loop, without recursion
    int count = 0;
    auto r = sk::just(1) | sk::then([&count](int) { return ++count; }) | sk::repeat_until([](int n) { return n == 100000; });
    struct void_receiver {
        bool* done;
        void set_value() noexcept { *done = true; }
        void set_error(sk::errc) noexcept {}
        void set_stopped() noexcept {}
    };
    done = false;
    auto rop = sk::connect(r, void_receiver{&done});
    rop.start();
    CHECK(done && count == 100000);

    // upon_error on a void-valued sender compiles and passes the value through
    auto ue = sk::just() | sk::upon_error([](sk::errc) {});
    auto uop = sk::connect(ue, void_receiver{&done});
    done = false;
    uop.start();
    CHECK(done);

    // The receiver of a loop that completes synchronously may destroy the operation: nothing reads it
    // afterwards (ASan watches this).
    struct del_receiver {
        void** slot;
        void (*del)(void*);
        void set_value() noexcept { del(*slot); }
        void set_error(sk::errc) noexcept {}
        void set_stopped() noexcept {}
    };
    auto once = sk::just(1) | sk::repeat_until([](int) { return true; });
    using once_op = sk::connect_result_t<decltype(once), del_receiver>;
    void* slot = nullptr;
    auto* heap_op = new once_op(sk::connect(once, del_receiver{&slot, [](void* p) { delete static_cast<once_op*>(p); }}));
    slot = heap_op;
    heap_op->start();

    // The same when the repeated sender fails or is stopped synchronously.
    for (bool stop : {false, true}) {
        auto bad = failing{stop} | sk::repeat_until([](int) { return false; });
        using bad_op = sk::connect_result_t<decltype(bad), del_receiver2>;
        void* bslot = nullptr;
        auto* bop = new bad_op(sk::connect(bad, del_receiver2{&bslot, [](void* p) { delete static_cast<bad_op*>(p); }}));
        bslot = bop;
        bop->start();
    }

}

// ---------------------------------------------------------------------------------- echo servers

template <class App>
static void settle(App& app) {
    for (int i = 0; i < 8; ++i) app.poll();
}

template <class App>
static void test_echo(const char* name) {
    std::printf("echo (%s)\n", name);
    mock_w5500 chip;
    App app(chip);
    const std::uint8_t mac[6] = {2, 0, 0, 0, 0, 1}, ip[4] = {10, 0, 0, 2}, gw[4] = {10, 0, 0, 1}, mask[4] = {255, 255, 255, 0};
    CHECK(app.begin(mac, ip, gw, mask));
    app.start();
    settle(app);
    CHECK(chip.status(0) == 0x14 && chip.status(1) == 0x14); // both sockets listen
    CHECK(chip.port(0) == 7 && chip.port(1) == 7);

    chip.connect_client(0);
    settle(app);
    chip.client_send(0, "hello");
    settle(app);
    CHECK(chip.client_receive(0) == "hello");

    // more than one buffer, and enough traffic to wrap the 2 KiB rings several times
    std::string all, back;
    for (int i = 0; i < 100; ++i) {
        std::string msg(60 + i % 30, static_cast<char>('a' + i % 26));
        chip.client_send(0, msg);
        all += msg;
        settle(app);
        back += chip.client_receive(0);
    }
    CHECK(back == all);

    // the second connection is independent
    chip.connect_client(1);
    settle(app);
    chip.client_send(1, "second");
    chip.client_send(0, "first");
    settle(app);
    CHECK(chip.client_receive(1) == "second");
    CHECK(chip.client_receive(0) == "first");

    // a listening socket that closes (a failed handshake) listens again
    chip.client_reset(1);
    settle(app);
    CHECK(chip.status(1) == 0x14);

    // the peer closes: the socket is closed and listens again, and the next client is served
    chip.client_close(0);
    settle(app);
    CHECK(chip.status(0) == 0x14);
    chip.connect_client(0);
    settle(app);
    chip.client_send(0, "again");
    settle(app);
    CHECK(chip.client_receive(0) == "again");
}

// A connection reset while an echo is waiting to be sent ends that connection only; the socket
// listens again. (The callback version would spin on the stalled buffer, which a single-threaded test
// cannot unstall, so this one is for the sender version.)
static void test_reset() {
    mock_w5500 chip;
    echo_sender::app<mock_w5500> app(chip);
    const std::uint8_t mac[6] = {2, 0, 0, 0, 0, 1}, ip[4] = {10, 0, 0, 2}, gw[4] = {10, 0, 0, 1}, mask[4] = {255, 255, 255, 0};
    CHECK(app.begin(mac, ip, gw, mask));
    app.start();
    settle(app);
    chip.connect_client(0);
    settle(app);
    chip.stall_tx(0);
    chip.client_send(0, "x");
    settle(app);
    CHECK(chip.status(0) == 0x17); // the echo is waiting for room
    chip.client_reset(0);
    settle(app);
    CHECK(chip.status(0) == 0x14); // the socket accepts again
    chip.connect_client(0);
    chip.client_send(0, "ok");
    settle(app);
    CHECK(chip.client_receive(0) == "ok");
}

// A stop request completes a pending accept with set_stopped().
static void test_stop() {
    mock_w5500 chip;
    stdnet::embedded::w5500::device<mock_w5500> dev(chip);
    stdnet::embedded::w5500::context<mock_w5500> ctx(dev);
    sk::stop_source src;
    struct stoppable {
        sk::stop_token tok;
        int* out;
        void set_value() noexcept { *out = 1; }
        void set_error(sk::errc) noexcept { *out = -1; }
        void set_stopped() noexcept { *out = 2; }
        sk::stop_token get_stop_token() const noexcept { return tok; }
    };
    int out = 0;
    auto op = sk::connect(stdnet::embedded::w5500::async_accept(ctx, 3, 80), stoppable{src.get_token(), &out});
    op.start();
    ctx.poll();
    CHECK(out == 0);
    src.request_stop();
    ctx.poll();
    CHECK(out == 2);
    CHECK(chip.status(3) == 0x00); // the stopped listener is closed
}


// ---------------------------------------------------------------------------------- the profile (#3)

namespace w5 = stdnet::embedded::w5500;
namespace dns = stdnet::embedded::dns;

struct tester {
    mock_w5500 chip;
    w5::device<mock_w5500> dev{chip};
    w5::context<mock_w5500> ctx{dev};
    tester() {
        const std::uint8_t mac[6] = {2, 0, 0, 0, 0, 1}, ip[4] = {10, 0, 0, 2}, gw[4] = {10, 0, 0, 1}, mask[4] = {255, 255, 255, 0};
        dev.begin(mac, ip, gw, mask);
    }
};

// Records how an operation completed: 1 value, 2 stopped, 3 error (code in err).
struct outcome {
    int kind = 0;
    sk::errc err{};
    std::uint16_t n = 0;
    w5::datagram d;
};
struct outcome_receiver {
    outcome* o;
    void set_value() noexcept { o->kind = 1; }
    void set_value(std::uint16_t n) noexcept { o->kind = 1; o->n = n; }
    void set_value(w5::datagram d) noexcept { o->kind = 1; o->d = d; }
    void set_error(sk::errc e) noexcept { o->kind = 3; o->err = e; }
    void set_stopped() noexcept { o->kind = 2; }
};

static void test_connect() {
    const std::uint8_t peer[4] = {10, 0, 0, 9};
    for (int scenario = 0; scenario != 4; ++scenario) {
        tester t;
        outcome o;
        auto op = sk::connect(w5::async_connect(t.ctx, 2, 4000, peer, 80), outcome_receiver{&o});
        op.start();
        CHECK(t.chip.status(2) == 0x15 && t.chip.port(2) == 4000 && t.chip.dest_port(2) == 80);
        CHECK(t.chip.dest_ip(2) == 0x0A000009u);
        t.ctx.poll();
        CHECK(o.kind == 0); // SYN_SENT: pending
        if (scenario == 0) { t.chip.peer_accepts(2); t.ctx.poll(); CHECK(o.kind == 1 && t.chip.status(2) == 0x17); }
        if (scenario == 1) { t.chip.peer_refuses(2); t.ctx.poll(); CHECK(o.kind == 3 && o.err == sk::errc::connection_refused); }
        if (scenario == 2) {
            t.chip.peer_silent(2);
            t.ctx.poll();
            CHECK(o.kind == 3 && o.err == sk::errc::timed_out && t.chip.flags(2) == 0 && t.chip.status(2) == 0);
        }
        if (scenario == 3) { // stopped: the socket is closed
            struct stoppable : outcome_receiver {
                sk::stop_token tok;
                sk::stop_token get_stop_token() const noexcept { return tok; }
            };
            sk::stop_source src;
            outcome o2;
            auto op2 = sk::connect(w5::async_connect(t.ctx, 3, 4001, peer, 80), stoppable{{&o2}, src.get_token()});
            op2.start();
            src.request_stop();
            t.ctx.poll();
            CHECK(o2.kind == 2 && t.chip.status(3) == 0);
        }
    }
}

static void test_timer() {
    tester t;
    outcome o;
    auto op = sk::connect(w5::async_wait(t.ctx, 100), outcome_receiver{&o});
    op.start();
    t.ctx.poll();
    CHECK(o.kind == 0);
    t.ctx.advance(99);
    t.ctx.poll();
    CHECK(o.kind == 0);
    t.ctx.tick();
    t.ctx.poll();
    CHECK(o.kind == 1);
    // the counter wraps: a wait that straddles 65535 -> 0
    t.ctx.advance(static_cast<std::uint16_t>(65500 - t.ctx.now()));
    outcome o2;
    auto op2 = sk::connect(w5::async_wait(t.ctx, 100), outcome_receiver{&o2});
    op2.start();
    t.ctx.advance(99);
    t.ctx.poll();
    CHECK(o2.kind == 0);
    t.ctx.advance(1);
    t.ctx.poll();
    CHECK(o2.kind == 1);
}

static void test_udp() {
    tester t;
    const std::uint8_t peer[4] = {10, 0, 0, 7}, other[4] = {10, 0, 0, 8};
    std::uint8_t buf[16];
    outcome o;
    auto rx = sk::connect(w5::async_receive_from(t.ctx, 4, 5000, buf, sizeof buf, 50), outcome_receiver{&o});
    rx.start();
    CHECK(t.chip.status(4) == 0x22 && t.chip.port(4) == 5000);
    t.ctx.poll();
    CHECK(o.kind == 0);
    t.chip.udp_arrive(4, peer, 1234, "hello");
    t.ctx.poll();
    CHECK(o.kind == 1 && o.d.size == 5 && o.d.port == 1234 && o.d.from[3] == 7 && std::string(reinterpret_cast<char*>(buf), 5) == "hello");
    // a datagram longer than the buffer is truncated and consumed whole, the next one is read intact
    outcome o2, o3;
    auto rx2 = sk::connect(w5::async_receive_from(t.ctx, 4, 5000, buf, 4), outcome_receiver{&o2});
    t.chip.udp_arrive(4, peer, 1, "0123456789");
    t.chip.udp_arrive(4, other, 2, "next");
    rx2.start();
    t.ctx.poll();
    CHECK(o2.kind == 1 && o2.d.size == 4 && std::string(reinterpret_cast<char*>(buf), 4) == "0123");
    auto rx3 = sk::connect(w5::async_receive_from(t.ctx, 4, 5000, buf, sizeof buf), outcome_receiver{&o3});
    rx3.start();
    t.ctx.poll();
    CHECK(o3.kind == 1 && o3.d.size == 4 && o3.d.port == 2 && o3.d.from[3] == 8 && std::string(reinterpret_cast<char*>(buf), 4) == "next");
    // the timeout
    outcome o4;
    auto rx4 = sk::connect(w5::async_receive_from(t.ctx, 4, 5000, buf, sizeof buf, 20), outcome_receiver{&o4});
    rx4.start();
    t.ctx.advance(19);
    t.ctx.poll();
    CHECK(o4.kind == 0);
    t.ctx.advance(1);
    t.ctx.poll();
    CHECK(o4.kind == 3 && o4.err == sk::errc::timed_out);
    // send_to
    outcome o5, o6;
    const std::uint8_t payload[3] = {1, 2, 3};
    auto tx = sk::connect(w5::async_send_to(t.ctx, 4, 5000, peer, 53, payload, 3), outcome_receiver{&o5});
    tx.start();
    t.ctx.poll();
    CHECK(o5.kind == 1 && o5.n == 3 && t.chip.dest_port(4) == 53 && t.chip.dest_ip(4) == 0x0A000007u);
    CHECK(t.chip.client_receive(4) == std::string("\x01\x02\x03", 3));
    auto big = sk::connect(w5::async_send_to(t.ctx, 4, 5000, peer, 53, payload, 4000), outcome_receiver{&o6});
    big.start();
    t.ctx.poll();
    CHECK(o6.kind == 3 && o6.err == sk::errc::message_size);
    // close on a UDP socket does not wait for a handshake
    outcome o7;
    auto cl = sk::connect(w5::async_close(t.ctx, 4), outcome_receiver{&o7});
    cl.start();
    t.ctx.poll();
    t.ctx.poll();
    CHECK(o7.kind == 1 && t.chip.status(4) == 0);
}

static std::string dns_answer(std::uint16_t id, const char* qname_wire, int qlen, bool with_a, std::uint8_t rcode = 0) {
    std::string r;
    r += static_cast<char>(id >> 8); r += static_cast<char>(id);
    r += static_cast<char>(0x81); r += static_cast<char>(0x80 | rcode);
    r += std::string("\0\1\0", 3); r += static_cast<char>(with_a ? 2 : 0); r += std::string("\0\0\0\0", 4);
    r += std::string(qname_wire, qlen); r += std::string("\0\1\0\1", 4);
    if (with_a) {
        // a CNAME first (compressed name), then the A record
        r += std::string("\xC0\x0C\0\5\0\1\0\0\0\x3C\0\2\xC0\x0C", 14);
        r += std::string("\xC0\x0C\0\1\0\1\0\0\0\x3C\0\4\x5D\xB8\xD8\x22", 16);
    }
    return r;
}

static void test_dns() {
    std::uint8_t q[64];
    const std::uint16_t n = dns::build_query(q, sizeof q, "example.org", 0x1234);
    CHECK(n == 12 + 13 + 4 && q[0] == 0x12 && q[1] == 0x34 && q[12] == 7 && q[13] == 0x65 && q[20] == 3 && q[24] == 0);
    CHECK(dns::build_query(q, 20, "example.org", 1) == 0);      // buffer too small
    CHECK(dns::build_query(q, sizeof q, "a..b", 1) == 0);        // empty label
    CHECK(dns::build_query(q, sizeof q, "", 1) == 0);
    const std::string wire("\7example\3org\0", 13);
    std::uint8_t ip[4] = {};
    auto ok = dns_answer(0x1234, wire.data(), 13, true);
    CHECK(dns::parse_answer(reinterpret_cast<const std::uint8_t*>(ok.data()), static_cast<std::uint16_t>(ok.size()), 0x1234, ip) == dns::result::found);
    CHECK(ip[0] == 0x5D && ip[3] == 0x22);
    CHECK(dns::parse_answer(reinterpret_cast<const std::uint8_t*>(ok.data()), static_cast<std::uint16_t>(ok.size()), 0x1235, ip) == dns::result::malformed); // another query
    CHECK(dns::parse_answer(reinterpret_cast<const std::uint8_t*>(ok.data()), static_cast<std::uint16_t>(ok.size() - 3), 0x1234, ip) == dns::result::malformed); // truncated
    auto huge = ok; // an RDLENGTH that would wrap a 16-bit sum on AVR
    huge[huge.size() - 6] = static_cast<char>(0xFF);
    huge[huge.size() - 5] = static_cast<char>(0xF0);
    CHECK(dns::parse_answer(reinterpret_cast<const std::uint8_t*>(huge.data()), static_cast<std::uint16_t>(huge.size()), 0x1234, ip) == dns::result::malformed);
    auto nx = dns_answer(0x1234, wire.data(), 13, false, 3);
    CHECK(dns::parse_answer(reinterpret_cast<const std::uint8_t*>(nx.data()), static_cast<std::uint16_t>(nx.size()), 0x1234, ip) == dns::result::not_found);

    // the sender: send the query, a stray answer is dropped, the right one completes
    tester t;
    const std::uint8_t server[4] = {10, 0, 0, 1};
    std::uint8_t buf[128], out[4] = {};
    const std::uint16_t qlen = dns::build_query(buf, sizeof buf, "example.org", 0x1234);
    dns::result res = dns::result::malformed;
    const std::uint16_t qid = 0x1234; // read by reference at each datagram: it must outlive the operation
    outcome o;
    auto s = dns::async_resolve(t.ctx, 5, 5300, server, buf, qlen, sizeof buf, res, out, qid, 100);
    auto op = sk::connect(s, outcome_receiver{&o});
    op.start();
    t.ctx.poll();
    CHECK(t.chip.dest_port(5) == 53 && t.chip.dest_ip(5) == 0x0A000001u);
    auto sent = t.chip.client_receive(5);
    CHECK(sent.size() == qlen && sent[0] == 0x12);
    const std::uint8_t spoofer[4] = {10, 0, 0, 66};
    t.chip.udp_arrive(5, spoofer, 53, dns_answer(0x1234, wire.data(), 13, true)); // right id, wrong source
    t.chip.udp_arrive(5, server, 4444, dns_answer(0x1234, wire.data(), 13, true)); // right id, wrong port
    t.chip.udp_arrive(5, server, 53, dns_answer(0x9999, wire.data(), 13, true));
    for (int i = 0; i != 4; ++i) t.ctx.poll();
    CHECK(o.kind == 0);
    t.chip.udp_arrive(5, server, 53, dns_answer(0x1234, wire.data(), 13, true));
    for (int i = 0; i != 4; ++i) t.ctx.poll();
    CHECK(o.kind == 1 && res == dns::result::found && out[0] == 0x5D && out[3] == 0x22);
    // no answer: timed_out
    outcome o2;
    auto op2 = sk::connect(dns::async_resolve(t.ctx, 5, 5300, server, buf, qlen, sizeof buf, res, out, qid, 100), outcome_receiver{&o2});
    op2.start();
    t.ctx.poll();
    t.ctx.advance(100);
    for (int i = 0; i != 3; ++i) t.ctx.poll();
    CHECK(o2.kind == 3 && o2.err == sk::errc::timed_out);
}

static void test_http_status() {
    mock_w5500 chip;
    http_status::app<mock_w5500> app(chip);
    const std::uint8_t mac[6] = {2, 0, 0, 0, 0, 1}, ip[4] = {10, 0, 0, 2}, gw[4] = {10, 0, 0, 1}, mask[4] = {255, 255, 255, 0};
    CHECK(app.begin(mac, ip, gw, mask));
    app.start();
    settle(app);
    CHECK(chip.status(0) == 0x14 && chip.port(0) == 80);
    for (int i = 1; i <= 3; ++i) {
        app.tick();
        chip.connect_client(0);
        settle(app);
        chip.client_send(0, "GET / HTTP/1.0\r\n\r\n");
        settle(app);
        const std::string page = chip.client_receive(0);
        CHECK(page.rfind("HTTP/1.0 200 OK\r\n", 0) == 0);
        CHECK(page.find("\nrequests " + std::to_string(i) + "\n") != std::string::npos);
        CHECK(page.find("ticks " + std::to_string(i)) != std::string::npos);
        settle(app); // closed, listening again
        CHECK(chip.status(0) == 0x14);
    }
}

static void test_http_client() {
    mock_w5500 chip;
    const std::uint8_t dns_server[4] = {10, 0, 0, 1};
    http_client::app<mock_w5500> app(chip, "example.org", dns_server);
    const std::uint8_t mac[6] = {2, 0, 0, 0, 0, 1}, ip[4] = {10, 0, 0, 2}, gw[4] = {10, 0, 0, 1}, mask[4] = {255, 255, 255, 0};
    CHECK(app.begin(mac, ip, gw, mask));
    app.start();
    settle(app);
    const std::string wire("\7example\3org\0", 13);
    CHECK(chip.dest_port(0) == 53);
    CHECK(!chip.client_receive(0).empty()); // the query
    chip.udp_arrive(0, dns_server, 53, dns_answer(static_cast<std::uint16_t>(http_client::first_query_id + 1), wire.data(), 13, true));
    settle(app);
    CHECK(chip.status(1) == 0x15 && chip.dest_port(1) == 80 && chip.dest_ip(1) == 0x5DB8D822u); // connecting to the answer
    chip.peer_accepts(1);
    settle(app);
    CHECK(chip.client_receive(1).rfind("GET / HTTP/1.0", 0) == 0);
    chip.client_send(1, "HTTP/1.0 200 OK");
    settle(app);
    CHECK(app.result().status_bytes == 15);
    // closed, then the wait of the period, then the next round
    settle(app);
    CHECK(chip.status(1) == 0);
    for (int i = 0; i != 3; ++i) { app.tick(); settle(app); }
    CHECK(chip.client_receive(0).empty());
    for (std::uint16_t i = 0; i != http_client::period; ++i) app.tick();
    settle(app);
    CHECK(!chip.client_receive(0).empty()); // a new query
    // the name does not exist: the round ends with an error and the next one starts after the period
    chip.udp_arrive(0, dns_server, 53, dns_answer(static_cast<std::uint16_t>(http_client::first_query_id + 2), wire.data(), 13, false, 3));
    settle(app);
    CHECK(chip.status(1) == 0 && app.result().status_bytes == 0);
}

int main() {
    test_kernel();
    test_echo<echo_sender::app<mock_w5500>>("senders");
    test_echo<echo_callback::app<mock_w5500>>("callbacks");
    test_reset();
    test_stop();
    test_connect();
    test_timer();
    test_udp();
    test_dns();
    test_http_status();
    test_http_client();
    if (failures == 0) std::printf("all passed\n");
    return failures == 0 ? 0 : 1;
}
