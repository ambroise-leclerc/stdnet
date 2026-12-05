// Host test of the BSD-sockets backend (#6): the echo server of examples/echo_bsd.hpp against real
// loopback sockets, a client that connects with async_connect, and a refused connection.
#include <arpa/inet.h>
#include <sys/socket.h>
#include <unistd.h>

#include <cstdio>
#include <string>

#include "../examples/echo_bsd.hpp"
#include "../examples/http_status_bsd.hpp"

namespace sk = stdnet::embedded;
namespace bs = stdnet::embedded::bsd;

static int failures = 0;
#define CHECK(c)                                                                                   \
    do {                                                                                           \
        if (!(c)) {                                                                                \
            std::printf("%s:%d: CHECK(%s) failed\n", __FILE__, __LINE__, #c);                      \
            ++failures;                                                                            \
        }                                                                                          \
    } while (0)

struct outcome {
    int kind = 0;
    sk::errc err{};
    std::uint16_t n = 0;
};
struct outcome_receiver {
    outcome* o;
    void set_value() noexcept { o->kind = 1; }
    void set_value(std::uint16_t n) noexcept { o->kind = 1; o->n = n; }
    void set_error(sk::errc e) noexcept { o->kind = 3; o->err = e; }
    void set_stopped() noexcept { o->kind = 2; }
};

static int raw_client(std::uint16_t port) {
    const int fd = ::socket(AF_INET, SOCK_STREAM, 0);
    sockaddr_in a{};
    a.sin_family = AF_INET;
    a.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    a.sin_port = htons(port);
    CHECK(::connect(fd, reinterpret_cast<sockaddr*>(&a), sizeof a) == 0);
    return fd;
}

template <class F>
static bool until(bs::context& ctx, F done) {
    for (int i = 0; i != 100000 && !done(); ++i) {
        ctx.poll();
        ::usleep(50);
    }
    return done();
}

static void test_echo() {
    echo_bsd::app app;
    CHECK(app.start(0));
    const std::uint16_t port = app.port();
    CHECK(port != 0);
    const int c = raw_client(port);
    const std::string msg = "hello over loopback";
    CHECK(::send(c, msg.data(), msg.size(), 0) == static_cast<ssize_t>(msg.size()));
    std::string back;
    for (int i = 0; i != 100000 && back.size() != msg.size(); ++i) {
        app.poll();
        char buf[64];
        const ssize_t n = ::recv(c, buf, sizeof buf, MSG_DONTWAIT);
        if (n > 0) back.append(buf, static_cast<std::size_t>(n));
        ::usleep(50);
    }
    CHECK(back == msg);
    // a second client at the same time
    const int c2 = raw_client(port);
    ::send(c2, "two", 3, 0);
    ::send(c, "one", 3, 0);
    std::string b1, b2;
    for (int i = 0; i != 100000 && (b1.size() != 3 || b2.size() != 3); ++i) {
        app.poll();
        char buf[16];
        ssize_t n = ::recv(c, buf, sizeof buf, MSG_DONTWAIT);
        if (n > 0) b1.append(buf, static_cast<std::size_t>(n));
        n = ::recv(c2, buf, sizeof buf, MSG_DONTWAIT);
        if (n > 0) b2.append(buf, static_cast<std::size_t>(n));
        ::usleep(50);
    }
    CHECK(b1 == "one" && b2 == "two");
    // the peer closes: the connection ends and the server accepts the next client
    ::close(c);
    for (int i = 0; i != 200; ++i) { app.poll(); ::usleep(50); }
    const int c3 = raw_client(port);
    ::send(c3, "again", 5, 0);
    std::string b3;
    for (int i = 0; i != 100000 && b3.size() != 5; ++i) {
        app.poll();
        char buf[16];
        const ssize_t n = ::recv(c3, buf, sizeof buf, MSG_DONTWAIT);
        if (n > 0) b3.append(buf, static_cast<std::size_t>(n));
        ::usleep(50);
    }
    CHECK(b3 == "again");
    ::close(c2);
    ::close(c3);
}

static void test_connect_and_timer() {
    bs::context ctx;
    bs::listener l;
    CHECK(l.listen(0));
    bs::connection server, client;
    outcome oa, oc;
    auto acc = sk::connect(bs::async_accept(ctx, l, server), outcome_receiver{&oa});
    auto con = sk::connect(bs::async_connect(ctx, client, 0x7F000001u, l.port()), outcome_receiver{&oc});
    acc.start();
    con.start();
    CHECK(until(ctx, [&] { return oa.kind != 0 && oc.kind != 0; }));
    CHECK(oa.kind == 1 && oc.kind == 1);
    // send from the client, receive on the accepted side
    std::uint8_t out[8] = {1, 2, 3, 4, 5}, in[8] = {};
    outcome os, orr;
    auto snd = sk::connect(bs::async_send(ctx, client, out, 5), outcome_receiver{&os});
    auto rcv = sk::connect(bs::async_receive(ctx, server, in, sizeof in), outcome_receiver{&orr});
    snd.start();
    rcv.start();
    CHECK(until(ctx, [&] { return os.kind != 0 && orr.kind != 0; }));
    CHECK(os.n == 5 && orr.n == 5 && in[4] == 5);
    // the end of stream
    outcome ocl, oeof;
    auto cl = sk::connect(bs::async_close(ctx, client), outcome_receiver{&ocl});
    auto eof = sk::connect(bs::async_receive(ctx, server, in, sizeof in), outcome_receiver{&oeof});
    cl.start();
    eof.start();
    CHECK(until(ctx, [&] { return ocl.kind != 0 && oeof.kind != 0; }));
    CHECK(oeof.kind == 1 && oeof.n == 0);
    ::close(server.fd);
    // a refused connection: nobody listens on the port any more
    const std::uint16_t dead = l.port();
    l.close();
    bs::connection nobody;
    outcome orf;
    auto refused = sk::connect(bs::async_connect(ctx, nobody, 0x7F000001u, dead), outcome_receiver{&orf});
    refused.start();
    CHECK(until(ctx, [&] { return orf.kind != 0; }));
    CHECK(orf.kind == 3 && orf.err == sk::errc::connection_refused && nobody.fd == -1);
    // timers
    outcome ow;
    auto w = sk::connect(bs::async_wait(ctx, 10), outcome_receiver{&ow});
    w.start();
    ctx.poll();
    CHECK(ow.kind == 0);
    ctx.advance(10);
    ctx.poll();
    CHECK(ow.kind == 1);
}

static void test_status_page() {
    http_status_bsd::app app;
    CHECK(app.start(0));
    for (int round = 1; round <= 2; ++round) {
        app.tick();
        const int c = raw_client(app.port());
        ::send(c, "GET / HTTP/1.0\r\n\r\n", 18, 0);
        std::string page;
        for (int i = 0; i != 100000; ++i) {
            app.poll();
            char buf[256];
            const ssize_t n = ::recv(c, buf, sizeof buf, MSG_DONTWAIT);
            if (n > 0) page.append(buf, static_cast<std::size_t>(n));
            if (n == 0) break; // the server closed: the page is complete
            ::usleep(50);
        }
        CHECK(page.rfind("HTTP/1.0 200 OK", 0) == 0);
        CHECK(page.find("requests " + std::to_string(round) + "\n") != std::string::npos);
        ::close(c);
    }
}

int main() {
    test_echo();
    test_status_page();
    test_connect_and_timer();
    if (failures == 0) std::printf("all passed\n");
    return failures == 0 ? 0 : 1;
}
