// Host tests of the embedded spike (#1): the sender kernel, and the sender and callback echo
// servers against the W5500 model. The same sources are cross-built for AVR by tools/footprint.py.
#include <cstdio>
#include <string>

#include "../examples/echo_callback.hpp"
#include "../examples/echo_sender.hpp"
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

int main() {
    test_kernel();
    test_echo<echo_sender::app<mock_w5500>>("senders");
    test_echo<echo_callback::app<mock_w5500>>("callbacks");
    test_reset();
    test_stop();
    if (failures == 0) std::printf("all passed\n");
    return failures == 0 ? 0 : 1;
}
