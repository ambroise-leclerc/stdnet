// SPDX-License-Identifier: Apache-2.0 WITH LLVM-exception
// The same program as main.cpp with the embedded kernel (#6): the echo over lwIP's loopback interface
// and a timer, with the senders of stdnet_embedded/bsd.hpp, no stdexec, no thread, no exception. Built
// in its own image (STDNET_ESP_ROUTE=kernel) so that the CI job esp-idf-net compares the two routes'
// flash and RAM on the same chip. With STDNET_ESP_WEBFRONT (STDNET_ESP_ROUTE=webfront), also the WebFront
// peer of embedded/examples/webfront_bsd.hpp, driven over loopback by a client written here: the upgrade,
// WebFront's handshake, a call answered by the part and a call of the part to the page.
#include <stdnet_embedded/bsd.hpp>
#include <stdnet_embedded/kernel.hpp>
#if defined(STDNET_ESP_WEBFRONT)
#include "webfront_bsd.hpp"
#define ROUTE "webfront"
#else
#define ROUTE "kernel"
#endif

#include <esp_heap_caps.h>
#include <esp_netif.h>
#include <esp_system.h>
#include <esp_timer.h>
#include <freertos/FreeRTOS.h>
#include <freertos/task.h>

#include <arpa/inet.h>
#include <cinttypes>
#include <cstdio>
#include <cstring>
#include <string_view>

namespace sk = stdnet::embedded;
namespace bs = stdnet::embedded::bsd;

namespace {

struct outcome {
    bool done = false;
    bool ok = false;
    std::uint16_t n = 0;
};
struct outcome_receiver {
    outcome* o;
    void set_value() noexcept { o->done = o->ok = true; }
    void set_value(std::uint16_t n) noexcept {
        o->done = o->ok = true;
        o->n = n;
    }
    void set_error(sk::errc) noexcept { o->done = true; }
    void set_stopped() noexcept { o->done = true; }
};

bs::context ctx;
bs::listener listener;
bs::connection server_sock, client_sock;
std::uint8_t server_buf[64];
std::uint8_t client_buf[64];
constexpr std::string_view message = "echo through the embedded kernel on ESP-IDF";

// Polls the context, one tick per millisecond, until `o` completes.
bool until(const outcome& o) {
    std::int64_t last = esp_timer_get_time() / 1000;
    for (int i = 0; i != 100000 && !o.done; ++i) {
        const std::int64_t now = esp_timer_get_time() / 1000;
        for (; last < now; ++last) ctx.tick();
        if (ctx.poll() == 0) vTaskDelay(1);
    }
    return o.ok;
}

bool echo_and_timer() {
    if (!listener.listen(0)) return false;
    auto server = bs::async_accept(ctx, listener, server_sock)
                | sk::let_value([] { return bs::async_receive(ctx, server_sock, server_buf, sizeof server_buf); })
                | sk::let_value([](std::uint16_t n) { return bs::async_send(ctx, server_sock, server_buf, n); });
    auto client = bs::async_connect(ctx, client_sock, 0x7F000001u, listener.port())
                | sk::let_value([] {
                      return bs::async_send(ctx, client_sock, reinterpret_cast<const std::uint8_t*>(message.data()),
                                            static_cast<std::uint16_t>(message.size()));
                  })
                | sk::let_value([](std::uint16_t) { return bs::async_receive(ctx, client_sock, client_buf, sizeof client_buf); });
    outcome served, echoed, waited;
    auto s = sk::connect(server, outcome_receiver{&served});
    auto c = sk::connect(client, outcome_receiver{&echoed});
    s.start();
    c.start();
    if (!until(served) || !until(echoed)) return false;
    const std::int64_t before = esp_timer_get_time();
    auto w = sk::connect(bs::async_wait(ctx, 50), outcome_receiver{&waited});
    w.start();
    until(waited);
    const std::int64_t elapsed = esp_timer_get_time() - before;
    ::close(server_sock.fd);
    ::close(client_sock.fd);
    listener.close();
    std::printf(ROUTE ": echo %u bytes, timer %" PRId64 " ms\n", static_cast<unsigned>(echoed.n), elapsed / 1000);
    return echoed.n == message.size() && std::memcmp(client_buf, message.data(), message.size()) == 0 && elapsed >= 49'000;
}

#if defined(STDNET_ESP_WEBFRONT)
namespace wf = stdnet::embedded::webfront;

void add(void*, const wf::arguments& a, wf::result& out) noexcept { out.set(a[0].n + a[1].n); }
constexpr wf::binding functions[] = {{"add", &add}};
constexpr std::uint8_t script[] = "/* WebFront.js */";
webfront_bsd::app<2> ui({webfront_bsd::page, script}, functions);

// A client on its own socket: what it sends, and what it read (polled with the part between reads).
struct raw_client {
    int fd = -1;
    std::uint8_t in[256];
    std::size_t len = 0;
    bool send(const void* p, std::size_t n) { return ::send(fd, p, n, 0) == static_cast<ssize_t>(n); }
    // Reads until `want` bytes are there.
    bool read(std::size_t want) {
        std::int64_t last = esp_timer_get_time() / 1000;
        for (int i = 0; i != 20000 && len < want; ++i) {
            const std::int64_t now = esp_timer_get_time() / 1000;
            for (; last < now; ++last) ui.tick();
            ui.poll();
            const ssize_t n = ::recv(fd, in + len, sizeof in - len, MSG_DONTWAIT);
            if (n > 0) len += static_cast<std::size_t>(n);
            else vTaskDelay(1);
        }
        return len >= want;
    }
    void drop(std::size_t n) {
        std::memmove(in, in + n, len - n);
        len -= n;
    }
};

// A masked binary frame from the client.
std::size_t client_frame(std::uint8_t* out, const std::uint8_t* payload, std::size_t n) {
    out[0] = 0x82;
    out[1] = static_cast<std::uint8_t>(0x80 | n);
    const std::uint8_t key[4] = {9, 8, 7, 6};
    std::memcpy(out + 2, key, 4);
    for (std::size_t i = 0; i != n; ++i) out[6 + i] = static_cast<std::uint8_t>(payload[i] ^ key[i & 3]);
    return 6 + n;
}

bool webfront_peer() {
    if (!ui.start(0)) return false;
    raw_client c;
    c.fd = ::socket(AF_INET, SOCK_STREAM, 0);
    sockaddr_in a{};
    a.sin_family = AF_INET;
    a.sin_addr.s_addr = htonl(0x7F000001u);
    a.sin_port = htons(ui.port());
    if (::connect(c.fd, reinterpret_cast<sockaddr*>(&a), sizeof a) != 0) return false;
    constexpr std::string_view upgrade = "GET / HTTP/1.1\r\nHost: part\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n"
                                         "Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\n"
                                         "Sec-WebSocket-Protocol: WebFront_0.1\r\n\r\n";
    bool ok = c.send(upgrade.data(), upgrade.size());
    // 101 Switching Protocols: up to the blank line
    for (int i = 0; ok && i != 100; ++i) {
        ok = c.read(c.len + 1);
        const std::string_view in(reinterpret_cast<const char*>(c.in), c.len);
        if (const auto end = in.find("\r\n\r\n"); end != std::string_view::npos) {
            ok = in.starts_with("HTTP/1.1 101 ") && in.find("s3pPLMBiTxaQ9kYGzzhZRbK+xOo=") != std::string_view::npos;
            c.drop(end + 4);
            break;
        }
    }
    std::uint8_t frame[64];
    const std::uint8_t handshake[2] = {0, 0};
    ok = ok && c.send(frame, client_frame(frame, handshake, 2)) && c.read(4) && c.in[0] == 0x82 && c.in[2] == 1;
    c.drop(4);
    // add(2, 3), call id 7: the answer is a functionReturn with the number 5
    std::uint8_t call[12 + 5 + 18] = {3, 3};
    const std::uint32_t id = 7, size = 5 + 18;
    std::memcpy(call + 4, &id, 4);
    std::memcpy(call + 8, &size, 4);
    std::memcpy(call + 12, "\x04\x03" "add", 5);
    const double two = 2, three = 3;
    call[17] = 3;
    std::memcpy(call + 18, &two, 8);
    call[26] = 3;
    std::memcpy(call + 27, &three, 8);
    ok = ok && c.send(frame, client_frame(frame, call, sizeof call)) && c.read(2 + 12 + 9);
    double sum = 0;
    if (ok) std::memcpy(&sum, c.in + 2 + 13, 8);
    ok = ok && c.in[2] == 4 && c.in[3] == 1 && sum == 5;
    c.drop(2 + 12 + 9);
    // the part calls the page's tick(1)
    ok = ok && ui.notify("tick", 1) == 1 && c.read(2 + 12 + 6 + 9) && c.in[2] == 3 && c.in[3] == 2;
    ::close(c.fd);
    std::printf(ROUTE ": WebFront peer %s (upgrade, handshake, add(2, 3) = %g, tick)\n", ok ? "ok" : "FAILED", sum);
    return ok;
}
#else
bool webfront_peer() { return true; }
#endif

} // namespace

extern "C" void app_main() {
    ESP_ERROR_CHECK(esp_netif_init()); // lwIP's task, and its loopback interface
    const bool ok = echo_and_timer() && webfront_peer();
    std::printf(ROUTE ": %s, heap low-water %u bytes\n", ok ? "ok" : "FAILED",
                static_cast<unsigned>(heap_caps_get_minimum_free_size(MALLOC_CAP_8BIT)));
    std::printf("done\n");
    std::fflush(stdout);
    esp_restart(); // under QEMU with -no-reboot, the end of the run
}
