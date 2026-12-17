// SPDX-License-Identifier: Apache-2.0 WITH LLVM-exception
// The same program as main.cpp with the embedded kernel (#6): the echo over lwIP's loopback interface
// and a timer, with the senders of stdnet_embedded/bsd.hpp, no stdexec, no thread, no exception. Built
// in its own image (STDNET_ESP_ROUTE=kernel) so that the CI job esp-idf-net compares the two routes'
// flash and RAM on the same chip.
#include <stdnet_embedded/bsd.hpp>
#include <stdnet_embedded/kernel.hpp>

#include <esp_heap_caps.h>
#include <esp_netif.h>
#include <esp_system.h>
#include <esp_timer.h>
#include <freertos/FreeRTOS.h>
#include <freertos/task.h>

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
    std::printf("kernel: echo %u bytes, timer %" PRId64 " ms\n", static_cast<unsigned>(echoed.n), elapsed / 1000);
    return echoed.n == message.size() && std::memcmp(client_buf, message.data(), message.size()) == 0 && elapsed >= 49'000;
}

} // namespace

extern "C" void app_main() {
    ESP_ERROR_CHECK(esp_netif_init()); // lwIP's task, and its loopback interface
    const bool ok = echo_and_timer();
    std::printf("kernel: %s, heap low-water %u bytes\n", ok ? "ok" : "FAILED",
                static_cast<unsigned>(heap_caps_get_minimum_free_size(MALLOC_CAP_8BIT)));
    std::printf("done\n");
    std::fflush(stdout);
    esp_restart(); // under QEMU with -no-reboot, the end of the run
}
