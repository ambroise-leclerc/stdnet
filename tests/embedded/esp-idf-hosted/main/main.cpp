// SPDX-License-Identifier: Apache-2.0 WITH LLVM-exception
// The hosted stdnet on ESP-IDF (#6): its io_context with the poll backend, stdexec's senders and a
// thread running the context (a FreeRTOS task through the pthread layer). Run under QEMU by the CI
// job esp-idf-net: an echo over lwIP's loopback interface, a timer and a wake-up of the reactor
// from another thread (the eventfd of ESP-IDF's VFS), then the heap's low-water mark.
#include <stdnet/internet.hpp>
#include <stdnet/io_context.hpp>
#include <stdnet/scheduler.hpp>
#include <stdnet/senders.hpp>
#include <stdnet/socket.hpp>

#include <esp_heap_caps.h>
#include <esp_netif.h>
#include <esp_system.h>
#include <esp_timer.h>

#include <chrono>
#include <cinttypes>
#include <cstdio>
#include <optional>
#include <string_view>
#include <thread>

namespace net = stdnet;
namespace ex = stdnet::ex;
using net::ip::tcp;

namespace {

bool echo_and_timer() {
    net::io_context ctx;
    tcp::acceptor acceptor(ctx, tcp::endpoint(net::ip::address_v4::loopback(), 0));
    tcp::socket client(ctx);
    std::optional<tcp::socket> peer;
    char server_buf[64];
    char client_buf[64];
    const std::string_view message = "echo through the hosted stdnet on ESP-IDF";

    auto server = ex::let_value(net::async_accept(acceptor), [&](tcp::socket& s) {
        peer.emplace(std::move(s));
        return ex::let_value(net::async_receive(*peer, net::buffer(server_buf)),
                             [&](std::size_t n) { return net::async_write(*peer, net::buffer(server_buf, n)); });
    });
    auto client_side = ex::let_value(net::async_connect(client, acceptor.local_endpoint()), [&] {
        return ex::let_value(net::async_write(client, net::buffer(message)),
                             [&](std::size_t n) { return net::async_read(client, net::buffer(client_buf, n)); });
    });
    // The context runs on its own thread, so each completion handed over by this one wakes the reactor.
    auto guard = ctx.make_work_guard();
    std::thread io([&] { ctx.run(); });
    struct joiner { // an exception below still stops and joins the context's thread
        net::io_context& ctx;
        std::thread& io;
        ~joiner() {
            ctx.stop();
            if (io.joinable()) io.join();
        }
    } join_on_exit{ctx, io};
    auto result = ex::sync_wait(ex::when_all(std::move(server), std::move(client_side)));
    const std::int64_t before = esp_timer_get_time();
    ex::sync_wait(net::async_resume_after(ctx.get_scheduler(), std::chrono::milliseconds(50)));
    const std::int64_t waited = esp_timer_get_time() - before;
    // A wake-up with nothing else to do: a sender scheduled from this thread while the reactor waits.
    ex::sync_wait(ex::schedule(ctx.get_scheduler()));
    guard.reset();
    io.join();
    if (!result) return false;
    const auto [sent, received] = *result;
    std::printf("hosted: echo %u bytes, timer %" PRId64 " ms\n", static_cast<unsigned>(received), waited / 1000);
    return sent == message.size() && std::string_view(client_buf, received) == message && waited >= 50'000;
}

} // namespace

extern "C" void app_main() {
    ESP_ERROR_CHECK(esp_netif_init()); // lwIP's task, and its loopback interface
    bool ok = false;
    try {
        ok = echo_and_timer();
    } catch (const std::exception& e) {
        std::printf("hosted: exception %s\n", e.what());
    }
    std::printf("hosted: %s, heap low-water %u bytes\n", ok ? "ok" : "FAILED",
                static_cast<unsigned>(heap_caps_get_minimum_free_size(MALLOC_CAP_8BIT)));
    std::printf("done\n");
    std::fflush(stdout);
    esp_restart(); // under QEMU with -no-reboot, the end of the run
}
