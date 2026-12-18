// SPDX-License-Identifier: Apache-2.0 WITH LLVM-exception
// The hosted stdnet on ESP-IDF (#6): its io_context with the poll backend, stdexec's senders and a
// thread running the context (a FreeRTOS task through the pthread layer). Run under QEMU by the CI
// job esp-idf-net: an echo over lwIP's loopback interface, a timer and a wake-up of the reactor
// from another thread (the eventfd of ESP-IDF's VFS); with STDNET_ESP_TAPS_TLS (STDNET_ESP_ROUTE=taps),
// also TLS 1.3 through the TAPS layer with security_parameters (listen, initiate, a pinned
// certificate) on ESP-IDF's mbedTLS, the engine of that build (STDNET_TLS_ENGINE_ID=3); then the
// heap's low-water mark.
#include <stdnet/internet.hpp>
#include <stdnet/io_context.hpp>
#include <stdnet/preconnection.hpp>
#include <stdnet/scheduler.hpp>
#include <stdnet/senders.hpp>
#include <stdnet/socket.hpp>
#if defined(STDNET_ESP_TAPS_TLS)
#include <bootloader_random.h>
#include <stdnet/tls.hpp>

#include "fixtures.hpp"
#endif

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

#if defined(STDNET_ESP_TAPS_TLS)
#define ROUTE "taps"
#else
#define ROUTE "hosted"
#endif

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
    std::printf(ROUTE ": echo %u bytes, timer %" PRId64 " ms\n", static_cast<unsigned>(received), waited / 1000);
    return sent == message.size() && std::string_view(client_buf, received) == message && waited >= 50'000;
}

#if defined(STDNET_ESP_TAPS_TLS)
// A secure listener and a client that pins its certificate, over loopback: initiate() connects and runs the
// handshake, the listener delivers the connection once its handshake is complete, then a message each way
// and close_notify.
bool taps_tls() {
    namespace tls = stdnet::tls;
    // The default generator is esp_fill_random(), truly random only while an entropy source runs: this
    // program has no radio, so it turns on the SAR ADC's (which excludes the ADC meanwhile).
    bootloader_random_enable();
    struct entropy_off {
        ~entropy_off() { bootloader_random_disable(); }
    } disable_at_exit;
    net::io_context ctx;
    auto guard = ctx.make_work_guard();
    std::thread io([&] { ctx.run(); });
    struct joiner {
        net::io_context& ctx;
        std::thread& io;
        ~joiner() {
            ctx.stop();
            if (io.joinable()) io.join();
        }
    } join_on_exit{ctx, io};
    const auto identity = tls::credentials::from_pem(fixture_cert, fixture_key);
    net::listener l(ctx, net::preconnection(net::local_endpoint().with_address(net::ip::address_v4::loopback()),
                                            net::transport_properties::reliable_stream(),
                                            net::security_parameters{}.local_identity(identity).alpn({"http/1.1"})));
    const auto pin = tls::certificate::from_pem(fixture_cert);
    auto client_side = net::initiate(ctx.get_scheduler(),
                                     net::preconnection(net::remote_endpoint()
                                                            .with_address(net::ip::address_v4::loopback())
                                                            .with_port(l.local_port()),
                                                        net::transport_properties::reliable_stream(),
                                                        net::security_parameters{}.pinned_server_certificate({pin}).alpn({"http/1.1"})));
    const std::int64_t start = esp_timer_get_time();
    auto both = ex::sync_wait(ex::when_all(net::async_accept(l), std::move(client_side)));
    const std::int64_t elapsed = esp_timer_get_time() - start;
    if (!both) return false;
    auto& [server, client] = *both;
    char buf[32] = {};
    const std::string_view hello = "GET / over TAPS";
    auto exchanged = ex::sync_wait(ex::when_all(net::async_receive(server, net::buffer(buf)), net::async_send(client, net::buffer(hello))));
    const std::size_t received = exchanged ? std::get<0>(*exchanged) : 0;
    client.close(); // close_notify
    auto end = ex::sync_wait(net::async_receive(server, net::buffer(buf)));
    const bool ok = server.secure() && client.secure() && client.alpn() == "http/1.1" &&
                    std::string_view(buf, received) == hello && end && std::get<0>(*end) == 0;
    guard.reset();
    std::printf(ROUTE ": TAPS TLS 1.3 (mbedTLS) %s, handshake %" PRId64 " ms\n", ok ? "ok" : "FAILED", elapsed / 1000);
    return ok;
}
#else
bool taps_tls() { return true; }
#endif

} // namespace

extern "C" void app_main() {
    ESP_ERROR_CHECK(esp_netif_init()); // lwIP's task, and its loopback interface
    // stdnet runs on a std::thread (a pthread): stdexec's stop sources call std::this_thread::get_id(),
    // and ESP-IDF's pthread_self() aborts on a task that pthread did not create, as app_main's.
    bool ok = false;
    std::thread program([&] {
        try {
            ok = echo_and_timer() && taps_tls();
        } catch (const std::exception& e) {
            std::printf(ROUTE ": exception %s\n", e.what());
        }
    });
    program.join();
    std::printf(ROUTE ": %s, heap low-water %u bytes\n", ok ? "ok" : "FAILED",
                static_cast<unsigned>(heap_caps_get_minimum_free_size(MALLOC_CAP_8BIT)));
    std::printf("done\n");
    std::fflush(stdout);
    esp_restart(); // under QEMU with -no-reboot, the end of the run
}
