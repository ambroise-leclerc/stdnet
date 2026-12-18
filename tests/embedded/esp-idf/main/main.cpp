// SPDX-License-Identifier: Apache-2.0 WITH LLVM-exception
// The built-in and the mbedTLS engines on ESP32 (#54): one TLS 1.3 handshake in memory per engine
// (tests/embedded/handshake.hpp), timed, with the engines' RAM and the heap low-water mark. The
// generator is the ESP32's hardware RNG (esp_fill_random); the mbedTLS engine runs on ESP-IDF's
// mbedTLS (3.6, hardware AES and SHA where the chip has them).
// Then TLS over lwIP's sockets (#6): the status page over TLS (embedded/examples/https_status_bsd.hpp)
// and a client stream of stdnet_embedded/tls.hpp, over the loopback interface, per engine.
#include "handshake.hpp"
#include "fixtures.hpp"

#include <stdnet/tls/mbedtls.hpp>
#include <stdnet_embedded/tls.hpp>

#include "https_status_bsd.hpp"

#include <esp_heap_caps.h>
#include <esp_netif.h>
#include <esp_random.h>
#include <esp_system.h>
#include <esp_timer.h>
#include <freertos/FreeRTOS.h>
#include <freertos/task.h>

#include <cinttypes>
#include <cstdio>
#include <cstring>
#include <memory>
#include <string_view>

namespace {

bool hardware_random(std::span<std::byte> out) noexcept {
    esp_fill_random(out.data(), out.size());
    return true;
}

template <class Engine>
void measure(const char* name) {
    void* client = heap_caps_malloc(sizeof(Engine), MALLOC_CAP_8BIT);
    void* server = heap_caps_malloc(sizeof(Engine), MALLOC_CAP_8BIT);
    if (!client || !server) {
        std::printf("%s: not enough RAM for two engines of %u bytes\n", name, static_cast<unsigned>(sizeof(Engine)));
        heap_caps_free(client);
        heap_caps_free(server);
        return;
    }
    const std::int64_t start = esp_timer_get_time();
    const int result = embedded_tls::handshake_in_memory<Engine>(fixture_cert, fixture_key, &hardware_random, client, server);
    const std::int64_t elapsed = esp_timer_get_time() - start;
    heap_caps_free(client);
    heap_caps_free(server);
    std::printf("%s: %s (code %d), %" PRId64 " ms for both sides, engine %u bytes, heap low-water %u bytes\n", name,
                result == 0 ? "handshake ok" : "FAILED", result, elapsed / 1000, static_cast<unsigned>(sizeof(Engine)),
                static_cast<unsigned>(heap_caps_get_minimum_free_size(MALLOC_CAP_8BIT)));
}

namespace sk = stdnet::embedded;
namespace bs = stdnet::embedded::bsd;
namespace et = stdnet::embedded::tls;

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

// GET / from the status page over TLS on 127.0.0.1, with a client stream on its own context: the
// handshake's time on the emulated chip, and whether the page came back whole.
template <class Engine>
void over_sockets(const char* name) {
    std::error_code ec;
    auto server_config = std::make_shared<stdnet::tls::engine_config>();
    server_config->identity = stdnet::tls::credentials::from_pem(fixture_cert, fixture_key, ec);
    server_config->random = &hardware_random;
    auto client_config = std::make_shared<stdnet::tls::engine_config>();
    client_config->pinned_certificates.push_back(stdnet::tls::certificate::from_pem(fixture_cert, ec));
    client_config->server_name = "localhost";
    client_config->random = &hardware_random;
    using stream = et::stream<Engine, bs::context, bs::connection>;
    auto app = std::make_unique<https_status_bsd::app<Engine>>(server_config);
    bs::context cctx;
    bs::connection sock;
    if (ec || !app->start(0)) {
        std::printf("%s over sockets: FAILED to listen\n", name);
        return;
    }
    auto run = [&](const outcome& o) {
        for (int i = 0; i != 200000 && !o.done; ++i)
            if (app->poll() + cctx.poll() == 0) vTaskDelay(1);
        return o.ok;
    };
    outcome connected, handshake, sent;
    auto con = sk::connect(bs::async_connect(cctx, sock, 0x7F000001u, app->port()), outcome_receiver{&connected});
    con.start();
    bool ok = run(connected);
    auto client = std::make_unique<stream>(cctx, sock, client_config, stdnet::tls::role::client);
    const std::int64_t start = esp_timer_get_time();
    auto hs = sk::connect(et::async_handshake(*client), outcome_receiver{&handshake});
    hs.start();
    ok = ok && run(handshake);
    const std::int64_t elapsed = esp_timer_get_time() - start;
    static constexpr std::string_view request = "GET / HTTP/1.0\r\n\r\n";
    auto snd = sk::connect(et::async_send(*client, reinterpret_cast<const std::uint8_t*>(request.data()),
                                          static_cast<std::uint16_t>(request.size())),
                           outcome_receiver{&sent});
    if (ok) snd.start();
    ok = ok && run(sent);
    char page[160];
    std::size_t got = 0;
    for (bool more = ok; more;) {
        std::uint8_t in[64];
        outcome part;
        auto r = sk::connect(et::async_receive(*client, in, sizeof in), outcome_receiver{&part});
        r.start();
        more = run(part) && part.n != 0 && got + part.n <= sizeof page; // 0: close_notify
        if (more) {
            std::memcpy(page + got, in, part.n);
            got += part.n;
        }
    }
    ok = ok && std::string_view(page, got).starts_with("HTTP/1.0 200 OK") && app->served() == 1;
    if (sock.fd >= 0) ::close(sock.fd);
    std::printf("%s over sockets: %s, handshake %" PRId64 " ms, page %u bytes, heap low-water %u bytes\n", name,
                ok ? "ok" : "FAILED", elapsed / 1000, static_cast<unsigned>(got),
                static_cast<unsigned>(heap_caps_get_minimum_free_size(MALLOC_CAP_8BIT)));
}

} // namespace

extern "C" void app_main() {
    measure<stdnet::tls::builtin_engine>("built-in");
    measure<stdnet::tls::mbedtls_engine>("mbedtls");
    ESP_ERROR_CHECK(esp_netif_init()); // lwIP's task, and its loopback interface
    // Two engines of the default limits (75 KiB each) do not fit beside lwIP in the ESP32's heap regions:
    // the server and the client of this test use the reduced limits a part would choose (docs/TLS.md).
    over_sockets<stdnet::tls::basic_builtin_engine<4096, 4096>>("built-in (4 KiB records)");
    over_sockets<stdnet::tls::mbedtls_engine>("mbedtls");
    std::printf("done\n");
    std::fflush(stdout);
    esp_restart(); // under QEMU with -no-reboot, the end of the run
}
