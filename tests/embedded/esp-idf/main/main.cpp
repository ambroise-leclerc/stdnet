// SPDX-License-Identifier: Apache-2.0 WITH LLVM-exception
// The built-in and the mbedTLS engines on ESP32 (#54): one TLS 1.3 handshake in memory per engine
// (tests/embedded/handshake.hpp), timed, with the engines' RAM and the heap low-water mark. The
// generator is the ESP32's hardware RNG (esp_fill_random); the mbedTLS engine runs on ESP-IDF's
// mbedTLS (3.6, hardware AES and SHA where the chip has them).
#include "handshake.hpp"
#include "fixtures.hpp"

#include <stdnet/tls/mbedtls.hpp>

#include <esp_heap_caps.h>
#include <esp_random.h>
#include <esp_system.h>
#include <esp_timer.h>

#include <cinttypes>
#include <cstdio>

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

} // namespace

extern "C" void app_main() {
    measure<stdnet::tls::builtin_engine>("built-in");
    measure<stdnet::tls::mbedtls_engine>("mbedtls");
    std::printf("done\n");
    std::fflush(stdout);
    esp_restart(); // under QEMU with -no-reboot, the end of the run
}
