// SPDX-License-Identifier: Apache-2.0 WITH LLVM-exception
// The built-in engine on RP2040 / RP2350 (#54): one TLS 1.3 handshake in memory
// (tests/embedded/handshake.hpp), timed over the UART. The generator is pico_rand, seeded from the
// ROSC (and the TRNG on RP2350): engine_config::random is where a device plugs its entropy. With
// STDNET_PICO_MBEDTLS (the target stdnet_tls_pico_mbedtls), the mbedTLS engine on pico-sdk's mbedTLS
// (3.6.6, configured by mbedtls_config.h), whose buffers come from the heap.
//
// The handshake needs about 4 KiB of stack, as much as the SCRATCH_Y bank that holds core 0's main
// stack: it runs on core 1, on a 16 KiB stack in main RAM, and core 0 prints its result.
#include "handshake.hpp"
#include "fixtures.hpp"

#if defined(STDNET_PICO_MBEDTLS)
#include <stdnet/tls/mbedtls.hpp>
#include <malloc.h>
#endif

#include <pico/multicore.h>
#include <pico/rand.h>
#include <pico/stdlib.h>

#include <cstdio>

namespace {

bool rosc_random(std::span<std::byte> out) noexcept {
    for (std::size_t i = 0; i < out.size(); i += 4) {
        const std::uint32_t word = get_rand_32();
        for (std::size_t j = 0; j != 4 && i + j < out.size(); ++j) out[i + j] = static_cast<std::byte>(word >> (8 * j));
    }
    return true;
}

#if defined(STDNET_PICO_MBEDTLS)
using engine = stdnet::tls::mbedtls_engine; // its records and contexts are on the heap
constexpr const char* name = "mbedtls";
#else
// The default limits (16 KiB records): two engines take about 150 KiB of the RP2040's 264 KiB.
using engine = stdnet::tls::builtin_engine;
constexpr const char* name = "built-in";
#endif
alignas(8) unsigned char client_storage[sizeof(engine)];
alignas(8) unsigned char server_storage[sizeof(engine)];
std::uint32_t core1_stack[16 * 1024 / sizeof(std::uint32_t)];

void handshake_on_core1() {
    const absolute_time_t start = get_absolute_time();
    const int result = embedded_tls::handshake_in_memory<engine>(fixture_cert, fixture_key, &rosc_random, client_storage, server_storage);
    const auto elapsed_ms = static_cast<std::uint32_t>(absolute_time_diff_us(start, get_absolute_time()) / 1000);
    multicore_fifo_push_blocking(static_cast<std::uint32_t>(result));
    multicore_fifo_push_blocking(elapsed_ms);
}

} // namespace

int main() {
    stdio_init_all();
    multicore_launch_core1_with_stack(&handshake_on_core1, core1_stack, sizeof(core1_stack));
    const auto result = static_cast<int>(multicore_fifo_pop_blocking());
    const std::uint32_t elapsed_ms = multicore_fifo_pop_blocking();
    std::printf("%s: %s (code %d), %lu ms for both sides, engine %u bytes\n", name, result == 0 ? "handshake ok" : "FAILED", result,
                static_cast<unsigned long>(elapsed_ms), static_cast<unsigned>(sizeof(engine)));
#if defined(STDNET_PICO_MBEDTLS)
    std::printf("mbedtls: heap in use at the end %u bytes\n", static_cast<unsigned>(mallinfo().uordblks));
#endif
    std::printf("done\n");
    for (;;) tight_loop_contents();
}
