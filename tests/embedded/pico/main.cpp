// SPDX-License-Identifier: Apache-2.0 WITH LLVM-exception
// The built-in engine on RP2040 / RP2350 (#54): one TLS 1.3 handshake in memory
// (tests/embedded/handshake.hpp), timed over the UART. The generator is pico_rand, seeded from the
// ROSC (and the TRNG on RP2350): engine_config::random is where a device plugs its entropy.
#include "handshake.hpp"
#include "fixtures.hpp"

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

// The default limits (16 KiB records): two engines take about 150 KiB of the RP2040's 264 KiB.
using engine = stdnet::tls::builtin_engine;
alignas(8) unsigned char client_storage[sizeof(engine)];
alignas(8) unsigned char server_storage[sizeof(engine)];

} // namespace

int main() {
    stdio_init_all();
    const absolute_time_t start = get_absolute_time();
    const int result = embedded_tls::handshake_in_memory<engine>(fixture_cert, fixture_key, &rosc_random, client_storage, server_storage);
    const std::int64_t elapsed = absolute_time_diff_us(start, get_absolute_time());
    std::printf("built-in: %s (code %d), %lld ms for both sides, engine %u bytes\n", result == 0 ? "handshake ok" : "FAILED", result,
                static_cast<long long>(elapsed / 1000), static_cast<unsigned>(sizeof(engine)));
    std::printf("done\n");
    for (;;) tight_loop_contents();
}
