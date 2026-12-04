// SPDX-License-Identifier: Apache-2.0 WITH LLVM-exception
// The echo server over lwIP's raw API on a Pico W (#5): joins the Wi-Fi network (WIFI_SSID,
// WIFI_PASSWORD from the CMake command line), waits for the DHCP lease, then runs the sender program of
// embedded/examples/echo_lwip.hpp with cyw43_arch_poll() beside the context's poll().
#include <pico/cyw43_arch.h>
#include <pico/stdlib.h>

#include <cstdio>

#include "../../../embedded/examples/echo_lwip.hpp"

int main() {
    stdio_init_all();
    if (cyw43_arch_init() != 0) return 1;
    cyw43_arch_enable_sta_mode();
    if (cyw43_arch_wifi_connect_timeout_ms(WIFI_SSID, WIFI_PASSWORD, CYW43_AUTH_WPA2_AES_PSK, 30000) != 0) {
        std::printf("wifi: no connection\n");
        return 1;
    }
    static echo_lwip::app app;
    if (!app.start()) return 1;
    std::uint32_t last = to_ms_since_boot(get_absolute_time());
    for (;;) {
        cyw43_arch_poll();
        app.poll();
        const std::uint32_t now = to_ms_since_boot(get_absolute_time());
        for (; last != now; ++last) app.tick(); // a tick per millisecond
    }
}
