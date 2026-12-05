// SPDX-License-Identifier: Apache-2.0 WITH LLVM-exception
// The W5500 echo server of the embedded profile on an RP2040 / RP2350 (#5): the program of
// embedded/examples/echo_sender.hpp, unchanged, with the pico-sdk's SPI0 as the driver's Spi.
#include <hardware/gpio.h>
#include <hardware/spi.h>
#include <pico/stdlib.h>

#include "../../../embedded/examples/echo_sender.hpp"

namespace {

constexpr unsigned pin_miso = 16, pin_cs = 17, pin_sck = 18, pin_mosi = 19;

struct pico_spi {
    pico_spi() noexcept {
        spi_init(spi0, 20 * 1000 * 1000);
        gpio_set_function(pin_miso, GPIO_FUNC_SPI);
        gpio_set_function(pin_sck, GPIO_FUNC_SPI);
        gpio_set_function(pin_mosi, GPIO_FUNC_SPI);
        gpio_init(pin_cs);
        gpio_set_dir(pin_cs, GPIO_OUT);
        gpio_put(pin_cs, true);
    }
    void select() noexcept { gpio_put(pin_cs, false); }
    void deselect() noexcept { gpio_put(pin_cs, true); }
    std::uint8_t transfer(std::uint8_t b) noexcept {
        std::uint8_t in;
        spi_write_read_blocking(spi0, &b, &in, 1);
        return in;
    }
};

} // namespace

int main() {
    stdio_init_all();
    static pico_spi spi;
    static echo_sender::app<pico_spi> app(spi);
    static const std::uint8_t mac[6] = {0x02, 0x00, 0x00, 0x00, 0x00, 0x01};
    static const std::uint8_t ip[4] = {192, 168, 1, 50}, gw[4] = {192, 168, 1, 1}, mask[4] = {255, 255, 255, 0};
    sleep_ms(150); // the W5500 is ready about 150 ms after power-up
    while (!app.begin(mac, ip, gw, mask)) sleep_ms(50);
    app.start();
    for (;;) app.poll();
}
