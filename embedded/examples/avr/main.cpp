// The examples of the embedded profile on an AVR with a W5500 module (#1, #3). Built by
// tools/footprint.py with one of: -DECHO_SENDERS (the echo server with senders), -DECHO_CALLBACKS (the
// callback baseline), -DHTTP_STATUS (a status page on port 80), -DHTTP_CLIENT (resolves a name, connects
// to port 80, every ten seconds).
#include <avr/interrupt.h>
#include <util/delay.h>

#include "board.hpp"

#if defined(ECHO_SENDERS)
#include "../echo_sender.hpp"
using example_app = echo_sender::app<avr_spi>;
#elif defined(ECHO_CALLBACKS)
#include "../echo_callback.hpp"
using example_app = echo_callback::app<avr_spi>;
#elif defined(HTTP_STATUS)
#include "../http_status.hpp"
using example_app = http_status::app<avr_spi>;
#elif defined(HTTP_CLIENT)
#include "../http_client.hpp"
using example_app = http_client::app<avr_spi>;
#else
#error "define ECHO_SENDERS, ECHO_CALLBACKS, HTTP_STATUS or HTTP_CLIENT"
#endif

#if defined(HTTP_STATUS) || defined(HTTP_CLIENT)
static example_app* running;
ISR(BOARD_TICK_VECTOR) {
    tick_acknowledge();
    running->tick();
}
#endif

int main() {
    static avr_spi spi;
#if defined(HTTP_CLIENT)
    static const uint8_t dns_server[4] = {192, 168, 1, 1};
    static example_app app(spi, "example.org", dns_server);
#else
    static example_app app(spi);
#endif
    static const uint8_t mac[6] = {0x02, 0x00, 0x00, 0x00, 0x00, 0x01};
    static const uint8_t ip[4] = {192, 168, 1, 50}, gw[4] = {192, 168, 1, 1}, mask[4] = {255, 255, 255, 0};
    // The W5500 is ready about 150 ms after power-up (datasheet: PLL lock and reset): wait, and retry
    // while the chip does not answer with its version.
    _delay_ms(150);
    while (!app.begin(mac, ip, gw, mask)) _delay_ms(50);
#if defined(HTTP_STATUS) || defined(HTTP_CLIENT)
    running = &app;
    timer_start_1ms();
    sei();
#endif
    app.start();
    for (;;) app.poll();
}
