// The echo server on an AVR with a W5500 module (#1). Built twice by tools/footprint.py:
// -DECHO_SENDERS for the sender version, -DECHO_CALLBACKS for the callback baseline.
#include <util/delay.h>

#include "board.hpp"

#if defined(ECHO_SENDERS)
#include "../echo_sender.hpp"
using echo_app = echo_sender::app<avr_spi>;
#elif defined(ECHO_CALLBACKS)
#include "../echo_callback.hpp"
using echo_app = echo_callback::app<avr_spi>;
#else
#error "define ECHO_SENDERS or ECHO_CALLBACKS"
#endif

int main() {
    static avr_spi spi;
    static echo_app app(spi);
    static const uint8_t mac[6] = {0x02, 0x00, 0x00, 0x00, 0x00, 0x01};
    static const uint8_t ip[4] = {192, 168, 1, 50}, gw[4] = {192, 168, 1, 1}, mask[4] = {255, 255, 255, 0};
    // The W5500 is ready about 150 ms after power-up (datasheet: PLL lock and reset): wait, and retry
    // while the chip does not answer with its version.
    _delay_ms(150);
    while (!app.begin(mac, ip, gw, mask)) _delay_ms(50);
    app.start();
    for (;;) app.poll();
}
