// SPI master for a W5500 module on the classic megaAVR parts (#1, #3): hardware SPI at F_CPU/2, chip
// select on the SS pin driven by hand, and a 1 ms tick on Timer1.
#pragma once

#if defined(__AVR_ATmega4809__) || defined(__AVR_AVR128DA48__) || defined(__AVR_AVR128DB48__)
#include "board_xmega.hpp"
#else
#include <avr/io.h>
#include <stdint.h>

#if defined(__AVR_ATmega2560__)
// SS = PB0, SCK = PB1, MOSI = PB2, MISO = PB3
inline constexpr uint8_t spi_ss = 0, spi_sck = 1, spi_mosi = 2;
#elif defined(__AVR_ATmega644P__) || defined(__AVR_ATmega1284P__)
// SS = PB4, MOSI = PB5, MISO = PB6, SCK = PB7
inline constexpr uint8_t spi_ss = 4, spi_mosi = 5, spi_sck = 7;
#elif defined(__AVR_ATmega328P__)
// SS = PB2, MOSI = PB3, MISO = PB4, SCK = PB5
inline constexpr uint8_t spi_ss = 2, spi_mosi = 3, spi_sck = 5;
#else
#error "unsupported part"
#endif

struct avr_spi {
    avr_spi() noexcept {
        DDRB |= static_cast<uint8_t>(1 << spi_ss | 1 << spi_mosi | 1 << spi_sck);
        PORTB |= static_cast<uint8_t>(1 << spi_ss);
        SPCR = static_cast<uint8_t>(1 << SPE | 1 << MSTR);
        SPSR = static_cast<uint8_t>(1 << SPI2X); // F_CPU / 2
    }
    void select() noexcept { PORTB &= static_cast<uint8_t>(~(1 << spi_ss)); }
    void deselect() noexcept { PORTB |= static_cast<uint8_t>(1 << spi_ss); }
    uint8_t transfer(uint8_t b) noexcept {
        SPDR = b;
        while (!(SPSR & (1 << SPIF))) {}
        return SPDR;
    }
};

// Timer1 in CTC mode, one compare interrupt per millisecond (F_CPU / 64 / 1000 counts): the interrupt
// handler of the program calls the context's tick().
#define BOARD_TICK_VECTOR TIMER1_COMPA_vect
inline void tick_acknowledge() noexcept {} // the compare interrupt clears its own flag
inline void timer_start_1ms() noexcept {
    TCCR1A = 0;
    TCCR1B = static_cast<uint8_t>(1 << WGM12 | 1 << CS11 | 1 << CS10);
    OCR1A = static_cast<uint16_t>(F_CPU / 64 / 1000 - 1);
    TIMSK1 = static_cast<uint8_t>(1 << OCIE1A);
}

#endif // classic megaAVR
