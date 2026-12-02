// SPI master for a W5500 module on the ATmega328P and the ATmega2560 (#1): hardware SPI at F_CPU/4,
// chip select on the SS pin driven by hand.
#pragma once

#include <avr/io.h>
#include <stdint.h>

#if defined(__AVR_ATmega2560__)
// SS = PB0, SCK = PB1, MOSI = PB2, MISO = PB3
inline constexpr uint8_t spi_ss = 0, spi_sck = 1, spi_mosi = 2;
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
