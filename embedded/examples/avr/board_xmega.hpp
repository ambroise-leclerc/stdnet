// The board layer of the megaAVR 0-series (ATmega4809) and the AVR Dx (AVR128DA48/DB48) for a W5500
// module (#4): SPI0 on its default pins (PA4 MOSI, PA5 MISO, PA6 SCK) with PA7 as chip select driven by
// hand, a 16 MHz system clock, and a 1 ms tick on TCB0. The peripherals are the new blocks (SPI0.CTRLA,
// PORTMUX, TCB), not the classic SPCR/TCCR1; the W5500 context above this layer is the same.
// The SPI instance, the pins and the timer are the same on both families; the clock setup differs.
#pragma once

#include <avr/cpufunc.h>
#include <avr/io.h>
#include <stdint.h>

#if !defined(F_CPU) || F_CPU != 16000000UL
#error "the board layer runs the part at 16 MHz"
#endif

// The system clock at 16 MHz, from the internal oscillator: a protected write (CCP) to the register that
// selects it. On the 0-series the prescaler of the 20 MHz oscillator is switched off (the fuse OSCCFG
// must select 16 MHz); on the Dx the high-frequency oscillator is set to 16 MHz.
inline void clock_16mhz() noexcept {
#if defined(__AVR_ATmega4809__)
    _PROTECTED_WRITE(CLKCTRL.MCLKCTRLB, 0);
#else
    _PROTECTED_WRITE(CLKCTRL.OSCHFCTRLA, CLKCTRL_FRQSEL_16M_gc);
    _PROTECTED_WRITE(CLKCTRL.MCLKCTRLB, 0); // no prescaler (the reset state on the Dx, written so that it does not depend on it)
    while (!(CLKCTRL.MCLKSTATUS & CLKCTRL_OSCHFS_bm)) {}
#endif
}

inline constexpr uint8_t spi_ss_bm = PIN7_bm, spi_mosi_bm = PIN4_bm, spi_sck_bm = PIN6_bm;

struct avr_spi {
    avr_spi() noexcept {
        clock_16mhz();
        PORTA.DIRSET = static_cast<uint8_t>(spi_ss_bm | spi_mosi_bm | spi_sck_bm);
        PORTA.OUTSET = spi_ss_bm;
        SPI0.CTRLB = SPI_SSD_bm; // the SS pin is a plain output: it does not switch the SPI to slave mode
        SPI0.CTRLA = static_cast<uint8_t>(SPI_MASTER_bm | SPI_CLK2X_bm | SPI_PRESC_DIV4_gc | SPI_ENABLE_bm); // F_CPU / 2
    }
    void select() noexcept { PORTA.OUTCLR = spi_ss_bm; }
    void deselect() noexcept { PORTA.OUTSET = spi_ss_bm; }
    uint8_t transfer(uint8_t b) noexcept {
        SPI0.DATA = b;
        while (!(SPI0.INTFLAGS & SPI_IF_bm)) {}
        return SPI0.DATA;
    }
};

// TCB0 in periodic interrupt mode on CLK_PER / 2: one capture interrupt per millisecond. The handler
// (TCB0_INT_vect) calls the context's tick() and calls tick_acknowledge() first.
#define BOARD_TICK_VECTOR TCB0_INT_vect
inline void timer_start_1ms() noexcept {
    TCB0.CTRLB = TCB_CNTMODE_INT_gc;
    TCB0.CCMP = static_cast<uint16_t>(F_CPU / 2 / 1000 - 1);
    TCB0.INTCTRL = TCB_CAPT_bm;
#if defined(__AVR_ATmega4809__)
    TCB0.CTRLA = static_cast<uint8_t>(TCB_CLKSEL_CLKDIV2_gc | TCB_ENABLE_bm);
#else
    TCB0.CTRLA = static_cast<uint8_t>(TCB_CLKSEL_DIV2_gc | TCB_ENABLE_bm);
#endif
}
inline void tick_acknowledge() noexcept { TCB0.INTFLAGS = TCB_CAPT_bm; }
