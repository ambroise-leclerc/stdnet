// SPDX-License-Identifier: Apache-2.0 WITH LLVM-exception
// Bare-metal start-up for the Cortex-M builds of tests/embedded (#33 phase 3): vector table,
// .data/.bss initialisation, a painted stack (to measure its peak use), C++ constructors, and
// semihosting for the output and the exit status (QEMU: -semihosting-config enable=on).
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <sys/time.h>

#include "semihosting.hpp"

extern "C" {
extern std::uint32_t __stack_top[], __stack_limit[], __data_load[], __data_start[], __data_end[], __bss_start[], __bss_end[];
int main();
void __libc_init_array();

constexpr std::uint32_t stack_paint = 0x5a5aa5a5;

// Bytes of the stack written since reset (the painted words that changed).
std::size_t embedded_stack_peak() {
    const std::uint32_t* p = __stack_limit;
    while (p != __stack_top && *p == stack_paint) ++p;
    return static_cast<std::size_t>(reinterpret_cast<const char*>(__stack_top) - reinterpret_cast<const char*>(p));
}

[[noreturn]] [[gnu::naked]] void reset_handler() {
    asm volatile("ldr r0, =__stack_top\n mov sp, r0\n bl embedded_start\n b .\n");
}

[[noreturn]] [[gnu::used]] void embedded_start() {
    std::memcpy(__data_start, __data_load, static_cast<std::size_t>(reinterpret_cast<char*>(__data_end) - reinterpret_cast<char*>(__data_start)));
    std::memset(__bss_start, 0, static_cast<std::size_t>(reinterpret_cast<char*>(__bss_end) - reinterpret_cast<char*>(__bss_start)));
    // Paint the stack below the current frame.
    std::uint32_t* sp;
    asm volatile("mov %0, sp" : "=r"(sp));
    for (std::uint32_t* p = __stack_limit; p < sp - 16; ++p) *p = stack_paint;
    __libc_init_array();
    embedded::exit(main());
}

[[noreturn]] void fault_handler() {
    embedded::print("fault\n");
    embedded::exit(3);
}

[[gnu::section(".vectors"), gnu::used]] void (*const vectors[16])() = {
    reinterpret_cast<void (*)()>(__stack_top), reset_handler, fault_handler, fault_handler, fault_handler,
    fault_handler, fault_handler, nullptr, nullptr, nullptr, nullptr, fault_handler, fault_handler, nullptr,
    fault_handler, fault_handler};

// newlib-nano system calls: a heap between the end of .bss and the stack, no files.
void* _sbrk(std::ptrdiff_t increment) {
    extern char end[];
    static char* brk = end;
    char* previous = brk;
    if (brk + increment > reinterpret_cast<char*>(__stack_limit)) return reinterpret_cast<void*>(-1);
    brk += increment;
    return previous;
}
int _write(int, const char* data, int size) {
    embedded::write(data, static_cast<std::size_t>(size));
    return size;
}
int _read(int, char*, int) { return 0; }
int _close(int) { return -1; }
int _lseek(int, int, int) { return 0; }
int _fstat(int, void*) { return -1; }
int _isatty(int) { return 1; }
int _getpid() { return 1; }
// std::chrono::system_clock (the session cache's ticket ages, #46). A device backs it with its RTC
// or SNTP; QEMU has neither: the epoch, which is enough for the footprint and the traces.
int _gettimeofday(timeval* now, void*) {
    if (now) *now = timeval{};
    return 0;
}
int _kill(int, int) { return -1; }
[[noreturn]] void _exit(int code) { embedded::exit(code); }
void _init() {} // -nostartfiles: no crti.o
void _fini() {}
void* __dso_handle = nullptr; // static destructors registered with __cxa_atexit (never run)
}
