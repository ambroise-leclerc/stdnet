// SPDX-License-Identifier: Apache-2.0 WITH LLVM-exception
// ARM semihosting (QEMU -semihosting-config enable=on): text output and exit status.
#pragma once

#include <cstddef>
#include <cstdint>

namespace embedded {

inline int semihost(int operation, const void* argument) {
    register int r0 asm("r0") = operation;
    register const void* r1 asm("r1") = argument;
    asm volatile("bkpt 0xab" : "+r"(r0) : "r"(r1) : "memory");
    return r0;
}

inline void print(const char* text) { semihost(0x04, text); } // SYS_WRITE0

inline void write(const char* data, std::size_t size) {
    const std::uintptr_t block[3] = {1, reinterpret_cast<std::uintptr_t>(data), size}; // stdout
    semihost(0x05, block);                                                              // SYS_WRITE
}

inline void print_number(const char* label, std::size_t value) {
    char text[64];
    std::size_t n = 0;
    while (*label) text[n++] = *label++;
    char digits[24];
    std::size_t d = 0;
    do digits[d++] = static_cast<char>('0' + value % 10);
    while ((value /= 10) != 0);
    while (d) text[n++] = digits[--d];
    text[n++] = '\n';
    text[n] = 0;
    print(text);
}

// SYS_EXIT: ApplicationExit (status 0) or RunTimeErrorUnknown (QEMU exits with 1).
[[noreturn]] inline void exit(int code) {
    for (;;) semihost(0x18, reinterpret_cast<const void*>(code == 0 ? 0x20026 : 0x20023));
}

} // namespace embedded
