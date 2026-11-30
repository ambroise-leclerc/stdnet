# SPDX-License-Identifier: Apache-2.0 WITH LLVM-exception
# The built-in engine on RP2040 / RP2350 (#54): a pico-sdk application that runs a TLS 1.3
# handshake in memory and prints its time over the UART; the generator is the ROSC (pico_rand).
# Built by the CI job `pico-sdk` (PICO_SDK_PATH, PICO_BOARD); fixtures.hpp is generated first
# (tests/embedded/make_fixtures.py).
cmake_minimum_required(VERSION 3.13)
include($ENV{PICO_SDK_PATH}/external/pico_sdk_import.cmake)
project(stdnet_tls_pico C CXX ASM)
set(CMAKE_CXX_STANDARD 23)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
pico_sdk_init()

add_executable(stdnet_tls_pico main.cpp)
target_include_directories(stdnet_tls_pico PRIVATE ${CMAKE_CURRENT_LIST_DIR} ${CMAKE_CURRENT_LIST_DIR}/..
                                                   ${CMAKE_CURRENT_LIST_DIR}/../../../include)
# The handshake runs on core 1 with its own 16 KiB stack (main.cpp): core 0's main stack is in the
# 4 KiB SCRATCH_Y bank, about what the handshake alone needs.
target_compile_definitions(stdnet_tls_pico PRIVATE STDNET_USE_STDEXEC=0 PICO_STDIO_UART=1)
target_compile_options(stdnet_tls_pico PRIVATE -fno-exceptions -fno-rtti)
target_link_libraries(stdnet_tls_pico PRIVATE pico_stdlib pico_rand pico_multicore)
pico_enable_stdio_uart(stdnet_tls_pico 1)
pico_enable_stdio_usb(stdnet_tls_pico 0)
pico_add_extra_outputs(stdnet_tls_pico)
