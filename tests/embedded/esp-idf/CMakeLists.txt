# SPDX-License-Identifier: Apache-2.0 WITH LLVM-exception
# The built-in and the mbedTLS engines on ESP32 (#54): an ESP-IDF application that runs a TLS 1.3
# handshake in memory with each engine and prints its time, the RAM of the engines and the heap
# low-water mark. Built for esp32 (Xtensa) and esp32c3 (RISC-V) by the CI job `esp-idf`, and run
# under Espressif's QEMU; main/fixtures.hpp is generated first (tests/embedded/make_fixtures.py).
cmake_minimum_required(VERSION 3.16)
include($ENV{IDF_PATH}/tools/cmake/project.cmake)
project(stdnet_tls_esp)
