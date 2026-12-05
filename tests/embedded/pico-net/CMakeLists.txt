# SPDX-License-Identifier: Apache-2.0 WITH LLVM-exception
# The network backends of the embedded profile on the RP2040 / RP2350 (#5): the W5500 echo server over
# SPI (all boards), and on the Pico W the same echo server over lwIP's raw API through the CYW43 Wi-Fi.
# Built by the CI job `pico-sdk` (PICO_SDK_PATH, PICO_BOARD). The W5500 wiring is the SDK's SPI0 default
# pins: MISO GP16, CS GP17, SCK GP18, MOSI GP19.
cmake_minimum_required(VERSION 3.13)
include($ENV{PICO_SDK_PATH}/external/pico_sdk_import.cmake)
project(stdnet_pico_net C CXX ASM)
set(CMAKE_CXX_STANDARD 23)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
pico_sdk_init()

set(EMBEDDED ${CMAKE_CURRENT_LIST_DIR}/../../../embedded)

function(stdnet_pico_app name source)
    add_executable(${name} ${source})
    target_include_directories(${name} PRIVATE ${CMAKE_CURRENT_LIST_DIR} ${EMBEDDED}/include)
    target_compile_options(${name} PRIVATE $<$<COMPILE_LANGUAGE:CXX>:-fno-exceptions -fno-rtti -fno-threadsafe-statics -Wall -Wextra>)
    pico_enable_stdio_uart(${name} 1)
    pico_enable_stdio_usb(${name} 0)
    pico_add_extra_outputs(${name})
endfunction()

stdnet_pico_app(stdnet_w5500_pico w5500_main.cpp)
target_link_libraries(stdnet_w5500_pico PRIVATE pico_stdlib hardware_spi)

if(PICO_BOARD STREQUAL "pico_w" OR PICO_BOARD STREQUAL "pico2_w")
    stdnet_pico_app(stdnet_lwip_picow lwip_main.cpp)
    target_compile_definitions(stdnet_lwip_picow PRIVATE WIFI_SSID="${WIFI_SSID}" WIFI_PASSWORD="${WIFI_PASSWORD}")
    target_link_libraries(stdnet_lwip_picow PRIVATE pico_stdlib pico_cyw43_arch_lwip_poll)
endif()
