# SPDX-License-Identifier: Apache-2.0 WITH LLVM-exception
# The sockets backend of the embedded profile on ESP32 (#6): an ESP-IDF application that joins a Wi-Fi
# network (WIFI_SSID, WIFI_PASSWORD, set with `idf.py -D`) and serves the status page of
# embedded/examples/http_status_bsd.hpp on port 80, on the SDK's lwIP sockets. Built for esp32 and
# esp32c3 by the CI job `esp-idf`; not run (QEMU has no Wi-Fi).
cmake_minimum_required(VERSION 3.16)
include($ENV{IDF_PATH}/tools/cmake/project.cmake)
project(stdnet_net_esp)
