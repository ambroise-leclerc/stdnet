# SPDX-License-Identifier: Apache-2.0 WITH LLVM-exception
# Probe of #6: how far does the hosted stdnet (poll backend, stdexec) get when built with the ESP-IDF
# toolchain? The CI job `esp-idf` builds it with continue-on-error and prints what breaks;
# docs/EMBEDDED.md §11 records the result.
cmake_minimum_required(VERSION 3.16)
include($ENV{IDF_PATH}/tools/cmake/project.cmake)
project(stdnet_hosted_esp)
