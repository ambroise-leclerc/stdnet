# SPDX-License-Identifier: Apache-2.0 WITH LLVM-exception
# The hosted stdnet (poll backend, stdexec) on ESP-IDF (#6): built and run under QEMU by the CI job
# esp-idf-net; docs/EMBEDDED.md §11 records the result.
cmake_minimum_required(VERSION 3.16)
include($ENV{IDF_PATH}/tools/cmake/project.cmake)
project(stdnet_hosted_esp)
