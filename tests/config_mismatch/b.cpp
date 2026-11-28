// SPDX-License-Identifier: Apache-2.0 WITH LLVM-exception
// See a.cpp. Built with the configuration of the build (config_site.hpp).
#include <network>

std::size_t pending(stdnet::io_context& ctx);

int main() {
    stdnet::io_context ctx;
    return static_cast<int>(pending(ctx));
}
