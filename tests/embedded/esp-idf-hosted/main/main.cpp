// SPDX-License-Identifier: Apache-2.0 WITH LLVM-exception
// The hosted stdnet on ESP-IDF (#6, probe): its io_context with the poll backend and a sender run to
// completion. What fails to compile or link is the answer.
#include <stdnet/io_context.hpp>
#include <stdnet/senders.hpp>

extern "C" void app_main() {
    stdnet::io_context ctx;
    ctx.run_one();
}
