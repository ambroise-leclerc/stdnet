// SPDX-License-Identifier: Apache-2.0 WITH LLVM-exception
// Mixing configurations (#34): this translation unit is built with another STDNET_INLINE_DEPTH than
// b.cpp. The stdnet types then live in another configuration namespace, so the call from b.cpp
// cannot resolve to this definition: the program must fail to link.
#include <network>

std::size_t pending(stdnet::io_context& ctx) { return ctx.outstanding_work(); }
