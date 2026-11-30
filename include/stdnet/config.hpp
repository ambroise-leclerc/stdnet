// stdnet -- an implementation of a C++29 <network> header, built on std::execution.
// SPDX-License-Identifier: Apache-2.0 WITH LLVM-exception
#pragma once

// Configuration (backend, inline depth, std::execution implementation, ...): see
// detail/config_macros.hpp and the generated <stdnet/config_site.hpp>.
#include "detail/config_macros.hpp"

// Selection of the std::execution implementation.
//
// The library is written against the C++26 sender/receiver protocol (P2300R10 as
// adopted into C++26). When the standard library provides it (__cpp_lib_senders),
// std::execution is used. Otherwise the NVIDIA reference implementation (stdexec)
// is used; it exposes the same names in namespace ::stdexec.
//
// Configure with -DSTDNET_USE_STDEXEC=ON to force stdexec even when <execution> has senders.

#if STDNET_USE_STDEXEC
// GCC 16 at -O3 reports -Wstringop-overflow inside stdexec's type-erased environment queries
// (__any.hpp, __any_allocator.hpp: "writing 32 bytes into a region of size 8") when its task
// scheduler is inlined into a large caller: a false positive of the middle end, in code that
// copies into storage sized for the object. The diagnostic follows the location of the reported
// statement, so it is silenced for stdexec's headers only; stdnet's own code keeps the warning.
#if defined(__GNUC__) && !defined(__clang__)
#pragma GCC diagnostic push
#pragma GCC diagnostic ignored "-Wstringop-overflow"
#endif
#include <stdexec/execution.hpp>
#include <exec/completion_behavior.hpp>
#if defined(__GNUC__) && !defined(__clang__)
#pragma GCC diagnostic pop
#endif
namespace stdnet::ex {
using namespace ::stdexec;
}
#else
#include <execution>
namespace stdnet::ex {
using namespace ::std::execution;
using ::std::stop_token;
using ::std::inplace_stop_token;
using ::std::never_stop_token;
using ::std::stoppable_token;
using ::std::unstoppable_token;
using ::std::stop_callback_for_t;
} // namespace stdnet::ex
#endif
