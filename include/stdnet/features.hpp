// SPDX-License-Identifier: Apache-2.0 WITH LLVM-exception
// [net.features] -- feature detection in code (#34).
//
// The constants mirror the STDNET_LIB_* macros of <stdnet/version.hpp>: the macro's value when
// the feature is available, 0 otherwise. Unlike the macros they are exported by the named module,
// so they work identically after `#include <network>` and after `import stdnet;`:
//
//   if constexpr (stdnet::lib_task != 0) { ... }   // inside a template
//   static_assert(stdnet::lib_taps >= 202611L);
//
// A feature that is absent keeps its declarations where possible, deleted or failing a
// static_assert when used (as C++26 freestanding-deleted items), so the interface is the same in
// every configuration and misuse is a compile-time error.
#pragma once

#include "version.hpp"

namespace stdnet::inline STDNET_CONFIG_NAMESPACE {

#if defined(STDNET_LIB_SOCKETS)
inline constexpr long lib_sockets = STDNET_LIB_SOCKETS;
#else
inline constexpr long lib_sockets = 0;
#endif

#if defined(STDNET_LIB_TAPS)
inline constexpr long lib_taps = STDNET_LIB_TAPS;
#else
inline constexpr long lib_taps = 0;
#endif

#if defined(STDNET_LIB_AS_EXPECTED)
inline constexpr long lib_as_expected = STDNET_LIB_AS_EXPECTED;
#else
inline constexpr long lib_as_expected = 0;
#endif

#if defined(STDNET_LIB_TASK)
inline constexpr long lib_task = STDNET_LIB_TASK;
#else
inline constexpr long lib_task = 0;
#endif

#if defined(STDNET_LIB_TLS)
inline constexpr long lib_tls = STDNET_LIB_TLS;
#else
inline constexpr long lib_tls = 0;
#endif

} // namespace stdnet::inline STDNET_CONFIG_NAMESPACE
