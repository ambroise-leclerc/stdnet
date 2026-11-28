// SPDX-License-Identifier: Apache-2.0 WITH LLVM-exception
// <stdnet/version.hpp> -- feature-test macros of stdnet, the analogue of <version> (#34).
//
// Macro-only: it declares nothing, so it can be included next to `import stdnet;` (named modules
// never export macros, P2465R3) and imported as a header unit (P2654R1 §4.1.1). The values follow
// SD-6: the year and month the feature reached its current form, never 0/1. A macro is absent
// when the feature is not available in this configuration. The same values are available in code
// as `inline constexpr long stdnet::lib_<feature>` (<stdnet/features.hpp>, exported by the module),
// 0 when the feature is absent.
//
//   STDNET_LIB_SOCKETS      socket layer (P2762 shape): sockets, acceptors, socket senders
//   STDNET_LIB_TAPS         connection layer (TAPS): preconnection, initiate, listen, connection
//   STDNET_LIB_AS_EXPECTED  the `as_expected` adaptor (needs <expected>)
//   STDNET_LIB_TASK         stdnet::task, a std::execution::task bound to an io_context
//   STDNET_LIB_TLS          TLS 1.3 (built-in engine): security_parameters{}, tls::stream (#33)
//
// In the standard these would be __cpp_lib_net_<feature> in <version>.
#pragma once

#include "detail/config_macros.hpp"

#define STDNET_LIB_SOCKETS 202611L
#define STDNET_LIB_TAPS 202611L

#if defined(__cpp_lib_expected)
#define STDNET_LIB_AS_EXPECTED 202611L
#endif

#if STDNET_USE_STDEXEC
#define STDNET_LIB_TASK 202611L
#endif

#if STDNET_TLS_ENGINE_ID != 0
#define STDNET_LIB_TLS 202612L
#endif
