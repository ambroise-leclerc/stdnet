// SPDX-License-Identifier: Apache-2.0 WITH LLVM-exception
// [net.tls.default_engine] -- the engine of the TAPS layer and the default engine of tls::stream,
// selected by STDNET_TLS_ENGINE (CMake, <stdnet/config_site.hpp>): the built-in engine, OpenSSL or
// mbedTLS. The built-in engine stays available whatever the selection.
#pragma once

#include "engine.hpp"

#if STDNET_TLS_ENGINE_ID == 2
#include "openssl.hpp"
#elif STDNET_TLS_ENGINE_ID == 3
#include "mbedtls.hpp"
#endif

namespace stdnet::inline STDNET_CONFIG_NAMESPACE::tls {

#if STDNET_TLS_ENGINE_ID == 2
using default_engine = openssl_engine;
#elif STDNET_TLS_ENGINE_ID == 3
using default_engine = mbedtls_engine;
#else
using default_engine = builtin_engine;
#endif

static_assert(engine<default_engine>);

} // namespace stdnet::inline STDNET_CONFIG_NAMESPACE::tls
