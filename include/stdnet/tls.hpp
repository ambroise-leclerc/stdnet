// SPDX-License-Identifier: Apache-2.0 WITH LLVM-exception
// <stdnet/tls.hpp> -- TLS 1.3 for stdnet (#33): error codes, credentials, the engine concept, the
// built-in engine (and the OpenSSL or mbedTLS engine when it is the configured one), and the
// tls::stream adaptor. Included by <network>; a program that never names TLS links none of it
// (everything is inline).
//
// The portable entry point is the TAPS layer: security_parameters on a preconnection
// (SPEC §9.1). tls::stream is a stdnet extension for the socket layer.
#pragma once

#include "detail/config_macros.hpp"
#include "version.hpp"

#include "tls/errc.hpp"
#include "tls/parameters.hpp"
#include "tls/session.hpp"
#include "tls/trust.hpp"

#if defined(STDNET_LIB_TLS)
#include "tls/credentials.hpp"
#include "tls/default_engine.hpp"
#include "tls/engine.hpp"
#include "tls/stream.hpp"
#include "tls/system_trust.hpp"
#endif

namespace stdnet::inline STDNET_CONFIG_NAMESPACE::tls {

#if defined(STDNET_LIB_TLS)
inline constexpr bool available = true;
#else
// Profile without TLS (STDNET_TLS_ENGINE=none, e.g. 8-bit AVR): the names stay declared so that
// the interface is the same everywhere, and using them is a compile-time error, never a silent
// fallback to cleartext. At run time security_parameters{} reports error::not_supported.
inline constexpr bool available = false;

enum class role { client, server };

class credentials {
public:
    credentials() = default;
    explicit operator bool() const noexcept { return false; }
    template <class... Args>
    static credentials from_pem(Args&&...) = delete;
    template <class... Args>
    static credentials from_der(Args&&...) = delete;
    template <class... Args>
    static credentials from_pem_files(Args&&...) = delete;
};

class certificate {
public:
    certificate() = default;
    explicit operator bool() const noexcept { return false; }
    template <class... Args>
    static certificate from_pem(Args&&...) = delete;
    template <class... Args>
    static certificate from_der(Args&&...) = delete;
    template <class... Args>
    static certificate all_from_pem(Args&&...) = delete;
    template <class... Args>
    static certificate all_from_pem_file(Args&&...) = delete;
};

namespace detail {
template <class T>
struct unavailable {
    static_assert(sizeof(T*) == 0, "TLS is not available in this configuration (STDNET_TLS_ENGINE=none)");
};
} // namespace detail

template <class... Args>
void system_trust_anchors(Args&&...) = delete;

class identity_challenge {
public:
    identity_challenge() = default;
    explicit operator bool() const noexcept { return false; }
};

struct named_identity {
    std::string server_name;
    credentials identity;
};

template <class Stream, class Engine = void>
class stream : detail::unavailable<Stream> {};

template <class... Args>
void async_handshake(Args&&...) = delete;
template <class... Args>
void async_shutdown(Args&&...) = delete;
#endif

} // namespace stdnet::inline STDNET_CONFIG_NAMESPACE::tls
