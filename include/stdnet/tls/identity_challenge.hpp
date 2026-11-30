// SPDX-License-Identifier: Apache-2.0 WITH LLVM-exception
// [net.tls.identity] -- the TAPS identity-challenge callback (RFC 9622 §6.3.2) as the engines see
// it (#47): a request and a type-erased callable, without the sender machinery
// (<stdnet/tls/trust.hpp> provides it), so that an engine compiles where no io_context exists.
//
// When a server asks the client for a certificate (CertificateRequest), a client given an
// identity challenge asks the application which identity to present:
//
//   tls::identity_challenge pick = [&](const tls::identity_request& r) {
//       return ex::just(store.credentials_for(r.server_name, r.certificate_authorities));
//   };                                                     // any sender of tls::credentials
//
// The sender completes with the credentials to present, or empty credentials for none (the
// client then sends an empty Certificate, which the server may refuse). set_error presents none;
// set_stopped stops the handshake (handshake_timeout when its deadline requested it). The request
// and its views stay valid until the sender completes. Without a challenge, a client presents its
// local identity, if it has one.
#pragma once

#include "credentials.hpp"
#include "parameters.hpp"

#include <memory>
#include <span>
#include <string_view>
#include <type_traits>
#include <utility>

namespace stdnet::inline STDNET_CONFIG_NAMESPACE::tls {

// What an identity challenge is given.
struct identity_request {
    std::string_view server_name;                                        // the name the client asked for
    std::span<const signature_scheme> signature_algorithms;              // what the server accepts
    std::span<const std::span<const std::byte>> certificate_authorities; // DER names, often empty
};

namespace detail {

// The handshake waiting for an identity (implemented by the adaptors, <stdnet/tls/trust.hpp>).
struct identity_target;

// A started challenge: the connected sender, kept until the handshake operation ends.
struct identity_operation {
    virtual ~identity_operation() = default;
    virtual void start() noexcept = 0;
};

template <class Fn>
struct identity_model;

} // namespace detail

// A type-erased identity-challenge callable: identity_request -> sender of credentials.
class identity_challenge {
public:
    identity_challenge() = default; // empty: the local identity, if any

    template <class Fn>
        requires(!std::same_as<std::remove_cvref_t<Fn>, identity_challenge> &&
                 std::is_invocable_v<const std::decay_t<Fn>&, const identity_request&>)
    identity_challenge(Fn&& fn);

    explicit operator bool() const noexcept { return impl_ != nullptr; }

    // Implementation detail used by the adaptors: null if the callable threw (no identity).
    std::unique_ptr<detail::identity_operation> connect(const identity_request& request, detail::identity_target& target) const noexcept {
        if (!impl_) return nullptr;
#if defined(__cpp_exceptions) || defined(_CPPUNWIND)
        try {
            return impl_->connect(request, target);
        } catch (...) {
            return nullptr;
        }
#else
        return impl_->connect(request, target);
#endif
    }

    struct interface {
        virtual ~interface() = default;
        virtual std::unique_ptr<detail::identity_operation> connect(const identity_request&, detail::identity_target&) const = 0;
    };

private:
    std::shared_ptr<const interface> impl_;
};

} // namespace stdnet::inline STDNET_CONFIG_NAMESPACE::tls
