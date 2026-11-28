// SPDX-License-Identifier: Apache-2.0 WITH LLVM-exception
// [net.tls.trust] -- the trust-verification callable as the engines see it: a request and a
// type-erased verifier, without the sender machinery (<stdnet/tls/trust.hpp> provides it), so that
// an engine compiles where no io_context exists (bare-metal footprint builds, #33 phase 3).
#pragma once

#include "../detail/config_macros.hpp"

#include <cstddef>
#include <memory>
#include <span>
#include <string_view>
#include <type_traits>
#include <utility>

namespace stdnet::inline STDNET_CONFIG_NAMESPACE::tls {

// What a trust verification is given.
struct trust_request {
    std::string_view server_name;                             // the name the client asked for (may be empty)
    std::span<const std::span<const std::byte>> certificates; // DER, leaf first, as sent by the server
};

namespace detail {

// The handshake waiting for a trust decision (implemented by the adaptors, <stdnet/tls/trust.hpp>).
struct trust_target;

// A started verification: the connected sender, kept until the handshake operation ends.
struct trust_operation {
    virtual ~trust_operation() = default;
    virtual void start() noexcept = 0;
};

template <class Fn>
struct trust_model;

} // namespace detail

// A type-erased trust-verification callable: trust_request -> sender of bool. Cheap to copy.
// Constructing one from a callable needs <stdnet/tls/trust.hpp> (included by <network>).
class trust_verifier {
public:
    trust_verifier() = default; // empty: no verification

    template <class Fn>
        requires(!std::same_as<std::remove_cvref_t<Fn>, trust_verifier> && std::is_invocable_v<const std::decay_t<Fn>&, const trust_request&>)
    trust_verifier(Fn&& fn);

    explicit operator bool() const noexcept { return impl_ != nullptr; }

    // Implementation detail used by the adaptors: invokes the callable and connects its sender to
    // the target. Returns null if that failed (an exception, or no verifier): a rejection.
    std::unique_ptr<detail::trust_operation> connect(const trust_request& request, detail::trust_target& target) const noexcept {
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
        virtual std::unique_ptr<detail::trust_operation> connect(const trust_request&, detail::trust_target&) const = 0;
    };

private:
    std::shared_ptr<const interface> impl_;
};

} // namespace stdnet::inline STDNET_CONFIG_NAMESPACE::tls
