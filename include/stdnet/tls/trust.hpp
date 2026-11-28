// SPDX-License-Identifier: Apache-2.0 WITH LLVM-exception
// [net.tls.trust] -- the TAPS trust-verification callback (RFC 9622 §6.3), as a sender (SPEC §10.4).
//
// A client handshake asks the application whether to trust the server once the server has proved
// that it holds the key of its leaf certificate (CertificateVerify) and its Finished message has
// been checked:
//
//   tls::trust_verifier v = [](const tls::trust_request& r) {
//       return ex::just(my_policy(r.server_name, r.certificates));   // any sender of bool
//   };
//
// The callable returns a sender completing with set_value(bool): true accepts the server, false
// rejects it (alert certificate_unknown). set_error is a rejection. set_stopped stops the handshake
// (with tls::errc::handshake_timeout when the handshake deadline requested it). The sender runs
// with a stop token and the io_context's scheduler in its environment; the request (and its
// views) stays valid until it completes, so the sender may refer to it. The callable may be
// invoked concurrently by several handshakes.
#pragma once

#include "../config.hpp"
#include "../scheduler.hpp"

#include <cstddef>
#include <exception>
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

// The handshake waiting for a trust decision (implemented by the adaptors).
struct trust_target {
    virtual void trust_value(bool accepted) noexcept = 0;
    virtual void trust_stopped() noexcept = 0;
    virtual ex::inplace_stop_token trust_stop_token() const noexcept = 0;
    virtual io_context& trust_context() const noexcept = 0;

protected:
    ~trust_target() = default;
};

// A started verification: the connected sender, kept until the handshake operation ends.
struct trust_operation {
    virtual ~trust_operation() = default;
    virtual void start() noexcept = 0;
};

struct trust_env {
    trust_target* target;
    ex::inplace_stop_token query(ex::get_stop_token_t) const noexcept { return target->trust_stop_token(); }
    io_context::scheduler_type query(ex::get_scheduler_t) const noexcept { return target->trust_context().get_scheduler(); }
};

struct trust_receiver {
    using receiver_concept = ex::receiver_t;
    trust_target* target;
    void set_value(bool accepted) && noexcept { target->trust_value(accepted); }
    template <class E>
    void set_error(E&&) && noexcept {
        target->trust_value(false);
    }
    void set_stopped() && noexcept { target->trust_stopped(); }
    trust_env get_env() const noexcept { return {target}; }
};

} // namespace detail

// A type-erased trust-verification callable: trust_request -> sender of bool. Cheap to copy.
class trust_verifier {
public:
    trust_verifier() = default; // empty: no verification

    template <class Fn>
        requires(!std::same_as<std::remove_cvref_t<Fn>, trust_verifier> && std::is_invocable_v<const std::decay_t<Fn>&, const trust_request&>)
    trust_verifier(Fn&& fn) : impl_(std::make_shared<const model<std::decay_t<Fn>>>(std::forward<Fn>(fn))) {}

    explicit operator bool() const noexcept { return impl_ != nullptr; }

    // Implementation detail used by the adaptors: invokes the callable and connects its sender to
    // the target. Returns null if that failed (an exception, or no verifier): a rejection.
    std::unique_ptr<detail::trust_operation> connect(const trust_request& request, detail::trust_target& target) const noexcept {
        if (!impl_) return nullptr;
        try {
            return impl_->connect(request, target);
        } catch (...) {
            return nullptr;
        }
    }

private:
    struct interface {
        virtual ~interface() = default;
        virtual std::unique_ptr<detail::trust_operation> connect(const trust_request&, detail::trust_target&) const = 0;
    };

    template <class Fn>
    struct model final : interface {
        using sender_type = std::invoke_result_t<const Fn&, const trust_request&>;
        using state_type = decltype(ex::connect(std::declval<sender_type>(), std::declval<detail::trust_receiver>()));

        struct operation final : detail::trust_operation {
            state_type state;
            operation(sender_type&& s, detail::trust_receiver r) : state(ex::connect(std::move(s), std::move(r))) {}
            void start() noexcept override { ex::start(state); }
        };

        template <class F>
        explicit model(F&& f) : fn(std::forward<F>(f)) {}

        std::unique_ptr<detail::trust_operation> connect(const trust_request& request, detail::trust_target& target) const override {
            return std::make_unique<operation>(fn(request), detail::trust_receiver{&target});
        }

        Fn fn;
    };

    std::shared_ptr<const interface> impl_;
};

} // namespace stdnet::inline STDNET_CONFIG_NAMESPACE::tls
