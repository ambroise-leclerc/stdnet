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
#include "trust_verifier.hpp"
#if defined(STDNET_LIB_TLS)
#include "identity_challenge.hpp"
#endif

#include <exception>
#include <memory>
#include <type_traits>
#include <utility>

namespace stdnet::inline STDNET_CONFIG_NAMESPACE::tls {

namespace detail {

struct trust_target {
    virtual void trust_value(bool accepted) noexcept = 0;
    virtual void trust_stopped() noexcept = 0;
    virtual ex::inplace_stop_token trust_stop_token() const noexcept = 0;
    virtual io_context& trust_context() const noexcept = 0;

protected:
    ~trust_target() = default;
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

template <class Fn>
struct trust_model final : trust_verifier::interface {
    using sender_type = std::invoke_result_t<const Fn&, const trust_request&>;
    using state_type = decltype(ex::connect(std::declval<sender_type>(), std::declval<trust_receiver>()));

    struct operation final : trust_operation {
        state_type state;
        operation(sender_type&& s, trust_receiver r) : state(ex::connect(std::move(s), std::move(r))) {}
        void start() noexcept override { ex::start(state); }
    };

    template <class F>
    explicit trust_model(F&& f) : fn(std::forward<F>(f)) {}

    std::unique_ptr<trust_operation> connect(const trust_request& request, trust_target& target) const override {
        return std::make_unique<operation>(fn(request), trust_receiver{&target});
    }

    Fn fn;
};

} // namespace detail

template <class Fn>
    requires(!std::same_as<std::remove_cvref_t<Fn>, trust_verifier> && std::is_invocable_v<const std::decay_t<Fn>&, const trust_request&>)
trust_verifier::trust_verifier(Fn&& fn)
    : impl_(std::make_shared<const detail::trust_model<std::decay_t<Fn>>>(std::forward<Fn>(fn))) {}

#if defined(STDNET_LIB_TLS)
// ---- the identity-challenge callback (RFC 9622 §6.3.2, #47): the same machinery, a sender of
// tls::credentials instead of bool.
namespace detail {

struct identity_target {
    virtual void identity_value(credentials identity) noexcept = 0;
    virtual void identity_stopped() noexcept = 0;
    virtual ex::inplace_stop_token identity_stop_token() const noexcept = 0;
    virtual io_context& identity_context() const noexcept = 0;

protected:
    ~identity_target() = default;
};

struct identity_env {
    identity_target* target;
    ex::inplace_stop_token query(ex::get_stop_token_t) const noexcept { return target->identity_stop_token(); }
    io_context::scheduler_type query(ex::get_scheduler_t) const noexcept { return target->identity_context().get_scheduler(); }
};

struct identity_receiver {
    using receiver_concept = ex::receiver_t;
    identity_target* target;
    void set_value(credentials identity) && noexcept { target->identity_value(std::move(identity)); }
    template <class E>
    void set_error(E&&) && noexcept {
        target->identity_value({}); // no identity
    }
    void set_stopped() && noexcept { target->identity_stopped(); }
    identity_env get_env() const noexcept { return {target}; }
};

template <class Fn>
struct identity_model final : identity_challenge::interface {
    using sender_type = std::invoke_result_t<const Fn&, const identity_request&>;
    using state_type = decltype(ex::connect(std::declval<sender_type>(), std::declval<identity_receiver>()));

    struct operation final : identity_operation {
        state_type state;
        operation(sender_type&& s, identity_receiver r) : state(ex::connect(std::move(s), std::move(r))) {}
        void start() noexcept override { ex::start(state); }
    };

    template <class F>
    explicit identity_model(F&& f) : fn(std::forward<F>(f)) {}

    std::unique_ptr<identity_operation> connect(const identity_request& request, identity_target& target) const override {
        return std::make_unique<operation>(fn(request), identity_receiver{&target});
    }

    Fn fn;
};

} // namespace detail

template <class Fn>
    requires(!std::same_as<std::remove_cvref_t<Fn>, identity_challenge> &&
             std::is_invocable_v<const std::decay_t<Fn>&, const identity_request&>)
identity_challenge::identity_challenge(Fn&& fn)
    : impl_(std::make_shared<const detail::identity_model<std::decay_t<Fn>>>(std::forward<Fn>(fn))) {}
#endif

} // namespace stdnet::inline STDNET_CONFIG_NAMESPACE::tls
