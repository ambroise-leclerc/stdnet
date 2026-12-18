// Minimal sender kernel of the embedded spike (#1): just, then, let_value, upon_error, repeat_until, a
// single-threaded stop token and the connect/start member protocol of C++26 (set_value,
// set_error, set_stopped). Freestanding: no exceptions, no allocation, no <system_error>; the error
// channel carries a one-byte enum (docs/EMBEDDED.md §3.1). Operation states live in the caller's
// storage, are not movable, and are connected by guaranteed copy elision.
//
// Restrictions of the spike, enough for the echo server: a sender has one value type
// (`value_type`, void for none), receivers are small trivially copyable objects, and operation
// states are trivially destructible.
#pragma once

#include <cstddef>
#include <cstdint>
#include <new>
#include <type_traits>
#include <utility>

namespace stdnet::embedded {

enum class errc : std::uint8_t {
    operation_canceled = 1, connection_reset, no_buffer_space, not_supported, timed_out, connection_refused, message_size, host_not_found,
    tls_failure // the TLS engine failed or the peer sent an alert (embedded/include/stdnet_embedded/tls.hpp)
};

// Single-threaded stop token: request_stop() may be called from an interrupt handler.
class stop_token {
public:
    constexpr stop_token() noexcept = default;
    explicit constexpr stop_token(const volatile bool* flag) noexcept : flag_(flag) {}
    bool stop_requested() const noexcept { return flag_ != nullptr && *flag_; }

private:
    const volatile bool* flag_ = nullptr;
};

class stop_source {
public:
    stop_token get_token() const noexcept { return stop_token(&flag_); }
    void request_stop() noexcept { flag_ = true; }
    bool stop_requested() const noexcept { return flag_; }

private:
    volatile bool flag_ = false;
};

template <class R>
stop_token get_stop_token(const R& r) noexcept {
    if constexpr (requires { r.get_stop_token(); }) return r.get_stop_token();
    else return {};
}

template <class S>
concept sender = requires { typename S::value_type; };

template <class S, class R>
using connect_result_t = decltype(std::declval<const S&>().connect(std::declval<R>()));

template <class S, class R>
auto connect(const S& s, R r) {
    return s.connect(r);
}

template <class F, class T>
struct apply_result { using type = std::invoke_result_t<F&, T>; };
template <class F>
struct apply_result<F, void> { using type = std::invoke_result_t<F&>; };
template <class F, class T>
using apply_result_t = typename apply_result<F, T>::type;

// Storage for an operation state constructed later, from a prvalue (no move, no allocation).
template <class T>
class manual {
    static_assert(std::is_trivially_destructible_v<T>, "operation states of the spike are trivially destructible");

public:
    template <class F>
    T& emplace(F&& make) {
        return *::new (static_cast<void*>(buf_)) T(make());
    }
    T& get() noexcept { return *std::launder(reinterpret_cast<T*>(buf_)); }

private:
    alignas(T) unsigned char buf_[sizeof(T)];
};

// A receiver that ignores everything: the outermost receiver of a program that never ends.
struct ignore_receiver {
    template <class... Vs>
    void set_value(Vs&&...) noexcept {}
    void set_error(errc) noexcept {}
    void set_stopped() noexcept {}
};

// ---------------------------------------------------------------------------------- just

template <class T>
struct just_sender {
    using value_type = T;
    T value;
    template <class R>
    struct op {
        R r;
        T value;
        void start() noexcept { r.set_value(std::move(value)); }
    };
    template <class R>
    op<R> connect(R r) const { return {r, value}; }
};
template <>
struct just_sender<void> {
    using value_type = void;
    template <class R>
    struct op {
        R r;
        void start() noexcept { r.set_value(); }
    };
    template <class R>
    op<R> connect(R r) const { return {r}; }
};
inline just_sender<void> just() noexcept { return {}; }
template <class T>
just_sender<T> just(T v) noexcept { return {v}; }

// ---------------------------------------------------------------------------------- check

// Completes with set_value() when `ok`, with set_error(e) otherwise: a branch that fails, for a
// let_value handler whose other branch is another sender of the same type.
struct check_sender {
    using value_type = void;
    bool ok;
    errc e;
    template <class R>
    struct op {
        R r;
        bool ok;
        errc e;
        void start() noexcept {
            if (ok) r.set_value();
            else r.set_error(e);
        }
    };
    template <class R>
    op<R> connect(R r) const { return {r, ok, e}; }
};
inline check_sender check(bool ok, errc e) noexcept { return {ok, e}; }

// ---------------------------------------------------------------------------------- then

template <class S, class F>
struct then_sender {
    using value_type = apply_result_t<F, typename S::value_type>;
    S s;
    F f;

    template <class R>
    class op {
        struct recv {
            op* self;
            template <class... Vs>
            void set_value(Vs&&... vs) noexcept {
                if constexpr (std::is_void_v<value_type>) {
                    self->f_(std::forward<Vs>(vs)...);
                    self->r_.set_value();
                } else {
                    self->r_.set_value(self->f_(std::forward<Vs>(vs)...));
                }
            }
            void set_error(errc e) noexcept { self->r_.set_error(e); }
            void set_stopped() noexcept { self->r_.set_stopped(); }
            stop_token get_stop_token() const noexcept { return stdnet::embedded::get_stop_token(self->r_); }
        };

    public:
        op(const S& s, F f, R r) : r_(r), f_(f), inner_(stdnet::embedded::connect(s, recv{this})) {}
        op(const op&) = delete;
        void start() noexcept { inner_.start(); }

    private:
        R r_;
        F f_;
        connect_result_t<S, recv> inner_;
    };

    template <class R>
    op<R> connect(R r) const { return op<R>(s, f, r); }
};

// ---------------------------------------------------------------------------------- upon_error

// Turns the error channel into a value: set_error(e) becomes set_value(f(e)), whose type is the
// upstream value type. Values and stop requests pass through.
template <class S, class F>
struct upon_error_sender {
    using value_type = typename S::value_type;
    static_assert(std::is_void_v<value_type> || std::is_convertible_v<std::invoke_result_t<F&, errc>, value_type>,
                  "the handler returns the upstream value type");
    S s;
    F f;

    template <class R>
    class op {
        struct recv {
            op* self;
            template <class... Vs>
            void set_value(Vs&&... vs) noexcept { self->r_.set_value(std::forward<Vs>(vs)...); }
            void set_error(errc e) noexcept {
                if constexpr (std::is_void_v<value_type>) {
                    self->f_(e);
                    self->r_.set_value();
                } else {
                    self->r_.set_value(self->f_(e));
                }
            }
            void set_stopped() noexcept { self->r_.set_stopped(); }
            stop_token get_stop_token() const noexcept { return stdnet::embedded::get_stop_token(self->r_); }
        };

    public:
        op(const S& s, F f, R r) : r_(r), f_(f), inner_(stdnet::embedded::connect(s, recv{this})) {}
        op(const op&) = delete;
        void start() noexcept { inner_.start(); }

    private:
        R r_;
        F f_;
        connect_result_t<S, recv> inner_;
    };

    template <class R>
    op<R> connect(R r) const { return op<R>(s, f, r); }
};

// ---------------------------------------------------------------------------------- let_value

template <class S, class F>
struct let_value_sender {
    // f is called with the value kept in the operation state, as an lvalue.
    using inner_sender = apply_result_t<F, std::add_lvalue_reference_t<typename S::value_type>>;
    using value_type = typename inner_sender::value_type;
    S s;
    F f;

    template <class R>
    class op {
        struct recv {
            op* self;
            // The value is kept in the operation state: the sender that f returns may refer to it
            // until it completes.
            template <class... Vs>
            void set_value(Vs&&... vs) noexcept {
                if constexpr (sizeof...(Vs) != 0) self->arg_ = (..., std::forward<Vs>(vs));
                auto& next = self->second_.emplace([&] {
                    return stdnet::embedded::connect(self->call(), self->r_);
                });
                next.start();
            }
            void set_error(errc e) noexcept { self->r_.set_error(e); }
            void set_stopped() noexcept { self->r_.set_stopped(); }
            stop_token get_stop_token() const noexcept { return stdnet::embedded::get_stop_token(self->r_); }
        };

    public:
        op(const S& s, F f, R r) : r_(r), f_(f), first_(stdnet::embedded::connect(s, recv{this})) {}
        op(const op&) = delete;
        void start() noexcept { first_.start(); }

    private:
        struct no_value {};
        using arg_type = std::conditional_t<std::is_void_v<typename S::value_type>, no_value, typename S::value_type>;
        decltype(auto) call() {
            if constexpr (std::is_void_v<typename S::value_type>) return f_();
            else return f_(arg_);
        }

        R r_;
        F f_;
        arg_type arg_{};
        connect_result_t<S, recv> first_;
        manual<connect_result_t<inner_sender, R>> second_;
    };

    template <class R>
    op<R> connect(R r) const { return op<R>(s, f, r); }
};

// ---------------------------------------------------------------------------------- repeat_until

// Runs the sender again after each value until `done(value...)` is true, then completes with
// set_value(). A completion that happens inside start() is turned into a loop, so a chain of
// synchronous completions does not grow the stack.
template <class S, class P>
struct repeat_until_sender {
    using value_type = void;
    S s;
    P done;

    template <class R>
    class op {
        struct recv {
            op* self;
            template <class... Vs>
            void set_value(Vs&&... vs) noexcept {
                if (self->done_(vs...)) {
                    // Completing may destroy the operation: tell a loop still running in start()
                    // before, and do not touch the operation afterwards.
                    if (self->loop_) self->loop_->done = true;
                    return self->r_.set_value();
                }
                if (self->loop_) self->loop_->again = true;
                else self->run();
            }
            void set_error(errc e) noexcept {
                if (self->loop_) self->loop_->done = true;
                self->r_.set_error(e);
            }
            void set_stopped() noexcept {
                if (self->loop_) self->loop_->done = true;
                self->r_.set_stopped();
            }
            stop_token get_stop_token() const noexcept { return stdnet::embedded::get_stop_token(self->r_); }
        };

    public:
        op(const S& s, P d, R r) : r_(r), done_(d), s_(s) {}
        op(const op&) = delete;
        void start() noexcept { run(); }

    private:
        // A completion that happens while the inner operation is starting only sets a flag of this
        // loop; one that comes later (from the context's poll) calls run() again. The flags are on the
        // stack, so that nothing reads the operation after it completed downstream.
        struct loop_state {
            bool again = false;
            bool done = false;
        };

        void run() noexcept {
            loop_state st;
            loop_ = &st;
            do {
                st.again = false;
                auto& inner = inner_.emplace([&] { return stdnet::embedded::connect(s_, recv{this}); });
                inner.start();
            } while (st.again && !st.done);
            if (!st.done) loop_ = nullptr;
        }

        R r_;
        P done_;
        S s_;
        loop_state* loop_ = nullptr;
        manual<connect_result_t<S, recv>> inner_;
    };

    template <class R>
    op<R> connect(R r) const { return op<R>(s, done, r); }
};

// ---------------------------------------------------------------------------------- pipe syntax

template <class F>
struct then_closure { F f; };
template <class F>
struct let_value_closure { F f; };
template <class P>
struct repeat_until_closure { P done; };
template <class F>
struct upon_error_closure { F f; };

template <class F>
then_closure<F> then(F f) { return {f}; }
template <class F>
let_value_closure<F> let_value(F f) { return {f}; }
template <class P>
repeat_until_closure<P> repeat_until(P done) { return {done}; }
template <class F>
upon_error_closure<F> upon_error(F f) { return {f}; }

template <sender S, class F>
then_sender<S, F> operator|(S s, then_closure<F> c) { return {s, c.f}; }
template <sender S, class F>
let_value_sender<S, F> operator|(S s, let_value_closure<F> c) { return {s, c.f}; }
template <sender S, class F>
upon_error_sender<S, F> operator|(S s, upon_error_closure<F> c) { return {s, c.f}; }
template <sender S, class P>
repeat_until_sender<S, P> operator|(S s, repeat_until_closure<P> c) { return {s, c.done}; }

} // namespace stdnet::embedded
