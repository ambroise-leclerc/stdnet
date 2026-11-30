// SPDX-License-Identifier: Apache-2.0 WITH LLVM-exception
// [io_context.scheduler] -- the std::execution scheduler of an io_context, and timers.
#pragma once

#include "config.hpp"
#include "io_context.hpp"

#include <chrono>
#include <concepts>
#include <new>
#include <type_traits>
#include <optional>
#include <system_error>
#include <utility>

namespace stdnet::inline STDNET_CONFIG_NAMESPACE {

namespace detail {

// Storage for at most one immovable object (an operation state, a stop callback), constructed in
// place and destroyed explicitly: the subset of std::optional that operation states use.
// std::optional would do, but GCC 16 at -O2/-O3 reports -Wmaybe-uninitialized through
// optional::emplace and its destructor: once the operation states are inlined into each other, it
// cannot prove that the reset path, which destroys the held object, only runs when one was
// constructed (#32). The storage here is zero-initialised, so no path reads indeterminate bytes.
template <class T>
class op_slot {
public:
    op_slot() noexcept = default;
    op_slot(const op_slot&) = delete;
    op_slot& operator=(const op_slot&) = delete;
    ~op_slot() { reset(); }

    // Destroys the held object, if any, then constructs one from args (an emplacer, for an
    // operation state returned by a factory). If the construction throws, the slot is empty.
    template <class... Args>
    T& emplace(Args&&... args) noexcept(std::is_nothrow_constructible_v<T, Args...>) {
        reset();
        T* p = ::new (static_cast<void*>(storage_)) T(std::forward<Args>(args)...);
        engaged_ = true;
        return *p;
    }
    void reset() noexcept {
        if (engaged_) {
            engaged_ = false;
            get()->~T();
        }
    }

    bool has_value() const noexcept { return engaged_; }
    explicit operator bool() const noexcept { return engaged_; }
    T& operator*() noexcept { return *get(); }
    const T& operator*() const noexcept { return *get(); }
    T* operator->() noexcept { return get(); }
    const T* operator->() const noexcept { return get(); }

private:
    T* get() noexcept { return std::launder(reinterpret_cast<T*>(storage_)); }
    const T* get() const noexcept { return std::launder(reinterpret_cast<const T*>(storage_)); }

    alignas(T) unsigned char storage_[sizeof(T)]{};
    bool engaged_ = false;
};

// Manages the stop callback of an operation state. The callback is only instantiated
// when the receiver's environment provides a stoppable token.
template <class Rcvr, class OnStop>
class stop_hook {
    using token_t = ex::stop_token_of_t<ex::env_of_t<Rcvr>>;
    static constexpr bool stoppable = !ex::unstoppable_token<token_t>;
    struct empty {};
    using callback_t = std::conditional_t<stoppable, op_slot<ex::stop_callback_for_t<token_t, OnStop>>, empty>;

public:
    // Returns true when a stop was already requested.
    bool stop_requested(const Rcvr& r) const noexcept {
        if constexpr (stoppable)
            return ex::get_stop_token(ex::get_env(r)).stop_requested();
        else
            return false;
    }
    void arm(const Rcvr& r, OnStop fn) noexcept {
        if constexpr (stoppable) cb_.emplace(ex::get_stop_token(ex::get_env(r)), std::move(fn));
    }
    void disarm() noexcept {
        if constexpr (stoppable) cb_.reset();
    }

private:
    [[no_unique_address]] callback_t cb_;
};

} // namespace detail

class io_context::scheduler_type {
public:
    explicit scheduler_type(io_context& ctx) noexcept : ctx_(&ctx) {}

    io_context& context() const noexcept { return *ctx_; }

    struct env {
        io_context* ctx;
        template <class Tag>
        scheduler_type query(ex::get_completion_scheduler_t<Tag>) const noexcept {
            return scheduler_type(*ctx);
        }
    };

    template <class Rcvr>
    struct schedule_op : detail::op_base {
        io_context* ctx;
        Rcvr rcvr;

        schedule_op(io_context* c, Rcvr r) : ctx(c), rcvr(std::move(r)) { complete_fn_ = &do_complete; }
        schedule_op(schedule_op&&) = delete;

        void start() & noexcept { ctx->post(this); }

        static void do_complete(detail::op_base* b) noexcept {
            auto* self = static_cast<schedule_op*>(b);
            if constexpr (!ex::unstoppable_token<ex::stop_token_of_t<ex::env_of_t<Rcvr>>>) {
                if (ex::get_stop_token(ex::get_env(self->rcvr)).stop_requested()) {
                    ex::set_stopped(std::move(self->rcvr));
                    return;
                }
            }
            ex::set_value(std::move(self->rcvr));
        }
    };

    struct schedule_sender {
        using sender_concept = ex::sender_t;
        // Infallible: set_stopped() is only possible when the receiver's stop token is stoppable
        // (C++26 dependent completion signatures, P3557).
        template <class Self, class... Env>
        static consteval auto get_completion_signatures() {
            if constexpr (sizeof...(Env) == 1 && (ex::unstoppable_token<ex::stop_token_of_t<Env>> && ...))
                return ex::completion_signatures<ex::set_value_t()>{};
            else
                return ex::completion_signatures<ex::set_value_t(), ex::set_stopped_t()>{};
        }
        io_context* ctx;

        template <class Rcvr>
        schedule_op<Rcvr> connect(Rcvr r) const {
            return {ctx, std::move(r)};
        }
        env get_env() const noexcept { return {ctx}; }
    };

    schedule_sender schedule() const noexcept { return {ctx_}; }

    friend bool operator==(const scheduler_type&, const scheduler_type&) noexcept = default;

private:
    io_context* ctx_;
};

inline io_context::scheduler_type io_context::get_scheduler() noexcept { return scheduler_type(*this); }

// The start scheduler of stdnet::task (see task.hpp): an io_context::scheduler_type that
// promises that the coroutine only ever runs on threads of that io_context. The stdnet
// senders recognise it and let the coroutine resume directly from the completion, without
// the extra scheduling hop that std::execution::task adds after each co_await.
class bound_scheduler {
public:
    using scheduler_concept = ex::scheduler_t;

    bound_scheduler(io_context::scheduler_type sch) noexcept : sch_(sch) {}
    io_context& context() const noexcept { return sch_.context(); }
    auto schedule() const noexcept { return sch_.schedule(); }
    friend bool operator==(const bound_scheduler&, const bound_scheduler&) noexcept = default;

private:
    io_context::scheduler_type sch_;
};

namespace detail {

#if STDNET_USE_STDEXEC
template <class Env>
concept has_bound_scheduler = requires(const Env& env) {
    requires std::same_as<std::remove_cvref_t<decltype(ex::get_start_scheduler(env))>, bound_scheduler>;
};
#endif

// Environment of the stdnet senders (completion scheduler, and affinity to a bound_scheduler).
struct io_env {
    io_context* ctx;
    template <class Tag>
    io_context::scheduler_type query(ex::get_completion_scheduler_t<Tag>) const noexcept {
        return io_context::scheduler_type(*ctx);
    }
#if STDNET_USE_STDEXEC
    // With a bound_scheduler in the environment the operation completes on that scheduler's
    // context (it redirects itself there, see resume_on_start_context), not on its own.
    template <class Tag, class Env>
        requires has_bound_scheduler<Env>
    static bound_scheduler query(ex::get_completion_scheduler_t<Tag>, const Env& env) noexcept {
        return ex::get_start_scheduler(env);
    }
    // Completes on the start scheduler of the awaiting coroutine when that is a bound_scheduler
    // (the operation redirects itself if the contexts differ, see resume_on_start_context).
    template <class Tag, class Env>
        requires has_bound_scheduler<Env>
    static constexpr auto query(exec::get_completion_behavior_t<Tag>, const Env&) noexcept {
#if STDNET_INLINE_DEPTH > 0
        // An operation started by a completion of its context may complete inside start().
        return exec::completion_behavior::asynchronous_affine | exec::completion_behavior::inline_completion;
#else
        return exec::completion_behavior::asynchronous_affine;
#endif
    }
#endif
};

// Called first by the completion function of an operation whose receiver belongs to a task
// bound to another io_context than the one the operation completed on: posts the operation to
// the bound context and returns true; the completion then runs there through `resume`.
template <class Rcvr>
bool resume_on_start_context([[maybe_unused]] op_base* self, [[maybe_unused]] io_context* ctx,
                             [[maybe_unused]] Rcvr& rcvr, [[maybe_unused]] void (*resume)(op_base*) noexcept) noexcept {
#if STDNET_USE_STDEXEC
    if constexpr (has_bound_scheduler<ex::env_of_t<Rcvr>>) {
        io_context& target = ex::get_start_scheduler(ex::get_env(rcvr)).context();
        if (&target != ctx) {
            self->complete_fn_ = resume;
            target.post(self);
            return true;
        }
    }
#endif
    return false;
}

} // namespace detail

// [timer] -- async_resume_at / async_resume_after complete on the io_context after the
// deadline, or with set_stopped() when a stop is requested first.
namespace detail {

template <class Rcvr>
struct timer_op : timer_op_base {
    io_context* ctx;
    Rcvr rcvr;
    struct on_stop {
        timer_op* self;
        void operator()() const noexcept { self->ctx->cancel(static_cast<timer_op_base*>(self)); }
    };
    stop_hook<Rcvr, on_stop> hook;

    std::optional<clock_type::duration> relative;

    timer_op(io_context* c, clock_type::time_point when, std::optional<clock_type::duration> rel, Rcvr r)
        : ctx(c), rcvr(std::move(r)), relative(rel) {
        when_ = when;
        complete_fn_ = &do_complete;
    }
    timer_op(timer_op&&) = delete;

    void start() & noexcept {
        if (relative) when_ = clock_type::now() + *relative; // relative deadlines run from start()
        if (hook.stop_requested(rcvr)) cancel_requested_ = true;
        else hook.arm(rcvr, on_stop{this});
        ctx->start_timer(this);
    }

    static void do_complete(op_base* b) noexcept {
        auto* self = static_cast<timer_op*>(b);
        if (resume_on_start_context(b, self->ctx, self->rcvr, &finish)) return;
        finish(b);
    }
    static void finish(op_base* b) noexcept {
        auto* self = static_cast<timer_op*>(b);
        self->hook.disarm();
        if (self->status_ == status::cancelled)
            ex::set_stopped(std::move(self->rcvr));
        else
            ex::set_value(std::move(self->rcvr));
    }
};

struct timer_sender {
    using sender_concept = ex::sender_t;
    using completion_signatures = ex::completion_signatures<ex::set_value_t(), ex::set_stopped_t()>;
    io_context* ctx;
    clock_type::time_point when;
    std::optional<clock_type::duration> relative;

    template <class Rcvr>
    timer_op<Rcvr> connect(Rcvr r) const {
        return {ctx, when, relative, std::move(r)};
    }
    io_env get_env() const noexcept { return {ctx}; }
};

} // namespace detail

template <class Duration>
detail::timer_sender async_resume_at(io_context::scheduler_type sch,
                                     std::chrono::time_point<detail::clock_type, Duration> tp) noexcept {
    return {&sch.context(), std::chrono::time_point_cast<detail::clock_type::duration>(tp), std::nullopt};
}

template <class Rep, class Period>
detail::timer_sender async_resume_after(io_context::scheduler_type sch, std::chrono::duration<Rep, Period> d) noexcept {
    return {&sch.context(), {}, std::chrono::ceil<detail::clock_type::duration>(d)};
}

} // namespace stdnet
