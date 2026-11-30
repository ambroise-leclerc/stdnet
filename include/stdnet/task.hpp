// SPDX-License-Identifier: Apache-2.0 WITH LLVM-exception
// [net.task] -- stdnet::task, a std::execution::task bound to an io_context.
//
// std::execution::task keeps its scheduler type-erased (task_scheduler), so after each co_await it
// cannot tell that the awaited stdnet sender already completed on its scheduler and schedules itself
// again: two completions are posted to the ready queue per I/O operation instead of one. A
// stdnet::task has an io_context::scheduler_type-like start scheduler (bound_scheduler) which the
// stdnet senders recognise; the coroutine then resumes directly from the completion.
//
// The task runs on the io_context it is started on (use ex::starts_on(ctx.get_scheduler(), task)).
// Awaiting an operation of another io_context is still correct: the operation is redirected to the
// task's context before the coroutine resumes.
#pragma once

#include "config.hpp"
#include "features.hpp"
#include "scheduler.hpp"

namespace stdnet::inline STDNET_CONFIG_NAMESPACE {

// Declared in every configuration (the module exports it whatever the std::execution backend).
struct task_context {
    using start_scheduler_type = bound_scheduler;
};

} // namespace stdnet

#if STDNET_USE_STDEXEC

namespace stdnet::inline STDNET_CONFIG_NAMESPACE {

template <class T = void>
using task = ex::task<T, task_context>;

} // namespace stdnet

#else

namespace stdnet::inline STDNET_CONFIG_NAMESPACE {

namespace detail {
template <class T>
struct task_unavailable {
    static_assert(sizeof(T*) == 0, "stdnet::task needs a std::execution::task that accepts a context (stdexec "
                                   "today; STDNET_LIB_TASK and stdnet::lib_task report its availability)");
};
} // namespace detail

// Declared in every configuration, so that the interface does not depend on it; using it where it
// is unavailable is a compile-time error (#34).
template <class T = void>
using task = detail::task_unavailable<T>;

} // namespace stdnet

#endif
