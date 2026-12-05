// Coroutines on the embedded profile (#4, docs/EMBEDDED.md §3.7): a task whose frame comes from a
// static pool (the promise's operator new), awaiting an event that the poll loop delivers. No heap, no
// exceptions. Its footprint, next to probe.cpp, is the price of the optional coroutine layer.
#include <coroutine>
#include <cstddef>
#include <cstdint>

namespace {

// Two frames of 48 bytes: a pool with a free flag per slot, which is all a profile that allows a few
// concurrent tasks needs. A frame that does not fit, or a pool that is full, gives an empty task handle (no
// exceptions to throw): the profile sizes the pool at build time.
constexpr std::size_t frame_bytes = 48, frames = 2;
alignas(void*) std::uint8_t pool[frames][frame_bytes];
bool used[frames];

struct task {
    struct promise_type {
        static void* operator new(std::size_t n) noexcept {
            if (n <= frame_bytes)
                for (std::size_t i = 0; i != frames; ++i)
                    if (!used[i]) { used[i] = true; return pool[i]; }
            return nullptr; // the task is not created: get_return_object_on_allocation_failure()
        }
        static task get_return_object_on_allocation_failure() noexcept { return {}; }
        static void operator delete(void* p) noexcept { used[(static_cast<std::uint8_t*>(p) - &pool[0][0]) / frame_bytes] = false; }
        task get_return_object() noexcept { return {std::coroutine_handle<promise_type>::from_promise(*this)}; }
        std::suspend_never initial_suspend() noexcept { return {}; }
        std::suspend_never final_suspend() noexcept { return {}; }
        void return_void() noexcept {}
        void unhandled_exception() noexcept { __builtin_trap(); }
    };
    std::coroutine_handle<promise_type> handle;
};

// An event the poll loop sets: awaiting it suspends the task until then.
struct event {
    volatile bool set = false;
    std::coroutine_handle<> waiter;
    bool await_ready() const noexcept { return set; }
    void await_suspend(std::coroutine_handle<> h) noexcept { waiter = h; }
    void await_resume() noexcept { set = false; }
    void fire() noexcept {
        set = true;
        if (auto h = waiter) {
            waiter = {};
            h.resume();
        }
    }
};

event data_ready;
volatile std::uint8_t sink;

task echo_once() {
    for (;;) {
        co_await data_ready;
        sink = static_cast<std::uint8_t>(sink + 1);
    }
}

} // namespace

int main() {
    echo_once();
    for (;;) {
        if (sink == 0) data_ready.fire(); // stands for the device's interrupt flag
    }
}
