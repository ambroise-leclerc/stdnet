// Probe of #5: does the pinned stdexec build for a Cortex-M with arm-none-eabi GCC 14 and newlib? It does not (docs/EMBEDDED.md §10).
//   arm-none-eabi-g++ -std=c++23 -Os -mcpu=cortex-m33 -mthumb -fno-exceptions -fno-rtti -I <stdexec>/include -c stdexec-cortex-m.cpp
#include <stdexec/execution.hpp>
// inline completion only: no run_loop, no threads
struct recv { using receiver_concept = stdexec::receiver_t; int* out;
  void set_value(int v) noexcept { *out = v; } void set_error(std::exception_ptr) noexcept {} void set_stopped() noexcept {} };
int main() { int out = 0; auto s = stdexec::just(20) | stdexec::then([](int v) { return v + 1; });
  auto op = stdexec::connect(std::move(s), recv{.out = &out}); stdexec::start(op); return out; }
