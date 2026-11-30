// SPDX-License-Identifier: Apache-2.0 WITH LLVM-exception
// Feature detection and configuration (#34). Built twice: with `#include <network>` and, when the
// module is built, with `import stdnet;` (STDNET_TEST_MODULE). Both must give the same answers.
#include <chrono>
#include <cstdio>
#include <format>
#include <string>
#include <system_error>
#include <type_traits>

#include <stdnet/version.hpp> // macros only: usable next to the import

#if defined(STDNET_TEST_MODULE)
import stdnet;
#else
#include <network>
#endif

#if !defined(STDNET_LIB_SOCKETS) || !defined(STDNET_LIB_TAPS)
#error "<stdnet/version.hpp> must define the feature-test macros"
#endif

static_assert(stdnet::lib_sockets == STDNET_LIB_SOCKETS);
static_assert(stdnet::lib_taps == STDNET_LIB_TAPS);
#if defined(STDNET_LIB_TASK)
static_assert(stdnet::lib_task == STDNET_LIB_TASK);
#else
static_assert(stdnet::lib_task == 0);
#endif
#if defined(STDNET_LIB_AS_EXPECTED)
static_assert(stdnet::lib_as_expected == STDNET_LIB_AS_EXPECTED);
#else
static_assert(stdnet::lib_as_expected == 0);
#endif
// SD-6 convention: a date, not 0/1.
static_assert(STDNET_LIB_TAPS > 202600L && STDNET_LIB_TAPS < 210000L);

namespace {
int failures = 0;
void check(bool ok, const char* what) {
    if (!ok) {
        std::fprintf(stderr, "FAILED: %s\n", what);
        ++failures;
    }
}
} // namespace

int main() {
    // Declarations, operators and formatters are reachable through the module as well.
    auto a = stdnet::ip::make_address("::1");
    check(std::format("{}", a) == "::1", "formatter<address>");
    check(std::format("{}", stdnet::ip::tcp::endpoint(a, 443)) == "[::1]:443", "formatter<endpoint>");
    auto flags = stdnet::ip::resolve_flags::passive | stdnet::ip::resolve_flags::numeric_host;
    check(flags != stdnet::ip::resolve_flags::passive, "resolve_flags operator|");
    std::error_code ec = stdnet::error::not_supported;
    check(ec.category() == stdnet::network_category(), "is_error_code_enum<error>");
    char buf[8];
    check(stdnet::buffer_size(stdnet::buffer(buf) + 2) == 6, "buffer operator+");
    check(!stdnet::security_parameters{}.is_disabled(), "secure by default");

    stdnet::io_context ctx;
    bool fired = false;
    stdnet::ex::sync_wait(stdnet::ex::when_all(
        stdnet::ex::then(stdnet::async_resume_after(ctx.get_scheduler(), std::chrono::milliseconds(1)), [&] { fired = true; }),
        stdnet::ex::then(stdnet::ex::just(), [&] { ctx.run(); })));
    check(fired, "timer through the module's std::execution names");
    if (failures == 0) std::puts("feature detection: ok");
    return failures == 0 ? 0 : 1;
}
