// SPDX-License-Identifier: Apache-2.0 WITH LLVM-exception
// The WebFront UI of embedded/examples/webfront_bsd.hpp on a POSIX host (#6), for webfront_peer.mjs: the real
// WebFront.js, run by Node, against the embedded peer.
//
//   stdnet_embedded_webfront_demo WebFront.js [port]
//
// Prints the port, then serves (and calls the page's tick(n) every 100 ms) until standard input closes. With a
// browser: open http://127.0.0.1:<port>/.
#include <poll.h>
#include <unistd.h>

#include <chrono>
#include <cstdio>
#include <fstream>
#include <iterator>
#include <string>
#include <vector>

#include "../examples/webfront_bsd.hpp"

namespace wf = stdnet::embedded::webfront;

namespace {

bool led = false;
std::chrono::steady_clock::time_point started;

void add(void*, const wf::arguments& a, wf::result& out) noexcept {
    if (a[0].k != wf::value::kind::number || a[1].k != wf::value::kind::number) return out.fail("demo.type", "add takes two numbers");
    out.set(a[0].n + a[1].n);
}
void greet(void*, const wf::arguments& a, wf::result& out) noexcept {
    static std::string text;
    text = "hello " + std::string(a[0].s);
    out.set(std::string_view(text));
}
void nothing(void*, const wf::arguments&, wf::result&) noexcept {}
void uptime(void*, const wf::arguments&, wf::result& out) noexcept {
    out.set(static_cast<double>(std::chrono::duration_cast<std::chrono::milliseconds>(std::chrono::steady_clock::now() - started).count()));
}
void get_led(void*, const wf::arguments&, wf::result& out) noexcept { out.set(led); }
void toggle(void*, const wf::arguments&, wf::result& out) noexcept { out.set(led = !led); }
void flags(void*, const wf::arguments& a, wf::result& out) noexcept { // the kinds it received, as a string
    static std::string text;
    text.clear();
    for (std::uint8_t i = 0; i != a.size(); ++i) text += "-bnt"[static_cast<int>(a[i].k)];
    out.set(std::string_view(text));
}

constexpr wf::binding functions[] = {{"add", &add},       {"greet", &greet},   {"nothing", &nothing}, {"uptime", &uptime},
                                     {"led", &get_led},   {"toggle", &toggle}, {"flags", &flags}};

} // namespace

int main(int argc, char** argv) {
    if (argc < 2) return 2;
    std::ifstream f(argv[1], std::ios::binary);
    const std::vector<std::uint8_t> script{std::istreambuf_iterator<char>(f), {}};
    if (script.empty()) return 2;
    started = std::chrono::steady_clock::now();
    static webfront_bsd::app<3> app({webfront_bsd::page, script}, functions);
    if (!app.start(argc > 2 ? static_cast<std::uint16_t>(std::stoi(argv[2])) : 0)) return 1;
    std::printf("%u\n", app.port());
    std::fflush(stdout);
    auto last = std::chrono::steady_clock::now();
    for (int n = 0;;) {
        pollfd in{0, POLLIN, 0};
        if (::poll(&in, 1, 0) > 0) { // standard input: closed (or a line) ends the program
            char c;
            if (::read(0, &c, 1) <= 0) return 0;
        }
        if (std::chrono::steady_clock::now() - last > std::chrono::milliseconds(100)) {
            last = std::chrono::steady_clock::now();
            app.notify("tick", ++n);
        }
        if (app.poll() == 0) ::usleep(500);
    }
}
