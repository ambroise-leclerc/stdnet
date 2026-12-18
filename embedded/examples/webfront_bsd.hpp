// A WebFront UI served by a part (#6): on one port, GET / answers the page, GET /WebFront.js the bridge's script,
// and the page's WebSocket (protocol WebFront_0.1) is answered by a WebFront peer of stdnet_embedded/webfront.hpp
// with the functions the application gives; notify() calls a function of every linked page. Non-blocking BSD
// sockets (ESP-IDF's lwIP, or a POSIX host); `Slots` connections at a time, because a browser keeps the WebSocket
// open while it loads the page's other files. Every operation state is in the object.
#pragma once

#include <stdnet_embedded/bsd.hpp>
#include <stdnet_embedded/kernel.hpp>
#include <stdnet_embedded/webfront.hpp>
#include <stdnet_embedded/websocket.hpp>

#include <cstdio>
#include <span>
#include <string_view>

namespace webfront_bsd {

namespace sk = stdnet::embedded;
namespace bs = stdnet::embedded::bsd;
namespace ws = stdnet::embedded::websocket;
namespace wf = stdnet::embedded::webfront;

using stream = ws::plain_stream<bs::context, bs::connection>;
inline constexpr std::uint16_t capacity = 1024; // a message, and the browser's request

// What the part serves: the page and WebFront.js (from WebFront's js/core, embedded in the image).
struct site {
    std::string_view page;
    std::span<const std::uint8_t> script;
};

struct slot {
    slot(bs::context& ctx, std::span<const wf::binding> functions) noexcept
        : conn(stream{&ctx, &sock}, wf::protocol), peer(conn, functions) {}
    slot(const slot&) = delete;
    bs::connection sock;
    ws::connection<stream, capacity> conn;
    wf::peer<stream, capacity> peer;
    bool upgrade = false;
    char head[128] = {};
    std::uint16_t head_len = 0;
    const std::uint8_t* body = nullptr;
    std::uint32_t body_len = 0, body_sent = 0;
    // a call to the page (notify)
    std::uint8_t call[96] = {};
    bool calling = false;
};

// The answer to a GET: the page, the script, or 404; nothing for an upgrade.
inline void prepare(slot& s, ws::request r, const site& files) noexcept {
    s.upgrade = r == ws::request::upgrade;
    s.head_len = 0;
    s.body = nullptr;
    s.body_len = s.body_sent = 0;
    if (s.upgrade) return;
    const std::string_view path = s.conn.path();
    const char* type = "text/html; charset=utf-8";
    if (path == "/" || path == "/index.html") {
        s.body = reinterpret_cast<const std::uint8_t*>(files.page.data());
        s.body_len = static_cast<std::uint32_t>(files.page.size());
    } else if (path == "/WebFront.js") {
        s.body = files.script.data();
        s.body_len = static_cast<std::uint32_t>(files.script.size());
        type = "text/javascript";
    }
    const bool found = s.body != nullptr;
    const int n = std::snprintf(s.head, sizeof s.head, "HTTP/1.1 %s\r\nContent-Type: %s\r\nContent-Length: %lu\r\nConnection: close\r\n\r\n",
                                found ? "200 OK" : "404 Not Found", found ? type : "text/plain", static_cast<unsigned long>(s.body_len));
    s.head_len = static_cast<std::uint16_t>(n > 0 && n < static_cast<int>(sizeof s.head) ? n : 0);
}

// Accept, read the request; a page: its answer, then close; an upgrade: 101, then the WebFront peer until the
// page leaves; and again.
inline auto serve(bs::context& ctx, bs::listener& l, slot& s, const site& files) {
    auto body = sk::just() | sk::let_value([&s] {
                    const std::uint32_t left = s.body_len - s.body_sent;
                    const auto n = static_cast<std::uint16_t>(left < 1024 ? left : 1024);
                    const std::uint8_t* p = s.body ? s.body + s.body_sent : nullptr; // no body: an upgrade, a 404
                    s.body_sent += n;
                    return ws::async_write(s.conn, p, n);
                })
              | sk::repeat_until([&s] { return s.body_sent >= s.body_len; });
    return bs::async_accept(ctx, l, s.sock)
         | sk::let_value([&s] {
               s.peer.reset();
               return ws::async_read_request(s.conn);
           })
         | sk::then([&s, &files](ws::request r) { prepare(s, r, files); })
         | sk::let_value([&s] { return ws::async_write(s.conn, reinterpret_cast<const std::uint8_t*>(s.head), s.head_len); })
         | sk::let_value([body] { return body; })
         | sk::let_value([&s] { return sk::check(s.upgrade, sk::errc::operation_canceled); }) // a page ends here
         | sk::let_value([&s] { return ws::async_upgrade(s.conn); })
         | sk::let_value([&s] { return wf::async_serve(s.peer); })
         | sk::upon_error([](sk::errc) {})
         | sk::let_value([&s] { return ws::async_close(s.conn); })
         | sk::repeat_until([] { return false; });
}

template <std::uint8_t Slots = 3>
class app {
    struct call_receiver {
        slot* s;
        void set_value(std::uint16_t) noexcept { s->calling = false; }
        void set_error(sk::errc) noexcept { s->calling = false; }
        void set_stopped() noexcept { s->calling = false; }
    };
    using serve_op = decltype(sk::connect(serve(std::declval<bs::context&>(), std::declval<bs::listener&>(), std::declval<slot&>(),
                                                std::declval<const site&>()),
                                          sk::ignore_receiver{}));
    using call_op = decltype(sk::connect(ws::async_send(std::declval<ws::connection<stream, capacity>&>(), nullptr, 0), call_receiver{}));

public:
    app(site files, std::span<const wf::binding> functions) noexcept : files_(files), functions_(functions) {}
    app(const app&) = delete;

    bool start(std::uint16_t port = 80) noexcept {
        if (!listener_.listen(port, Slots + 2)) return false;
        for (std::uint8_t i = 0; i != Slots; ++i) {
            auto* s = ::new (static_cast<void*>(slots_[i])) slot(ctx_, functions_);
            ops_[i].emplace([&] { return sk::connect(serve(ctx_, listener_, *s, files_), sk::ignore_receiver{}); }).start();
        }
        return true;
    }
    std::uint8_t poll() noexcept { return ctx_.poll(); }
    void tick() noexcept { ctx_.tick(); }
    std::uint16_t now() const noexcept { return ctx_.now(); }
    std::uint16_t port() const noexcept { return listener_.port(); }

    // Calls the page's function `name` with `args` on every linked page whose previous call was sent; the number of
    // pages called.
    template <class... A>
    std::uint8_t notify(std::string_view name, const A&... args) noexcept {
        std::uint8_t called = 0;
        for (std::uint8_t i = 0; i != Slots; ++i) {
            slot& s = get(i);
            if (!s.peer.linked() || s.calling) continue;
            s.calling = true;
            calls_[i].emplace([&] { return sk::connect(wf::async_call(s.peer, s.call, name, args...), call_receiver{&s}); }).start();
            ++called;
        }
        return called;
    }
    // How many pages are linked.
    std::uint8_t linked() noexcept {
        std::uint8_t n = 0;
        for (std::uint8_t i = 0; i != Slots; ++i) n = static_cast<std::uint8_t>(n + (get(i).peer.linked() ? 1 : 0));
        return n;
    }

private:
    slot& get(std::uint8_t i) noexcept { return *std::launder(reinterpret_cast<slot*>(slots_[i])); }

    site files_;
    std::span<const wf::binding> functions_;
    bs::context ctx_;
    bs::listener listener_;
    alignas(slot) unsigned char slots_[Slots][sizeof(slot)];
    sk::manual<serve_op> ops_[Slots];
    sk::manual<call_op> calls_[Slots];
};

// A page of the example: the part's uptime, a LED to toggle, the ticks the part pushes.
inline constexpr std::string_view page = R"(<!DOCTYPE html>
<html><head><meta charset="utf-8"><title>stdnet on a part</title><script src="WebFront.js"></script></head>
<body><h1>stdnet</h1>
<p>uptime <span id="uptime">?</span> ms, pushed <span id="tick">?</span>, LED <span id="led">?</span> <button id="toggle">toggle</button></p>
<script>
function tick(n) { document.getElementById("tick").textContent = n; }
webFront.ready.then(async () => {
    const show = async name => document.getElementById(name === "toggle" ? "led" : name).textContent = await webFront.cppFunction(name)();
    document.getElementById("toggle").onclick = () => show("toggle");
    await show("led");
    setInterval(() => show("uptime"), 1000);
});
</script></body></html>
)";

} // namespace webfront_bsd
