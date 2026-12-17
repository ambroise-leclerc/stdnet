// The status page of http_status.hpp over TLS 1.3 on non-blocking BSD sockets (#6): the same composition with a
// TLS stream (stdnet_embedded/tls.hpp) between the socket and the page, and any engine of stdnet (the built-in one,
// or the mbedTLS one on ESP-IDF's mbedTLS). One connection at a time: an engine with the default limits holds
// about 75 KiB of buffers. Every session starts from a fresh engine; a failed handshake or a reset ends that
// connection only.
#pragma once

#include <stdnet_embedded/bsd.hpp>
#include <stdnet_embedded/kernel.hpp>
#include <stdnet_embedded/tls.hpp>

#include "http_status.hpp"

namespace https_status_bsd {

namespace sk = stdnet::embedded;
namespace bs = stdnet::embedded::bsd;
namespace et = stdnet::embedded::tls;

inline constexpr std::uint16_t https_port = 443;

// What the server's operations refer to: a complete type, so that the type of the composition is
// computed outside the class that holds it.
template <class Engine>
struct state {
    using stream_type = et::stream<Engine, bs::context, bs::connection>;
    explicit state(std::shared_ptr<const et::engine_config> c) noexcept
        : config(std::move(c)), stream(ctx, sock, config, et::role::server) {}
    state(const state&) = delete;
    std::shared_ptr<const et::engine_config> config;
    bs::context ctx;
    bs::listener listener;
    bs::connection sock;
    stream_type stream;
    http_status::connection conn;
    std::uint16_t served = 0;
};

// Accept, handshake, read the request, answer, close_notify and close; and again.
template <class Engine>
auto serve(state<Engine>& a) {
    return bs::async_accept(a.ctx, a.listener, a.sock)
         | sk::let_value([&a] {
               a.stream.reset(a.config); // a new session
               return et::async_handshake(a.stream);
           })
         | sk::let_value([&a] { return et::async_receive(a.stream, a.conn.request, http_status::request_bytes); })
         | sk::then([&a](std::uint16_t) {
               ++a.served;
               return http_status::render(a.conn.page, a.ctx.now(), a.served);
           })
         | sk::let_value([&a](std::uint16_t n) { return et::async_send(a.stream, a.conn.page, n); })
         | sk::upon_error([](sk::errc) { return std::uint16_t{0}; })
         | sk::let_value([&a](std::uint16_t) { return et::async_close(a.stream); })
         | sk::upon_error([](sk::errc) {})
         | sk::let_value([&a] { return bs::async_close(a.ctx, a.sock); }) // if close_notify could not be sent
         | sk::repeat_until([] { return false; });
}

template <class Engine>
class app {
public:
    // `config` holds the server's identity (credentials::from_pem) and its generator on a part.
    explicit app(std::shared_ptr<const et::engine_config> config) noexcept
        : s_(std::move(config)), op_(sk::connect(serve(s_), sk::ignore_receiver{})) {}
    app(const app&) = delete;

    bool start(std::uint16_t port = https_port) noexcept {
        if (!s_.stream.role_accepted() || !s_.listener.listen(port)) return false;
        op_.start();
        return true;
    }
    std::uint8_t poll() noexcept { return s_.ctx.poll(); }
    void tick() noexcept { s_.ctx.tick(); }
    std::uint16_t port() const noexcept { return s_.listener.port(); }
    std::uint16_t served() const noexcept { return s_.served; }

private:
    state<Engine> s_;
    decltype(sk::connect(serve(std::declval<state<Engine>&>()), sk::ignore_receiver{})) op_;
};

} // namespace https_status_bsd
