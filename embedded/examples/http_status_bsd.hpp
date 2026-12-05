// The status page of http_status.hpp on non-blocking BSD sockets (#6): the same composition, with the
// sockets context, for ESP-IDF (and any POSIX host). Two connections, one 64-byte request buffer and one
// 128-byte page each.
#pragma once

#include <stdnet_embedded/bsd.hpp>
#include <stdnet_embedded/kernel.hpp>

#include "http_status.hpp"

namespace http_status_bsd {

namespace sk = stdnet::embedded;
namespace bs = stdnet::embedded::bsd;
using http_status::connection;

inline auto serve(bs::context& ctx, bs::listener& l, bs::connection& sock, connection& c, std::uint16_t& served) {
    return bs::async_accept(ctx, l, sock)
         | sk::let_value([&ctx, &sock, &c] { return bs::async_receive(ctx, sock, c.request, http_status::request_bytes); })
         | sk::then([&ctx, &c, &served](std::uint16_t) {
               ++served;
               return http_status::render(c.page, ctx.now(), served);
           })
         | sk::let_value([&ctx, &sock, &c](std::uint16_t n) { return bs::async_send(ctx, sock, c.page, n); })
         | sk::upon_error([](sk::errc) { return std::uint16_t{0}; })
         | sk::let_value([&ctx, &sock](std::uint16_t) { return bs::async_close(ctx, sock); })
         | sk::repeat_until([] { return false; });
}

class app {
public:
    app() noexcept
        : op0_(sk::connect(serve(ctx_, listener_, socks_[0], conn_[0], served_), sk::ignore_receiver{})),
          op1_(sk::connect(serve(ctx_, listener_, socks_[1], conn_[1], served_), sk::ignore_receiver{})) {}
    bool start(std::uint16_t port = http_status::http_port) noexcept {
        if (!listener_.listen(port)) return false;
        op0_.start();
        op1_.start();
        return true;
    }
    std::uint8_t poll() noexcept { return ctx_.poll(); }
    void tick() noexcept { ctx_.tick(); }
    std::uint16_t port() const noexcept { return listener_.port(); }

private:
    bs::context ctx_;
    bs::listener listener_;
    bs::connection socks_[http_status::connections];
    connection conn_[http_status::connections];
    std::uint16_t served_ = 0;
    decltype(sk::connect(serve(std::declval<bs::context&>(), std::declval<bs::listener&>(), std::declval<bs::connection&>(),
                               std::declval<connection&>(), std::declval<std::uint16_t&>()), sk::ignore_receiver{})) op0_;
    decltype(sk::connect(serve(std::declval<bs::context&>(), std::declval<bs::listener&>(), std::declval<bs::connection&>(),
                               std::declval<connection&>(), std::declval<std::uint16_t&>()), sk::ignore_receiver{})) op1_;
};

} // namespace http_status_bsd
