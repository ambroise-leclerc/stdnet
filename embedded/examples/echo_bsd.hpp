// The TCP echo server on non-blocking BSD sockets (#6): the program of echo_sender.hpp with the sockets backend, two
// connections on one listener, 64-byte buffers, every operation state in the object. Only the context
// and the connection objects change; the composition of the senders is the W5500 one.
#pragma once

#include <stdnet_embedded/kernel.hpp>
#include <stdnet_embedded/bsd.hpp>

namespace echo_bsd {

namespace sk = stdnet::embedded;
namespace lw = stdnet::embedded::bsd;

inline constexpr std::uint16_t echo_port = 7;
inline constexpr std::uint16_t buffer_bytes = 64;
inline constexpr std::uint8_t connections = 2;

inline auto serve(lw::context& ctx, lw::listener& l, lw::connection& c, std::uint8_t* buf) {
    auto echo = lw::async_receive(ctx, c, buf, buffer_bytes)
              | sk::upon_error([](sk::errc) { return std::uint16_t{0}; })
              | sk::let_value([&ctx, &c, buf](std::uint16_t n) {
                    return lw::async_send(ctx, c, buf, n) | sk::upon_error([](sk::errc) { return std::uint16_t{0}; });
                })
              | sk::repeat_until([](std::uint16_t n) { return n == 0; });
    return lw::async_accept(ctx, l, c)
         | sk::let_value([echo] { return echo; })
         | sk::let_value([&ctx, &c] { return lw::async_close(ctx, c); })
         | sk::repeat_until([] { return false; });
}

class app {
public:
    app() noexcept
        : op0_(sk::connect(serve(ctx_, listener_, conn_[0], buf_[0]), sk::ignore_receiver{})),
          op1_(sk::connect(serve(ctx_, listener_, conn_[1], buf_[1]), sk::ignore_receiver{})) {}
    // Binds the listener (0 chooses a port; after the network interface is up) and starts both servers.
    bool start(std::uint16_t port = echo_port) noexcept {
        if (!listener_.listen(port)) return false;
        op0_.start();
        op1_.start();
        return true;
    }
    std::uint8_t poll() noexcept { return ctx_.poll(); }
    std::uint16_t port() const noexcept { return listener_.port(); }
    void tick() noexcept { ctx_.tick(); }

private:
    lw::context ctx_;
    lw::listener listener_;
    lw::connection conn_[connections];
    std::uint8_t buf_[connections][buffer_bytes];
    decltype(sk::connect(serve(std::declval<lw::context&>(), std::declval<lw::listener&>(), std::declval<lw::connection&>(), nullptr),
                         sk::ignore_receiver{})) op0_;
    decltype(sk::connect(serve(std::declval<lw::context&>(), std::declval<lw::listener&>(), std::declval<lw::connection&>(), nullptr),
                         sk::ignore_receiver{})) op1_;
};

} // namespace echo_bsd
