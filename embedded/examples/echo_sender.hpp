// TCP echo server on a W5500, written with senders (#1): the accept, receive and send operations of
// stdnet's signatures composed with the kernel's algorithms, every operation state in the object.
// Two connections are served at once (sockets 0 and 1), each with a 64-byte buffer.
#pragma once

#include <stdnet_embedded/kernel.hpp>
#include <stdnet_embedded/w5500.hpp>

namespace echo_sender {

namespace sk = stdnet::embedded;
namespace w5 = stdnet::embedded::w5500;

inline constexpr std::uint16_t echo_port = 7;
inline constexpr std::uint16_t buffer_bytes = 64;
inline constexpr std::uint8_t connections = 2;

// Accept, echo until the peer closes (or the connection fails: the error becomes the end of the
// stream), close once the last bytes are sent, and again.
template <class Spi>
auto serve(w5::context<Spi>& ctx, std::uint8_t id, std::uint8_t* buf) {
    auto echo = w5::async_receive(ctx, id, buf, buffer_bytes)
              | sk::upon_error([](sk::errc) { return std::uint16_t{0}; })
              | sk::let_value([&ctx, id, buf](std::uint16_t n) {
                    return w5::async_send(ctx, id, buf, n) | sk::upon_error([](sk::errc) { return std::uint16_t{0}; });
                })
              | sk::repeat_until([](std::uint16_t n) { return n == 0; });
    return w5::async_accept(ctx, id, echo_port)
         | sk::let_value([echo] { return echo; })
         | sk::let_value([&ctx, id] { return w5::async_close(ctx, id); })
         | sk::repeat_until([] { return false; });
}

template <class Spi>
class app {
public:
    explicit app(Spi& spi) noexcept
        : dev_(spi), ctx_(dev_),
          op0_(sk::connect(serve(ctx_, 0, buf_[0]), sk::ignore_receiver{})),
          op1_(sk::connect(serve(ctx_, 1, buf_[1]), sk::ignore_receiver{})) {}

    bool begin(const std::uint8_t (&mac)[6], const std::uint8_t (&ip)[4], const std::uint8_t (&gw)[4],
               const std::uint8_t (&mask)[4]) noexcept {
        return dev_.begin(mac, ip, gw, mask);
    }
    void start() noexcept {
        op0_.start();
        op1_.start();
    }
    // One pass of the loop: completes what is ready.
    void poll() noexcept { ctx_.poll(); }

private:
    w5::device<Spi> dev_;
    w5::context<Spi> ctx_;
    std::uint8_t buf_[connections][buffer_bytes];
    decltype(sk::connect(serve(std::declval<w5::context<Spi>&>(), 0, nullptr), sk::ignore_receiver{})) op0_;
    decltype(sk::connect(serve(std::declval<w5::context<Spi>&>(), 1, nullptr), sk::ignore_receiver{})) op1_;
};

} // namespace echo_sender
