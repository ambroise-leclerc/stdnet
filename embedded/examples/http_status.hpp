// A status page on a W5500 (#3): an HTTP/1.0 server on port 80 with senders, two connections, one
// 64-byte request buffer and one 128-byte page per connection. Every operation state is in the
// object; the page says how many ticks the context has run and how many requests were served.
#pragma once

#include <stdnet_embedded/kernel.hpp>
#include <stdnet_embedded/w5500.hpp>

namespace http_status {

namespace sk = stdnet::embedded;
namespace w5 = stdnet::embedded::w5500;

inline constexpr std::uint16_t http_port = 80;
inline constexpr std::uint16_t request_bytes = 64;
inline constexpr std::uint16_t page_bytes = 128;
inline constexpr std::uint8_t connections = 2;

// Writes `v` in decimal at `p`, returns the end.
inline char* put_decimal(char* p, std::uint16_t v) noexcept {
    char digits[5];
    std::uint8_t n = 0;
    do {
        digits[n++] = static_cast<char>('0' + v % 10);
        v = static_cast<std::uint16_t>(v / 10);
    } while (v != 0);
    while (n != 0) *p++ = digits[--n];
    return p;
}
inline char* put_text(char* p, const char* s) noexcept {
    while (*s != 0) *p++ = *s++;
    return p;
}

// The response, built into `page`: returns its length.
inline std::uint16_t render(std::uint8_t* page, std::uint16_t ticks, std::uint16_t served) noexcept {
    char* const begin = reinterpret_cast<char*>(page);
    char* p = put_text(begin, "HTTP/1.0 200 OK\r\nContent-Type: text/plain\r\nConnection: close\r\n\r\nticks ");
    p = put_decimal(p, ticks);
    p = put_text(p, "\nrequests ");
    p = put_decimal(p, served);
    *p++ = '\n';
    return static_cast<std::uint16_t>(p - begin);
}

struct connection {
    std::uint8_t request[request_bytes];
    std::uint8_t page[page_bytes];
};

// Accept, read the request (one read: the page does not depend on it), answer, close, and again. A
// failed receive or send ends that connection only.
template <class Spi>
auto serve(w5::context<Spi>& ctx, std::uint8_t id, connection& c, std::uint16_t& served) {
    return w5::async_accept(ctx, id, http_port)
         | sk::let_value([&ctx, id, &c] { return w5::async_receive(ctx, id, c.request, request_bytes); })
         | sk::then([&ctx, &c, &served](std::uint16_t) {
               ++served;
               return render(c.page, ctx.now(), served);
           })
         | sk::let_value([&ctx, id, &c](std::uint16_t n) { return w5::async_send(ctx, id, c.page, n); })
         | sk::upon_error([](sk::errc) { return std::uint16_t{0}; })
         | sk::let_value([&ctx, id](std::uint16_t) { return w5::async_close(ctx, id); })
         | sk::repeat_until([] { return false; });
}

template <class Spi>
class app {
public:
    explicit app(Spi& spi) noexcept
        : dev_(spi), ctx_(dev_),
          op0_(sk::connect(serve(ctx_, 0, conn_[0], served_), sk::ignore_receiver{})),
          op1_(sk::connect(serve(ctx_, 1, conn_[1], served_), sk::ignore_receiver{})) {}

    bool begin(const std::uint8_t (&mac)[6], const std::uint8_t (&ip)[4], const std::uint8_t (&gw)[4],
               const std::uint8_t (&mask)[4]) noexcept {
        return dev_.begin(mac, ip, gw, mask);
    }
    void start() noexcept {
        op0_.start();
        op1_.start();
    }
    void poll() noexcept { ctx_.poll(); }
    void tick() noexcept { ctx_.tick(); } // from the timer interrupt

private:
    w5::device<Spi> dev_;
    w5::context<Spi> ctx_;
    connection conn_[connections];
    std::uint16_t served_ = 0;
    decltype(sk::connect(serve(std::declval<w5::context<Spi>&>(), 0, std::declval<connection&>(), std::declval<std::uint16_t&>()),
                         sk::ignore_receiver{})) op0_;
    decltype(sk::connect(serve(std::declval<w5::context<Spi>&>(), 1, std::declval<connection&>(), std::declval<std::uint16_t&>()),
                         sk::ignore_receiver{})) op1_;
};

} // namespace http_status
