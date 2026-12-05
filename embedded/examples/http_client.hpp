// A client on a W5500 (#3), the other direction: every `period` ticks it resolves a host name over
// UDP (embedded/dns.hpp), connects to it on port 80, sends a request, reads the first bytes of the
// answer and closes. Four sockets: 0 for DNS, 1 for the connection. A failure of any step (no answer
// within the timeout, the connection refused or timed out) ends that round, and the next one starts
// after the period. One operation state, no allocation.
#pragma once

#include <stdnet_embedded/dns.hpp>
#include <stdnet_embedded/kernel.hpp>
#include <stdnet_embedded/w5500.hpp>

namespace http_client {

namespace sk = stdnet::embedded;
namespace w5 = stdnet::embedded::w5500;
namespace dns = stdnet::embedded::dns;

inline constexpr std::uint16_t first_query_id = 0x5D01, dns_local_port = 5301, tcp_local_port = 40001;
inline constexpr std::uint16_t dns_timeout = 2000, period = 10000; // ticks of 1 ms
inline constexpr std::uint16_t buffer_bytes = 128;

struct state {
    state(const char* h, const std::uint8_t (&dns_server)[4]) noexcept
        : host(h), server{dns_server[0], dns_server[1], dns_server[2], dns_server[3]} {}
    const char* host;
    std::uint8_t server[4];     // the DNS server
    std::uint8_t address[4] = {};
    dns::result found = dns::result::malformed;
    std::uint16_t query_id = first_query_id; // changes every round
    std::uint16_t qlen = 0;     // of the query built at the start of each round
    std::uint16_t status_bytes = 0; // what the last round read
    std::uint8_t buf[buffer_bytes];
    static constexpr char request[] = "GET / HTTP/1.0\r\nConnection: close\r\n\r\n";
};

template <class Spi>
auto fetch(w5::context<Spi>& ctx, state& st) {
    constexpr std::uint8_t dns_sock = 0, tcp_sock = 1; // the UDP socket stays open between rounds
    // The answer overwrites the query in the buffer: each round builds it again.
    auto round = sk::just()
               | sk::then([&st] { ++st.query_id;
                   st.qlen = dns::build_query(st.buf, buffer_bytes, st.host, st.query_id); })
               | sk::let_value([&ctx, &st] {
                     return dns::async_resolve(ctx, dns_sock, dns_local_port, st.server, st.buf, st.qlen, buffer_bytes,
                                               st.found, st.address, st.query_id, dns_timeout);
                 })
               | sk::let_value([&st] { return sk::check(st.found == dns::result::found, sk::errc::host_not_found); })
               | sk::let_value([&ctx, &st] {
                     return w5::async_connect(ctx, tcp_sock, tcp_local_port, st.address, 80);
                 })
               | sk::let_value([&ctx, &st] {
                     return w5::async_send(ctx, tcp_sock, reinterpret_cast<const std::uint8_t*>(state::request),
                                           sizeof state::request - 1);
                 })
               | sk::let_value([&ctx, &st](std::uint16_t) {
                     return w5::async_receive(ctx, tcp_sock, st.buf, buffer_bytes);
                 })
               | sk::then([&st](std::uint16_t n) { st.status_bytes = n; })
               | sk::upon_error([&st](sk::errc) { st.status_bytes = 0; });
    return round
         | sk::let_value([&ctx, tcp_sock] { return w5::async_close(ctx, tcp_sock); })
         | sk::let_value([&ctx] { return w5::async_wait(ctx, period); })
         | sk::repeat_until([] { return false; });
}

template <class Spi>
class app {
public:
    app(Spi& spi, const char* host, const std::uint8_t (&dns_server)[4]) noexcept
        : dev_(spi), ctx_(dev_), st_(host, dns_server),
          op_(sk::connect(fetch(ctx_, st_), sk::ignore_receiver{})) {}
    bool begin(const std::uint8_t (&mac)[6], const std::uint8_t (&ip)[4], const std::uint8_t (&gw)[4],
               const std::uint8_t (&mask)[4]) noexcept {
        return dev_.begin(mac, ip, gw, mask);
    }
    void start() noexcept { op_.start(); }
    void poll() noexcept { ctx_.poll(); }
    void tick() noexcept { ctx_.tick(); }
    const state& result() const noexcept { return st_; }

private:
    w5::device<Spi> dev_;
    w5::context<Spi> ctx_;
    state st_;
    decltype(sk::connect(fetch(std::declval<w5::context<Spi>&>(), std::declval<state&>()), sk::ignore_receiver{})) op_;
};

} // namespace http_client
