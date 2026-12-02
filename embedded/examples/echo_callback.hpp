// The same TCP echo server on the same W5500 driver, written the way embedded Ethernet libraries
// are: a loop that reads each socket's status and calls event handlers (#1), the baseline of the
// footprint comparison. Same sockets, port, buffers and behaviour; the one difference is that a
// full transmit buffer makes on_data wait (the sender version waits asynchronously).
#pragma once

#include <stdnet_embedded/w5500.hpp>

namespace echo_callback {

namespace w5 = stdnet::embedded::w5500;

inline constexpr std::uint16_t echo_port = 7;
inline constexpr std::uint16_t buffer_bytes = 64;
inline constexpr std::uint8_t connections = 2;

template <class Spi>
class app {
public:
    using data_handler = void (*)(app&, std::uint8_t id, const std::uint8_t* data, std::uint16_t n);

    explicit app(Spi& spi) noexcept : dev_(spi), on_data_(&echo) {}

    bool begin(const std::uint8_t (&mac)[6], const std::uint8_t (&ip)[4], const std::uint8_t (&gw)[4],
               const std::uint8_t (&mask)[4]) noexcept {
        return dev_.begin(mac, ip, gw, mask);
    }
    void start() noexcept {}

    void poll() noexcept {
        for (std::uint8_t id = 0; id != connections; ++id) {
            const std::uint8_t sr = dev_.status(id);
            if (sr == w5::sr_closed || sr == w5::sr_init) {
                dev_.listen(id, echo_port);
            } else if (sr == w5::sr_established || sr == w5::sr_close_wait) {
                const std::uint16_t n = dev_.receive(id, buf_[id], buffer_bytes);
                if (n != 0) on_data_(*this, id, buf_[id], n);
                else if (sr == w5::sr_close_wait && dev_.tx_idle(id)) dev_.disconnect(id); // after the last SEND
            }
        }
    }

    w5::device<Spi>& dev() noexcept { return dev_; }

private:
    static void echo(app& a, std::uint8_t id, const std::uint8_t* data, std::uint16_t n) {
        while (!a.dev_.can_send(id, n)) {
            const std::uint8_t sr = a.dev_.status(id);
            if (sr != w5::sr_established && sr != w5::sr_close_wait) return; // the connection is gone
        }
        a.dev_.send(id, data, n);
    }

    w5::device<Spi> dev_;
    data_handler on_data_;
    std::uint8_t buf_[connections][buffer_bytes];
};

} // namespace echo_callback
