// A minimal DNS client for the embedded profile (#3): one A query over one UDP socket, as a sender.
// build_query() and parse_answer() are plain functions on a caller's buffer; async_resolve() sends the
// query to a server and waits for the answer with a timeout. No allocation, no recursion, no
// compression pointers followed beyond the first hop of a name.
#pragma once

#include <cstdint>

#include "w5500.hpp"

namespace stdnet::embedded::dns {

inline constexpr std::uint16_t port = 53;
inline constexpr std::uint16_t type_a = 1, class_in = 1;

// Writes a recursive A query for `name` ("example.org") into `buf`; returns its size, 0 when the name
// or the buffer is too long (a label over 63 bytes, a name over 253, a buffer under len + 18).
inline std::uint16_t build_query(std::uint8_t* buf, std::uint16_t cap, const char* name, std::uint16_t id) noexcept {
    std::uint16_t n = 0;
    auto put = [&](std::uint8_t b) { buf[n++] = b; };
    std::uint16_t name_len = 0;
    while (name[name_len] != 0) ++name_len;
    if (name_len == 0 || name_len > 253 || cap < name_len + 18) return 0;
    put(static_cast<std::uint8_t>(id >> 8)), put(static_cast<std::uint8_t>(id));
    put(0x01), put(0x00); // recursion desired
    put(0), put(1);       // one question
    for (int i = 0; i != 6; ++i) put(0);
    std::uint16_t i = 0;
    while (i != name_len) {
        std::uint16_t end = i;
        while (end != name_len && name[end] != '.') ++end;
        const std::uint16_t label = end - i;
        if (label == 0 || label > 63) return 0;
        put(static_cast<std::uint8_t>(label));
        for (; i != end; ++i) put(static_cast<std::uint8_t>(name[i]));
        if (i != name_len) ++i; // the dot
    }
    put(0);
    put(0), put(type_a), put(0), put(class_in);
    return n;
}

namespace detail {
// The offset after a (possibly compressed) name that starts at `p`, or 0 when it runs past `len`.
inline std::uint16_t skip_name(const std::uint8_t* b, std::uint16_t len, std::uint16_t p) noexcept {
    while (p < len) {
        const std::uint8_t c = b[p];
        if (c == 0) return static_cast<std::uint16_t>(p + 1);
        if ((c & 0xC0) == 0xC0) return len - p >= 2 ? static_cast<std::uint16_t>(p + 2) : std::uint16_t{0};
        p = static_cast<std::uint16_t>(p + 1 + c);
    }
    return 0;
}
} // namespace detail

enum class result : std::uint8_t { found, not_found, malformed };

// Reads the answer to the query `id`: the first A record goes to `ip`. `not_found` is a well-formed
// answer without an address (NXDOMAIN, an empty answer); `malformed` is anything else, including a
// different transaction id.
inline result parse_answer(const std::uint8_t* b, std::uint16_t len, std::uint16_t id, std::uint8_t (&ip)[4]) noexcept {
    if (len < 12 || static_cast<std::uint16_t>(b[0] << 8 | b[1]) != id || !(b[2] & 0x80)) return result::malformed;
    const std::uint8_t rcode = b[3] & 0x0F;
    const std::uint16_t questions = static_cast<std::uint16_t>(b[4] << 8 | b[5]);
    const std::uint16_t answers = static_cast<std::uint16_t>(b[6] << 8 | b[7]);
    std::uint16_t p = 12;
    for (std::uint16_t q = 0; q != questions; ++q) {
        p = detail::skip_name(b, len, p);
        if (p == 0 || len - p < 4) return result::malformed; // subtractions: no 16-bit wrap on AVR
        p = static_cast<std::uint16_t>(p + 4);
    }
    if (rcode != 0) return result::not_found;
    for (std::uint16_t a = 0; a != answers; ++a) {
        p = detail::skip_name(b, len, p);
        if (p == 0 || len - p < 10) return result::malformed;
        const std::uint16_t type = static_cast<std::uint16_t>(b[p] << 8 | b[p + 1]);
        const std::uint16_t cls = static_cast<std::uint16_t>(b[p + 2] << 8 | b[p + 3]);
        const std::uint16_t rdlen = static_cast<std::uint16_t>(b[p + 8] << 8 | b[p + 9]);
        p = static_cast<std::uint16_t>(p + 10);
        if (rdlen > len - p) return result::malformed;
        if (type == type_a && cls == class_in && rdlen == 4) {
            for (std::uint8_t i = 0; i != 4; ++i) ip[i] = b[p + i];
            return result::found;
        }
        p = static_cast<std::uint16_t>(p + rdlen);
    }
    return result::not_found;
}

// async_resolve(ctx, sock, local_port, server, buf, qlen, cap, out, id, timeout): sends the query that
// build_query() put in `buf` (`qlen` bytes) from UDP socket `sock` and completes with set_value() once
// an answer to the query `query_id` (read at each datagram, so that a program can change it
// per round; it must outlive the operation) arrived from `server` port 53; `out` is then the parse_answer() result and `ip` its address. An answer
// to another query or from another source (a stray datagram) is dropped and the wait goes on; set_error(errc::timed_out) when
// no answer came within `timeout` ticks of the last datagram. The answer overwrites the query in `buf`,
// `cap` bytes long: 512 for a full answer (a longer one is truncated and dropped as malformed).
template <class Spi>
auto async_resolve(w5500::context<Spi>& ctx, std::uint8_t sock, std::uint16_t local_port,
                   const std::uint8_t (&server)[4], std::uint8_t* buf, std::uint16_t qlen, std::uint16_t cap,
                   result& out, std::uint8_t (&ip)[4], const std::uint16_t& query_id, std::uint16_t timeout) noexcept {
    const std::uint8_t srv[4] = {server[0], server[1], server[2], server[3]};
    auto answer = w5500::async_receive_from(ctx, sock, local_port, buf, cap, timeout)
                | then([buf, &out, &ip, &query_id, srv](w5500::datagram d) {
                      // Only the server we asked, from its DNS port, is believed.
                      const bool ours = d.port == port && d.from[0] == srv[0] && d.from[1] == srv[1] &&
                                        d.from[2] == srv[2] && d.from[3] == srv[3];
                      out = ours ? parse_answer(buf, d.size, query_id, ip) : result::malformed;
                      return out;
                  })
                | repeat_until([](result r) { return r != result::malformed; });
    return w5500::async_send_to(ctx, sock, local_port, srv, port, buf, qlen)
         | let_value([answer](std::uint16_t) { return answer; });
}

} // namespace stdnet::embedded::dns
