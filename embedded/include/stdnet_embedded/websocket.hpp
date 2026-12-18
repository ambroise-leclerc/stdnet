// SPDX-License-Identifier: Apache-2.0 WITH LLVM-exception
// The server side of WebSocket (RFC 6455) for the embedded profile (#6), over a byte stream of any backend: a
// connection of bsd.hpp, lwip.hpp or w5500.hpp (plain_stream), or a TLS stream of tls.hpp (secure_stream).
//
//   websocket::connection<websocket::plain_stream<bsd::context, bsd::connection>> ws({&ctx, &sock}, "WebFront_0.1");
//   bsd::async_accept(ctx, l, sock)
//     | let_value([&] { return websocket::async_read_request(ws); })      // set_value(request kind)
//     | let_value([&](websocket::request r) { return websocket::async_upgrade(ws); })   // 101 Switching Protocols
//     | let_value([&] { return websocket::async_receive(ws); })           // set_value(n): ws.message(), 0 once closed
//     | let_value([&](std::uint16_t n) { return websocket::async_send(ws, data, len, websocket::opcode::binary); })
//
// The opening handshake reads one HTTP request; a GET without an upgrade can be answered on the same connection with
// async_write (a page, a script). Messages are received whole, fragmented or not, up to Capacity bytes (a larger one
// closes with 1009, errc::message_size; a text message that is not UTF-8 with 1007); a ping is answered with a pong,
// a close with a close (the receive then completes with 0 and closed() is true; an empty message completes with 0
// too). Messages are sent in one frame
// each. One receive at a time (the message is in the connection's buffer until the next receive), beside any number
// of sends and a close: one operation writes at a time, so that frames never interleave, and the others wait and run
// again when that transfer ends. No allocation, no exception: the buffers are part of the connection.
#pragma once

#include <cstddef>
#include <cstdint>
#include <cstring>
#include <span>
#include <string_view>
#include <type_traits>
#include <utility>

#include "kernel.hpp"

// The backend's senders, called from a namespace that declares no function of these names, so that only
// argument-dependent lookup finds them (as in tls.hpp).
namespace stdnet::embedded_ws_adl {
template <class C, class T>
auto receive(C& ctx, T& t, std::uint8_t* buf, std::uint16_t len) noexcept {
    return async_receive(ctx, t, buf, len);
}
template <class C, class T>
auto send(C& ctx, T& t, const std::uint8_t* data, std::uint16_t len) noexcept {
    return async_send(ctx, t, data, len);
}
template <class C, class T>
auto close(C& ctx, T& t) noexcept {
    return async_close(ctx, t);
}
template <class S>
auto receive(S& s, std::uint8_t* buf, std::uint16_t len) noexcept {
    return async_receive(s, buf, len);
}
template <class S>
auto send(S& s, const std::uint8_t* data, std::uint16_t len) noexcept {
    return async_send(s, data, len);
}
template <class S>
auto close(S& s) noexcept {
    return async_close(s);
}
} // namespace stdnet::embedded_ws_adl

namespace stdnet::embedded::websocket {

// ------------------------------------------------------------------------------------------ byte streams

// A connection of a backend: async_receive(ctx, conn, ...), async_send(ctx, conn, ...), async_close(ctx, conn).
template <class Context, class Connection>
struct plain_stream {
    Context* ctx;
    Connection* conn;
    auto receive(std::uint8_t* buf, std::uint16_t len) const noexcept { return embedded_ws_adl::receive(*ctx, *conn, buf, len); }
    auto send(const std::uint8_t* data, std::uint16_t len) const noexcept { return embedded_ws_adl::send(*ctx, *conn, data, len); }
    auto close() const noexcept { return embedded_ws_adl::close(*ctx, *conn); }
};

// A TLS stream of tls.hpp (wss://): async_receive(s, ...), async_send(s, ...), async_close(s).
template <class TlsStream>
struct secure_stream {
    TlsStream* s;
    auto receive(std::uint8_t* buf, std::uint16_t len) const noexcept { return embedded_ws_adl::receive(*s, buf, len); }
    auto send(const std::uint8_t* data, std::uint16_t len) const noexcept { return embedded_ws_adl::send(*s, data, len); }
    auto close() const noexcept { return embedded_ws_adl::close(*s); }
};

enum class opcode : std::uint8_t { continuation = 0, text = 1, binary = 2, close = 8, ping = 9, pong = 10, none = 0xff };

// What async_read_request read: a GET that asks for this WebSocket, or another GET (to answer with a page).
enum class request : std::uint8_t { page, upgrade };

namespace detail {

// SHA-1 (RFC 3174), for Sec-WebSocket-Accept only: it is not used for security there.
class sha1 {
public:
    void update(const void* data, std::size_t n) noexcept {
        const auto* p = static_cast<const std::uint8_t*>(data);
        for (std::size_t i = 0; i != n; ++i) {
            block_[used_++] = p[i];
            if (used_ == 64) compress();
        }
        bits_ += static_cast<std::uint64_t>(n) * 8;
    }
    void finish(std::uint8_t (&out)[20]) noexcept {
        const std::uint64_t bits = bits_;
        const std::uint8_t one = 0x80, zero = 0;
        update(&one, 1);
        while (used_ != 56) update(&zero, 1);
        for (int i = 7; i >= 0; --i) {
            const auto b = static_cast<std::uint8_t>(bits >> (i * 8));
            update(&b, 1);
        }
        for (int i = 0; i != 20; ++i) out[i] = static_cast<std::uint8_t>(h_[i / 4] >> (24 - 8 * (i % 4)));
    }

private:
    static std::uint32_t rol(std::uint32_t x, int n) noexcept { return (x << n) | (x >> (32 - n)); }
    void compress() noexcept {
        std::uint32_t w[80];
        for (int i = 0; i != 16; ++i)
            w[i] = std::uint32_t{block_[4 * i]} << 24 | std::uint32_t{block_[4 * i + 1]} << 16 | std::uint32_t{block_[4 * i + 2]} << 8 |
                   block_[4 * i + 3];
        for (int i = 16; i != 80; ++i) w[i] = rol(w[i - 3] ^ w[i - 8] ^ w[i - 14] ^ w[i - 16], 1);
        std::uint32_t a = h_[0], b = h_[1], c = h_[2], d = h_[3], e = h_[4];
        for (int i = 0; i != 80; ++i) {
            std::uint32_t f, k;
            if (i < 20) f = (b & c) | (~b & d), k = 0x5A827999;
            else if (i < 40) f = b ^ c ^ d, k = 0x6ED9EBA1;
            else if (i < 60) f = (b & c) | (b & d) | (c & d), k = 0x8F1BBCDC;
            else f = b ^ c ^ d, k = 0xCA62C1D6;
            const std::uint32_t t = rol(a, 5) + f + e + k + w[i];
            e = d, d = c, c = rol(b, 30), b = a, a = t;
        }
        h_[0] += a, h_[1] += b, h_[2] += c, h_[3] += d, h_[4] += e;
        used_ = 0;
    }
    std::uint32_t h_[5] = {0x67452301, 0xEFCDAB89, 0x98BADCFE, 0x10325476, 0xC3D2E1F0};
    std::uint8_t block_[64] = {};
    std::size_t used_ = 0;
    std::uint64_t bits_ = 0;
};

// Base64 of 20 bytes: 28 characters.
inline void base64_20(const std::uint8_t (&in)[20], char (&out)[28]) noexcept {
    constexpr char alphabet[] = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    int o = 0;
    for (int i = 0; i < 20; i += 3) {
        const std::uint32_t v = std::uint32_t{in[i]} << 16 | (i + 1 < 20 ? std::uint32_t{in[i + 1]} << 8 : 0) |
                                (i + 2 < 20 ? std::uint32_t{in[i + 2]} : 0);
        out[o++] = alphabet[v >> 18 & 63];
        out[o++] = alphabet[v >> 12 & 63];
        out[o++] = i + 1 < 20 ? alphabet[v >> 6 & 63] : '=';
        out[o++] = i + 2 < 20 ? alphabet[v & 63] : '=';
    }
}

// Sec-WebSocket-Accept: base64(SHA-1(key + the GUID of RFC 6455 §1.3)).
inline void accept_key(std::string_view key, char (&out)[28]) noexcept {
    constexpr std::string_view guid = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11";
    sha1 h;
    h.update(key.data(), key.size());
    h.update(guid.data(), guid.size());
    std::uint8_t digest[20];
    h.finish(digest);
    base64_20(digest, out);
}

inline char lower(char c) noexcept { return c >= 'A' && c <= 'Z' ? static_cast<char>(c - 'A' + 'a') : c; }
inline bool iequal(std::string_view a, std::string_view b) noexcept {
    if (a.size() != b.size()) return false;
    for (std::size_t i = 0; i != a.size(); ++i)
        if (lower(a[i]) != lower(b[i])) return false;
    return true;
}
inline std::string_view trim(std::string_view s) noexcept {
    while (!s.empty() && (s.front() == ' ' || s.front() == '\t')) s.remove_prefix(1);
    while (!s.empty() && (s.back() == ' ' || s.back() == '\t')) s.remove_suffix(1);
    return s;
}
// Whether the comma-separated list `list` holds `token` (case-insensitive).
inline bool has_token(std::string_view list, std::string_view token) noexcept {
    while (!list.empty()) {
        const auto comma = list.find(',');
        if (iequal(trim(list.substr(0, comma)), token)) return true;
        if (comma == std::string_view::npos) break;
        list.remove_prefix(comma + 1);
    }
    return false;
}

// Whether `n` bytes at `p` are UTF-8 (RFC 3629: no overlong form, no surrogate, at most U+10FFFF).
inline bool valid_utf8(const std::uint8_t* p, std::size_t n) noexcept {
    for (std::size_t i = 0; i < n;) {
        const std::uint8_t b = p[i];
        std::size_t more;
        std::uint32_t cp, min;
        if (b < 0x80) {
            ++i;
            continue;
        }
        if ((b & 0xe0) == 0xc0) more = 1, cp = b & 0x1f, min = 0x80;
        else if ((b & 0xf0) == 0xe0) more = 2, cp = b & 0x0f, min = 0x800;
        else if ((b & 0xf8) == 0xf0) more = 3, cp = b & 0x07, min = 0x10000;
        else return false;
        if (n - i <= more) return false;
        for (std::size_t k = 1; k <= more; ++k) {
            if ((p[i + k] & 0xc0) != 0x80) return false;
            cp = cp << 6 | (p[i + k] & 0x3f);
        }
        if (cp < min || cp > 0x10ffff || (cp >= 0xd800 && cp <= 0xdfff)) return false;
        i += more + 1;
    }
    return true;
}

// Whether a close frame may carry this status (RFC 6455 §7.4, and the IANA registry's 1012 to 1014).
inline bool valid_close_status(std::uint16_t s) noexcept {
    return (s >= 1000 && s <= 1003) || (s >= 1007 && s <= 1014) || (s >= 3000 && s <= 4999);
}

// An operation waiting for the reading or the writing turn of a connection.
struct waiter {
    waiter* next = nullptr;
    void (*resume)(waiter*) noexcept = nullptr;
};

template <class C, class V, class R>
class op;

} // namespace detail

// A WebSocket connection on the server side, over a byte stream. Capacity bounds a received message and the HTTP
// request of the opening handshake. The stream is not owned: reset() before each new transport connection.
template <class Stream, std::uint16_t Capacity = 1024>
class connection {
public:
    static_assert(Capacity >= 128, "room for control frames and a request line");
    static_assert(Capacity <= 0xffff - 14, "the received bytes (a frame header and a message) are counted on 16 bits");
    explicit connection(Stream s, std::string_view protocol = {}) noexcept : stream_(s), protocol_(protocol) {}
    connection(const connection&) = delete;

    // A new transport connection: no pending operation, every state cleared.
    void reset() noexcept {
        in_len_ = msg_len_ = 0;
        fragmented_ = open_ = closing_ = upgrade_ = ended_ = false;
        key_len_ = path_len_ = 0;
        tx_ = rx_ = false;
        waiters_ = nullptr;
    }

    // After async_read_request: the target of the request (at most 63 bytes are kept).
    std::string_view path() const noexcept { return {path_, path_len_}; }
    // The protocol both ends agreed on (Sec-WebSocket-Protocol), empty if none.
    std::string_view protocol() const noexcept { return agreed_ ? protocol_ : std::string_view{}; }
    // After async_receive: the message, valid until the next receive.
    std::span<const std::uint8_t> message() const noexcept { return {msg_, msg_len_}; }
    bool message_is_text() const noexcept { return text_; }
    // Whether the opening handshake is done and no close was sent or received.
    bool is_open() const noexcept { return open_ && !closing_; }
    // Whether a receive completed with the end of the connection (a close received and answered, or the end of the
    // stream) rather than with a message, which may be empty.
    bool closed() const noexcept { return ended_; }
    Stream& stream() noexcept { return stream_; }

private:
    template <class C, class V, class R>
    friend class detail::op;

    Stream stream_;
    std::string_view protocol_;
    bool agreed_ = false;
    // received bytes not parsed yet: the request, then frames (a frame's header is at most 14 bytes)
    std::uint8_t in_[Capacity + 14] = {};
    std::uint16_t in_len_ = 0;
    std::uint8_t msg_[Capacity] = {};
    std::uint16_t msg_len_ = 0;
    bool text_ = false;
    bool fragmented_ = false; // a message's first frame came without FIN
    bool open_ = false;
    bool closing_ = false; // a close frame was sent or received
    bool ended_ = false;   // a receive completed with the end of the connection
    bool upgrade_ = false;
    char key_[32] = {};
    std::uint8_t key_len_ = 0;
    char path_[63] = {};
    std::uint8_t path_len_ = 0;
    // what the writing operation writes: a frame header (at most 4 bytes: a payload under 64 KiB), the 101 response
    std::uint8_t head_[4] = {};
    char response_[160 + 64] = {};
    // turns: one operation writes, one reads; the others wait
    bool tx_ = false;
    bool rx_ = false;
    detail::waiter* waiters_ = nullptr;
};

namespace detail {

enum class mode : std::uint8_t { read_request, upgrade, receive, send, write, close };

// One operation of a connection, a loop of steps like the TLS stream's: it takes the reading or the writing turn
// it needs (or waits for it), starts one transfer of the stream, and runs again when the transfer completes. Its own
// completion is recorded and delivered when the loop ends, as its last action.
template <class C, class V, class R>
class op : waiter {
    using stream_type = std::remove_cvref_t<decltype(std::declval<C&>().stream())>;
    struct received_r {
        op* self;
        void set_value(std::uint16_t n) noexcept { self->on_received(n); }
        void set_error(errc e) noexcept { self->release_rx(), self->finish_error(e); }
        void set_stopped() noexcept { self->release_rx(), self->finish_stopped(); }
        stop_token get_stop_token() const noexcept { return stdnet::embedded::get_stop_token(self->r_); }
    };
    struct sent_r {
        op* self;
        void set_value(std::uint16_t n) noexcept { self->on_sent(n); }
        void set_error(errc e) noexcept { self->on_send_failed(e); }
        void set_stopped() noexcept { self->release_tx(), self->finish_stopped(); }
        stop_token get_stop_token() const noexcept { return stdnet::embedded::get_stop_token(self->r_); }
    };
    struct closed_r {
        op* self;
        void set_value() noexcept { self->finish(result::value); }
        void set_error(errc e) noexcept { self->finish_error(e); }
        void set_stopped() noexcept { self->finish_stopped(); }
        stop_token get_stop_token() const noexcept { return stdnet::embedded::get_stop_token(self->r_); }
    };
    using receive_sender = decltype(std::declval<const stream_type&>().receive(nullptr, std::uint16_t{}));
    using send_sender = decltype(std::declval<const stream_type&>().send(nullptr, std::uint16_t{}));
    using close_sender = decltype(std::declval<const stream_type&>().close());

public:
    op(R r, C& c, mode m, const std::uint8_t* data, std::uint16_t len, opcode code) noexcept
        : r_(r), c_(&c), mode_(m), data_(data), len_(len), code_(code) {}
    op(const op&) = delete;

    void start() noexcept {
        switch (mode_) {
        case mode::read_request: c_->reset(); break;
        case mode::send:
            if (code_ == opcode::none) return finish(result::value); // nothing to send: set_value(0)
            if (!c_->is_open()) return finish_error(errc::connection_reset);
            break;
        case mode::close:
            if (!c_->open_ || c_->closing_) break; // only the transport is closed
            c_->closing_ = true;
            put_control(opcode::close, close_normal, 0);
            break;
        default: break;
        }
        run();
    }

private:
    static constexpr std::uint16_t close_normal = 1000, close_protocol = 1002, close_invalid_data = 1007, close_too_big = 1009;
    static constexpr std::uint32_t Capacity_of() noexcept { return sizeof(std::declval<C&>().msg_); }

    enum class result : std::uint8_t { none, value, error, stopped };

    void run() noexcept {
        if (running_) {
            again_ = true;
            return;
        }
        running_ = true;
        do {
            again_ = false;
            step();
        } while (again_ && result_ == result::none);
        running_ = false;
        if (result_ != result::none) deliver();
    }

    void step() noexcept {
        if (stdnet::embedded::get_stop_token(r_).stop_requested()) return finish_stopped();
        switch (mode_) {
        case mode::read_request: return step_request();
        case mode::upgrade: return step_write_all();
        case mode::write: return step_write_all();
        case mode::send: return step_write_all();
        case mode::receive: return step_receive();
        case mode::close: return step_close();
        }
    }

    // ---------------------------------------------------------------------- the opening handshake

    void step_request() noexcept {
        auto& c = *c_;
        const std::string_view in(reinterpret_cast<const char*>(c.in_), c.in_len_);
        const auto end = in.find("\r\n\r\n");
        if (end == std::string_view::npos) return read_more();
        const std::string_view head = in.substr(0, end + 2);
        // GET <path> HTTP/1.1
        const auto line_end = head.find("\r\n");
        const std::string_view line = head.substr(0, line_end);
        if (!line.starts_with("GET ")) return finish_error(errc::not_supported);
        const auto path_end = line.find(' ', 4);
        if (path_end == std::string_view::npos) return finish_error(errc::not_supported);
        const std::string_view path = line.substr(4, path_end - 4);
        c.path_len_ = static_cast<std::uint8_t>(std::min<std::size_t>(path.size(), sizeof c.path_));
        std::memcpy(c.path_, path.data(), c.path_len_);
        bool upgrade = false, connection_upgrade = false, version = false;
        c.agreed_ = false;
        for (std::string_view rest = head.substr(line_end + 2); !rest.empty();) {
            const auto eol = rest.find("\r\n");
            const std::string_view field = rest.substr(0, eol);
            rest.remove_prefix(eol == std::string_view::npos ? rest.size() : eol + 2);
            const auto colon = field.find(':');
            if (colon == std::string_view::npos) continue;
            const std::string_view name = field.substr(0, colon), value = trim(field.substr(colon + 1));
            if (iequal(name, "Upgrade")) upgrade = has_token(value, "websocket");
            else if (iequal(name, "Connection")) connection_upgrade = has_token(value, "Upgrade");
            else if (iequal(name, "Sec-WebSocket-Version")) version = value == "13";
            else if (iequal(name, "Sec-WebSocket-Key") && value.size() <= sizeof c.key_) {
                c.key_len_ = static_cast<std::uint8_t>(value.size());
                std::memcpy(c.key_, value.data(), value.size());
            } else if (iequal(name, "Sec-WebSocket-Protocol") && !c.protocol_.empty() && has_token(value, c.protocol_)) {
                c.agreed_ = true;
            }
        }
        consume(static_cast<std::uint16_t>(end + 4));
        c.upgrade_ = upgrade && connection_upgrade && version && c.key_len_ == 24;
        if (upgrade && !c.upgrade_) return finish_error(errc::not_supported); // a malformed upgrade
        count_ = static_cast<std::uint16_t>(c.upgrade_ ? request::upgrade : request::page);
        finish(result::value);
    }

    // The 101 response, built when the upgrade starts.
    void build_response() noexcept {
        auto& c = *c_;
        char accept[28];
        accept_key({c.key_, c.key_len_}, accept);
        char* p = c.response_;
        auto put = [&p](std::string_view s) {
            std::memcpy(p, s.data(), s.size());
            p += s.size();
        };
        put("HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: ");
        put({accept, sizeof accept});
        put("\r\n");
        if (c.agreed_ && c.protocol_.size() <= 64) {
            put("Sec-WebSocket-Protocol: ");
            put(c.protocol_);
            put("\r\n");
        }
        put("\r\n");
        pieces_[0] = {reinterpret_cast<const std::uint8_t*>(c.response_), static_cast<std::uint16_t>(p - c.response_)};
        pieces_[1] = {};
    }

    // ---------------------------------------------------------------------- writing

    // A frame (or the 101 response, or raw bytes): the pieces are written in order while this operation holds the
    // writing turn, so that frames of different operations never interleave.
    void step_write_all() noexcept {
        auto& c = *c_;
        if (!holding_tx_) {
            if (c.tx_) return wait();
            c.tx_ = holding_tx_ = true;
            prepare_pieces();
            if (result_ != result::none) return;
        }
        while (piece_ != 2 && pieces_[piece_].len == written_) ++piece_, written_ = 0;
        if (piece_ == 2) {
            release_tx();
            if (mode_ == mode::upgrade) c.open_ = true;
            if (mode_ == mode::upgrade || mode_ == mode::write) return finish(result::value);
            count_ = len_;
            return finish(result::value);
        }
        const auto& p = pieces_[piece_];
        const auto n = static_cast<std::uint16_t>(std::min<std::uint16_t>(p.len - written_, send_chunk));
        auto& o = tx_op_.emplace([&] { return stdnet::embedded::connect(c.stream_.send(p.data + written_, n), sent_r{this}); });
        o.start();
    }

    void prepare_pieces() noexcept {
        auto& c = *c_;
        piece_ = 0;
        written_ = 0;
        switch (mode_) {
        case mode::upgrade:
            if (!c.upgrade_) return finish_error(errc::not_supported);
            build_response();
            break;
        case mode::write: pieces_[0] = {data_, len_}, pieces_[1] = {}; break;
        case mode::send: {
            if (!c.is_open()) return finish_error(errc::connection_reset);
            c.head_[0] = static_cast<std::uint8_t>(0x80 | static_cast<std::uint8_t>(code_));
            std::uint16_t head_len = 2;
            if (len_ < 126) {
                c.head_[1] = static_cast<std::uint8_t>(len_);
            } else {
                c.head_[1] = 126;
                c.head_[2] = static_cast<std::uint8_t>(len_ >> 8);
                c.head_[3] = static_cast<std::uint8_t>(len_);
                head_len = 4;
            }
            pieces_[0] = {c.head_, head_len};
            pieces_[1] = {data_, len_};
            break;
        }
        default: break;
        }
    }

    void on_sent(std::uint16_t n) noexcept {
        written_ = static_cast<std::uint16_t>(written_ + n);
        run();
    }
    // A close goes on to close the transport when its close frame cannot be written (the peer is gone);
    // the other operations fail.
    void on_send_failed(errc e) noexcept {
        release_tx();
        if (mode_ == mode::close) {
            control_pending_ = false;
            return run();
        }
        finish_error(e);
    }

    // ---------------------------------------------------------------------- reading

    void read_more() noexcept {
        auto& c = *c_;
        if (!holding_rx_) {
            if (c.rx_) return wait();
            c.rx_ = holding_rx_ = true;
        }
        if (c.in_len_ == sizeof c.in_) return finish_error(errc::message_size); // a request larger than the buffer
        auto& o = rx_op_.emplace([&] {
            return stdnet::embedded::connect(c.stream_.receive(c.in_ + c.in_len_, static_cast<std::uint16_t>(sizeof c.in_ - c.in_len_)),
                                             received_r{this});
        });
        o.start();
    }

    void on_received(std::uint16_t n) noexcept {
        auto& c = *c_;
        if (n == 0) { // the end of the stream
            release_rx();
            c.closing_ = true;
            if (mode_ == mode::receive) {
                c.ended_ = true;
                count_ = 0;
                return finish(result::value);
            }
            return finish_error(errc::connection_reset);
        }
        c.in_len_ = static_cast<std::uint16_t>(c.in_len_ + n);
        run();
    }

    void consume(std::uint16_t n) noexcept {
        auto& c = *c_;
        std::memmove(c.in_, c.in_ + n, c.in_len_ - n);
        c.in_len_ = static_cast<std::uint16_t>(c.in_len_ - n);
    }

    // A pending control frame (a pong, a close) is written first; then frames are parsed until a message is whole.
    void step_receive() noexcept {
        auto& c = *c_;
        // The reading turn before the received bytes are looked at: another receive may be parsing them.
        if (!holding_rx_) {
            if (c.rx_) return wait();
            c.rx_ = holding_rx_ = true;
        }
        if (control_pending_) return write_control();
        if (fail_after_control_) return finish_error(failure_); // the close frame of a protocol error was written
        if (closed_after_control_) {
            c.ended_ = true;
            count_ = 0;
            return finish(result::value);
        }
        if (!c.open_ || c.ended_) return finish_error(errc::connection_reset);
        // A frame: 2 bytes, an extended length, a mask key, the payload.
        if (c.in_len_ < 2) return read_more();
        const std::uint8_t b0 = c.in_[0], b1 = c.in_[1];
        const bool fin = b0 & 0x80, masked = b1 & 0x80;
        const auto code = static_cast<opcode>(b0 & 0x0f);
        std::uint32_t length = b1 & 0x7f;
        std::uint16_t header = 2;
        if (length == 126) {
            if (c.in_len_ < 4) return read_more();
            length = std::uint32_t{c.in_[2]} << 8 | c.in_[3];
            header = 4;
            if (length < 126) return fail_frame(close_protocol, errc::not_supported); // not the shortest form (§5.2)
        } else if (length == 127) {
            if (c.in_len_ < 10) return read_more();
            if (c.in_[2] | c.in_[3] | c.in_[4] | c.in_[5]) return fail_frame(close_too_big, errc::message_size);
            length = std::uint32_t{c.in_[6]} << 24 | std::uint32_t{c.in_[7]} << 16 | std::uint32_t{c.in_[8]} << 8 | c.in_[9];
            header = 10;
            if (length < 65536) return fail_frame(close_protocol, errc::not_supported); // not the shortest form
        }
        if ((b0 & 0x70) != 0 || !masked) return fail_frame(close_protocol, errc::not_supported); // RSV bits, unmasked
        const bool control = (static_cast<std::uint8_t>(code) & 0x08) != 0;
        if (control && (!fin || length > 125)) return fail_frame(close_protocol, errc::not_supported);
        if (control && code != opcode::close && code != opcode::ping && code != opcode::pong) // 0xB to 0xF are reserved
            return fail_frame(close_protocol, errc::not_supported);
        if (!control && code != opcode::continuation && code != opcode::text && code != opcode::binary)
            return fail_frame(close_protocol, errc::not_supported);
        // Compared without a sum that could wrap: the length may be anything up to 2^32 - 1.
        if (!control && length > Capacity_of() - (code == opcode::continuation ? c.msg_len_ : 0u))
            return fail_frame(close_too_big, errc::message_size);
        if (c.in_len_ < header + 4 + length) return read_more();
        // The frame is whole: unmask its payload where it goes.
        const std::uint8_t* key = c.in_ + header;
        const std::uint8_t* payload = key + 4;
        std::uint8_t* dest = nullptr;
        if (control) {
            dest = control_ + 2;
        } else {
            if (code == opcode::continuation) {
                if (!c.fragmented_) return fail_frame(close_protocol, errc::not_supported);
            } else {
                if (c.fragmented_) return fail_frame(close_protocol, errc::not_supported);
                c.msg_len_ = 0;
                c.text_ = code == opcode::text;
            }
            dest = c.msg_ + c.msg_len_;
        }
        for (std::uint32_t i = 0; i != length; ++i) dest[i] = static_cast<std::uint8_t>(payload[i] ^ key[i & 3]);
        consume(static_cast<std::uint16_t>(header + 4 + length));
        switch (code) {
        case opcode::ping:
            put_control(opcode::pong, 0, static_cast<std::uint8_t>(length)); // the payload is in place
            again_ = true;
            return;
        case opcode::pong: again_ = true; return;
        case opcode::close: {
            // A status takes two bytes, is one a peer may send, and its reason is UTF-8.
            if (length == 1) return fail_frame(close_protocol, errc::not_supported);
            if (length >= 2 && !valid_close_status(static_cast<std::uint16_t>(control_[2] << 8 | control_[3])))
                return fail_frame(close_protocol, errc::not_supported);
            if (length > 2 && !valid_utf8(control_ + 4, length - 2)) return fail_frame(close_invalid_data, errc::not_supported);
            // Answered with the status received (none if none), then the receive completes with 0.
            const bool sent_already = c.closing_;
            c.closing_ = true;
            closed_after_control_ = true;
            if (!sent_already) put_control(opcode::close, 0, static_cast<std::uint8_t>(length >= 2 ? 2 : 0));
            again_ = true;
            return;
        }
        default: break;
        }
        c.msg_len_ = static_cast<std::uint16_t>(c.msg_len_ + length);
        c.fragmented_ = !fin;
        if (!fin) {
            again_ = true;
            return;
        }
        if (c.text_ && !valid_utf8(c.msg_, c.msg_len_)) return fail_frame(close_invalid_data, errc::not_supported);
        count_ = c.msg_len_;
        finish(result::value);
    }

    // A control frame of this operation: its payload is at control_ + 2, in place (a pong's, a close's status) or
    // the status given.
    void put_control(opcode code, std::uint16_t status, std::uint8_t length) noexcept {
        if (status != 0) {
            control_[2] = static_cast<std::uint8_t>(status >> 8);
            control_[3] = static_cast<std::uint8_t>(status);
            length = 2;
        }
        control_[0] = static_cast<std::uint8_t>(0x80 | static_cast<std::uint8_t>(code));
        control_[1] = length;
        control_len_ = static_cast<std::uint8_t>(2 + length);
        control_pending_ = true;
    }

    void write_control() noexcept {
        auto& c = *c_;
        if (!holding_tx_) {
            if (c.tx_) return wait();
            c.tx_ = holding_tx_ = true;
            written_ = 0;
        }
        if (written_ == control_len_) {
            control_pending_ = false;
            release_tx();
            again_ = true;
            return;
        }
        auto& o = tx_op_.emplace([&] {
            return stdnet::embedded::connect(c.stream_.send(control_ + written_, static_cast<std::uint16_t>(control_len_ - written_)),
                                             sent_r{this});
        });
        o.start();
    }

    // A frame that breaks the protocol: a close with this status, then the operation fails.
    void fail_frame(std::uint16_t status, errc e) noexcept {
        auto& c = *c_;
        failure_ = e;
        if (!c.closing_) {
            c.closing_ = true;
            put_control(opcode::close, status, 0);
            fail_after_control_ = true;
            again_ = true;
            return;
        }
        finish_error(e);
    }

    // ---------------------------------------------------------------------- closing

    // The close frame (if the connection was open), then the transport.
    void step_close() noexcept {
        if (control_pending_) return write_control();
        if (!closing_transport_) {
            closing_transport_ = true;
            auto& o = cl_op_.emplace([&] { return stdnet::embedded::connect(c_->stream_.close(), closed_r{this}); });
            o.start();
        }
    }

    // ---------------------------------------------------------------------- turns and completion

    void wait() noexcept {
        auto& c = *c_;
        if (waiting_) return;
        waiting_ = true;
        this->next = c.waiters_;
        this->resume = [](waiter* w) noexcept {
            auto* self = static_cast<op*>(w);
            self->waiting_ = false;
            self->run();
        };
        c.waiters_ = this;
    }
    // A turn was released: every waiting operation runs again (each takes the turn it needs, or waits again).
    void wake() noexcept {
        waiter* w = std::exchange(c_->waiters_, nullptr);
        while (w) {
            waiter* next = w->next;
            if (w != this) w->resume(w);
            else {
                waiting_ = false;
            }
            w = next;
        }
    }
    void unlink() noexcept {
        if (!waiting_) return;
        for (waiter** p = &c_->waiters_; *p; p = &(*p)->next)
            if (*p == this) {
                *p = this->next;
                break;
            }
        waiting_ = false;
    }

    void finish_error(errc e) noexcept {
        failure_ = e;
        finish(result::error);
    }
    void finish_stopped() noexcept { finish(result::stopped); }
    void finish(result r) noexcept {
        result_ = r;
        if (!running_) deliver();
    }
    // Each turn is given back once, then the waiting operations run again.
    void release_tx() noexcept {
        if (!holding_tx_) return;
        holding_tx_ = false;
        c_->tx_ = false;
        wake();
    }
    void release_rx() noexcept {
        if (!holding_rx_) return;
        holding_rx_ = false;
        c_->rx_ = false;
        wake();
    }
    void deliver() noexcept {
        unlink();
        release_tx(); // completed while holding a turn (a receive, a failure): give it back
        release_rx();
        switch (result_) {
        case result::value:
            if constexpr (std::is_void_v<V>) r_.set_value();
            else r_.set_value(static_cast<V>(count_));
            break;
        case result::error: r_.set_error(failure_); break;
        default: r_.set_stopped(); break;
        }
    }

    struct piece {
        const std::uint8_t* data = nullptr;
        std::uint16_t len = 0;
    };
    // The largest piece handed to the stream's send (the W5500's transmit buffer).
    static constexpr std::uint16_t send_chunk = 2048;

    R r_;
    C* c_;
    mode mode_;
    const std::uint8_t* data_;
    std::uint16_t len_;
    opcode code_;
    bool running_ = false, again_ = false, waiting_ = false;
    bool holding_tx_ = false, holding_rx_ = false;
    bool control_pending_ = false, closed_after_control_ = false, fail_after_control_ = false, closing_transport_ = false;
    result result_ = result::none;
    errc failure_{};
    std::uint16_t count_ = 0;
    piece pieces_[2];
    std::uint8_t control_[2 + 125] = {};
    std::uint8_t control_len_ = 0;
    std::uint8_t piece_ = 0;
    std::uint16_t written_ = 0;
    manual<connect_result_t<receive_sender, received_r>> rx_op_;
    manual<connect_result_t<send_sender, sent_r>> tx_op_;
    manual<connect_result_t<close_sender, closed_r>> cl_op_;
};

template <class C, class V>
struct sender {
    using value_type = V;
    C* c;
    mode m;
    const std::uint8_t* data = nullptr;
    std::uint16_t len = 0;
    opcode code = opcode::binary;
    template <class R>
    op<C, V, R> connect(R r) const noexcept {
        return op<C, V, R>(r, *c, m, data, len, code);
    }
};

} // namespace detail

// Reads the HTTP request that opens the connection (the connection is reset first): set_value(request::upgrade) for a
// valid WebSocket upgrade, set_value(request::page) for another GET (answer it with async_write, then close);
// errc::not_supported for another method or a malformed upgrade, errc::message_size if it does not fit.
template <class S, std::uint16_t N>
detail::sender<connection<S, N>, request> async_read_request(connection<S, N>& c) noexcept {
    return {&c, detail::mode::read_request};
}
// Accepts the upgrade: 101 Switching Protocols with Sec-WebSocket-Accept, and the protocol if both ends name it.
template <class S, std::uint16_t N>
detail::sender<connection<S, N>, void> async_upgrade(connection<S, N>& c) noexcept {
    return {&c, detail::mode::upgrade};
}
// Writes raw bytes on the stream (an HTTP response before an upgrade), in the writing turn.
template <class S, std::uint16_t N>
detail::sender<connection<S, N>, void> async_write(connection<S, N>& c, const std::uint8_t* data, std::uint16_t len) noexcept {
    return {&c, detail::mode::write, data, len};
}
// set_value(n): a whole message of n bytes is in c.message() (n may be 0); or set_value(0) with c.closed() once the
// connection ended (a close received and answered, or the end of the stream).
template <class S, std::uint16_t N>
detail::sender<connection<S, N>, std::uint16_t> async_receive(connection<S, N>& c) noexcept {
    return {&c, detail::mode::receive};
}
// Sends a message in one frame: set_value(len). With opcode::none nothing is sent (set_value(0)), for compositions
// that answer only some messages.
template <class S, std::uint16_t N>
detail::sender<connection<S, N>, std::uint16_t> async_send(connection<S, N>& c, const std::uint8_t* data, std::uint16_t len,
                                                          opcode code = opcode::binary) noexcept {
    return {&c, detail::mode::send, data, len, code};
}
// Sends a close frame (1000) if the connection is open, then closes the stream, also when the close frame cannot
// be written (the peer is gone).
template <class S, std::uint16_t N>
detail::sender<connection<S, N>, void> async_close(connection<S, N>& c) noexcept {
    return {&c, detail::mode::close};
}

} // namespace stdnet::embedded::websocket
