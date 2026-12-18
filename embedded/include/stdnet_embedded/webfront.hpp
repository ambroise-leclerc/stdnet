// SPDX-License-Identifier: Apache-2.0 WITH LLVM-exception
// A WebFront peer for the embedded profile (#6): the C++ end of WebFront's bridge (github.com/ambroise-leclerc/WebFront,
// its ADR-003 binary protocol) over a WebSocket of websocket.hpp, so that a page that loads WebFront.js calls C++
// functions of the part with webFront.cppFunction(name)(args...) and the part calls the page's functions.
//
// The subset of the protocol a part needs:
//   * the handshake: the page's handshake message is answered with the acknowledgement (the part's endianness, in
//     which both ends then write their numbers);
//   * calls from the page (callFunction): the name and up to eight arguments that are booleans, numbers, strings or
//     absent (null, undefined); the function's result is one such value or none; an exception is sent back with its
//     code (webfront.notFound for an unknown name, webfront.malformed for an argument of another type, or the
//     function's own);
//   * calls to the page (callFunction with call id 0, for which the page sends no answer), with such arguments.
// Tuples, typed arrays, lists, streams, DOM batches and the page's cancellations are outside the subset: a call that
// carries them is answered with webfront.malformed, and the other commands are ignored. No allocation: the argument
// strings are views of the received message, valid while the function runs.
#pragma once

#include <algorithm>
#include <bit>
#include <cstdint>
#include <cstring>
#include <span>
#include <string_view>
#include <type_traits>

#include "kernel.hpp"
#include "websocket.hpp"

namespace stdnet::embedded::webfront {

namespace ws = stdnet::embedded::websocket;

// The protocol of WebFront.js's `new WebSocket(url, "WebFront_0.1")`.
inline constexpr std::string_view protocol = "WebFront_0.1";

enum class command : std::uint8_t { handshake = 0, ack = 1, text_command = 2, call_function = 3, function_return = 4 };
enum class wire : std::uint8_t {
    undefined = 0, boolean_true = 1, boolean_false = 2, number = 3, small_string = 4, string = 5, exception = 6, long_string = 19
};
inline constexpr std::uint16_t header_bytes = 12; // command, count, two reserved bytes, the call id, the payload size
inline constexpr std::uint8_t max_arguments = 8;

// A value that crosses the bridge in the subset.
struct value {
    enum class kind : std::uint8_t { absent, boolean, number, text };
    kind k = kind::absent;
    bool b = false;
    double n = 0;
    std::string_view s;
};

class arguments {
public:
    arguments(const value* v, std::uint8_t n) noexcept : v_(v), n_(n) {}
    std::uint8_t size() const noexcept { return n_; }
    // The i-th argument, absent past the end.
    const value& operator[](std::uint8_t i) const noexcept {
        static constexpr value none{};
        return i < n_ ? v_[i] : none;
    }

private:
    const value* v_;
    std::uint8_t n_;
};

namespace detail {

inline void put_number(std::uint8_t* p, double d) noexcept { std::memcpy(p, &d, 8); } // the part's endianness
inline void put_u16(std::uint8_t* p, std::uint16_t v) noexcept { std::memcpy(p, &v, 2); }
inline void put_u32(std::uint8_t* p, std::uint32_t v) noexcept { std::memcpy(p, &v, 4); }
inline std::uint32_t get_u32(const std::uint8_t* p) noexcept {
    std::uint32_t v;
    std::memcpy(&v, p, 4);
    return v;
}
inline std::uint16_t get_u16(const std::uint8_t* p) noexcept {
    std::uint16_t v;
    std::memcpy(&v, p, 2);
    return v;
}

// Writes values into a buffer; `ok()` is false once one did not fit.
class writer {
public:
    writer(std::uint8_t* p, std::uint16_t cap) noexcept : p_(p), cap_(cap) {}
    void raw(const void* data, std::uint16_t n) noexcept {
        if (!room(n)) return;
        std::memcpy(p_ + len_, data, n);
        len_ = static_cast<std::uint16_t>(len_ + n);
    }
    void byte(std::uint8_t b) noexcept { raw(&b, 1); }
    void put(bool b) noexcept { byte(static_cast<std::uint8_t>(b ? wire::boolean_true : wire::boolean_false)); }
    void put(double d) noexcept {
        std::uint8_t b[9] = {static_cast<std::uint8_t>(wire::number)};
        put_number(b + 1, d);
        raw(b, 9);
    }
    void put(std::string_view s) noexcept {
        if (s.size() <= 255) {
            const std::uint8_t h[2] = {static_cast<std::uint8_t>(wire::small_string), static_cast<std::uint8_t>(s.size())};
            raw(h, 2);
        } else if (s.size() <= 0xffff) {
            std::uint8_t h[3] = {static_cast<std::uint8_t>(wire::string)};
            put_u16(h + 1, static_cast<std::uint16_t>(s.size()));
            raw(h, 3);
        } else {
            ok_ = false;
            return;
        }
        raw(s.data(), static_cast<std::uint16_t>(s.size()));
    }
    void put(const value& v) noexcept {
        switch (v.k) {
        case value::kind::boolean: put(v.b); break;
        case value::kind::number: put(v.n); break;
        case value::kind::text: put(v.s); break;
        default: byte(static_cast<std::uint8_t>(wire::undefined)); break;
        }
    }
    // An exception: its code (1 to 64 characters) and its message (cut to what fits).
    void exception(std::string_view code, std::string_view message) noexcept {
        byte(static_cast<std::uint8_t>(wire::exception));
        byte(static_cast<std::uint8_t>(code.size()));
        raw(code.data(), static_cast<std::uint16_t>(code.size()));
        const auto fits = static_cast<std::uint16_t>(cap_ > len_ + 2 ? std::min<std::size_t>(message.size(), cap_ - len_ - 2) : 0);
        std::uint8_t n[2];
        put_u16(n, fits);
        raw(n, 2);
        raw(message.data(), fits);
    }
    std::uint16_t size() const noexcept { return len_; }
    bool ok() const noexcept { return ok_; }
    std::uint8_t* data() noexcept { return p_; }

private:
    bool room(std::uint16_t n) noexcept {
        if (cap_ - len_ < n) ok_ = false;
        return ok_;
    }
    std::uint8_t* p_;
    std::uint16_t cap_;
    std::uint16_t len_ = 0;
    bool ok_ = true;
};

inline void put(writer& w, bool b) noexcept { w.put(b); }
inline void put(writer& w, std::string_view s) noexcept { w.put(s); }
inline void put(writer& w, const char* s) noexcept { w.put(std::string_view(s)); }
template <class T>
    requires std::is_arithmetic_v<T> && (!std::is_same_v<T, bool>)
inline void put(writer& w, T v) noexcept {
    w.put(static_cast<double>(v));
}
inline void put(writer& w, const value& v) noexcept { w.put(v); }

// Reads one value at `p` (up to `end`): the bytes read, 0 if malformed or outside the subset.
inline std::uint32_t read_value(const std::uint8_t* p, const std::uint8_t* end, value& v) noexcept {
    if (p >= end) return 0;
    const auto left = static_cast<std::size_t>(end - p);
    v = value{};
    switch (static_cast<wire>(*p)) {
    case wire::undefined: return 1;
    case wire::boolean_true:
    case wire::boolean_false:
        v.k = value::kind::boolean;
        v.b = *p == static_cast<std::uint8_t>(wire::boolean_true);
        return 1;
    case wire::number:
        if (left < 9) return 0;
        v.k = value::kind::number;
        std::memcpy(&v.n, p + 1, 8);
        return 9;
    case wire::small_string:
    case wire::string:
    case wire::long_string: {
        const std::size_t size_bytes = *p == static_cast<std::uint8_t>(wire::small_string) ? 1 : *p == static_cast<std::uint8_t>(wire::string) ? 2 : 4;
        if (left < 1 + size_bytes) return 0;
        const std::size_t n = size_bytes == 1 ? p[1] : size_bytes == 2 ? get_u16(p + 1) : get_u32(p + 1);
        if (left - 1 - size_bytes < n) return 0;
        v.k = value::kind::text;
        v.s = {reinterpret_cast<const char*>(p + 1 + size_bytes), n};
        return static_cast<std::uint32_t>(1 + size_bytes + n);
    }
    default: return 0; // tuples, typed arrays, lists: outside the subset
    }
}

} // namespace detail

// Where a function writes its result: one value, nothing (undefined for the page), or an exception. The first
// of them counts; later ones are ignored.
class result {
public:
    explicit result(detail::writer& w) noexcept : w_(w) {}
    void set(bool b) noexcept {
        if (first()) w_.put(b);
    }
    void set(double d) noexcept {
        if (first()) w_.put(d);
    }
    void set(std::int32_t i) noexcept { set(static_cast<double>(i)); }
    void set(std::uint32_t u) noexcept { set(static_cast<double>(u)); }
    void set(std::string_view s) noexcept {
        if (first()) w_.put(s);
    }
    void set(const char* s) noexcept { set(std::string_view(s)); }
    // Rejects the page's Promise with this code (1 to 64 of the letters, digits and `. _ : -`; the webfront.*
    // codes are WebFront's) and this message.
    void fail(std::string_view code, std::string_view message) noexcept {
        if (first()) w_.exception(code.empty() || code.size() > 64 ? "webfront.error" : code, message);
    }
    std::uint8_t count() const noexcept { return count_; }

private:
    bool first() noexcept {
        if (count_ != 0) return false;
        count_ = 1;
        return true;
    }
    detail::writer& w_;
    std::uint8_t count_ = 0;
};

// A C++ function the page can call: `context` is passed back to it.
using function = void (*)(void* context, const arguments& args, result& out) noexcept;
struct binding {
    std::string_view name;
    function fn;
    void* context = nullptr;
};

// The bridge of one connection: answers the page's messages with the functions given.
template <class Stream, std::uint16_t Capacity = 1024>
class peer {
    static_assert(Capacity >= 128, "room for a reply's header, an exception and the connection's control frames");

public:
    using connection_type = ws::connection<Stream, Capacity>;
    peer(connection_type& c, std::span<const binding> functions) noexcept : c_(&c), functions_(functions) {}
    peer(const peer&) = delete;

    connection_type& connection() noexcept { return *c_; }
    // Whether the page's handshake was received on this connection.
    bool linked() const noexcept { return linked_ && c_->is_open(); }
    void reset() noexcept { linked_ = false; }

    // Answers the message last received (connection().message()): the length of the answer in reply(), 0 for none.
    std::uint16_t handle() noexcept {
        const auto m = c_->message();
        if (m.empty() || c_->message_is_text()) return 0;
        switch (static_cast<command>(m[0])) {
        case command::handshake:
            if (m.size() < 2) return 0;
            linked_ = true;
            reply_[0] = static_cast<std::uint8_t>(command::ack);
            reply_[1] = std::endian::native == std::endian::little ? 0 : 1;
            return 2;
        case command::call_function: return call(m);
        default: return 0; // the page's answers to calls with id 0 do not exist; cancellations, streams: ignored
        }
    }
    const std::uint8_t* reply() const noexcept { return reply_; }

private:
    // The page writes its call ids, sizes and numbers in the byte order of the acknowledgement, the part's
    // (WebFront.js sets its littleEndian from it): they are read natively. The handshake's own byte order byte
    // only tells the part the page's, which nothing here needs.
    std::uint16_t call(std::span<const std::uint8_t> m) noexcept {
        if (!linked_ || m.size() < header_bytes) return 0;
        const std::uint8_t count = m[1];
        const std::uint32_t id = detail::get_u32(m.data() + 4);
        const std::uint32_t size = detail::get_u32(m.data() + 8);
        detail::writer w(reply_ + header_bytes, Capacity - header_bytes);
        result out(w);
        value args[max_arguments];
        value name;
        const std::uint8_t* p = m.data() + header_bytes;
        const std::uint8_t* const end = m.data() + m.size();
        std::uint32_t used = count == 0 ? 0 : detail::read_value(p, end, name);
        bool well_formed = size == m.size() - header_bytes && used != 0 && name.k == value::kind::text &&
                           count - 1 <= max_arguments;
        for (std::uint8_t i = 1; well_formed && i < count; ++i) {
            const std::uint32_t n = detail::read_value(p + used, end, args[i - 1]);
            well_formed = n != 0;
            used += n;
        }
        if (well_formed && used != size) well_formed = false;
        if (!well_formed) {
            out.fail("webfront.malformed", "the call has arguments outside the subset of this peer (booleans, numbers, strings)");
        } else {
            const binding* b = nullptr;
            for (const auto& f : functions_)
                if (f.name == name.s) b = &f;
            if (b) {
                b->fn(b->context, arguments(args, static_cast<std::uint8_t>(count - 1)), out);
            } else {
                char text[96];
                detail::writer t(reinterpret_cast<std::uint8_t*>(text), sizeof text);
                t.raw("C++ function '", 14);
                t.raw(name.s.data(), static_cast<std::uint16_t>(std::min<std::size_t>(name.s.size(), 60)));
                t.raw("' was not found", 15);
                out.fail("webfront.notFound", {text, t.size()});
            }
        }
        if (id == 0) return 0; // the page does not wait for this call
        if (!w.ok()) { // the result did not fit
            w = detail::writer(reply_ + header_bytes, Capacity - header_bytes);
            result too_big(w);
            too_big.fail("webfront.malformed", "the result does not fit the peer's buffer");
            return finish(id, 1, w.size());
        }
        return finish(id, out.count(), w.size());
    }

    std::uint16_t finish(std::uint32_t id, std::uint8_t count, std::uint16_t size) noexcept {
        reply_[0] = static_cast<std::uint8_t>(command::function_return);
        reply_[1] = count;
        reply_[2] = reply_[3] = 0;
        detail::put_u32(reply_ + 4, id);
        detail::put_u32(reply_ + 8, size);
        return static_cast<std::uint16_t>(header_bytes + size);
    }

    connection_type* c_;
    std::span<const binding> functions_;
    bool linked_ = false;
    std::uint8_t reply_[Capacity] = {};
};

// A call to the page's function `name` (a global function, or a dotted path such as "status.update"), for which
// the page sends no answer: its message, written into `buffer`; 0 if it does not fit.
template <class... A>
std::uint16_t encode_call(std::span<std::uint8_t> buffer, std::string_view name, const A&... args) noexcept {
    if (buffer.size() < header_bytes) return 0;
    detail::writer w(buffer.data() + header_bytes, static_cast<std::uint16_t>(std::min<std::size_t>(buffer.size(), 0xffff) - header_bytes));
    w.put(name);
    (detail::put(w, args), ...);
    if (!w.ok()) return 0;
    buffer[0] = static_cast<std::uint8_t>(command::call_function);
    buffer[1] = static_cast<std::uint8_t>(1 + sizeof...(A));
    buffer[2] = buffer[3] = 0;
    detail::put_u32(buffer.data() + 4, 0);
    detail::put_u32(buffer.data() + 8, w.size());
    return static_cast<std::uint16_t>(header_bytes + w.size());
}

// Sends that call once the page is linked (set_value(n), the bytes sent); set_value(0) without sending when the
// page is not linked or the call does not fit `buffer`, which must live until the sender completes.
template <class S, std::uint16_t N, class... A>
auto async_call(peer<S, N>& p, std::span<std::uint8_t> buffer, std::string_view name, const A&... args) noexcept {
    const std::uint16_t n = p.linked() ? encode_call(buffer, name, args...) : 0;
    return ws::async_send(p.connection(), buffer.data(), n, n != 0 ? ws::opcode::binary : ws::opcode::none);
}

// The page's side of the connection after the upgrade: receive a message, answer it, until the connection closes
// (set_value()). A failure of the connection completes with its error.
template <class S, std::uint16_t N>
auto async_serve(peer<S, N>& p) noexcept {
    return ws::async_receive(p.connection())
         | stdnet::embedded::let_value([&p](std::uint16_t) {
               const std::uint16_t answer = p.connection().closed() ? 0 : p.handle();
               return ws::async_send(p.connection(), p.reply(), answer, answer != 0 ? ws::opcode::binary : ws::opcode::none);
           })
         | stdnet::embedded::repeat_until([&p](std::uint16_t) { return p.connection().closed(); });
}

} // namespace stdnet::embedded::webfront
