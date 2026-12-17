// SPDX-License-Identifier: Apache-2.0 WITH LLVM-exception
// TLS over a connection of the embedded profile (#6): a stdnet TLS engine (the built-in one, or the
// mbedTLS one on ESP-IDF and pico-sdk) driven by the senders of a backend, under the same vocabulary:
//
//   tls::stream<stdnet::tls::builtin_engine, bsd::context, bsd::connection> s(ctx, sock, config, role::server);
//   bsd::async_accept(ctx, l, sock)
//     | let_value([&] { return tls::async_handshake(s); })
//     | let_value([&] { return tls::async_receive(s, buf, sizeof buf); })   // set_value(n), 0 = close_notify
//     | let_value([&](std::uint16_t n) { return tls::async_send(s, buf, n); })
//     | let_value([&](std::uint16_t) { return tls::async_close(s); })      // close_notify, then the socket
//
// The engine is sans-I/O (<stdnet/tls/engine.hpp>): each operation sends what the engine has to send,
// then gives it what the backend receives, until its own condition holds. The backend is found by
// argument-dependent lookup: async_receive(ctx, conn, buf, len), async_send(ctx, conn, data, len) and
// async_close(ctx, conn), as in bsd.hpp, lwip.hpp and w5500.hpp (where `conn` is the socket number);
// the engine's output goes to async_send in pieces of at most 2 KiB. A TLS failure completes with
// errc::tls_failure (the engine's error() says which); the trust-verification and identity-challenge
// senders of the hosted adaptors are not offered: authenticate the peer by pinning or a PSK. A stream
// runs one operation at a time, or one async_receive beside one async_send; an operation that waits for
// the other's transfer sees a stop request once that transfer ends.
//
// Not freestanding: the engines use <memory>, <string> and <vector> (their configuration), so this
// header is for the parts that can hold an engine (Cortex-M with 24 KiB of RAM per engine, ESP32).
// The stream holds its engine: put it in static storage.
#pragma once

#include <stdnet/tls/engine.hpp>

#include <algorithm>
#include <cstdint>
#include <cstring>
#include <memory>
#include <span>
#include <type_traits>
#include <utility>

#include "kernel.hpp"

// The backend's senders, called from a namespace that declares no function of these names, so that
// only argument-dependent lookup finds them.
namespace stdnet::embedded_tls_adl {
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
} // namespace stdnet::embedded_tls_adl

namespace stdnet::embedded::tls {

using role = ::stdnet::tls::role;
using engine_config = ::stdnet::tls::engine_config;

// A TLS session over the backend connection `transport`, which the stream borrows. The role is set at
// construction; the configuration is shared with the engine.
template <class Engine, class Context, class Transport>
class stream {
public:
    using engine_type = Engine;
    stream(Context& ctx, Transport& transport, std::shared_ptr<const engine_config> config, role r) noexcept
        : ctx_(&ctx), transport_(&transport), engine_(std::move(config)) {
        role_ok_ = engine_.set_role(r);
    }
    stream(const stream&) = delete;
    stream& operator=(const stream&) = delete;

    Engine& engine() noexcept { return engine_; }
    const Engine& engine() const noexcept { return engine_; }
    Context& context() const noexcept { return *ctx_; }
    Transport& transport() const noexcept { return *transport_; }
    // false if the engine refused the role (an engine without a server, missing credentials)
    bool role_accepted() const noexcept { return role_ok_; }

    // Starts a new session on the same transport (after an accept), with no operation pending: the
    // engine is rebuilt with this configuration and the same role.
    void reset(std::shared_ptr<const engine_config> config) noexcept {
        const role r = engine_.role();
        engine_.~Engine();
        ::new (static_cast<void*>(&engine_)) Engine(std::move(config));
        role_ok_ = engine_.set_role(r);
        turns_ = {};
    }

    // Shared by the pending operations of the stream (at most one receive and one send): one of them
    // writes to the backend at a time and one reads at a time; the other waits and is resumed when
    // that transfer ends.
    struct turns {
        void* tx = nullptr;
        void* rx = nullptr;
        void* waiter = nullptr;
        void (*resume)(void*) noexcept = nullptr;
    };
    turns& transfer_turns() noexcept { return turns_; }

private:
    Context* ctx_;
    Transport* transport_;
    Engine engine_;
    bool role_ok_ = false;
    turns turns_;
};

namespace detail {

// The largest piece handed to the backend's async_send: the W5500's transmit buffer (2 KiB at reset)
// refuses more in one send, and the other backends take any size.
inline constexpr std::uint16_t send_chunk = 2048;

enum class mode : std::uint8_t { handshake, receive, send, close };

// One operation of a stream: flushes the engine's output, checks its own condition, receives. V is the
// value type of its sender: void (handshake, close) or std::uint16_t (receive, send).
template <class S, class V, class R>
class op {
    using context_type = std::remove_reference_t<decltype(std::declval<S&>().context())>;
    using transport_type = std::remove_reference_t<decltype(std::declval<S&>().transport())>;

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
        void set_error(errc e) noexcept { self->release_tx(), self->finish_error(e); }
        void set_stopped() noexcept { self->release_tx(), self->finish_stopped(); }
        stop_token get_stop_token() const noexcept { return stdnet::embedded::get_stop_token(self->r_); }
    };
    struct closed_r {
        op* self;
        void set_value() noexcept { self->finish_value(); }
        void set_error(errc e) noexcept { self->finish_error(e); }
        void set_stopped() noexcept { self->finish_stopped(); }
        stop_token get_stop_token() const noexcept { return stdnet::embedded::get_stop_token(self->r_); }
    };
    using receive_sender = decltype(embedded_tls_adl::receive(std::declval<context_type&>(), std::declval<transport_type&>(),
                                                              nullptr, std::uint16_t{}));
    using send_sender = decltype(embedded_tls_adl::send(std::declval<context_type&>(), std::declval<transport_type&>(),
                                                        nullptr, std::uint16_t{}));
    using close_sender = decltype(embedded_tls_adl::close(std::declval<context_type&>(), std::declval<transport_type&>()));

public:
    op(R r, S& s, mode m, std::uint8_t* buf, const std::uint8_t* data, std::uint16_t len) noexcept
        : r_(r), s_(&s), mode_(m), buf_(buf), data_(data), len_(len) {}
    op(const op&) = delete;

    void start() noexcept {
        if (!s_->role_accepted()) return r_.set_error(errc::tls_failure);
        if (mode_ == mode::close) s_->engine().shutdown();
        run();
    }

private:
    // The steps run in a loop here; a step that waits for the backend returns, and the backend's
    // completion runs the loop again (a completion inside the backend's start() only asks for another
    // turn). The operation's own completion is recorded and delivered when the loop ends, as its last
    // action: completing may destroy the operation.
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
        // A stop requested while this operation waited for the other one's transfer, or between two
        // transfers, is seen here; one requested during a transfer of its own, by the backend.
        if (stdnet::embedded::get_stop_token(r_).stop_requested()) return finish_stopped();
        auto& e = s_->engine();
        auto& t = s_->transfer_turns();
        // 1. What the engine has to send goes first (handshake flights, alerts, KeyUpdate answers).
        // When the other operation is writing it, a receive carries on and the others wait for it.
        if (const auto out = e.send_buffer(); !out.empty() && (t.tx == nullptr || mode_ != mode::receive)) {
            if (t.tx != nullptr) return wait();
            t.tx = this;
            const auto n = static_cast<std::uint16_t>(std::min<std::size_t>(out.size(), send_chunk));
            auto& o = tx_.emplace([&] {
                return stdnet::embedded::connect(
                    embedded_tls_adl::send(s_->context(), s_->transport(), reinterpret_cast<const std::uint8_t*>(out.data()), n),
                    sent_r{this});
            });
            o.start();
            return;
        }
        // 2. The operation's own condition.
        switch (mode_) {
        case mode::handshake:
            if (e.handshake_complete()) return finish_value();
            if (e.failed() || e.peer_closed()) return finish_error(errc::tls_failure);
            // No trust-verification or identity-challenge sender here: authenticate by pinning or a PSK.
            if (e.trust_pending() || e.identity_pending()) return finish_error(errc::not_supported);
            break;
        case mode::receive:
            if (const auto in = e.read_buffer(); !in.empty() || len_ == 0) {
                const auto n = static_cast<std::uint16_t>(std::min<std::size_t>(in.size(), len_));
                if (n != 0) std::memcpy(buf_, in.data(), n);
                e.consume(n);
                return finish_count(n);
            }
            if (e.failed()) return finish_error(errc::tls_failure);
            if (e.peer_closed()) return finish_count(0); // close_notify: the end of stream
            break;
        case mode::send:
            if (e.failed() || e.peer_closed()) return finish_error(errc::tls_failure);
            if (done_ == len_) return finish_count(len_);
            if (const auto room = e.write_buffer(); !room.empty()) {
                const auto n = static_cast<std::uint16_t>(std::min<std::size_t>(room.size(), len_ - done_));
                std::memcpy(room.data(), data_ + done_, n);
                e.commit(n);
                done_ = static_cast<std::uint16_t>(done_ + n);
                again_ = true; // flush the record, then take the rest
                return;
            }
            break;
        case mode::close: {
            // close_notify was flushed above: close the socket.
            auto& o = cl_.emplace([&] {
                return stdnet::embedded::connect(embedded_tls_adl::close(s_->context(), s_->transport()), closed_r{this});
            });
            o.start();
            return;
        }
        }
        // 3. More bytes from the peer, unless the other operation is reading them.
        if (t.rx != nullptr) return wait();
        const auto room = e.receive_buffer();
        if (room.empty() || !e.wants_input()) return finish_error(errc::no_buffer_space);
        const auto n = static_cast<std::uint16_t>(std::min<std::size_t>(room.size(), 0xffff));
        t.rx = this;
        auto& o = rx_.emplace([&] {
            return stdnet::embedded::connect(
                embedded_tls_adl::receive(s_->context(), s_->transport(), reinterpret_cast<std::uint8_t*>(room.data()), n),
                received_r{this});
        });
        o.start();
    }

    void on_received(std::uint16_t n) noexcept {
        if (n == 0) s_->engine().received_eof();
        else s_->engine().received(n);
        release_rx();
        run();
    }
    void on_sent(std::uint16_t n) noexcept {
        s_->engine().sent(n);
        release_tx();
        run();
    }

    // The other operation waits for a transfer of this one: it runs again once the transfer ended.
    void wait() noexcept {
        auto& t = s_->transfer_turns();
        t.waiter = this;
        t.resume = [](void* self) noexcept { static_cast<op*>(self)->run(); };
    }
    void wake_other() noexcept {
        auto& t = s_->transfer_turns();
        if (t.waiter != nullptr && t.waiter != this) {
            void* const other = std::exchange(t.waiter, nullptr);
            t.resume(other);
        }
    }
    void release_rx() noexcept {
        s_->transfer_turns().rx = nullptr;
        wake_other();
    }
    void release_tx() noexcept {
        s_->transfer_turns().tx = nullptr;
        wake_other();
    }

    enum class result : std::uint8_t { none, value, error, stopped };
    void finish_value() noexcept { finish(result::value); }
    void finish_count(std::uint16_t n) noexcept {
        count_ = n;
        finish(result::value);
    }
    void finish_error(errc e) noexcept {
        error_ = e;
        finish(result::error);
    }
    void finish_stopped() noexcept { finish(result::stopped); }
    void finish(result r) noexcept {
        result_ = r;
        if (!running_) deliver(); // else run() delivers it when its loop ends
    }
    // The last thing the operation does: the receiver may destroy it.
    void deliver() noexcept {
        if (auto& t = s_->transfer_turns(); t.waiter == this) t.waiter = nullptr;
        switch (result_) {
        case result::value:
            if constexpr (std::is_void_v<V>) r_.set_value();
            else r_.set_value(count_);
            break;
        case result::error: r_.set_error(error_); break;
        default: r_.set_stopped(); break;
        }
    }

    R r_;
    S* s_;
    mode mode_;
    bool running_ = false;
    bool again_ = false;
    result result_ = result::none;
    errc error_{};
    std::uint16_t count_ = 0;
    std::uint8_t* buf_;
    const std::uint8_t* data_;
    std::uint16_t len_;
    std::uint16_t done_ = 0;
    manual<connect_result_t<receive_sender, received_r>> rx_;
    manual<connect_result_t<send_sender, sent_r>> tx_;
    manual<connect_result_t<close_sender, closed_r>> cl_;
};

template <class S, class V>
struct sender {
    using value_type = V;
    S* s;
    mode m;
    std::uint8_t* buf = nullptr;
    const std::uint8_t* data = nullptr;
    std::uint16_t len = 0;
    template <class R>
    op<S, V, R> connect(R r) const noexcept {
        return op<S, V, R>(r, *s, m, buf, data, len);
    }
};

} // namespace detail

// set_value() once the handshake is complete (and the server's tickets are sent).
template <class E, class C, class T>
detail::sender<stream<E, C, T>, void> async_handshake(stream<E, C, T>& s) noexcept {
    return {&s, detail::mode::handshake};
}
// set_value(n): at most len bytes of application data; 0 once the peer sent close_notify.
template <class E, class C, class T>
detail::sender<stream<E, C, T>, std::uint16_t> async_receive(stream<E, C, T>& s, std::uint8_t* buf, std::uint16_t len) noexcept {
    return {&s, detail::mode::receive, buf, nullptr, len};
}
// set_value(len) once every byte is encrypted and handed to the backend.
template <class E, class C, class T>
detail::sender<stream<E, C, T>, std::uint16_t> async_send(stream<E, C, T>& s, const std::uint8_t* data, std::uint16_t len) noexcept {
    return {&s, detail::mode::send, nullptr, data, len};
}
// Sends close_notify, then closes the backend connection.
template <class E, class C, class T>
detail::sender<stream<E, C, T>, void> async_close(stream<E, C, T>& s) noexcept {
    return {&s, detail::mode::close};
}

} // namespace stdnet::embedded::tls
