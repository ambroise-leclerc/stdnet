// SPDX-License-Identifier: Apache-2.0 WITH LLVM-exception
// [net.tls.stream] -- a TLS stream adaptor for the socket layer, and its senders.
//
//   tls::stream<ip::tcp::socket> s(std::move(socket), config);
//   co_await tls::async_handshake(s, tls::role::server);           // or role::client
//   std::size_t n = co_await tls::async_receive(s, buffer(buf));   // 0: close_notify received
//   co_await tls::async_send(s, buffer(reply));
//   co_await tls::async_shutdown(s);                               // sends close_notify
//
// The senders have the names and completion signatures of the socket senders (SPEC §8.5), so
// generic code written against the byte_stream concept works with tcp::socket, tls::stream and
// connection alike. tls::stream is a stdnet extension, not proposed for standardisation: the
// standard-track way to get TLS is the TAPS layer (security_parameters, SPEC §9.1).
//
// Errors: set_error(error_code) with a tls::errc (an alert sent or received, a timeout, a
// truncated stream) or a transport error. A truncated stream (end of the transport without
// close_notify) is an error, not an end of stream. One handshake, one receive and one send (or
// shutdown) may be outstanding at a time; they may run on several threads of the io_context.
#pragma once

#include "../buffer.hpp"
#include "../config.hpp"
#include "../error.hpp"
#include "../scheduler.hpp"
#include "../senders.hpp"
#include "default_engine.hpp"
#include "trust.hpp"

#include <atomic>
#include <chrono>
#include <memory>
#include <mutex>
#include <optional>

namespace stdnet::inline STDNET_CONFIG_NAMESPACE::tls {

namespace detail {

// Copies from a buffer sequence, skipping its first `skip` bytes, into `dst`.
template <class Seq>
std::size_t copy_from(std::span<std::byte> dst, const Seq& seq, std::size_t skip) noexcept {
    std::size_t copied = 0;
    stdnet::for_each_buffer<const_buffer>(seq, [&](const_buffer b) {
        if (skip >= b.size()) {
            skip -= b.size();
            return;
        }
        const auto n = std::min(b.size() - skip, dst.size() - copied);
        std::memcpy(dst.data() + copied, static_cast<const std::byte*>(b.data()) + skip, n);
        copied += n;
        skip = 0;
    });
    return copied;
}

// Copies `src` into a mutable buffer sequence.
template <class Seq>
std::size_t copy_to(const Seq& seq, std::span<const std::byte> src) noexcept {
    std::size_t copied = 0;
    stdnet::for_each_buffer<mutable_buffer>(seq, [&](mutable_buffer b) {
        const auto n = std::min(b.size(), src.size() - copied);
        if (n) std::memcpy(b.data(), src.data() + copied, n);
        copied += n;
    });
    return copied;
}

// State shared by the operations of one stream: the engine and the right to transmit its output.
template <class Engine>
struct stream_state {
    explicit stream_state(std::shared_ptr<const engine_config> c) : config(c), engine(std::move(c)) {}
    std::shared_ptr<const engine_config> config; // the trust-verification sender
    std::mutex mutex;
    Engine engine;
    bool transmitting = false; // an operation owns the transmission of engine.send_buffer()
    bool sending = false;      // a send or shutdown is outstanding
};

} // namespace detail

// [net.tls.stream.class]
template <class Stream, engine Engine = default_engine>
class stream {
public:
    using next_layer_type = Stream;
    using engine_type = Engine;

    // Allocates the engine state (one allocation per connection; none on the record path).
    stream(Stream next, std::shared_ptr<const engine_config> config)
        : next_(std::move(next)), state_(std::make_unique<detail::stream_state<Engine>>(std::move(config))) {}
    stream(stream&&) noexcept = default;
    stream& operator=(stream&&) noexcept = default;

    Stream& next_layer() noexcept { return next_; }
    const Stream& next_layer() const noexcept { return next_; }
    io_context& context() const noexcept { return next_.context(); }
    auto native_handle() const noexcept { return next_.native_handle(); }

    // Negotiated application protocol (empty if none).
    // Locked: a handshake may be updating the engine on another thread of the io_context.
    std::string_view alpn() const noexcept {
        std::lock_guard lk(state_->mutex);
        return state_->engine.alpn();
    }
    bool handshake_complete() const noexcept {
        std::lock_guard lk(state_->mutex);
        return state_->engine.handshake_complete();
    }
    // What the handshake negotiated (#45); none before it completes.
    protocol_version negotiated_version() const noexcept {
        std::lock_guard lk(state_->mutex);
        return state_->engine.negotiated_version();
    }
    cipher_suite negotiated_cipher_suite() const noexcept {
        std::lock_guard lk(state_->mutex);
        return state_->engine.negotiated_cipher_suite();
    }
    named_group negotiated_group() const noexcept {
        std::lock_guard lk(state_->mutex);
        return state_->engine.negotiated_group();
    }
    // The server name of the handshake (#49): asked for by the client (server), or sent (client).
    std::string_view requested_server_name() const noexcept {
        std::lock_guard lk(state_->mutex);
        return state_->engine.requested_server_name();
    }
    // The handshake resumed a session or used an external PSK (#46).
    bool resumed() const noexcept {
        std::lock_guard lk(state_->mutex);
        return state_->engine.resumed();
    }
    // DER certificate of the peer (empty if none: a server does not ask the client for one).
    // Valid until the stream is destroyed.
    std::span<const std::byte> peer_certificate() const noexcept {
        std::lock_guard lk(state_->mutex);
        const auto chain = state_->engine.peer_certificates();
        return chain.empty() ? std::span<const std::byte>{} : chain.front();
    }

    Engine& native_engine() noexcept { return state_->engine; }
    detail::stream_state<Engine>& state() noexcept { return *state_; }

    // Best-effort, non-blocking close_notify (used by connection::close()): queues the alert and
    // writes what the socket accepts without waiting.
    void try_shutdown() noexcept {
        std::lock_guard lk(state_->mutex);
        if (state_->transmitting || state_->sending) return;
        state_->engine.shutdown();
        auto out = state_->engine.send_buffer();
        if (out.empty()) return;
        std::array<stdnet::detail::iovec_type, stdnet::detail::max_iov> iov;
        const auto count = stdnet::detail::fill_iov<const_buffer>(const_buffer(out.data(), out.size()), iov);
        std::error_code ec;
        const auto n = stdnet::detail::send_iov(next_.native_handle(), iov.data(), count, nullptr, 0, ec);
        if (n > 0) state_->engine.sent(static_cast<std::size_t>(n));
    }

private:
    Stream next_;
    std::unique_ptr<detail::stream_state<Engine>> state_;
};

namespace detail {

enum class op_kind { handshake, receive, send, shutdown };

template <op_kind Kind, class Stream, class Engine, class Seq>
struct op_traits;
template <class Stream, class Engine, class Seq>
struct op_traits<op_kind::handshake, Stream, Engine, Seq> {
    using completions = stdnet::detail::io_completions<>;
};
template <class Stream, class Engine, class Seq>
struct op_traits<op_kind::shutdown, Stream, Engine, Seq> {
    using completions = stdnet::detail::io_completions<>;
};
template <class Stream, class Engine, class Seq>
struct op_traits<op_kind::receive, Stream, Engine, Seq> {
    using completions = stdnet::detail::io_completions<std::size_t>;
};
template <class Stream, class Engine, class Seq>
struct op_traits<op_kind::send, Stream, Engine, Seq> {
    using completions = stdnet::detail::io_completions<std::size_t>;
};

struct no_buffers {};

using stdnet::detail::emplacer;

// Drives an engine with the next layer's async_receive/async_send. One child I/O operation at a
// time; for a handshake with a deadline, a timer runs alongside and stops the I/O when it fires.
template <op_kind Kind, class Stream, class Engine, class Seq, class Rcvr>
struct tls_op final : trust_target, identity_target {
    using state_type = stream_state<Engine>;
    using receive_sender = decltype(async_receive(std::declval<Stream&>(), std::declval<mutable_buffer>()));
    using send_sender = decltype(async_send(std::declval<Stream&>(), std::declval<const_buffer>()));

    struct child_env {
        const tls_op* op;
        ex::inplace_stop_token query(ex::get_stop_token_t) const noexcept { return op->io_stop_.get_token(); }
        template <class Tag, class... Args>
            requires(!std::same_as<Tag, ex::get_stop_token_t>) &&
                    requires(const ex::env_of_t<Rcvr>& e, Tag tag, Args&&... args) { e.query(tag, std::forward<Args>(args)...); }
        auto query(Tag tag, Args&&... args) const noexcept
            -> std::decay_t<decltype(std::declval<const ex::env_of_t<Rcvr>&>().query(tag, std::forward<Args>(args)...))> {
            return ex::get_env(rcvr_of(op)).query(tag, std::forward<Args>(args)...);
        }
    };
    static const Rcvr& rcvr_of(const tls_op* op) noexcept { return op->rcvr_; }
    struct io_rcvr {
        using receiver_concept = ex::receiver_t;
        tls_op* op;
        void set_value(std::size_t n) && noexcept { op->on_io(n); } // may destroy *this: nothing after
        void set_error(std::error_code ec) && noexcept { op->on_io_error(ec); }
        void set_stopped() && noexcept { op->on_io_stopped(); }
        child_env get_env() const noexcept { return {op}; }
    };
    struct timer_env {
        const tls_op* op;
        ex::inplace_stop_token query(ex::get_stop_token_t) const noexcept { return op->timer_stop_.get_token(); }
    };
    struct timer_rcvr {
        using receiver_concept = ex::receiver_t;
        tls_op* op;
        void set_value() && noexcept {
            op->timed_out_.store(true, std::memory_order_relaxed);
            op->io_stop_.request_stop();
            op->arrive();
        }
        void set_stopped() && noexcept { op->arrive(); }
        timer_env get_env() const noexcept { return {op}; }
    };
    struct forward_stop {
        tls_op* op;
        void operator()() const noexcept {
            op->io_stop_.request_stop();
            op->timer_stop_.request_stop();
        }
    };
    struct post_node : stdnet::detail::op_base {
        tls_op* op;
        static void run(stdnet::detail::op_base* b) noexcept {
            auto* self = static_cast<post_node*>(b)->op;
            if (stdnet::detail::resume_on_start_context(b, &self->stream_->context(), self->rcvr_, &resume)) return;
            self->arrive();
        }
        static void resume(stdnet::detail::op_base* b) noexcept { static_cast<post_node*>(b)->op->arrive(); }
    };
    using timer_state = decltype(ex::connect(std::declval<stdnet::detail::timer_sender>(), std::declval<timer_rcvr>()));
    using receive_state = decltype(ex::connect(std::declval<receive_sender>(), std::declval<io_rcvr>()));
    using send_state = decltype(ex::connect(std::declval<send_sender>(), std::declval<io_rcvr>()));
    using outer_token = ex::stop_token_of_t<ex::env_of_t<Rcvr>>;
    using outer_callback = ex::stop_callback_for_t<outer_token, forward_stop>;

    enum class outcome { none, value, error, stopped };

    stream<Stream, Engine>* stream_;
    state_type* state_;
    Seq bufs_;
    Rcvr rcvr_;
    std::chrono::steady_clock::duration timeout_;
    ex::inplace_stop_source io_stop_, timer_stop_;
    stdnet::detail::op_slot<outer_callback> outer_cb_;
    stdnet::detail::op_slot<timer_state> timer_;
    stdnet::detail::op_slot<receive_state> receiving_;
    stdnet::detail::op_slot<send_state> sending_;
    post_node post_;
    std::atomic<int> pending_{1};
    std::atomic<bool> timed_out_{false};
    outcome outcome_ = outcome::none;
    std::error_code ec_;
    std::size_t total_ = 0;
    bool owns_transmission_ = false;
    bool owns_sending_ = false;
    bool needs_trust_ = false;                    // the engine waits for the trust decision
    trust_request trust_request_;                 // what the verification sender is given
    std::unique_ptr<trust_operation> trust_op_;   // the trust-verification sender, once started
    bool needs_identity_ = false;                         // the engine waits for an identity (#47)
    identity_request identity_request_;                   // what the identity challenge is given
    std::unique_ptr<identity_operation> identity_op_;     // the identity challenge, once started

    tls_op(stream<Stream, Engine>& s, Seq bufs, std::chrono::steady_clock::duration timeout, Rcvr r, bool client = false)
        : stream_(&s), state_(&s.state()), bufs_(std::move(bufs)), rcvr_(std::move(r)), timeout_(timeout), client_(client) {
        post_.op = this;
        post_.complete_fn_ = &post_node::run;
    }
    tls_op(tls_op&&) = delete;

    void start() & noexcept {
        if constexpr (!ex::unstoppable_token<outer_token>) {
            auto token = ex::get_stop_token(ex::get_env(rcvr_));
            outer_cb_.emplace(token, forward_stop{this});
        }
        if constexpr (Kind == op_kind::handshake) {
            std::lock_guard lk(state_->mutex);
            if (!state_->engine.set_role(client_ ? role::client : role::server)) {
                outcome_ = outcome::error; // a role the engine does not support, or not the one it has
                ec_ = stdnet::make_error_code(stdnet::error::not_supported);
            }
        }
        if constexpr (Kind == op_kind::send || Kind == op_kind::shutdown) {
            std::lock_guard lk(state_->mutex);
            if (outcome_ != outcome::none) {
            } else if (state_->sending) {
                outcome_ = outcome::error;
                ec_ = std::make_error_code(std::errc::operation_in_progress);
            } else {
                state_->sending = owns_sending_ = true;
            }
        }
        if (outcome_ == outcome::none && Kind == op_kind::handshake && timeout_ > timeout_.zero()) {
            pending_.store(2, std::memory_order_relaxed);
            timer_.emplace(emplacer{[&] {
                return ex::connect(async_resume_after(stream_->context().get_scheduler(), timeout_), timer_rcvr{this});
            }});
            ex::start(*timer_);
        }
        if (outcome_ == outcome::none) advance(true);
        else stream_->context().post(&post_);
    }

    // Decides the next step under the engine's lock, then starts the I/O outside of it.
    void advance(bool from_start = false) noexcept {
        std::span<const std::byte> to_send;
        std::span<std::byte> to_receive;
        bool complete = false;
        {
            std::lock_guard lk(state_->mutex);
            if (io_stop_.stop_requested()) {
                set_stopped_outcome();
                complete = true;
            } else {
                complete = step(state_->engine, to_send, to_receive);
            }
            if (complete) release(lk);
        }
        // The lock is released first: completing may destroy the stream and its state.
        if (complete) {
            if (from_start) complete_later(); // never complete inside start() (SPEC D3)
            else finish();
            return;
        }
        if constexpr (Kind == op_kind::handshake) {
            if (needs_trust_) return start_trust();
            if (needs_identity_) return start_identity();
        }
        child_is_send_ = !to_send.empty();
        if (child_is_send_) {
            sending_.reset();
            sending_.emplace(emplacer{[&] {
                return ex::connect(async_send(stream_->next_layer(), const_buffer(to_send.data(), to_send.size())), io_rcvr{this});
            }});
            ex::start(*sending_);
        } else {
            receiving_.reset();
            receiving_.emplace(emplacer{[&] {
                return ex::connect(async_receive(stream_->next_layer(), mutable_buffer(to_receive.data(), to_receive.size())),
                                   io_rcvr{this});
            }});
            ex::start(*receiving_);
        }
    }

    template <class Lock>
    void release(Lock&) noexcept {
        if (owns_transmission_) state_->transmitting = owns_transmission_ = false;
        if (owns_sending_) state_->sending = owns_sending_ = false;
    }

    // Returns true when the operation is complete (outcome_ set); otherwise sets one of the spans.
    bool step(Engine& e, std::span<const std::byte>& to_send, std::span<std::byte>& to_receive) noexcept {
        if constexpr (Kind == op_kind::shutdown) e.shutdown(); // queue close_notify before flushing
        // Pending output first (handshake flight, alerts, close_notify), when this operation may
        // transmit: a receive transmits only when no send is under way (a send flushes the output
        // itself). What a receive leaves is control output: an alert, or the answer to the peer's
        // KeyUpdate(update_requested), which the peer may wait for before it sends more (#53).
        const bool may_transmit = Kind != op_kind::receive || owns_transmission_ || (!state_->sending && !state_->transmitting);
        if (may_transmit && (owns_transmission_ || !state_->transmitting)) {
            auto out = e.send_buffer();
            if (!out.empty()) {
                state_->transmitting = owns_transmission_ = true;
                to_send = out;
                return false;
            }
            if (owns_transmission_) state_->transmitting = owns_transmission_ = false;
        }
        if (e.failed()) return complete_error(e.error());
        if constexpr (Kind == op_kind::handshake) {
            if (e.handshake_complete()) return complete_value();
            if (e.trust_pending()) {
                needs_trust_ = !trust_op_; // started once; its completion advances the operation
                if (!needs_trust_) return complete_error(make_error_code(errc::internal_error));
                return false;
            }
            if (e.identity_pending()) {
                needs_identity_ = !identity_op_; // started once, as the trust verification
                if (!needs_identity_) return complete_error(make_error_code(errc::internal_error));
                return false;
            }
        } else if constexpr (Kind == op_kind::receive) {
            if (stdnet::buffer_size(bufs_) == 0) return complete_value();
            if (auto data = e.read_buffer(); !data.empty()) {
                total_ = copy_to(bufs_, data);
                e.consume(total_);
                return complete_value();
            }
            if (e.peer_closed()) return complete_value(); // authenticated end of stream: 0
            if (!e.handshake_complete()) return complete_error(make_error_code(errc::not_established));
        } else if constexpr (Kind == op_kind::send) {
            if (!e.handshake_complete()) return complete_error(make_error_code(errc::not_established));
            const auto size = stdnet::buffer_size(bufs_);
            if (total_ == size) return complete_value();
            auto room = e.write_buffer();
            if (room.empty()) return complete_error(std::make_error_code(std::errc::broken_pipe)); // after shutdown
            const auto n = copy_from(room, bufs_, total_);
            e.commit(n);
            total_ += n;
            return step(e, to_send, to_receive); // transmit the record just sealed
        } else {
            if (e.close_sent()) return complete_value();
        }
        if (!e.wants_input()) return complete_error(make_error_code(errc::internal_error));
        to_receive = e.receive_buffer();
        return false;
    }

    // ---- trust verification (client handshake)

    // Outside of the engine's lock. The request lives in this operation and its views in the engine
    // and the configuration, which do not change while the engine waits for the decision: all stay
    // valid until the sender completes.
    void start_trust() noexcept {
        needs_trust_ = false;
        {
            std::lock_guard lk(state_->mutex);
            trust_request_ = {state_->config ? std::string_view(state_->config->server_name) : std::string_view{},
                              state_->engine.peer_certificates()};
        }
        if (state_->config) trust_op_ = state_->config->verify_trust.connect(trust_request_, *this);
        if (!trust_op_) return trust_value(false); // no verifier, or it threw: a rejection
        trust_op_->start();                        // may complete (and destroy *this) at once
    }
    void trust_value(bool accepted) noexcept override {
        {
            std::lock_guard lk(state_->mutex);
            state_->engine.verified(accepted);
        }
        advance();
    }
    void trust_stopped() noexcept override { on_io_stopped(); }

    // ---- identity challenge (client handshake, #47): as the trust verification
    void start_identity() noexcept {
        needs_identity_ = false;
        {
            std::lock_guard lk(state_->mutex);
            identity_request_ = state_->engine.pending_identity_request();
        }
        if (state_->config) identity_op_ = state_->config->identity_challenge.connect(identity_request_, *this);
        if (!identity_op_) return identity_value({}); // no challenge, or it threw: no identity
        identity_op_->start();                         // may complete (and destroy *this) at once
    }
    void identity_value(credentials identity) noexcept override {
        {
            std::lock_guard lk(state_->mutex);
            state_->engine.provide_identity(identity);
        }
        advance();
    }
    void identity_stopped() noexcept override { on_io_stopped(); }
    ex::inplace_stop_token identity_stop_token() const noexcept override { return io_stop_.get_token(); }
    io_context& identity_context() const noexcept override { return stream_->context(); }
    ex::inplace_stop_token trust_stop_token() const noexcept override { return io_stop_.get_token(); }
    io_context& trust_context() const noexcept override { return stream_->context(); }

    bool complete_value() noexcept {
        outcome_ = outcome::value;
        return true;
    }
    bool complete_error(std::error_code ec) noexcept {
        outcome_ = outcome::error;
        ec_ = ec;
        return true;
    }

    void on_io(std::size_t n) noexcept {
        {
            std::lock_guard lk(state_->mutex);
            auto& e = state_->engine;
            if (child_is_send_) e.sent(n);
            else if (n == 0) e.received_eof();
            else e.received(n);
        }
        advance();
    }

    void on_io_error(std::error_code ec) noexcept {
        {
            std::lock_guard lk(state_->mutex);
            release(lk);
        }
        complete_error(ec);
        finish();
    }
    void on_io_stopped() noexcept {
        {
            std::lock_guard lk(state_->mutex);
            release(lk);
        }
        set_stopped_outcome();
        finish();
    }
    void set_stopped_outcome() noexcept {
        if (timed_out_.load(std::memory_order_relaxed)) complete_error(make_error_code(errc::handshake_timeout));
        else outcome_ = outcome::stopped;
    }
    // Completion decided inside start(): stop the timer, and deliver from the io_context.
    void complete_later() noexcept {
        timer_stop_.request_stop();
        stream_->context().post(&post_);
    }

    // The I/O chain is over: stop the timer, then deliver once both are done.
    void finish() noexcept {
        timer_stop_.request_stop();
        arrive();
    }
    // Delivers the result. As P2300 allows, the receiver may destroy this operation state inside
    // its completion (a secure listener reuses the handshake slot at once, possibly from another
    // thread): nothing in this object is touched after set_value/set_error/set_stopped, and none
    // of the callers up the stack (finish, advance, on_io, the child completions) touches it once
    // arrive() returns.
    void arrive() noexcept {
        if (pending_.fetch_sub(1, std::memory_order_acq_rel) != 1) return;
        outer_cb_.reset();
        switch (outcome_) {
        case outcome::error: ex::set_error(std::move(rcvr_), ec_); break;
        case outcome::stopped: ex::set_stopped(std::move(rcvr_)); break;
        default:
            if constexpr (Kind == op_kind::receive || Kind == op_kind::send) ex::set_value(std::move(rcvr_), total_);
            else ex::set_value(std::move(rcvr_));
        }
    }

    bool child_is_send_ = false;
    bool client_ = false;
};

template <op_kind Kind, class Stream, class Engine, class Seq>
struct tls_sender {
    using sender_concept = ex::sender_t;
    using completion_signatures = typename op_traits<Kind, Stream, Engine, Seq>::completions;
    stream<Stream, Engine>* s;
    Seq bufs;
    std::chrono::steady_clock::duration timeout{};
    bool client = false;

    template <class Rcvr>
    tls_op<Kind, Stream, Engine, Seq, Rcvr> connect(Rcvr r) const {
        return {*s, bufs, timeout, std::move(r), client};
    }
    stdnet::detail::io_env get_env() const noexcept { return {&s->context()}; }
};

} // namespace detail

// Performs the handshake in the given role (fixed by the first handshake: another role, or one
// the engine does not support, completes with error::not_supported). A client authenticates the
// server with the pinned certificates and the trust-verification sender of the engine_config. A
// deadline (0: none) closes a handshake that does not complete in time with
// errc::handshake_timeout; it also stops a trust verification in progress.
template <class Stream, class Engine>
auto async_handshake(stream<Stream, Engine>& s, role r, std::chrono::steady_clock::duration deadline = {}) {
    return detail::tls_sender<detail::op_kind::handshake, Stream, Engine, detail::no_buffers>{&s, {}, deadline,
                                                                                         r == role::client};
}

// Receives decrypted bytes: set_value(n), n == 0 when the peer sent close_notify (an authenticated
// end of stream). The end of the transport without close_notify is errc::truncated_stream.
template <class Stream, class Engine, mutable_buffer_sequence Seq>
auto async_receive(stream<Stream, Engine>& s, const Seq& bufs) {
    return detail::tls_sender<detail::op_kind::receive, Stream, Engine, Seq>{&s, bufs};
}

// Encrypts and transmits the whole sequence (records of at most 16 KiB): set_value(total).
template <class Stream, class Engine, const_buffer_sequence Seq>
auto async_send(stream<Stream, Engine>& s, const Seq& bufs) {
    return detail::tls_sender<detail::op_kind::send, Stream, Engine, Seq>{&s, bufs};
}

// Sends close_notify. The next layer stays open: close it afterwards.
template <class Stream, class Engine>
auto async_shutdown(stream<Stream, Engine>& s) {
    return detail::tls_sender<detail::op_kind::shutdown, Stream, Engine, detail::no_buffers>{&s, {}};
}

} // namespace stdnet::inline STDNET_CONFIG_NAMESPACE::tls

namespace stdnet::inline STDNET_CONFIG_NAMESPACE {
// Also found by qualified calls (net::async_receive(s, ...)), which do not use ADL: partial
// ordering prefers them over the socket-layer templates for a tls::stream.
using tls::async_receive;
using tls::async_send;
} // namespace stdnet::inline STDNET_CONFIG_NAMESPACE
