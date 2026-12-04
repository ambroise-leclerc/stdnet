// The lwIP backend of the embedded profile (#5): the raw TCP API (NO_SYS=1, no RTOS) under the same
// sender vocabulary as the W5500 context. The callbacks of lwIP only record what happened (data
// queued, peer closed, error, connected); the context's poll() completes the pending operations, as
// the W5500 context does, so a completion never runs inside lwIP's callbacks and the program's main
// loop is `lwip_poll(); ctx.poll();` (on a Pico W: cyw43_arch_poll() then ctx.poll()).
// The caller owns the `connection` objects (static storage); lwIP's own pools hold the PCBs.
// Requires <lwip/tcp.h>; included by the program before this header.
#pragma once

#include <cstdint>

#include <lwip/err.h>
#include <lwip/pbuf.h>
#include <lwip/tcp.h>

#include "kernel.hpp"

namespace stdnet::embedded::lwip_backend {

// One TCP connection: what the callbacks recorded. `rx` is the chain of pbufs received and not read
// yet, `rx_offset` the bytes already read from its head.
struct connection {
    tcp_pcb* pcb = nullptr;
    pbuf* rx = nullptr;
    std::uint16_t rx_offset = 0;
    bool peer_closed = false; // FIN received (end of stream once `rx` is drained)
    bool failed = false;      // reset or aborted: lwIP freed the PCB
    bool connected = false;   // the active open completed
    bool in_use = false;      // between accept/connect and close
};

class context {
public:
    struct node {
        node* next;
        bool (*ready)(node*) noexcept;
        void (*complete)(node*) noexcept;
    };

    void add(node& n) noexcept {
        node** tail = &head_;
        while (*tail) tail = &(*tail)->next;
        n.next = nullptr;
        *tail = &n;
    }
    // One pass over the operations pending when it starts, as w5500::context::poll().
    std::uint8_t poll() noexcept {
        std::uint8_t visits = 0;
        for (const node* n = head_; n; n = n->next) ++visits;
        std::uint8_t done = 0;
        node** pp = &head_;
        while (visits-- != 0 && *pp) {
            node* n = *pp;
            if (n->ready(n)) {
                *pp = n->next;
                n->complete(n);
                ++done;
            } else {
                pp = &n->next;
            }
        }
        return done;
    }

    // The clock of the timers: ticks of whatever period the program chooses.
    void tick() noexcept { now_ = static_cast<std::uint16_t>(now_ + 1); }
    void advance(std::uint16_t t) noexcept { now_ = static_cast<std::uint16_t>(now_ + t); }
    std::uint16_t now() const noexcept { return now_; }
    bool reached(std::uint16_t deadline) const noexcept { return static_cast<std::int16_t>(now_ - deadline) >= 0; }

private:
    node* head_ = nullptr;
    volatile std::uint16_t now_ = 0;
};

// ------------------------------------------------------------------------- the lwIP callbacks

namespace detail {

inline err_t on_recv(void* arg, tcp_pcb*, pbuf* p, err_t) noexcept {
    auto& c = *static_cast<connection*>(arg);
    if (p == nullptr) {
        c.peer_closed = true;
        return ERR_OK;
    }
    if (c.rx == nullptr) c.rx = p;
    else pbuf_cat(c.rx, p);
    return ERR_OK;
}
inline void on_err(void* arg, err_t) noexcept {
    auto& c = *static_cast<connection*>(arg);
    c.failed = true;
    c.pcb = nullptr; // lwIP freed it already
}
inline err_t on_connected(void* arg, tcp_pcb*, err_t err) noexcept {
    auto& c = *static_cast<connection*>(arg);
    if (err == ERR_OK) c.connected = true;
    else c.failed = true;
    return ERR_OK;
}

inline void attach(connection& c, tcp_pcb* pcb) noexcept {
    c = connection{};
    c.pcb = pcb;
    c.in_use = true;
    tcp_arg(pcb, &c);
    tcp_recv(pcb, &on_recv);
    tcp_err(pcb, &on_err);
}

} // namespace detail

// A listening port. accept() hands the next connection to the operation that waits; a connection
// that arrives while none waits is kept (one) and the next is refused until it is taken.
class listener {
public:
    // Binds and listens; returns false when lwIP has no PCB or the port is taken.
    bool listen(std::uint16_t port) noexcept {
        tcp_pcb* p = tcp_new();
        if (p == nullptr) return false;
        if (tcp_bind(p, IP_ANY_TYPE, port) != ERR_OK) {
            tcp_close(p);
            return false;
        }
        pcb_ = tcp_listen(p); // frees `p` and returns the smaller listening PCB (null when out of memory)
        if (pcb_ == nullptr) {
            tcp_close(p); // `p` is still ours on failure: release it and its port
            return false;
        }
        tcp_arg(pcb_, this);
        tcp_accept(pcb_, &on_accept);
        return true;
    }
    // Hands the pending connection, with what it received and how it ended since lwIP accepted it, to `dst`.
    void take(connection& dst) noexcept {
        dst = pending_;
        pending_ = connection{};
        if (dst.pcb != nullptr) tcp_arg(dst.pcb, &dst); // the callbacks now record into the caller's object
    }
    bool has_pending() const noexcept { return pending_.in_use; }

private:
    static err_t on_accept(void* arg, tcp_pcb* newpcb, err_t err) noexcept {
        auto& l = *static_cast<listener*>(arg);
        if (err != ERR_OK || newpcb == nullptr || l.pending_.in_use) return ERR_MEM; // lwIP aborts it
        // The connection records from now on, so that data, a FIN or a reset that arrive before the
        // operation takes it are kept (and a reset cannot leave a dangling PCB behind).
        detail::attach(l.pending_, newpcb);
        return ERR_OK;
    }
    tcp_pcb* pcb_ = nullptr;
    connection pending_;
};

// ------------------------------------------------------------------------- senders

namespace detail {

template <class R>
struct op_base : context::node {
    R r;
    context* ctx;
    bool stopped = false;
    op_base(R r_, context& c, bool (*ready)(node*) noexcept, void (*complete)(node*) noexcept) noexcept
        : node{nullptr, ready, complete}, r(r_), ctx(&c) {}
    bool stop_requested() noexcept {
        stopped = get_stop_token(r).stop_requested();
        return stopped;
    }
};

// Frees what a connection still holds and closes its PCB (abort when the close is refused).
inline void release(connection& c) noexcept {
    if (c.rx != nullptr) {
        pbuf_free(c.rx);
        c.rx = nullptr;
    }
    if (c.pcb != nullptr) {
        tcp_arg(c.pcb, nullptr);
        tcp_recv(c.pcb, nullptr);
        tcp_err(c.pcb, nullptr);
        if (tcp_close(c.pcb) != ERR_OK) tcp_abort(c.pcb);
        c.pcb = nullptr;
    }
    c.in_use = false;
}

} // namespace detail

// async_accept(ctx, listener, conn): completes with set_value() when a peer is connected; `conn` is then
// the connection.
struct accept_sender {
    using value_type = void;
    context* ctx;
    listener* l;
    connection* conn;
    template <class R>
    struct op : detail::op_base<R> {
        using base = detail::op_base<R>;
        using node = context::node;
        listener* l;
        connection* conn;
        op(R r, context& c, listener* li, connection* co) noexcept : base(r, c, &ready, &complete), l(li), conn(co) {}
        op(const op&) = delete;
        void start() noexcept { this->ctx->add(*this); }
        static bool ready(node* n) noexcept {
            auto& o = *static_cast<op*>(n);
            return o.stop_requested() || o.l->has_pending();
        }
        static void complete(node* n) noexcept {
            auto& o = *static_cast<op*>(n);
            if (o.stopped) return o.r.set_stopped();
            o.l->take(*o.conn);
            o.r.set_value();
        }
    };
    template <class R>
    op<R> connect(R r) const noexcept { return op<R>(r, *ctx, l, conn); }
};

// async_receive(ctx, conn, buf, len): set_value(n) with the bytes read (what is queued, at most len);
// n == 0 is the end of stream; set_error(errc::connection_reset) when the connection failed.
struct receive_sender {
    using value_type = std::uint16_t;
    context* ctx;
    connection* conn;
    std::uint8_t* buf;
    std::uint16_t len;
    template <class R>
    struct op : detail::op_base<R> {
        using base = detail::op_base<R>;
        using node = context::node;
        connection* conn;
        std::uint8_t* buf;
        std::uint16_t len;
        op(R r, context& c, connection* co, std::uint8_t* b, std::uint16_t l) noexcept
            : base(r, c, &ready, &complete), conn(co), buf(b), len(l) {}
        op(const op&) = delete;
        void start() noexcept { this->ctx->add(*this); }
        static bool ready(node* n) noexcept {
            auto& o = *static_cast<op*>(n);
            return o.stop_requested() || o.len == 0 || o.conn->rx != nullptr || o.conn->peer_closed || o.conn->failed;
        }
        static void complete(node* n) noexcept {
            auto& o = *static_cast<op*>(n);
            connection& c = *o.conn;
            if (o.stopped) return o.r.set_stopped();
            if (o.len == 0) return o.r.set_value(std::uint16_t{0});
            if (c.rx == nullptr) {
                if (c.failed) return o.r.set_error(errc::connection_reset);
                return o.r.set_value(std::uint16_t{0}); // peer_closed: end of stream
            }
            const std::uint16_t avail = static_cast<std::uint16_t>(c.rx->tot_len - c.rx_offset);
            const std::uint16_t n_read = avail < o.len ? avail : o.len;
            pbuf_copy_partial(c.rx, o.buf, n_read, c.rx_offset);
            c.rx_offset = static_cast<std::uint16_t>(c.rx_offset + n_read);
            if (c.pcb != nullptr) tcp_recved(c.pcb, n_read); // reopens the receive window
            // Free the pbufs that were read whole.
            while (c.rx != nullptr && c.rx_offset >= c.rx->len) {
                pbuf* head = c.rx;
                c.rx_offset = static_cast<std::uint16_t>(c.rx_offset - head->len);
                c.rx = head->next;
                if (c.rx != nullptr) pbuf_ref(c.rx);
                pbuf_free(head); // frees `head` only: the next link was referenced above
            }
            o.r.set_value(n_read);
        }
    };
    template <class R>
    op<R> connect(R r) const noexcept { return op<R>(r, *ctx, conn, buf, len); }
};

// async_send(ctx, conn, data, len): set_value(len) once lwIP has copied the bytes and queued them;
// errc::no_buffer_space when len exceeds the PCB's whole send buffer (it would never fit).
struct send_sender {
    using value_type = std::uint16_t;
    context* ctx;
    connection* conn;
    const std::uint8_t* data;
    std::uint16_t len;
    template <class R>
    struct op : detail::op_base<R> {
        using base = detail::op_base<R>;
        using node = context::node;
        connection* conn;
        const std::uint8_t* data;
        std::uint16_t len;
        op(R r, context& c, connection* co, const std::uint8_t* d, std::uint16_t l) noexcept
            : base(r, c, &ready, &complete), conn(co), data(d), len(l) {}
        op(const op&) = delete;
        void start() noexcept { this->ctx->add(*this); }
        bool written = false, refused = false;
        static bool ready(node* n) noexcept {
            auto& o = *static_cast<op*>(n);
            if (o.stop_requested() || o.len == 0 || o.conn->failed || o.conn->pcb == nullptr || o.len > TCP_SND_BUF) return true;
            if (tcp_sndbuf(o.conn->pcb) < o.len) return false;
            // The send buffer has the room, but the segment queue or the memory pool may not: ERR_MEM is
            // backpressure, the write is tried again after the next acknowledgements.
            const err_t e = tcp_write(o.conn->pcb, o.data, o.len, TCP_WRITE_FLAG_COPY);
            if (e == ERR_MEM) return false;
            if (e == ERR_OK) {
                tcp_output(o.conn->pcb);
                o.written = true;
            } else {
                o.refused = true;
            }
            return true;
        }
        static void complete(node* n) noexcept {
            auto& o = *static_cast<op*>(n);
            if (o.stopped) return o.r.set_stopped();
            if (o.len == 0) return o.r.set_value(std::uint16_t{0});
            if (o.conn->failed || o.conn->pcb == nullptr) return o.r.set_error(errc::connection_reset);
            if (o.len > TCP_SND_BUF) return o.r.set_error(errc::no_buffer_space);
            if (!o.written) return o.r.set_error(o.refused ? errc::connection_reset : errc::no_buffer_space);
            o.r.set_value(o.len);
        }
    };
    template <class R>
    op<R> connect(R r) const noexcept { return op<R>(r, *ctx, conn, data, len); }
};

// async_close(ctx, conn): closes the connection (FIN after the queued data) and completes at once on
// the next poll; the connection object can then be accepted into again.
struct close_sender {
    using value_type = void;
    context* ctx;
    connection* conn;
    template <class R>
    struct op : detail::op_base<R> {
        using base = detail::op_base<R>;
        using node = context::node;
        connection* conn;
        op(R r, context& c, connection* co) noexcept : base(r, c, &ready, &complete), conn(co) {}
        op(const op&) = delete;
        void start() noexcept { this->ctx->add(*this); }
        static bool ready(node*) noexcept { return true; }
        static void complete(node* n) noexcept {
            auto& o = *static_cast<op*>(n);
            detail::release(*o.conn);
            o.r.set_value();
        }
    };
    template <class R>
    op<R> connect(R r) const noexcept { return op<R>(r, *ctx, conn); }
};

// async_connect(ctx, conn, ip, port): the active open; set_value() once connected,
// errc::connection_refused when it failed.
struct connect_sender {
    using value_type = void;
    context* ctx;
    connection* conn;
    ip_addr_t ip;
    std::uint16_t port;
    template <class R>
    struct op : detail::op_base<R> {
        using base = detail::op_base<R>;
        using node = context::node;
        connection* conn;
        ip_addr_t ip;
        std::uint16_t port;
        bool refused = false;
        op(R r, context& c, connection* co, ip_addr_t a, std::uint16_t p) noexcept
            : base(r, c, &ready, &complete), conn(co), ip(a), port(p) {}
        op(const op&) = delete;
        void start() noexcept {
            tcp_pcb* p = tcp_new();
            if (p == nullptr) {
                refused = true;
            } else {
                detail::attach(*conn, p);
                if (tcp_connect(p, &ip, port, &detail::on_connected) != ERR_OK) refused = true; // no callback will come
            }
            this->ctx->add(*this);
        }
        static bool ready(node* n) noexcept {
            auto& o = *static_cast<op*>(n);
            return o.stop_requested() || o.refused || o.conn->connected || o.conn->failed;
        }
        static void complete(node* n) noexcept {
            auto& o = *static_cast<op*>(n);
            if (o.stopped) {
                detail::release(*o.conn);
                return o.r.set_stopped();
            }
            if (o.refused || !o.conn->connected) {
                detail::release(*o.conn);
                return o.r.set_error(errc::connection_refused);
            }
            o.r.set_value();
        }
    };
    template <class R>
    op<R> connect(R r) const noexcept { return op<R>(r, *ctx, conn, ip, port); }
};

// async_wait(ctx, ticks)
struct wait_sender {
    using value_type = void;
    context* ctx;
    std::uint16_t ticks;
    template <class R>
    struct op : detail::op_base<R> {
        using base = detail::op_base<R>;
        using node = context::node;
        std::uint16_t ticks, deadline = 0;
        op(R r, context& c, std::uint16_t t) noexcept : base(r, c, &ready, &complete), ticks(t) {}
        op(const op&) = delete;
        void start() noexcept {
            deadline = static_cast<std::uint16_t>(this->ctx->now() + ticks);
            this->ctx->add(*this);
        }
        static bool ready(node* n) noexcept {
            auto& o = *static_cast<op*>(n);
            return o.stop_requested() || o.ctx->reached(o.deadline);
        }
        static void complete(node* n) noexcept {
            auto& o = *static_cast<op*>(n);
            if (o.stopped) o.r.set_stopped();
            else o.r.set_value();
        }
    };
    template <class R>
    op<R> connect(R r) const noexcept { return op<R>(r, *ctx, ticks); }
};

inline accept_sender async_accept(context& c, listener& l, connection& conn) noexcept { return {&c, &l, &conn}; }
inline receive_sender async_receive(context& c, connection& conn, std::uint8_t* buf, std::uint16_t len) noexcept {
    return {&c, &conn, buf, len};
}
inline send_sender async_send(context& c, connection& conn, const std::uint8_t* data, std::uint16_t len) noexcept {
    return {&c, &conn, data, len};
}
inline close_sender async_close(context& c, connection& conn) noexcept { return {&c, &conn}; }
inline connect_sender async_connect(context& c, connection& conn, const ip_addr_t& ip, std::uint16_t port) noexcept {
    return {&c, &conn, ip, port};
}
inline wait_sender async_wait(context& c, std::uint16_t ticks) noexcept { return {&c, ticks}; }

} // namespace stdnet::embedded::lwip_backend
