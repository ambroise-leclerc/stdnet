// WIZnet W5500 over SPI for the embedded spike (#1): the register layer shared by the sender and
// the callback versions of the echo server, and the sender context of the sender version.
// `Spi` provides select(), deselect() and std::uint8_t transfer(std::uint8_t).
#pragma once

#include <cstddef>
#include <cstdint>

#include "kernel.hpp"

namespace stdnet::embedded::w5500 {

// Register map (W5500 datasheet v1.0.2). Socket n registers are in block 1 + 4n, its transmit
// buffer in block 2 + 4n and its receive buffer in block 3 + 4n.
inline constexpr std::uint8_t common_block = 0;
inline constexpr std::uint16_t reg_mr = 0x0000, reg_gar = 0x0001, reg_subr = 0x0005, reg_shar = 0x0009,
                               reg_sipr = 0x000F, reg_versionr = 0x0039;
inline constexpr std::uint16_t sn_mr = 0x0000, sn_cr = 0x0001, sn_ir = 0x0002, sn_sr = 0x0003, sn_port = 0x0004,
                               sn_dipr = 0x000C, sn_dport = 0x0010, sn_tx_fsr = 0x0020, sn_tx_rd = 0x0022, sn_tx_wr = 0x0024, sn_rx_rsr = 0x0026, sn_rx_rd = 0x0028;
inline constexpr std::uint8_t cr_open = 0x01, cr_listen = 0x02, cr_connect = 0x04, cr_discon = 0x08, cr_close = 0x10, cr_send = 0x20,
                              cr_recv = 0x40;
inline constexpr std::uint8_t sr_closed = 0x00, sr_init = 0x13, sr_listen = 0x14, sr_syn_sent = 0x15,
                              sr_established = 0x17, sr_close_wait = 0x1C, sr_udp = 0x22;
inline constexpr std::uint8_t ir_timeout = 0x08; // Sn_IR: the connection or a transmission timed out
inline constexpr std::uint8_t mr_tcp = 0x01, mr_udp = 0x02;
inline constexpr std::uint16_t buffer_size = 2048; // the reset value of Sn_RXBUF_SIZE and Sn_TXBUF_SIZE (2 KiB)

template <class Spi>
class device {
public:
    explicit device(Spi& spi) noexcept : spi_(spi) {}

    // Software reset, then the network configuration. The chip's reset takes a few ms on hardware;
    // the caller waits before begin().
    bool begin(const std::uint8_t (&mac)[6], const std::uint8_t (&ip)[4], const std::uint8_t (&gw)[4],
               const std::uint8_t (&mask)[4]) noexcept {
        write8(common_block, reg_mr, 0x80);
        for (std::uint16_t i = 0; i != 0xFFFF && (read8(common_block, reg_mr) & 0x80); ++i) {}
        if (read8(common_block, reg_versionr) != 0x04) return false;
        write(common_block, reg_shar, mac, 6);
        write(common_block, reg_sipr, ip, 4);
        write(common_block, reg_gar, gw, 4);
        write(common_block, reg_subr, mask, 4);
        return true;
    }

    std::uint8_t read8(std::uint8_t block, std::uint16_t addr) noexcept {
        std::uint8_t v;
        read(block, addr, &v, 1);
        return v;
    }
    void write8(std::uint8_t block, std::uint16_t addr, std::uint8_t v) noexcept { write(block, addr, &v, 1); }
    std::uint16_t read16(std::uint8_t block, std::uint16_t addr) noexcept {
        std::uint8_t b[2];
        read(block, addr, b, 2);
        return static_cast<std::uint16_t>(b[0] << 8 | b[1]);
    }
    std::uint16_t read16_stable(std::uint8_t block, std::uint16_t addr) noexcept {
        std::uint16_t v = read16(block, addr);
        for (;;) {
            const std::uint16_t again = read16(block, addr);
            if (again == v) return v;
            v = again;
        }
    }
    void write16(std::uint8_t block, std::uint16_t addr, std::uint16_t v) noexcept {
        const std::uint8_t b[2] = {static_cast<std::uint8_t>(v >> 8), static_cast<std::uint8_t>(v)};
        write(block, addr, b, 2);
    }

    // Socket registers.
    static constexpr std::uint8_t reg_block(std::uint8_t id) noexcept { return static_cast<std::uint8_t>(1 + 4 * id); }
    std::uint8_t status(std::uint8_t id) noexcept { return read8(reg_block(id), sn_sr); }
    // Sn_RX_RSR, Sn_TX_FSR and Sn_TX_RD change while the chip works: a 16-bit read can see the two
    // bytes of different values, so they are read until two consecutive reads agree (datasheet §4.2).
    std::uint16_t rx_size(std::uint8_t id) noexcept { return read16_stable(reg_block(id), sn_rx_rsr); }
    std::uint16_t tx_free(std::uint8_t id) noexcept { return read16_stable(reg_block(id), sn_tx_fsr); }
    // True when the last SEND is over: the chip has moved Sn_TX_RD up to Sn_TX_WR.
    bool tx_idle(std::uint8_t id) noexcept {
        return read16_stable(reg_block(id), sn_tx_rd) == read16(reg_block(id), sn_tx_wr);
    }
    // A new SEND may be issued: the previous one is over and `n` bytes fit.
    bool can_send(std::uint8_t id, std::uint16_t n) noexcept { return tx_idle(id) && tx_free(id) >= n; }
    void command(std::uint8_t id, std::uint8_t cmd) noexcept {
        write8(reg_block(id), sn_cr, cmd);
        while (read8(reg_block(id), sn_cr) != 0) {}
    }

    // Opens a TCP socket on `port` and listens, when it is closed.
    void listen(std::uint8_t id, std::uint16_t port) noexcept {
        if (status(id) == sr_closed) {
            write8(reg_block(id), sn_mr, mr_tcp);
            write16(reg_block(id), sn_port, port);
            command(id, cr_open);
        }
        if (status(id) == sr_init) command(id, cr_listen);
    }
    // Client side: opens a TCP socket on the local `port` and starts the connection to ip:port. A
    // socket that is not closed (a previous connection that ended) is closed first.
    void connect_to(std::uint8_t id, std::uint16_t local_port, const std::uint8_t (&ip)[4], std::uint16_t port) noexcept {
        if (status(id) != sr_closed) command(id, cr_close);
        clear_flags(id); // the flags of the previous life of the socket
        write8(reg_block(id), sn_mr, mr_tcp);
        write16(reg_block(id), sn_port, local_port);
        command(id, cr_open);
        write(reg_block(id), sn_dipr, ip, 4);
        write16(reg_block(id), sn_dport, port);
        command(id, cr_connect);
    }
    bool timed_out(std::uint8_t id) noexcept { return (read8(reg_block(id), sn_ir) & ir_timeout) != 0; }
    void clear_flags(std::uint8_t id) noexcept { write8(reg_block(id), sn_ir, 0xFF); }

    // Opens a UDP socket on `port` when it is closed.
    void open_udp(std::uint8_t id, std::uint16_t port) noexcept {
        if (status(id) != sr_closed) return;
        write8(reg_block(id), sn_mr, mr_udp);
        write16(reg_block(id), sn_port, port);
        command(id, cr_open);
    }
    // Reads the datagram at the head of the receive buffer: the chip stores each as an 8-byte header
    // (source address, source port, length) followed by the data. Bytes beyond `cap` are dropped.
    // Returns the number of bytes copied.
    std::uint16_t receive_datagram(std::uint8_t id, std::uint8_t* dst, std::uint16_t cap, std::uint8_t (&from)[4],
                                   std::uint16_t& from_port) noexcept {
        const std::uint16_t rd = read16(reg_block(id), sn_rx_rd);
        std::uint8_t head[8];
        const auto block = static_cast<std::uint8_t>(3 + 4 * id);
        ring_read(block, rd, head, 8);
        for (std::uint8_t i = 0; i != 4; ++i) from[i] = head[i];
        from_port = static_cast<std::uint16_t>(head[4] << 8 | head[5]);
        const auto size = static_cast<std::uint16_t>(head[6] << 8 | head[7]);
        const std::uint16_t n = size < cap ? size : cap;
        if (n != 0) ring_read(block, static_cast<std::uint16_t>(rd + 8), dst, n);
        write16(reg_block(id), sn_rx_rd, static_cast<std::uint16_t>(rd + 8 + size));
        command(id, cr_recv);
        return n;
    }
    // Sends one datagram: the destination registers, then the data (the caller has checked can_send()).
    void send_datagram(std::uint8_t id, const std::uint8_t (&ip)[4], std::uint16_t port, const std::uint8_t* src,
                       std::uint16_t n) noexcept {
        write(reg_block(id), sn_dipr, ip, 4);
        write16(reg_block(id), sn_dport, port);
        send(id, src, n);
    }

    // The TCP shutdown (FIN handshake); the socket is closed when the peer has answered or the
    // chip's retransmission timeout expired.
    void disconnect(std::uint8_t id) noexcept { command(id, cr_discon); }
    void close(std::uint8_t id) noexcept { command(id, cr_close); }

    // Reads up to `n` bytes from the receive buffer into `dst` and releases them.
    std::uint16_t receive(std::uint8_t id, std::uint8_t* dst, std::uint16_t n) noexcept {
        const std::uint16_t avail = rx_size(id);
        if (n > avail) n = avail;
        if (n == 0) return 0;
        const std::uint16_t rd = read16(reg_block(id), sn_rx_rd);
        ring_read(static_cast<std::uint8_t>(3 + 4 * id), rd, dst, n);
        write16(reg_block(id), sn_rx_rd, static_cast<std::uint16_t>(rd + n));
        command(id, cr_recv);
        return n;
    }

    // Copies `n` bytes into the transmit buffer and sends them; the caller has checked can_send().
    void send(std::uint8_t id, const std::uint8_t* src, std::uint16_t n) noexcept {
        const std::uint16_t wr = read16(reg_block(id), sn_tx_wr);
        ring_write(static_cast<std::uint8_t>(2 + 4 * id), wr, src, n);
        write16(reg_block(id), sn_tx_wr, static_cast<std::uint16_t>(wr + n));
        command(id, cr_send);
    }

private:
    // One SPI frame in variable-length mode: address (2 bytes), control byte (block, read/write),
    // then the data.
    void write(std::uint8_t block, std::uint16_t addr, const std::uint8_t* src, std::uint16_t n) noexcept {
        spi_.select();
        spi_.transfer(static_cast<std::uint8_t>(addr >> 8));
        spi_.transfer(static_cast<std::uint8_t>(addr));
        spi_.transfer(static_cast<std::uint8_t>(block << 3 | 0x04));
        for (std::uint16_t i = 0; i != n; ++i) spi_.transfer(src[i]);
        spi_.deselect();
    }
    void read(std::uint8_t block, std::uint16_t addr, std::uint8_t* dst, std::uint16_t n) noexcept {
        spi_.select();
        spi_.transfer(static_cast<std::uint8_t>(addr >> 8));
        spi_.transfer(static_cast<std::uint8_t>(addr));
        spi_.transfer(static_cast<std::uint8_t>(block << 3));
        for (std::uint16_t i = 0; i != n; ++i) dst[i] = spi_.transfer(0);
        spi_.deselect();
    }
    // The buffers are rings of buffer_size bytes: a transfer that crosses the end is split.
    void ring_read(std::uint8_t block, std::uint16_t ptr, std::uint8_t* dst, std::uint16_t n) noexcept {
        const std::uint16_t off = ptr & (buffer_size - 1);
        const std::uint16_t first = off + n > buffer_size ? static_cast<std::uint16_t>(buffer_size - off) : n;
        read(block, off, dst, first);
        if (first != n) read(block, 0, dst + first, static_cast<std::uint16_t>(n - first));
    }
    void ring_write(std::uint8_t block, std::uint16_t ptr, const std::uint8_t* src, std::uint16_t n) noexcept {
        const std::uint16_t off = ptr & (buffer_size - 1);
        const std::uint16_t first = off + n > buffer_size ? static_cast<std::uint16_t>(buffer_size - off) : n;
        write(block, off, src, first);
        if (first != n) write(block, 0, src + first, static_cast<std::uint16_t>(n - first));
    }

    Spi& spi_;
};

// ------------------------------------------------------------------------- the sender context

// Polls the pending operations and completes the ones whose socket is ready: the role epoll plays
// on Linux. At most one pending operation per list node; the nodes are the operation states.
template <class Spi>
class context {
public:
    struct node {
        node* next;
        bool (*ready)(node*) noexcept;   // cheap check; true when the operation can complete
        void (*complete)(node*) noexcept; // runs after the node was unlinked
    };

    explicit context(device<Spi>& dev) noexcept : dev_(dev) {}
    device<Spi>& dev() noexcept { return dev_; }

    // The clock of the timers (SPEC §4 of docs/EMBEDDED.md): the board calls tick() from a hardware
    // timer's interrupt, or advance() from the poll loop, and a tick is whatever period it chooses.
    // The counter wraps; now() reads it until two reads agree, since a 16-bit read on an 8-bit part
    // is not atomic.
    void tick() noexcept { now_ = static_cast<std::uint16_t>(now_ + 1); }
    void advance(std::uint16_t ticks) noexcept { now_ = static_cast<std::uint16_t>(now_ + ticks); }
    std::uint16_t now() const noexcept {
        std::uint16_t v = now_;
        for (;;) {
            const std::uint16_t again = now_;
            if (again == v) return v;
            v = again;
        }
    }
    // True once `deadline` has been reached (valid for intervals under 32768 ticks).
    bool reached(std::uint16_t deadline) const noexcept { return static_cast<std::int16_t>(now() - deadline) >= 0; }

    void add(node& n) noexcept {
        node** tail = &head_;
        while (*tail) tail = &(*tail)->next;
        n.next = nullptr;
        *tail = &n;
    }

    // One pass over the operations pending when it starts: completes the ready ones. An operation
    // started by a completion waits for the next pass, so a busy connection cannot starve the others
    // or keep poll() from returning. Never blocks. Returns the number of completions.
    std::uint8_t poll() noexcept {
        std::uint8_t visits = 0;
        for (const node* n = head_; n; n = n->next) ++visits;
        std::uint8_t done = 0;
        node** pp = &head_;
        while (visits-- != 0 && *pp) {
            node* n = *pp;
            if (n->ready(n)) {
                *pp = n->next; // unlinked before the completion, which may queue operations at the tail
                n->complete(n);
                ++done;
            } else {
                pp = &n->next;
            }
        }
        return done;
    }

private:
    device<Spi>& dev_;
    node* head_ = nullptr;
    volatile std::uint16_t now_ = 0;
};

namespace detail {

// What every operation keeps: the list node (first, so that the node converts back to the
// operation), the downstream receiver and the socket.
template <class Spi, class R>
struct op_base : context<Spi>::node {
    using node = typename context<Spi>::node;
    R r;
    context<Spi>* ctx;
    std::uint8_t id;
    bool stopped = false;

    op_base(R r_, context<Spi>& c, std::uint8_t i, bool (*ready)(node*) noexcept, void (*complete)(node*) noexcept) noexcept
        : node{nullptr, ready, complete}, r(r_), ctx(&c), id(i) {}

    bool stop_requested() noexcept {
        stopped = get_stop_token(r).stop_requested();
        return stopped;
    }
    device<Spi>& dev() noexcept { return ctx->dev(); }
    bool connected() noexcept {
        const std::uint8_t sr = dev().status(id);
        return sr == sr_established || sr == sr_close_wait;
    }
};

} // namespace detail

// async_accept(ctx, id, port): opens socket `id` as a TCP listener on `port` when it is closed, and
// completes with set_value() when a peer is connected. The connection is the socket itself.
template <class Spi>
struct accept_sender {
    using value_type = void;
    context<Spi>* ctx;
    std::uint8_t id;
    std::uint16_t port;

    template <class R>
    struct op : detail::op_base<Spi, R> {
        using base = detail::op_base<Spi, R>;
        using node = typename base::node;
        std::uint16_t port;
        op(R r, context<Spi>& c, std::uint8_t i, std::uint16_t p) noexcept : base(r, c, i, &ready, &complete), port(p) {}
        op(const op&) = delete;
        void start() noexcept {
            this->dev().listen(this->id, port);
            this->ctx->add(*this);
        }
        static bool ready(node* n) noexcept {
            auto& o = *static_cast<op*>(n);
            if (o.stop_requested()) return true;
            // A listener whose socket closed (a failed handshake, a reset) listens again.
            const std::uint8_t sr = o.dev().status(o.id);
            if (sr == sr_closed || sr == sr_init) o.dev().listen(o.id, o.port);
            return sr == sr_established || sr == sr_close_wait;
        }
        static void complete(node* n) noexcept {
            auto& o = *static_cast<op*>(n);
            if (o.stopped) {
                // The accept was cancelled: nobody will get this connection, so the socket stops
                // listening or drops the peer that just arrived, and a later accept configures it afresh.
                o.dev().close(o.id);
                o.r.set_stopped();
            } else {
                o.r.set_value();
            }
        }
    };
    template <class R>
    op<R> connect(R r) const noexcept { return op<R>(r, *ctx, id, port); }
};

// async_receive(ctx, id, buf, len): set_value(n) with the bytes read (one read of what is
// available); n == 0 is the end of stream (the peer sent FIN), as in SPEC §3.3; a connection that
// was reset completes with set_error(errc::connection_reset).
template <class Spi>
struct receive_sender {
    using value_type = std::uint16_t;
    context<Spi>* ctx;
    std::uint8_t id;
    std::uint8_t* buf;
    std::uint16_t len;

    template <class R>
    struct op : detail::op_base<Spi, R> {
        using base = detail::op_base<Spi, R>;
        using node = typename base::node;
        std::uint8_t* buf;
        std::uint16_t len;
        op(R r, context<Spi>& c, std::uint8_t i, std::uint8_t* b, std::uint16_t l) noexcept
            : base(r, c, i, &ready, &complete), buf(b), len(l) {}
        op(const op&) = delete;
        void start() noexcept { this->ctx->add(*this); }
        static bool ready(node* n) noexcept {
            auto& o = *static_cast<op*>(n);
            // Anything but ESTABLISHED (the peer sent FIN, or the socket closed) ends the stream once the
            // received bytes are read.
            return o.stop_requested() || o.len == 0 || o.dev().rx_size(o.id) != 0 || o.dev().status(o.id) != sr_established;
        }
        static void complete(node* n) noexcept {
            auto& o = *static_cast<op*>(n);
            if (o.stopped) return o.r.set_stopped();
            const std::uint16_t got = o.dev().receive(o.id, o.buf, o.len);
            // Nothing left to read: ESTABLISHED cannot be here with a length, CLOSE_WAIT is the peer's
            // FIN (end of stream), anything else is a connection that was reset or timed out.
            if (got == 0 && o.len != 0 && o.dev().status(o.id) != sr_close_wait) return o.r.set_error(errc::connection_reset);
            o.r.set_value(got);
        }
    };
    template <class R>
    op<R> connect(R r) const noexcept { return op<R>(r, *ctx, id, buf, len); }
};

// async_send(ctx, id, data, len): set_value(len) once the bytes are in the transmit buffer.
template <class Spi>
struct send_sender {
    using value_type = std::uint16_t;
    context<Spi>* ctx;
    std::uint8_t id;
    const std::uint8_t* data;
    std::uint16_t len;

    template <class R>
    struct op : detail::op_base<Spi, R> {
        using base = detail::op_base<Spi, R>;
        using node = typename base::node;
        const std::uint8_t* data;
        std::uint16_t len;
        op(R r, context<Spi>& c, std::uint8_t i, const std::uint8_t* d, std::uint16_t l) noexcept
            : base(r, c, i, &ready, &complete), data(d), len(l) {}
        op(const op&) = delete;
        void start() noexcept { this->ctx->add(*this); }
        static bool ready(node* n) noexcept {
            auto& o = *static_cast<op*>(n);
            return o.stop_requested() || o.len == 0 || o.len > buffer_size || o.dev().can_send(o.id, o.len) ||
                   !o.connected();
        }
        static void complete(node* n) noexcept {
            auto& o = *static_cast<op*>(n);
            if (o.stopped) return o.r.set_stopped();
            if (o.len == 0) return o.r.set_value(std::uint16_t{0});
            if (o.len > buffer_size) return o.r.set_error(errc::no_buffer_space);
            if (!o.connected()) return o.r.set_error(errc::connection_reset);
            o.dev().send(o.id, o.data, o.len);
            o.r.set_value(o.len);
        }
    };
    template <class R>
    op<R> connect(R r) const noexcept { return op<R>(r, *ctx, id, data, len); }
};

// async_close(ctx, id): shuts the connection down once its last SEND is over, so that the data a peer
// is owed is not discarded, and completes with set_value() when the socket is closed.
template <class Spi>
struct close_sender {
    using value_type = void;
    context<Spi>* ctx;
    std::uint8_t id;

    template <class R>
    struct op : detail::op_base<Spi, R> {
        using base = detail::op_base<Spi, R>;
        using node = typename base::node;
        bool shutdown = false;
        op(R r, context<Spi>& c, std::uint8_t i) noexcept : base(r, c, i, &ready, &complete) {}
        op(const op&) = delete;
        void start() noexcept { this->ctx->add(*this); }
        static bool ready(node* n) noexcept {
            auto& o = *static_cast<op*>(n);
            if (o.stop_requested()) return true;
            if (!o.shutdown) {
                const std::uint8_t sr = o.dev().status(o.id);
                if (sr == sr_udp) {
                    o.dev().close(o.id); // no handshake to wait for
                } else if (sr != sr_closed) {
                    if (!o.dev().tx_idle(o.id)) return false;
                    o.dev().disconnect(o.id);
                }
                o.shutdown = true;
            }
            return o.dev().status(o.id) == sr_closed;
        }
        static void complete(node* n) noexcept {
            auto& o = *static_cast<op*>(n);
            if (o.stopped) o.r.set_stopped();
            else o.r.set_value();
        }
    };
    template <class R>
    op<R> connect(R r) const noexcept { return op<R>(r, *ctx, id); }
};

// async_connect(ctx, id, local_port, ip, port): opens socket `id` as a TCP client and completes with
// set_value() once connected; set_error(errc::timed_out) when the chip gave up (its retransmission
// timeout, about 200 ms x 8 by default), errc::connection_refused when the peer reset the attempt.
template <class Spi>
struct connect_sender {
    using value_type = void;
    context<Spi>* ctx;
    std::uint8_t id;
    std::uint16_t local_port;
    std::uint8_t ip[4];
    std::uint16_t port;

    template <class R>
    struct op : detail::op_base<Spi, R> {
        using base = detail::op_base<Spi, R>;
        using node = typename base::node;
        std::uint16_t local_port;
        std::uint8_t ip[4];
        std::uint16_t port;
        op(R r, const connect_sender& s) noexcept
            : base(r, *s.ctx, s.id, &ready, &complete), local_port(s.local_port), ip{s.ip[0], s.ip[1], s.ip[2], s.ip[3]},
              port(s.port) {}
        op(const op&) = delete;
        void start() noexcept {
            this->dev().connect_to(this->id, local_port, ip, port);
            this->ctx->add(*this);
        }
        static bool ready(node* n) noexcept {
            auto& o = *static_cast<op*>(n);
            if (o.stop_requested()) return true;
            // SYN_SENT is the attempt in progress; CLOSED is the chip giving up or the peer's reset.
            return o.dev().status(o.id) != sr_syn_sent;
        }
        static void complete(node* n) noexcept {
            auto& o = *static_cast<op*>(n);
            if (o.stopped) {
                o.dev().close(o.id);
                return o.r.set_stopped();
            }
            if (o.dev().status(o.id) == sr_established) return o.r.set_value();
            const bool timeout = o.dev().timed_out(o.id);
            o.dev().clear_flags(o.id);
            o.dev().close(o.id);
            o.r.set_error(timeout ? errc::timed_out : errc::connection_refused);
        }
    };
    template <class R>
    op<R> connect(R r) const noexcept { return op<R>(r, *this); }
};

// What a datagram came with: its size (bytes copied into the buffer) and its source.
struct datagram {
    std::uint16_t size = 0;
    std::uint8_t from[4] = {};
    std::uint16_t port = 0;
};

// async_receive_from(ctx, id, local_port, buf, len, timeout): opens socket `id` as a UDP socket on
// `local_port` when it is closed and completes with the next datagram (bytes beyond `len` are
// dropped); set_error(errc::timed_out) after `timeout` ticks when it is not 0.
template <class Spi>
struct receive_from_sender {
    using value_type = datagram;
    context<Spi>* ctx;
    std::uint8_t id;
    std::uint16_t local_port;
    std::uint8_t* buf;
    std::uint16_t len;
    std::uint16_t timeout;

    template <class R>
    struct op : detail::op_base<Spi, R> {
        using base = detail::op_base<Spi, R>;
        using node = typename base::node;
        std::uint16_t local_port;
        std::uint8_t* buf;
        std::uint16_t len;
        std::uint16_t timeout;
        std::uint16_t deadline = 0;
        bool expired = false;
        op(R r, const receive_from_sender& s) noexcept
            : base(r, *s.ctx, s.id, &ready, &complete), local_port(s.local_port), buf(s.buf), len(s.len),
              timeout(s.timeout) {}
        op(const op&) = delete;
        void start() noexcept {
            this->dev().open_udp(this->id, local_port);
            deadline = static_cast<std::uint16_t>(this->ctx->now() + timeout);
            this->ctx->add(*this);
        }
        static bool ready(node* n) noexcept {
            auto& o = *static_cast<op*>(n);
            if (o.stop_requested() || o.dev().rx_size(o.id) != 0) return true;
            o.expired = o.timeout != 0 && o.ctx->reached(o.deadline);
            return o.expired;
        }
        static void complete(node* n) noexcept {
            auto& o = *static_cast<op*>(n);
            if (o.stopped) return o.r.set_stopped();
            if (o.dev().rx_size(o.id) == 0) return o.r.set_error(errc::timed_out);
            datagram d;
            d.size = o.dev().receive_datagram(o.id, o.buf, o.len, d.from, d.port);
            o.r.set_value(d);
        }
    };
    template <class R>
    op<R> connect(R r) const noexcept { return op<R>(r, *this); }
};

// async_send_to(ctx, id, local_port, ip, port, data, len): opens socket `id` as a UDP socket on
// `local_port` when it is closed and sends one datagram; set_value(len) once it is in the transmit
// buffer, errc::message_size when it does not fit the 2 KiB buffer.
template <class Spi>
struct send_to_sender {
    using value_type = std::uint16_t;
    context<Spi>* ctx;
    std::uint8_t id;
    std::uint16_t local_port;
    std::uint8_t ip[4];
    std::uint16_t port;
    const std::uint8_t* data;
    std::uint16_t len;

    template <class R>
    struct op : detail::op_base<Spi, R> {
        using base = detail::op_base<Spi, R>;
        using node = typename base::node;
        std::uint16_t local_port;
        std::uint8_t ip[4];
        std::uint16_t port;
        const std::uint8_t* data;
        std::uint16_t len;
        op(R r, const send_to_sender& s) noexcept
            : base(r, *s.ctx, s.id, &ready, &complete), local_port(s.local_port), ip{s.ip[0], s.ip[1], s.ip[2], s.ip[3]},
              port(s.port), data(s.data), len(s.len) {}
        op(const op&) = delete;
        void start() noexcept {
            this->dev().open_udp(this->id, local_port);
            this->ctx->add(*this);
        }
        static bool ready(node* n) noexcept {
            auto& o = *static_cast<op*>(n);
            return o.stop_requested() || o.len > buffer_size || o.dev().can_send(o.id, o.len);
        }
        static void complete(node* n) noexcept {
            auto& o = *static_cast<op*>(n);
            if (o.stopped) return o.r.set_stopped();
            if (o.len > buffer_size) return o.r.set_error(errc::message_size);
            o.dev().send_datagram(o.id, o.ip, o.port, o.data, o.len);
            o.r.set_value(o.len);
        }
    };
    template <class R>
    op<R> connect(R r) const noexcept { return op<R>(r, *this); }
};

// async_wait(ctx, ticks): completes with set_value() after `ticks` of the context's clock.
template <class Spi>
struct wait_sender {
    using value_type = void;
    context<Spi>* ctx;
    std::uint16_t ticks;

    template <class R>
    struct op : detail::op_base<Spi, R> {
        using base = detail::op_base<Spi, R>;
        using node = typename base::node;
        std::uint16_t ticks;
        std::uint16_t deadline = 0;
        op(R r, context<Spi>& c, std::uint16_t t) noexcept : base(r, c, 0, &ready, &complete), ticks(t) {}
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

template <class Spi>
wait_sender<Spi> async_wait(context<Spi>& c, std::uint16_t ticks) noexcept { return {&c, ticks}; }
template <class Spi>
connect_sender<Spi> async_connect(context<Spi>& c, std::uint8_t id, std::uint16_t local_port,
                                  const std::uint8_t (&ip)[4], std::uint16_t port) noexcept {
    return {&c, id, local_port, {ip[0], ip[1], ip[2], ip[3]}, port};
}
template <class Spi>
receive_from_sender<Spi> async_receive_from(context<Spi>& c, std::uint8_t id, std::uint16_t local_port,
                                            std::uint8_t* buf, std::uint16_t len, std::uint16_t timeout = 0) noexcept {
    return {&c, id, local_port, buf, len, timeout};
}
template <class Spi>
send_to_sender<Spi> async_send_to(context<Spi>& c, std::uint8_t id, std::uint16_t local_port,
                                  const std::uint8_t (&ip)[4], std::uint16_t port, const std::uint8_t* data,
                                  std::uint16_t len) noexcept {
    return {&c, id, local_port, {ip[0], ip[1], ip[2], ip[3]}, port, data, len};
}
template <class Spi>
close_sender<Spi> async_close(context<Spi>& c, std::uint8_t id) noexcept { return {&c, id}; }
template <class Spi>
accept_sender<Spi> async_accept(context<Spi>& c, std::uint8_t id, std::uint16_t port) noexcept { return {&c, id, port}; }
template <class Spi>
receive_sender<Spi> async_receive(context<Spi>& c, std::uint8_t id, std::uint8_t* buf, std::uint16_t len) noexcept {
    return {&c, id, buf, len};
}
template <class Spi>
send_sender<Spi> async_send(context<Spi>& c, std::uint8_t id, const std::uint8_t* data, std::uint16_t len) noexcept {
    return {&c, id, data, len};
}

} // namespace stdnet::embedded::w5500
