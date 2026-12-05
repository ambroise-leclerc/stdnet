// The BSD-sockets backend of the embedded profile (#6): non-blocking sockets of the SDK's lwIP
// (ESP-IDF's `sys/socket.h`, FreeRTOS underneath) under the same sender vocabulary as the W5500 and lwIP
// contexts. Each pending operation tries its system call during poll() and completes when it did not
// answer EAGAIN: no select(), no thread, no allocation. A program's main loop is
//   for (;;) { if (ctx.poll() == 0) vTaskDelay(1); }
// (the idle delay keeps the idle task and its watchdog running). POSIX hosts run the same code (tests).
#pragma once

#include <cerrno>
#include <cstdint>

#include <fcntl.h>
#include <netinet/in.h>
#if __has_include(<poll.h>)
#include <poll.h>
#elif __has_include(<sys/poll.h>)
#include <sys/poll.h>
#else
#include <lwip/sockets.h> // ESP-IDF: poll() and struct pollfd come with the lwIP sockets
#endif
#include <sys/socket.h>
#include <unistd.h>

#include "kernel.hpp"

#ifndef MSG_NOSIGNAL
#define MSG_NOSIGNAL 0 // macOS: no such flag (SO_NOSIGPIPE is the socket option)
#endif

namespace stdnet::embedded::bsd {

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
    // One pass over the operations pending when it starts; returns the number of completions.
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
    void tick() noexcept { now_ = static_cast<std::uint16_t>(now_ + 1); }
    void advance(std::uint16_t t) noexcept { now_ = static_cast<std::uint16_t>(now_ + t); }
    std::uint16_t now() const noexcept { return now_; }
    bool reached(std::uint16_t deadline) const noexcept { return static_cast<std::int16_t>(now_ - deadline) >= 0; }

private:
    node* head_ = nullptr;
    volatile std::uint16_t now_ = 0;
};

struct connection {
    int fd = -1;
};

namespace detail {

// Non-blocking, and no SIGPIPE on a write to a closed peer where MSG_NOSIGNAL does not exist (macOS).
inline bool make_nonblocking(int fd) noexcept {
#ifdef SO_NOSIGPIPE
    const int one = 1;
    ::setsockopt(fd, SOL_SOCKET, SO_NOSIGPIPE, &one, sizeof one);
#endif
    const int flags = ::fcntl(fd, F_GETFL, 0);
    return flags >= 0 && ::fcntl(fd, F_SETFL, flags | O_NONBLOCK) == 0;
}
inline bool would_block(int e) noexcept { return e == EAGAIN || e == EWOULDBLOCK; }
inline errc map_error(int e) noexcept {
    switch (e) {
    case ECONNREFUSED: return errc::connection_refused;
    case ETIMEDOUT: return errc::timed_out;
    case ENOBUFS:
    case ENOMEM: return errc::no_buffer_space;
    default: return errc::connection_reset;
    }
}

template <class R>
struct op_base : context::node {
    R r;
    context* ctx;
    bool stopped = false;
    errc error{};
    bool failed = false;
    op_base(R r_, context& c, bool (*ready)(node*) noexcept, void (*complete)(node*) noexcept) noexcept
        : node{nullptr, ready, complete}, r(r_), ctx(&c) {}
    bool stop_requested() noexcept {
        stopped = get_stop_token(r).stop_requested();
        return stopped;
    }
    bool fail(int e) noexcept {
        failed = true;
        error = map_error(e);
        return true;
    }
};

} // namespace detail

// A listening TCP socket on `port` (0 chooses one), IPv4, non-blocking.
class listener {
public:
    bool listen(std::uint16_t port, int backlog = 4) noexcept {
        fd_ = ::socket(AF_INET, SOCK_STREAM, 0);
        if (fd_ < 0) return false;
        const int one = 1;
        ::setsockopt(fd_, SOL_SOCKET, SO_REUSEADDR, &one, sizeof one);
        sockaddr_in a{};
        a.sin_family = AF_INET;
        a.sin_addr.s_addr = htonl(INADDR_ANY);
        a.sin_port = htons(port);
        if (::bind(fd_, reinterpret_cast<sockaddr*>(&a), sizeof a) != 0 || ::listen(fd_, backlog) != 0 ||
            !detail::make_nonblocking(fd_)) {
            ::close(fd_);
            fd_ = -1;
            return false;
        }
        return true;
    }
    std::uint16_t port() const noexcept {
        sockaddr_in a{};
        socklen_t n = sizeof a;
        if (fd_ < 0 || ::getsockname(fd_, reinterpret_cast<sockaddr*>(&a), &n) != 0) return 0;
        return ntohs(a.sin_port);
    }
    int fd() const noexcept { return fd_; }
    void close() noexcept {
        if (fd_ >= 0) ::close(fd_);
        fd_ = -1;
    }

private:
    int fd_ = -1;
};

// async_accept(ctx, listener, conn): set_value() once a peer is connected; `conn` is then the connection.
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
            if (o.stop_requested()) return true;
            const int fd = ::accept(o.l->fd(), nullptr, nullptr);
            if (fd < 0) return detail::would_block(errno) ? false : o.fail(errno);
            if (!detail::make_nonblocking(fd)) {
                ::close(fd);
                return o.fail(errno);
            }
            o.conn->fd = fd;
            return true;
        }
        static void complete(node* n) noexcept {
            auto& o = *static_cast<op*>(n);
            if (o.stopped) o.r.set_stopped();
            else if (o.failed) o.r.set_error(o.error);
            else o.r.set_value();
        }
    };
    template <class R>
    op<R> connect(R r) const noexcept { return op<R>(r, *ctx, l, conn); }
};

// async_receive(ctx, conn, buf, len): set_value(n) with one read; 0 is the end of stream.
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
        std::uint16_t got = 0;
        op(R r, context& c, connection* co, std::uint8_t* b, std::uint16_t l) noexcept
            : base(r, c, &ready, &complete), conn(co), buf(b), len(l) {}
        op(const op&) = delete;
        void start() noexcept { this->ctx->add(*this); }
        static bool ready(node* n) noexcept {
            auto& o = *static_cast<op*>(n);
            if (o.stop_requested() || o.len == 0) return true;
            const ssize_t r = ::recv(o.conn->fd, o.buf, o.len, 0);
            if (r >= 0) {
                o.got = static_cast<std::uint16_t>(r);
                return true;
            }
            return detail::would_block(errno) ? false : o.fail(errno);
        }
        static void complete(node* n) noexcept {
            auto& o = *static_cast<op*>(n);
            if (o.stopped) o.r.set_stopped();
            else if (o.failed) o.r.set_error(o.error);
            else o.r.set_value(o.got);
        }
    };
    template <class R>
    op<R> connect(R r) const noexcept { return op<R>(r, *ctx, conn, buf, len); }
};

// async_send(ctx, conn, data, len): set_value(len) once every byte is written to the socket.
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
        std::uint16_t sent = 0;
        op(R r, context& c, connection* co, const std::uint8_t* d, std::uint16_t l) noexcept
            : base(r, c, &ready, &complete), conn(co), data(d), len(l) {}
        op(const op&) = delete;
        void start() noexcept { this->ctx->add(*this); }
        static bool ready(node* n) noexcept {
            auto& o = *static_cast<op*>(n);
            if (o.stop_requested()) return true;
            while (o.sent != o.len) {
                const ssize_t r = ::send(o.conn->fd, o.data + o.sent, o.len - o.sent, MSG_NOSIGNAL);
                if (r < 0) return detail::would_block(errno) ? false : o.fail(errno);
                o.sent = static_cast<std::uint16_t>(o.sent + r);
            }
            return true;
        }
        static void complete(node* n) noexcept {
            auto& o = *static_cast<op*>(n);
            if (o.stopped) o.r.set_stopped();
            else if (o.failed) o.r.set_error(o.error);
            else o.r.set_value(o.len);
        }
    };
    template <class R>
    op<R> connect(R r) const noexcept { return op<R>(r, *ctx, conn, data, len); }
};

// async_close(ctx, conn): closes the socket (completes on the next poll).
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
            if (o.conn->fd >= 0) ::close(o.conn->fd);
            o.conn->fd = -1;
            o.r.set_value();
        }
    };
    template <class R>
    op<R> connect(R r) const noexcept { return op<R>(r, *ctx, conn); }
};

// async_connect(ctx, conn, ipv4 (host order), port): set_value() once connected, errc::connection_refused
// or errc::timed_out otherwise.
struct connect_sender {
    using value_type = void;
    context* ctx;
    connection* conn;
    std::uint32_t ip;
    std::uint16_t port;
    template <class R>
    struct op : detail::op_base<R> {
        using base = detail::op_base<R>;
        using node = context::node;
        connection* conn;
        std::uint32_t ip;
        std::uint16_t port;
        op(R r, context& c, connection* co, std::uint32_t a, std::uint16_t p) noexcept
            : base(r, c, &ready, &complete), conn(co), ip(a), port(p) {}
        op(const op&) = delete;
        void start() noexcept {
            const int fd = ::socket(AF_INET, SOCK_STREAM, 0);
            if (fd < 0) {
                this->fail(errno);
            } else if (!detail::make_nonblocking(fd)) {
                this->fail(errno);
                ::close(fd);
            } else {
                sockaddr_in a{};
                a.sin_family = AF_INET;
                a.sin_addr.s_addr = htonl(ip);
                a.sin_port = htons(port);
                conn->fd = fd;
                if (::connect(fd, reinterpret_cast<sockaddr*>(&a), sizeof a) != 0 && errno != EINPROGRESS) this->fail(errno);
            }
            this->ctx->add(*this);
        }
        static bool ready(node* n) noexcept {
            auto& o = *static_cast<op*>(n);
            if (o.stop_requested() || o.failed) return true;
            pollfd p{o.conn->fd, POLLOUT, 0};
            const int ready_fds = ::poll(&p, 1, 0);
            if (ready_fds < 0) return errno == EINTR ? false : o.fail(errno);
            if (ready_fds == 0) return false;
            int err = 0;
            socklen_t n_err = sizeof err;
            if (::getsockopt(o.conn->fd, SOL_SOCKET, SO_ERROR, &err, &n_err) != 0) return o.fail(errno);
            return err != 0 ? o.fail(err) : true;
        }
        static void complete(node* n) noexcept {
            auto& o = *static_cast<op*>(n);
            if (o.stopped || o.failed) {
                if (o.conn->fd >= 0) ::close(o.conn->fd);
                o.conn->fd = -1;
            }
            if (o.stopped) o.r.set_stopped();
            else if (o.failed) o.r.set_error(o.error);
            else o.r.set_value();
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
inline connect_sender async_connect(context& c, connection& conn, std::uint32_t ip, std::uint16_t port) noexcept {
    return {&c, &conn, ip, port};
}
inline wait_sender async_wait(context& c, std::uint16_t ticks) noexcept { return {&c, ticks}; }

} // namespace stdnet::embedded::bsd
