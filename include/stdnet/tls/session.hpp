// SPDX-License-Identifier: Apache-2.0 WITH LLVM-exception
// [net.tls.session] -- session resumption and external pre-shared keys (#46), the RFC 9622 §6.3.1
// "Session cache options" and "Pre-shared key" security parameters.
//
//   tls::session_cache cache;                                  // shared by the connections
//   auto sp = net::security_parameters{}.pinned_server_certificate({pin}).session_cache(cache);
//
// A client keeps the tickets the servers send (NewSessionTicket, RFC 8446 §4.6.1), one use each,
// per server name, and offers one in its next handshake with that server: a resumed handshake
// skips the certificate and its verification, and still runs an (EC)DHE exchange (psk_dhe_ke
// only, so forward secrecy is kept). A server given a cache issues tickets, encrypted with keys
// the cache holds and rotates; connections sharing the cache accept each other's tickets.
//
// A cache is meant for connections with the same trust policy: a resumed handshake is
// authenticated by the session it resumes (the client re-checks the pins against the certificate
// of that session, but does not ask the trust-verification sender again).
//
// An external PSK (RFC 8446 §2.2, a key both sides know beforehand, for devices without
// certificates) authenticates both sides by itself: a client with one needs no pin, a server with
// one needs no certificate. 0-RTT (early data) is not supported.
#pragma once

#include "../detail/config_macros.hpp"

#include <algorithm>
#include <array>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <deque>
#include <memory>
#include <mutex>
#include <span>
#include <string>
#include <string_view>
#include <vector>

// Whether the standard library has threads (std::mutex): not a bare-metal newlib, nor a libc++
// built without them. Single-threaded targets share a session cache without locking.
#ifndef STDNET_TLS_THREADS
#if (defined(__GLIBCXX__) && !defined(_GLIBCXX_HAS_GTHREADS)) || defined(_LIBCPP_HAS_NO_THREADS) ||     (defined(_LIBCPP_HAS_THREADS) && !_LIBCPP_HAS_THREADS)
#define STDNET_TLS_THREADS 0
#else
#define STDNET_TLS_THREADS 1
#endif
#endif

namespace stdnet::inline STDNET_CONFIG_NAMESPACE::tls {

// A TLS 1.3 external pre-shared key (SHA-256 based suites): its identity and the key itself
// (at least 16 bytes; 32 are recommended).
struct pre_shared_key {
    std::string identity;
    std::vector<std::byte> key;
    explicit operator bool() const noexcept { return !identity.empty() && key.size() >= 16; }
};

namespace detail {

// One cached client session: what an engine needs to offer it again. `engine` tells which engine
// wrote the blob (the formats differ); `leaf` is the server certificate the session was
// authenticated with (pins are checked against it before the session is offered).
struct cached_session {
    std::string server_name;
    unsigned engine = 0;
    std::vector<std::byte> blob;
    std::vector<std::byte> leaf;
    std::uint64_t expires_ms = 0; // milliseconds since the epoch (system clock)
};

inline std::uint64_t now_ms() noexcept {
    return static_cast<std::uint64_t>(
        std::chrono::duration_cast<std::chrono::milliseconds>(std::chrono::system_clock::now().time_since_epoch()).count());
}

#if STDNET_TLS_THREADS
using store_mutex = std::mutex;
#else
struct store_mutex { // a single thread: nothing to exclude
    void lock() noexcept {}
    void unlock() noexcept {}
};
#endif

// The shared state of a session_cache. Every member is used under the mutex.
struct session_store {
    store_mutex mutex;
    std::size_t capacity;
    std::chrono::seconds lifetime;
    std::deque<cached_session> sessions; // oldest first

    // Server: the ticket keys, current and previous (a ticket of the previous key is still
    // accepted until that key is twice the lifetime old). A key: 16 bytes of name, 64 of secret.
    struct ticket_key {
        std::array<std::byte, 16> name{};
        std::array<std::byte, 64> secret{};
        std::uint64_t created_ms = 0;
        bool valid = false;
    };
    ticket_key current, previous;
    // Engine-specific shared state (the mbedTLS ticket context), by engine id.
    std::array<std::shared_ptr<void>, 5> engine_state;

    session_store(std::size_t c, std::chrono::seconds l) : capacity(c == 0 ? 1 : c), lifetime(l) {}
    ~session_store() {
        for (auto* k : {&current, &previous}) {
            volatile std::byte* p = k->secret.data();
            for (std::size_t i = 0; i != k->secret.size(); ++i) p[i] = std::byte{0};
        }
    }

    // Client: keeps a session (the oldest ones go first when the cache is full).
    void put(cached_session s) {
        std::lock_guard lock(mutex);
        if (sessions.size() >= capacity) sessions.pop_front();
        sessions.push_back(std::move(s));
    }
    // Client: takes the most recent unexpired session of this engine for this server (one use).
    bool take(std::string_view server_name, unsigned engine, cached_session& out) {
        std::lock_guard lock(mutex);
        const auto now = now_ms();
        std::erase_if(sessions, [&](const cached_session& s) { return s.expires_ms <= now; });
        for (auto it = sessions.rbegin(); it != sessions.rend(); ++it) {
            if (it->engine != engine || it->server_name != server_name) continue;
            out = std::move(*it);
            sessions.erase(std::next(it).base());
            return true;
        }
        return false;
    }

    // Server: the key to encrypt a ticket with (rotated every lifetime). `random` fills a span.
    template <class Random>
    bool encryption_key(Random&& random, ticket_key& out) {
        std::lock_guard lock(mutex);
        const auto now = now_ms();
        const auto period = static_cast<std::uint64_t>(lifetime.count()) * 1000;
        if (!current.valid || now - current.created_ms >= period) {
            ticket_key fresh;
            if (!random(std::span(fresh.name)) || !random(std::span(fresh.secret))) return false;
            fresh.created_ms = now;
            fresh.valid = true;
            previous = current;
            current = fresh;
        }
        out = current;
        return true;
    }
    // Server: the key a ticket names, if still valid.
    bool decryption_key(std::span<const std::byte> name, ticket_key& out) {
        std::lock_guard lock(mutex);
        const auto now = now_ms();
        const auto period = static_cast<std::uint64_t>(lifetime.count()) * 1000;
        for (const auto* k : {&current, &previous}) {
            if (!k->valid || now - k->created_ms >= 2 * period) continue;
            if (std::ranges::equal(k->name, name)) {
                out = *k;
                return true;
            }
        }
        return false;
    }
};

} // namespace detail

// [net.tls.session_cache] -- shared by every connection given it (a cheap-to-copy handle).
class session_cache {
public:
    // At most `capacity` client sessions; tickets issued for `lifetime` (at most 7 days, RFC 8446).
    explicit session_cache(std::size_t capacity = 256, std::chrono::seconds lifetime = std::chrono::hours(2))
        : state_(std::make_shared<detail::session_store>(capacity, std::min(lifetime, std::chrono::seconds(7 * 24 * 3600)))) {}

    std::chrono::seconds lifetime() const noexcept { return state_->lifetime; }
    // Client sessions kept (diagnostics, tests).
    std::size_t size() const {
        std::lock_guard lock(state_->mutex);
        return state_->sessions.size();
    }
    void clear() {
        std::lock_guard lock(state_->mutex);
        state_->sessions.clear();
    }

    const std::shared_ptr<detail::session_store>& native() const noexcept { return state_; }

private:
    std::shared_ptr<detail::session_store> state_;
};

} // namespace stdnet::inline STDNET_CONFIG_NAMESPACE::tls
