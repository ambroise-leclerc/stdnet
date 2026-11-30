// SPDX-License-Identifier: Apache-2.0 WITH LLVM-exception
// [net.taps] -- property-based connection establishment, after IETF TAPS (RFC 9621/9622)
// as proposed for C++ in P3185 and P3482.
//
// An application describes *what* it needs (endpoints, transport properties, security
// parameters) in a preconnection; the implementation selects a protocol stack and produces a
// connection. This layer sits on top of the socket layer of <stdnet/socket.hpp>.
//
// Implementation status (see docs/SPEC.md): selection covers TCP and UDP; security is
// "secure by default" (P1860), so a preconnection must either carry security parameters the
// implementation supports or explicitly opt out with security_parameters::disabled(). TLS 1.3
// (#33) is available for listen() with a local identity and for initiate() with a pinned server
// certificate, a trust-verification sender, or (OpenSSL and mbedTLS engines) the Web PKI; secure
// datagram transports report error::not_supported.
#pragma once

#include "config.hpp"
#include "error.hpp"
#include "internet.hpp"
#include "io_context.hpp"
#include "resolver.hpp"
#include "scheduler.hpp"
#include "senders.hpp"
#include "socket.hpp"
#include "tls.hpp"

#include <atomic>
#include <chrono>
#include <cstring>
#include <memory>
#include <mutex>
#include <optional>
#include <string>
#include <variant>
#include <vector>

namespace stdnet::inline STDNET_CONFIG_NAMESPACE {

// [net.taps.props] -- transport preference levels (RFC 9622 §6.2).
enum class preference { require, prefer, no_preference, avoid, prohibit };

struct transport_properties {
    preference reliability = preference::require;
    preference preserve_order = preference::require;
    preference preserve_msg_boundaries = preference::no_preference;
    preference congestion_control = preference::require;
    preference multistreaming = preference::prefer;
    // Happy Eyeballs (RFC 8305 §5), stream transports: the delay after which initiate() starts a
    // connection attempt to the next address while the previous ones are still pending (they are
    // not cancelled; the first to connect wins). Zero tries the addresses one after another. A
    // non-zero delay below 10 ms is raised to 10 ms (RFC 8305 §5 minimum). RFC 9622 leaves racing
    // to the implementation: this is a stdnet extension.
    std::chrono::milliseconds connection_attempt_delay{250};

    // Defaults of RFC 9622: a reliable, ordered, congestion-controlled byte stream.
    static constexpr transport_properties reliable_stream() noexcept { return {}; }

    // Unreliable, unordered messages (datagrams).
    static constexpr transport_properties unreliable_datagram() noexcept {
        transport_properties p;
        p.reliability = preference::avoid;
        p.preserve_order = preference::avoid;
        p.preserve_msg_boundaries = preference::require;
        p.congestion_control = preference::no_preference;
        p.multistreaming = preference::no_preference;
        return p;
    }
};

// [net.taps.security] -- RFC 9622 §6.3. The members take their names from the TAPS security
// parameters, which P3482 builds on.
class security_parameters {
public:
    // Default: a secure transport is required (P1860 "C++ networking must be secure by default").
    security_parameters() = default;

    // Explicitly opts out of transport security (cleartext).
    static security_parameters disabled() noexcept {
        security_parameters s;
        s.disabled_ = true;
        return s;
    }

    // RFC 9622 §6.3 "Local identity and private keys": the certificate chain and key a server
    // presents. Required by listen() with security.
    security_parameters& local_identity(tls::credentials c) {
        identity_ = std::move(c);
        return *this;
    }
    // stdnet extension (#49): an identity for the clients asking for `server_name` (SNI): an exact
    // DNS name, or "*.domain" for one label. A listener may hold several; the one without a name
    // (above) serves the others, and without it an unknown name fails with unrecognized_name.
    security_parameters& local_identity(std::string server_name, tls::credentials c) {
        named_identities_.push_back({std::move(server_name), std::move(c)});
        return *this;
    }
    // RFC 9622 §6.3 "Application-Layer Protocol Negotiation": identifiers in preference order.
    security_parameters& alpn(std::vector<std::string> protocols) {
        alpn_ = std::move(protocols);
        return *this;
    }
    // RFC 9622 §6.3 "Pinned server certificate": initiate() accepts the server only if its leaf
    // certificate carries the public key of one of these certificates (public-key pinning: the
    // server proves that it holds the key; a renewed certificate with the same key still matches).
    security_parameters& pinned_server_certificate(std::vector<tls::certificate> certificates) {
        pinned_ = std::move(certificates);
        return *this;
    }
    // RFC 9622 §6.3 "Trust verification callback", as a sender (SPEC §10.4): asked once the server
    // is authenticated (after the pin check, if any); see <stdnet/tls/trust.hpp>.
    security_parameters& trust_verification(tls::trust_verifier v) {
        verify_ = std::move(v);
        return *this;
    }
    // stdnet extension: the root certificates a client trusts for Web PKI validation (path
    // building, validity dates, the server's name), instead of the system's trust store. Used by
    // the OpenSSL and mbedTLS engines when neither a pin nor a trust-verification sender is given;
    // the built-in engine does no path validation and ignores them.
    security_parameters& trust_anchors(std::vector<tls::certificate> roots) {
        anchors_ = std::move(roots);
        return *this;
    }
    // stdnet extension: time allowed for a handshake (listener: from accept to the client's
    // Finished; initiate: from the TCP connection to the end of the handshake), and number of
    // handshakes a listener runs at once (more TCP connections wait in the backlog).
    security_parameters& handshake_timeout(std::chrono::milliseconds t) noexcept {
        handshake_timeout_ = t;
        return *this;
    }
    security_parameters& max_concurrent_handshakes(std::size_t n) noexcept {
        max_handshakes_ = n == 0 ? 1 : n;
        return *this;
    }
    // RFC 9622 §6.3.1 "Allowed security protocols", "Ciphersuites", "Groups" and "Signature
    // algorithms" (#45): the values the handshake may use, in order of preference. An empty list
    // (the default) leaves the choice to the engine; a list the engine cannot honour makes
    // initiate(), listen() and preconnection::select() fail with error::not_supported.
    security_parameters& allowed_protocols(std::vector<tls::protocol_version> v) {
        protocols_ = std::move(v);
        return *this;
    }
    security_parameters& cipher_suites(std::vector<tls::cipher_suite> v) {
        suites_ = std::move(v);
        return *this;
    }
    security_parameters& groups(std::vector<tls::named_group> v) {
        groups_ = std::move(v);
        return *this;
    }
    security_parameters& signature_algorithms(std::vector<tls::signature_scheme> v) {
        signatures_ = std::move(v);
        return *this;
    }
    // RFC 9622 §6.3.1 "Session cache options" (#46): a client keeps the tickets of the servers in
    // it and resumes their sessions; a listener issues tickets from it. Share one cache between
    // connections with the same trust policy (<stdnet/tls/session.hpp>).
    security_parameters& session_cache(tls::session_cache c) {
        cache_ = std::move(c);
        return *this;
    }
    // RFC 9622 §6.3.1 "Pre-shared key" (#46): an external PSK that authenticates both sides; a
    // client with one needs no pin, a listener with one needs no local identity.
    security_parameters& pre_shared_key(tls::pre_shared_key k) {
        psk_ = std::move(k);
        return *this;
    }
    // RFC 9622 §6.3.2 "Identity challenge callback", as a sender (#47): when a server asks
    // initiate() for a certificate, the identity to present (<stdnet/tls/identity_challenge.hpp>).
    // Without it, local_identity() is presented, if set.
    security_parameters& identity_challenge(tls::identity_challenge c) {
        challenge_ = std::move(c);
        return *this;
    }
    // Listener (#48): ask the clients for a certificate (request: an empty Certificate is accepted;
    // require: it fails with certificate_required). The certificate is authenticated as a server's
    // is by a client: pinned_client_certificate (its public key), the trust-verification sender
    // (given the chain), or trust_anchors (OpenSSL, mbedTLS: the chain, without a name). With
    // none of them listen() fails with tls::errc::no_trust_policy.
    security_parameters& client_authentication(tls::client_authentication mode) noexcept {
        client_auth_ = mode;
        return *this;
    }
    security_parameters& pinned_client_certificate(std::vector<tls::certificate> certificates) {
        client_pins_ = std::move(certificates);
        return *this;
    }

    bool is_disabled() const noexcept { return disabled_; }
    const tls::credentials& local_identity() const noexcept { return identity_; }
    const std::vector<tls::named_identity>& named_identities() const noexcept { return named_identities_; }
    const std::vector<std::string>& alpn() const noexcept { return alpn_; }
    const std::vector<tls::certificate>& pinned_server_certificate() const noexcept { return pinned_; }
    const tls::trust_verifier& trust_verification() const noexcept { return verify_; }
    const std::vector<tls::certificate>& trust_anchors() const noexcept { return anchors_; }
    std::chrono::milliseconds handshake_timeout() const noexcept { return handshake_timeout_; }
    std::size_t max_concurrent_handshakes() const noexcept { return max_handshakes_; }
    const std::vector<tls::protocol_version>& allowed_protocols() const noexcept { return protocols_; }
    const std::vector<tls::cipher_suite>& cipher_suites() const noexcept { return suites_; }
    const std::vector<tls::named_group>& groups() const noexcept { return groups_; }
    const std::vector<tls::signature_scheme>& signature_algorithms() const noexcept { return signatures_; }
    const std::optional<tls::session_cache>& session_cache() const noexcept { return cache_; }
    const tls::pre_shared_key& pre_shared_key() const noexcept { return psk_; }
    const tls::identity_challenge& identity_challenge() const noexcept { return challenge_; }
    tls::client_authentication client_authentication() const noexcept { return client_auth_; }
    const std::vector<tls::certificate>& pinned_client_certificate() const noexcept { return client_pins_; }

#if defined(STDNET_LIB_TLS)
    // Copies the RFC 9622 restrictions into an engine configuration.
    void apply_restrictions(tls::engine_config& c) const {
        c.protocols = protocols_;
        c.cipher_suites = suites_;
        c.groups = groups_;
        c.signature_algorithms = signatures_;
        if (cache_) c.sessions = cache_->native();
        c.psk = psk_;
        c.identity_challenge = challenge_;
    }
    // Whether the engine of the TAPS layer can honour them.
    bool restrictions_supported() const noexcept {
        if (protocols_.empty() && suites_.empty() && groups_.empty() && signatures_.empty() && !psk_ && !challenge_ && !identity_)
            return true;
        try {
            tls::engine_config c;
            apply_restrictions(c);
            c.identity = identity_;
            return tls::default_engine::supports(c);
        } catch (...) {
            return false;
        }
    }
#endif

private:
    bool disabled_ = false;
    tls::credentials identity_;
    std::vector<tls::named_identity> named_identities_;
    std::vector<std::string> alpn_;
    std::vector<tls::certificate> pinned_;
    std::vector<tls::protocol_version> protocols_;
    std::vector<tls::cipher_suite> suites_;
    std::vector<tls::named_group> groups_;
    std::vector<tls::signature_scheme> signatures_;
    std::optional<tls::session_cache> cache_;
    tls::pre_shared_key psk_;
    tls::identity_challenge challenge_;
    tls::client_authentication client_auth_ = tls::client_authentication::none;
    std::vector<tls::certificate> client_pins_;
    tls::trust_verifier verify_;
    std::vector<tls::certificate> anchors_;
    std::chrono::milliseconds handshake_timeout_{10000};
    std::size_t max_handshakes_ = 16;
};

// [net.taps.endpoint] -- endpoint specifiers; any subset of the fields may be set.
template <class Tag>
class endpoint_specifier {
public:
    endpoint_specifier() = default;

    // On an lvalue the builders return it; on a temporary (local_endpoint().with_port(p)) they
    // return the specifier by value, moved, so that the chain hands a prvalue to preconnection
    // rather than a reference to a temporary that would be copied (its strings included).
    endpoint_specifier& with_hostname(std::string h) & {
        hostname_ = std::move(h);
        return *this;
    }
    endpoint_specifier with_hostname(std::string h) && { return std::move(with_hostname(std::move(h))); }
    endpoint_specifier& with_address(const ip::address& a) & {
        address_ = a;
        return *this;
    }
    endpoint_specifier with_address(const ip::address& a) && { return std::move(with_address(a)); }
    endpoint_specifier& with_port(ip::port_type p) & {
        port_ = p;
        return *this;
    }
    endpoint_specifier with_port(ip::port_type p) && { return std::move(with_port(p)); }
    endpoint_specifier& with_service(std::string s) & {
        service_ = std::move(s);
        return *this;
    }
    endpoint_specifier with_service(std::string s) && { return std::move(with_service(std::move(s))); }

    const std::optional<std::string>& hostname() const noexcept { return hostname_; }
    const std::optional<ip::address>& address() const noexcept { return address_; }
    const std::optional<ip::port_type>& port() const noexcept { return port_; }
    const std::optional<std::string>& service() const noexcept { return service_; }

private:
    std::optional<std::string> hostname_;
    std::optional<ip::address> address_;
    std::optional<ip::port_type> port_;
    std::optional<std::string> service_;
};

struct remote_endpoint_tag {};
struct local_endpoint_tag {};
using remote_endpoint = endpoint_specifier<remote_endpoint_tag>;
using local_endpoint = endpoint_specifier<local_endpoint_tag>;

// The protocol stacks this implementation can select.
enum class transport_protocol { tcp, udp };

class preconnection {
public:
    preconnection(remote_endpoint r, transport_properties t = {}, security_parameters s = {})
        : remote_(std::move(r)), transport_(t), security_(std::move(s)) {}
    preconnection(local_endpoint l, transport_properties t = {}, security_parameters s = {})
        : local_(std::move(l)), transport_(t), security_(std::move(s)) {}
    preconnection(local_endpoint l, remote_endpoint r, transport_properties t = {}, security_parameters s = {})
        : local_(std::move(l)), remote_(std::move(r)), transport_(t), security_(std::move(s)) {}

    const std::optional<local_endpoint>& local() const noexcept { return local_; }
    const std::optional<remote_endpoint>& remote() const noexcept { return remote_; }
    const transport_properties& transport() const noexcept { return transport_; }
    const security_parameters& security() const noexcept { return security_; }

    // Candidate selection (RFC 9623 §4). Returns the selected protocol or an error:
    // error::no_candidate when the properties are contradictory for the supported stacks,
    // error::not_supported when they require an unimplemented feature (security without a TLS
    // engine, or over a datagram transport). With security, TCP means TLS over TCP.
    std::optional<transport_protocol> select(std::error_code& ec) const noexcept {
        const bool secure = !security_.is_disabled();
        if (secure && !tls::available) {
            ec = make_error_code(error::not_supported); // profile without a TLS engine
            return std::nullopt;
        }
#if defined(STDNET_LIB_TLS)
        if (secure && !security_.restrictions_supported()) {
            ec = make_error_code(error::not_supported); // allowed protocols, suites... the engine cannot honour (#45)
            return std::nullopt;
        }
#endif
        auto ok = [](preference p, bool has) {
            return !((p == preference::require && !has) || (p == preference::prohibit && has));
        };
        auto score = [](preference p, bool has) {
            return (p == preference::prefer && has) || (p == preference::avoid && !has) ? 1 : 0;
        };
        struct traits {
            transport_protocol proto;
            bool reliable, ordered, boundaries, congestion;
        };
        constexpr traits stacks[] = {{transport_protocol::tcp, true, true, false, true},
                                     {transport_protocol::udp, false, false, true, false}};
        std::optional<transport_protocol> best;
        int best_score = -1;
        bool insecure_only = false; // a stack meets the requirements, but has no secure variant
        for (const auto& s : stacks) {
            const auto& t = transport_;
            if (!ok(t.reliability, s.reliable) || !ok(t.preserve_order, s.ordered) ||
                !ok(t.preserve_msg_boundaries, s.boundaries) || !ok(t.congestion_control, s.congestion))
                continue;
            if (secure && s.proto != transport_protocol::tcp) { // DTLS / QUIC not implemented
                insecure_only = true;
                continue;
            }
            int sc = score(t.reliability, s.reliable) + score(t.preserve_order, s.ordered) +
                     score(t.preserve_msg_boundaries, s.boundaries) + score(t.congestion_control, s.congestion);
            if (sc > best_score) {
                best = s.proto;
                best_score = sc;
            }
        }
        if (best) ec.clear();
        else ec = make_error_code(insecure_only ? error::not_supported : error::no_candidate);
        return best;
    }

private:
    std::optional<local_endpoint> local_;
    std::optional<remote_endpoint> remote_;
    transport_properties transport_;
    security_parameters security_;
};

#if defined(STDNET_LIB_TLS)
using tls_connection_stream = tls::stream<ip::tcp::socket>;
#endif

// [net.taps.connection] -- an established connection, whatever the selected protocol.
// For TCP, messages are bytes of a stream; for UDP, each send is one datagram and each
// receive returns one datagram. A secure connection is TLS over TCP; its handshake is complete.
class connection {
    // The socket at the bottom of the stack (the TCP socket below TLS).
    template <class S>
    static auto& lowest(S& s) noexcept {
        if constexpr (requires { s.next_layer(); }) return s.next_layer();
        else return s;
    }

public:
    explicit connection(ip::tcp::socket s) noexcept : sock_(std::move(s)) {}
    explicit connection(ip::udp::socket s) noexcept : sock_(std::move(s)) {}
#if defined(STDNET_LIB_TLS)
    explicit connection(tls_connection_stream s) noexcept : sock_(std::move(s)) {}
#endif
    connection(connection&&) noexcept = default;
    connection& operator=(connection&&) noexcept = default;

    transport_protocol protocol() const noexcept {
        return sock_.index() == 1 ? transport_protocol::udp : transport_protocol::tcp;
    }
    io_context& context() const noexcept {
        return std::visit([](auto& s) -> io_context& { return s.context(); }, sock_);
    }
    detail::native_handle_type native_handle() const noexcept {
        return std::visit([](auto& s) { return lowest(s).native_handle(); }, sock_);
    }
    bool is_open() const noexcept {
        return std::visit([](auto& s) { return lowest(s).is_open(); }, sock_);
    }

    // Security queries (#33). A cleartext connection reports false / empty values.
    bool secure() const noexcept { return sock_.index() == 2; }
    // Negotiated application protocol (ALPN), empty if none.
    std::string_view alpn() const noexcept {
#if defined(STDNET_LIB_TLS)
        if (auto* t = std::get_if<2>(&sock_)) return t->alpn();
#endif
        return {};
    }
    // DER certificate presented by the peer: the server's leaf certificate on a connection from
    // initiate(); on an accepted one, the client's, if the listener asked for one (#48).
    std::span<const std::byte> peer_certificate() const noexcept {
#if defined(STDNET_LIB_TLS)
        if (auto* t = std::get_if<2>(&sock_)) return t->peer_certificate();
#endif
        return {};
    }
    // What the handshake negotiated (#45); none on a cleartext connection, and none for what the
    // engine cannot tell (the group with mbedTLS and Schannel).
    tls::protocol_version negotiated_version() const noexcept {
#if defined(STDNET_LIB_TLS)
        if (auto* t = std::get_if<2>(&sock_)) return t->negotiated_version();
#endif
        return tls::protocol_version::none;
    }
    tls::cipher_suite negotiated_cipher_suite() const noexcept {
#if defined(STDNET_LIB_TLS)
        if (auto* t = std::get_if<2>(&sock_)) return t->negotiated_cipher_suite();
#endif
        return tls::cipher_suite::none;
    }
    tls::named_group negotiated_group() const noexcept {
#if defined(STDNET_LIB_TLS)
        if (auto* t = std::get_if<2>(&sock_)) return t->negotiated_group();
#endif
        return tls::named_group::none;
    }
    // The server name of the handshake (#49): on an accepted connection, the one the client asked
    // for (SNI, empty if none); on an initiated one, the one sent.
    std::string_view requested_server_name() const noexcept {
#if defined(STDNET_LIB_TLS)
        if (auto* t = std::get_if<2>(&sock_)) return t->requested_server_name();
#endif
        return {};
    }
    // The handshake resumed a session or used an external PSK (#46).
    bool resumed() const noexcept {
#if defined(STDNET_LIB_TLS)
        if (auto* t = std::get_if<2>(&sock_)) return t->resumed();
#endif
        return false;
    }

    ip::address remote_address() const {
        return std::visit([](auto& s) { return lowest(s).remote_endpoint().address(); }, sock_);
    }
    ip::port_type remote_port() const {
        return std::visit([](auto& s) { return lowest(s).remote_endpoint().port(); }, sock_);
    }
    ip::address local_address() const {
        return std::visit([](auto& s) { return lowest(s).local_endpoint().address(); }, sock_);
    }
    ip::port_type local_port() const {
        return std::visit([](auto& s) { return lowest(s).local_endpoint().port(); }, sock_);
    }

    // Graceful close: no more data will be sent; pending operations are aborted. On a secure
    // connection, close_notify is sent first (best effort, without blocking).
    void close() noexcept {
        std::visit(
            [](auto& s) {
#if defined(STDNET_LIB_TLS)
                if constexpr (std::is_same_v<std::decay_t<decltype(s)>, tls_connection_stream>)
                    if (s.next_layer().is_open()) s.try_shutdown();
#endif
                auto& sock = lowest(s);
                std::error_code ec;
                if (sock.is_open()) {
                    if constexpr (std::is_same_v<std::decay_t<decltype(sock)>, ip::tcp::socket>)
                        sock.shutdown(socket_base::shutdown_send, ec);
                    sock.close(ec);
                }
            },
            sock_);
    }

    // Abortive close (TCP RST); no close_notify.
    void abort() noexcept {
        std::visit(
            [](auto& s) {
                auto& sock = lowest(s);
                if (!sock.is_open()) return;
                ::linger l{};
                l.l_onoff = 1;
                l.l_linger = 0;
                ::setsockopt(sock.native_handle(), SOL_SOCKET, SO_LINGER, reinterpret_cast<const char*>(&l), sizeof l);
                std::error_code ec;
                sock.close(ec);
            },
            sock_);
    }

    // Access to the underlying socket, for options not covered by the property model. For a
    // secure connection, tcp_socket() is the socket below TLS: set options, never transfer data.
    ip::tcp::socket* tcp_socket() noexcept {
#if defined(STDNET_LIB_TLS)
        if (auto* t = std::get_if<2>(&sock_)) return &t->next_layer();
#endif
        return std::get_if<ip::tcp::socket>(&sock_);
    }
    ip::udp::socket* udp_socket() noexcept { return std::get_if<ip::udp::socket>(&sock_); }
#if defined(STDNET_LIB_TLS)
    tls_connection_stream* tls_stream() noexcept { return std::get_if<2>(&sock_); }
#endif

private:
#if defined(STDNET_LIB_TLS)
    std::variant<ip::tcp::socket, ip::udp::socket, tls_connection_stream> sock_;
#else
    std::variant<ip::tcp::socket, ip::udp::socket> sock_;
#endif
};

namespace detail {

// async_send / async_receive on a connection: the plain socket operation, or the TLS one for a
// secure connection, chosen when the sender is connected.
template <bool Send, class Seq>
struct connection_io_sender {
    using sender_concept = ex::sender_t;
    using completion_signatures = io_completions<std::size_t>;
    connection* c;
    Seq bufs;

    template <class Rcvr>
    struct op {
        using plain_op = std::conditional_t<Send, write_op<connection, Seq, Rcvr>, receive_op<connection, Seq, Rcvr>>;
        op_slot<plain_op> plain;
#if defined(STDNET_LIB_TLS)
        using secure_op = tls::detail::tls_op<Send ? tls::detail::op_kind::send : tls::detail::op_kind::receive,
                                              ip::tcp::socket, tls::default_engine, Seq, Rcvr>;
        op_slot<secure_op> secure;
#endif
        op(connection& c, const Seq& b, Rcvr r) {
#if defined(STDNET_LIB_TLS)
            if (auto* t = c.tls_stream()) {
                secure.emplace(*t, b, std::chrono::steady_clock::duration{}, std::move(r));
                return;
            }
#endif
            plain.emplace(c, b, std::move(r));
        }
        op(op&&) = delete;

        void start() & noexcept {
#if defined(STDNET_LIB_TLS)
            if (secure) return secure->start();
#endif
            plain->start();
        }
    };

    template <class Rcvr>
    op<Rcvr> connect(Rcvr r) const {
        return op<Rcvr>(*c, bufs, std::move(r));
    }
    io_env get_env() const noexcept { return {&c->context()}; }
};

} // namespace detail

// Sends one message: the whole buffer sequence (TCP, TLS) or one datagram (UDP). set_value(n).
template <const_buffer_sequence Seq>
auto async_send(connection& c, const Seq& bufs) {
    return detail::connection_io_sender<true, Seq>{&c, bufs};
}

// Receives available bytes (TCP, TLS; 0 at end of stream) or one datagram (UDP). set_value(n).
// On a secure connection, 0 means close_notify was received (an authenticated end of stream);
// the end of the transport without it is tls::errc::truncated_stream.
template <mutable_buffer_sequence Seq>
auto async_receive(connection& c, const Seq& bufs) {
    return detail::connection_io_sender<false, Seq>{&c, bufs};
}

namespace detail {

// Establishes a connection: resolves the remote endpoint if needed, then races the candidate
// addresses (Happy Eyeballs, RFC 8305 §5): the families are interleaved, an attempt starts every
// connection_attempt_delay (or as soon as the previous one fails) without cancelling the pending
// ones, the first attempt to connect wins and the others are stopped. When every attempt fails,
// the error of the last one is reported. With a zero delay, and for datagram transports (whose
// connect does not wait for the peer), the addresses are tried one after another.
//
// Completions of the attempts and of the timer may run on several threads of the io_context: they
// record their outcome under the mutex and post `settle`, which decides (start an attempt, re-arm
// the timer, finish) once nothing is running inside a completion of an attempt it may destroy.
template <class Protocol, class Rcvr>
struct initiate_impl {
    using socket_type = typename Protocol::socket;
    using endpoint_type = typename Protocol::endpoint;

    struct resolve_rcvr {
        using receiver_concept = ex::receiver_t;
        initiate_impl* self;
        void set_value(ip::resolve_results<Protocol> r) && noexcept { self->resolve_done(&r, {}, false); }
        void set_error(std::error_code ec) && noexcept { self->resolve_done(nullptr, ec, false); }
        void set_stopped() && noexcept { self->resolve_done(nullptr, {}, true); }
        ex::env_of_t<Rcvr> get_env() const noexcept { return ex::get_env(*self->rcvr); }
    };

    // The environment of an attempt and of the timer: their own stop token, so that the losers of
    // the race can be stopped without stopping the whole initiate().
    struct inner_env {
        ex::inplace_stop_token token;
        ex::inplace_stop_token query(ex::get_stop_token_t) const noexcept { return token; }
    };

    struct attempt;
    struct connect_rcvr {
        using receiver_concept = ex::receiver_t;
        attempt* a;
        void set_value() && noexcept { a->self->attempt_done(*a, {}); }
        void set_error(std::error_code ec) && noexcept { a->self->attempt_done(*a, ec); }
        void set_stopped() && noexcept { a->self->attempt_done(*a, std::make_error_code(std::errc::operation_canceled)); }
        inner_env get_env() const noexcept { return {a->stop.get_token()}; }
    };
    using connect_state = connect_op<socket_type, connect_rcvr>;

    // One connection attempt: its socket and its operation, kept until the end of initiate().
    struct attempt {
        initiate_impl* self;
        std::optional<socket_type> sock;
        ex::inplace_stop_source stop;
        op_slot<connect_state> op;
        bool running = false;
    };

    struct timer_rcvr {
        using receiver_concept = ex::receiver_t;
        initiate_impl* self;
        void set_value() && noexcept { self->timer_done(); }
        void set_stopped() && noexcept { self->timer_done(); }
        inner_env get_env() const noexcept { return {self->timer_stop.get_token()}; }
    };
    using timer_state = decltype(ex::connect(std::declval<timer_sender>(), std::declval<timer_rcvr>()));

    // The receiver's stop request stops every attempt and the timer.
    struct forward_stop {
        initiate_impl* self;
        void operator()() const noexcept { self->stop_all(); }
    };
    using outer_token = ex::stop_token_of_t<ex::env_of_t<Rcvr>>;
    static constexpr bool stoppable = !ex::unstoppable_token<outer_token>;
    struct no_callback {
        void reset() noexcept {}
    };
    using outer_callback = std::conditional_t<stoppable, op_slot<ex::stop_callback_for_t<outer_token, forward_stop>>, no_callback>;

    // RFC 8305 §4: the families alternate, starting with the first one the resolver returned.
    static ip::resolve_results<Protocol> interleave(const ip::resolve_results<Protocol>& results) {
        if (results.size() < 3) return results;
        std::vector<endpoint_type> first, second;
        const bool v6_first = results[0].address().is_v6();
        for (const auto& e : results) (e.address().is_v6() == v6_first ? first : second).push_back(e);
        ip::resolve_results<Protocol> out;
        for (std::size_t i = 0; i != std::max(first.size(), second.size()); ++i) {
            if (i < first.size()) out.push_back(first[i]);
            if (i < second.size()) out.push_back(second[i]);
        }
        return out;
    }

#if defined(STDNET_LIB_TLS)
    // A secure connection: the TLS handshake (client) once TCP is connected.
    struct handshake_rcvr {
        using receiver_concept = ex::receiver_t;
        initiate_impl* self;
        void set_value() && noexcept { ex::set_value(std::move(*self->rcvr), connection(std::move(*self->secure))); }
        void set_error(std::error_code ec) && noexcept { self->finish_error(ec); }
        void set_stopped() && noexcept { ex::set_stopped(std::move(*self->rcvr)); }
        ex::env_of_t<Rcvr> get_env() const noexcept { return ex::get_env(*self->rcvr); }
    };
    using handshake_state = tls::detail::tls_op<tls::detail::op_kind::handshake, ip::tcp::socket, tls::default_engine,
                                                tls::detail::no_buffers, handshake_rcvr>;
    std::shared_ptr<const tls::engine_config> tls_config; // null: cleartext
    std::chrono::milliseconds handshake_timeout{};
    std::optional<tls_connection_stream> secure;
    op_slot<handshake_state> handshaking;

    void start_tls(socket_type& s) noexcept {
        try {
            secure.emplace(std::move(s), tls_config);
        } catch (...) {
            finish_error(std::make_error_code(std::errc::not_enough_memory));
            return;
        }
        handshaking.emplace(*secure, tls::detail::no_buffers{}, handshake_timeout, handshake_rcvr{this}, true);
        handshaking->start();
    }
#endif

    using resolve_state = decltype(ex::connect(std::declval<ip::detail_resolve::resolve_sender<Protocol>>(),
                                               std::declval<resolve_rcvr>()));

    struct resolving_slot {
        op_slot<resolve_state> state;
    };
    struct settle_node : op_base {
        initiate_impl* self;
        static void run(op_base* b) noexcept { static_cast<settle_node*>(b)->self->settle(); }
    };

    io_context* ctx;
    Rcvr* rcvr;
    const preconnection* pc;
    ip::resolve_results<Protocol> candidates;
    std::size_t next = 0;
    std::error_code last_error = make_error_code(error::host_not_found);
    resolving_slot resolving;

    // Race state, under `mutex`.
    std::mutex mutex;
    std::vector<std::unique_ptr<attempt>> attempts;
    attempt* winner = nullptr;
    std::size_t running = 0;         // attempts started and not completed
    bool resolved = false;           // candidates known (or resolution failed: resolve_error)
    std::error_code resolve_error;
    bool resolve_stopped = false;
    bool stopped = false;            // the receiver asked for a stop
    bool finished = false;           // the completion is delivered (or the TLS handshake started)
    bool start_next = false;         // an attempt failed, or the delay elapsed: start the next one
    bool timer_running = false, timer_due = false;
    bool settle_posted = false;
    bool dirty = false;                          // an event arrived while a settle was posted or running
    std::atomic<int> callbacks{0};               // completions of attempts or of the timer still running
    clock_type::time_point last_start{};
    ex::inplace_stop_source timer_stop;
    op_slot<timer_state> timer;
    outer_callback outer_cb;
    settle_node settler;

    template <class F>
    struct emplacer {
        F f;
        operator std::invoke_result_t<F&>() { return f(); }
    };

    initiate_impl(io_context* c, Rcvr* r, const preconnection* p) : ctx(c), rcvr(r), pc(p) {
        settler.self = this;
        settler.complete_fn_ = &settle_node::run;
    }

    // The delay between attempts; zero: one after another.
    std::chrono::milliseconds attempt_delay() const noexcept {
        if constexpr (!std::is_same_v<Protocol, ip::tcp>) {
            return {};
        } else {
            const auto d = pc->transport().connection_attempt_delay;
            if (d <= std::chrono::milliseconds::zero()) return {};
            return std::max(d, std::chrono::milliseconds(10));
        }
    }

    void start() noexcept {
        if constexpr (stoppable) outer_cb.emplace(ex::get_stop_token(ex::get_env(*rcvr)), forward_stop{this});
        const auto& remote = *pc->remote();
        ip::port_type port = remote.port().value_or(0);
        if (remote.address()) {
            try {
                candidates.push_back(endpoint_type(*remote.address(), port));
            } catch (...) {
                resolve_error = std::make_error_code(std::errc::not_enough_memory);
            }
            // The first decision runs on the io_context, never inline from start() (the receiver may
            // already be stopped).
            std::lock_guard lock(mutex);
            resolved = true;
            post_settle();
            return;
        }
        std::string service;
        try {
            service = remote.service().value_or(remote.port() ? std::to_string(port) : std::string());
            resolving.state.emplace(emplacer{[&] {
                return ex::connect(ip::async_resolve<Protocol>(ctx->get_scheduler(), remote.hostname().value_or(""),
                                                               service),
                                   resolve_rcvr{this});
            }});
        } catch (...) {
            std::lock_guard lock(mutex);
            resolved = true;
            resolve_error = std::make_error_code(std::errc::not_enough_memory);
            post_settle();
            return;
        }
        ex::start(*resolving.state);
    }

    // ---- completions: record, then settle on a fresh completion of the io_context

    void resolve_done(ip::resolve_results<Protocol>* results, std::error_code ec, bool was_stopped) noexcept {
        callbacks.fetch_add(1, std::memory_order_relaxed);
        {
            std::lock_guard lock(mutex);
            resolved = true;
            resolve_error = ec;
            resolve_stopped = was_stopped;
            if (results) {
                try {
                    candidates = interleave(*results); // the results stay intact if it throws
                } catch (...) {
                    candidates = std::move(*results); // the resolver's order
                }
            }
            post_settle();
        }
        callbacks.fetch_sub(1, std::memory_order_release); // the last access to *this
    }

    void attempt_done(attempt& a, std::error_code ec) noexcept {
        callbacks.fetch_add(1, std::memory_order_relaxed);
        {
            std::lock_guard lock(mutex);
            record_attempt(a, ec);
        }
        callbacks.fetch_sub(1, std::memory_order_release); // the last access to *this
    }

    void record_attempt(attempt& a, std::error_code ec) noexcept { // under the mutex
        a.running = false;
        --running;
        if (!ec && !winner && !stopped) {
            winner = &a; // the first to connect: the others and the timer are stopped
            for (auto& other : attempts)
                if (other->running) other->stop.request_stop();
            timer_stop.request_stop();
        } else if (ec && !winner && !stopped) {
            last_error = ec;
            start_next = true; // RFC 8305 §5: a failure starts the next attempt at once
        }
        post_settle();
    }

    void timer_done() noexcept {
        callbacks.fetch_add(1, std::memory_order_relaxed);
        {
            std::lock_guard lock(mutex);
            timer_running = false;
            timer_due = true;
            post_settle();
        }
        callbacks.fetch_sub(1, std::memory_order_release); // the last access to *this
    }

    void stop_all() noexcept {
        std::lock_guard lock(mutex);
        stopped = true;
        for (auto& a : attempts)
            if (a->running) a->stop.request_stop();
        timer_stop.request_stop();
        if (resolved) post_settle(); // a resolution in progress completes with set_stopped by itself
    }

    // One settle at a time: while one is posted or running, an event only marks the state dirty,
    // and that settle runs its decisions again before it ends (several threads may run the
    // io_context: two settles could otherwise overlap, one finishing while the other still uses
    // the state).
    void post_settle() noexcept { // under the mutex
        if (finished) return;
        if (settle_posted) {
            dirty = true;
            return;
        }
        settle_posted = true;
        ctx->post(&settler);
    }

    // ---- decisions

    void settle() noexcept {
        std::unique_lock lock(mutex);
        for (;;) {
            dirty = false;
            if (finished) return;
            if (!resolved) { // resolve_done settles again
                settle_posted = false;
                return;
            }
            // A completion of an attempt or of the timer has posted this settle but has not
            // returned yet: nothing it may still touch is destroyed or reused until it has. The
            // settle runs again later (settle_posted stays set: no other one starts meanwhile).
            if (callbacks.load(std::memory_order_acquire) != 0) {
                ctx->post(&settler);
                return;
            }
            // The attempts that failed or lost are done (their completions have returned): their
            // sockets close now, not at the end of the race (descriptors, a configured local port).
            for (auto& a : attempts)
                if (!a->running && a.get() != winner && a->sock) {
                    a->op.reset();
                    a->sock.reset();
                }
            const bool quiet = running == 0 && !timer_running;
            if (resolve_stopped || resolve_error || winner || stopped) {
                if (!quiet) { // the losers and the timer complete first, then settle again
                    settle_posted = false;
                    return;
                }
                finished = true;
                lock.unlock();
                outer_cb.reset();
                if (resolve_stopped || stopped) return ex::set_stopped(std::move(*rcvr)); // a winner's socket closes
                if (resolve_error) return finish_error(resolve_error);
                return deliver(*winner->sock);
            }
            const auto delay = attempt_delay();
            if (timer_due) {
                timer_due = false;
                if (delay != std::chrono::milliseconds::zero() && clock_type::now() - last_start >= delay) start_next = true;
            }
            if (running == 0) start_next = true; // nothing in flight: the first attempt, or the next one
            attempt* to_start = nullptr;         // at most one per pass: a prepared attempt clears start_next
            while (start_next && next < candidates.size() && !to_start) {
                start_next = false;
                to_start = prepare_attempt(); // nullptr: bind failed or out of memory; start_next is set again
            }
            start_next = false;
            if (running == 0 && !to_start && next >= candidates.size()) {
                if (timer_running) { // completes, then settles again
                    timer_stop.request_stop();
                    settle_posted = false;
                    return;
                }
                finished = true;
                lock.unlock();
                outer_cb.reset();
                return finish_error(last_error);
            }
            // The next attempt after the delay, if addresses remain.
            bool arm = false;
            if (delay != std::chrono::milliseconds::zero() && next < candidates.size() && !timer_running && !stopped) {
                timer_running = true;
                arm = true;
            }
            const auto deadline = last_start + delay;
            if (to_start || arm) {
                // The operations start outside the mutex (a completion may run inline); no other
                // settle can run meanwhile (settle_posted is set), so none finishes under them.
                lock.unlock();
                if (to_start) to_start->op->start();
                if (arm) {
                    timer.emplace(emplacer{[&] { return ex::connect(async_resume_at(ctx->get_scheduler(), deadline), timer_rcvr{this}); }});
                    timer->start();
                }
                lock.lock();
            }
            if (!dirty) {
                settle_posted = false;
                return;
            }
        }
    }

    // Creates the next attempt (under the mutex); nullptr if it could not be created, in which case
    // its error is recorded and start_next is set for the address after it.
    attempt* prepare_attempt() noexcept {
        endpoint_type ep = candidates[next++];
        if (pc->remote()->port() && !pc->remote()->address()) ep.port(*pc->remote()->port());
        attempt* a = nullptr;
        try {
            a = attempts.emplace_back(std::make_unique<attempt>()).get();
        } catch (...) {
            last_error = std::make_error_code(std::errc::not_enough_memory);
            start_next = true;
            return nullptr;
        }
        a->self = this;
        a->sock.emplace(*ctx);
        if (pc->local()) {
            std::error_code ec;
            a->sock->open(ep.protocol(), ec);
            if (!ec) a->sock->set_option(socket_base::reuse_address(true), ec);
            if (!ec) {
                const auto& l = *pc->local();
                ip::address la = l.address().value_or(ep.protocol() == Protocol::v6() ? ip::address(ip::address_v6::any())
                                                                                     : ip::address(ip::address_v4::any()));
                a->sock->bind(endpoint_type(la, l.port().value_or(0)), ec);
            }
            if (ec) {
                last_error = ec;
                start_next = true;
                return nullptr;
            }
        }
        a->running = true;
        ++running;
        last_start = clock_type::now();
        a->op.emplace(*a->sock, ep, connect_rcvr{a});
        return a;
    }

    void deliver(socket_type& s) noexcept {
#if defined(STDNET_LIB_TLS)
        if constexpr (std::is_same_v<Protocol, ip::tcp>)
            if (tls_config) return start_tls(s);
#endif
        try {
            ex::set_value(std::move(*rcvr), connection(std::move(s)));
        } catch (...) {
            ex::set_error(std::move(*rcvr), std::make_error_code(std::errc::not_enough_memory));
        }
    }

    void finish_error(std::error_code ec) noexcept { ex::set_error(std::move(*rcvr), ec); }
};

template <class Rcvr>
struct initiate_op : op_base {
    io_context* ctx;
    Rcvr rcvr;
    preconnection pc;
    std::error_code ec;
    std::variant<std::monostate, initiate_impl<ip::tcp, Rcvr>, initiate_impl<ip::udp, Rcvr>> impl;

    initiate_op(io_context* c, preconnection p, Rcvr r) : ctx(c), rcvr(std::move(r)), pc(std::move(p)) {
        complete_fn_ = &fail;
    }
    initiate_op(initiate_op&&) = delete;

    static void fail(op_base* b) noexcept {
        auto* self = static_cast<initiate_op*>(b);
        ex::set_error(std::move(self->rcvr), self->ec);
    }

    void start() & noexcept {
        auto proto = pc.select(ec);
        if (!ec && !pc.remote()) ec = std::make_error_code(std::errc::destination_address_required);
#if defined(STDNET_LIB_TLS)
        std::shared_ptr<const tls::engine_config> tls_config;
        if (!ec && !pc.security().is_disabled()) tls_config = make_tls_config(ec); // TLS over TCP (select)
#endif
        if (ec) {
            ctx->post(this); // complete on the context, not inline
            return;
        }
        if (*proto == transport_protocol::tcp) {
            auto& tcp = impl.template emplace<1>(ctx, &rcvr, &pc);
#if defined(STDNET_LIB_TLS)
            tcp.tls_config = std::move(tls_config);
            tcp.handshake_timeout = pc.security().handshake_timeout();
#endif
            tcp.start();
        } else {
            impl.template emplace<2>(ctx, &rcvr, &pc).start();
        }
    }

#if defined(STDNET_LIB_TLS)
    // The client side of the security parameters. Secure by default: without a pinned certificate
    // or a trust-verification sender the server cannot be authenticated, and nothing is sent.
    std::shared_ptr<const tls::engine_config> make_tls_config(std::error_code& error) noexcept {
        const auto& sp = pc.security();
        try {
            auto c = std::make_shared<tls::engine_config>();
            c->alpn = sp.alpn();
            c->server_name = pc.remote()->hostname().value_or("");
            c->pinned_certificates = sp.pinned_server_certificate();
            c->verify_trust = sp.trust_verification();
            c->trust_anchors = sp.trust_anchors();
            c->identity = sp.local_identity(); // a client certificate, presented if the server asks (#47)
            if (!tls::default_engine::supports_credentials(c->identity)) { // its key type (#52)
                error = make_error_code(tls::errc::invalid_credentials);
                return nullptr;
            }
            sp.apply_restrictions(*c);
            if (!tls::default_engine::can_authenticate_server(*c)) {
                error = make_error_code(tls::errc::no_trust_policy);
                return nullptr;
            }
            return c;
        } catch (...) {
            error = std::make_error_code(std::errc::not_enough_memory);
            return nullptr;
        }
    }
#endif
};

struct initiate_sender {
    using sender_concept = ex::sender_t;
    using completion_signatures = ex::completion_signatures<ex::set_value_t(connection), ex::set_error_t(std::error_code),
                                                            ex::set_stopped_t()>;
    io_context* ctx;
    preconnection pc;

    template <class Rcvr>
    initiate_op<Rcvr> connect(Rcvr r) const {
        return {ctx, pc, std::move(r)};
    }
    io_context::scheduler_type::env get_env() const noexcept { return {ctx}; }
};

} // namespace detail

// Actively opens a connection (TAPS "Initiate"). Completes with set_value(connection).
inline detail::initiate_sender initiate(io_context::scheduler_type sch, preconnection pc) {
    return {&sch.context(), std::move(pc)};
}

// [net.taps.listener] -- passive open (TAPS "Listen"). Only stream transports are supported.
namespace detail {

// An async_accept on a secure listener, waiting for a connection whose handshake is complete.
struct listener_state;

struct accept_waiter : op_base {
    // Keeps the listener state alive until the completion has run: close() (also from the
    // listener's destructor) posts the pending waiters, which may run after the listener is gone.
    std::shared_ptr<listener_state> keep;
    io_context* ctx = nullptr;
    accept_waiter* next_waiter = nullptr;
    bool queued = false;
    std::optional<connection> result;
    std::error_code ec;
    bool stopped = false;
};

struct listener_state {
    explicit listener_state(io_context& ctx) : acc(ctx) {}
    ip::tcp::acceptor acc;
    bool secure = false;

#if defined(STDNET_LIB_TLS)
    // ---- secure listener: the handshakes run here, several at once, and async_accept delivers
    // the connections whose handshake completed (TAPS ConnectionReceived).
    struct slot;
    struct internal_env {
        const listener_state* st;
        ex::inplace_stop_token query(ex::get_stop_token_t) const noexcept { return st->stop.get_token(); }
    };
    struct handshake_rcvr {
        using receiver_concept = ex::receiver_t;
        listener_state* st;
        slot* sl;
        void set_value() && noexcept { st->on_handshake(sl, {}); }
        void set_error(std::error_code ec) && noexcept { st->on_handshake(sl, ec ? ec : make_error_code(tls::errc::internal_error)); }
        void set_stopped() && noexcept { st->on_handshake(sl, std::make_error_code(std::errc::operation_canceled)); }
        internal_env get_env() const noexcept { return {st}; }
    };
    using handshake_op = tls::detail::tls_op<tls::detail::op_kind::handshake, ip::tcp::socket, tls::default_engine,
                                             tls::detail::no_buffers, handshake_rcvr>;
    struct slot {
        enum class phase { free, handshaking, ready } state = phase::free;
        std::optional<tls_connection_stream> stream;
        op_slot<handshake_op> op;
    };
    struct accept_rcvr {
        using receiver_concept = ex::receiver_t;
        listener_state* st;
        void set_value(ip::tcp::socket s) && noexcept { st->on_accept(std::move(s), {}); }
        void set_error(std::error_code ec) && noexcept { st->on_accept(ip::tcp::socket(st->acc.context()), ec); }
        void set_stopped() && noexcept {
            st->on_accept(ip::tcp::socket(st->acc.context()), std::make_error_code(std::errc::operation_canceled));
        }
        internal_env get_env() const noexcept { return {st}; }
    };
    struct restart_node : op_base {
        listener_state* st;
        static void run(op_base* b) noexcept { static_cast<restart_node*>(b)->st->start_accept(); }
    };
    using accept_state = decltype(ex::connect(async_accept(std::declval<ip::tcp::acceptor&>()), std::declval<accept_rcvr>()));

    std::shared_ptr<const tls::engine_config> config;
    std::chrono::milliseconds timeout{};
    std::mutex mutex;
    std::vector<std::unique_ptr<slot>> slots;
    accept_waiter* head = nullptr;
    accept_waiter* tail = nullptr;
    bool accepting = false;
    bool closed = false;
    std::size_t in_flight = 0;          // internal operations not completed yet
    std::shared_ptr<listener_state> self; // keeps the state alive while in_flight != 0
    ex::inplace_stop_source stop;
    op_slot<accept_state> accepting_op;
    restart_node restart;

    void init_secure(const security_parameters& sp, std::shared_ptr<listener_state> me) {
        secure = true;
        auto c = std::make_shared<tls::engine_config>();
        c->identity = sp.local_identity();
        c->identities = sp.named_identities(); // by SNI (#49)
        c->alpn = sp.alpn();
        sp.apply_restrictions(*c);
        // Client certificates (#48): asked for, and authenticated like a server's.
        c->client_auth = sp.client_authentication();
        c->pinned_certificates = sp.pinned_client_certificate();
        c->verify_trust = sp.trust_verification();
        c->trust_anchors = sp.trust_anchors();
        config = std::move(c);
        timeout = sp.handshake_timeout();
        slots.resize(sp.max_concurrent_handshakes());
        for (auto& sl : slots) sl = std::make_unique<slot>();
        restart.st = this;
        restart.complete_fn_ = &restart_node::run;
        weak_self = me;
    }
    std::weak_ptr<listener_state> weak_self;

    // Replaces the identities of a running listener (#49): the handshakes that start afterwards use
    // them, the connections already accepted or in progress keep theirs.
    void renew(tls::credentials identity, std::vector<tls::named_identity> identities) {
        std::lock_guard lk(mutex);
        auto c = std::make_shared<tls::engine_config>(*config);
        c->identity = std::move(identity);
        c->identities = std::move(identities);
        config = std::move(c);
    }

    // Under the mutex. A connection waits in a slot until an async_accept takes it.
    slot* find(slot::phase p) noexcept {
        for (auto& sl : slots)
            if (sl->state == p) return sl.get();
        return nullptr;
    }
    void hold() { // under the mutex
        if (in_flight++ == 0) self = weak_self.lock();
    }
    // Under the mutex; returns the reference to drop once the mutex is released.
    std::shared_ptr<listener_state> release() noexcept {
        if (--in_flight == 0) return std::move(self);
        return nullptr;
    }

    // Under the mutex: accept more TCP connections while someone waits and a slot is free.
    void schedule_accept() noexcept {
        if (closed || accepting || !head || !find(slot::phase::free)) return;
        accepting = true;
        hold();
        acc.context().post(&restart);
    }
    void start_accept() noexcept {
        accepting_op.reset();
        accepting_op.emplace(emplacer{[&] { return ex::connect(async_accept(acc), accept_rcvr{this}); }});
        ex::start(*accepting_op);
    }

    void on_accept(ip::tcp::socket s, std::error_code ec) noexcept {
        // A strong reference for the whole callback: the handshake started below may complete on
        // another thread, and drop the last reference, before this function returns.
        const auto keep = weak_self.lock();
        std::shared_ptr<listener_state> drop;
        slot* sl = nullptr;
        {
            std::lock_guard lk(mutex);
            accepting = false;
            if (!ec && !closed) {
                sl = find(slot::phase::free);
                if (sl) try {
                    sl->stream.emplace(std::move(s), config);
                    sl->state = slot::phase::handshaking;
                    hold();
                } catch (...) {
                    sl = nullptr; // no memory for this connection: drop it
                }
            } else if (ec && !closed && ec != std::errc::connection_aborted && ec != std::errc::operation_canceled) {
                // A listener-level failure (descriptors exhausted...): report it to one waiter.
                if (auto* w = pop()) {
                    w->ec = ec;
                    acc.context().post(w);
                }
            }
            if (!sl) schedule_accept();
            drop = release();
        }
        if (sl) {
            sl->op.reset();
            sl->op.emplace(*sl->stream, tls::detail::no_buffers{}, timeout, handshake_rcvr{this, sl});
            sl->op->start();
            std::lock_guard lk(mutex);
            schedule_accept();
        }
    }

    void on_handshake(slot* sl, std::error_code ec) noexcept {
        std::shared_ptr<listener_state> drop;
        {
            std::lock_guard lk(mutex);
            if (ec || closed) {
                sl->stream.reset(); // closes the socket; the operation never touches it again
                sl->state = slot::phase::free;
            } else if (auto* w = pop()) {
                deliver(sl, w);
            } else {
                sl->state = slot::phase::ready;
            }
            schedule_accept();
            drop = release();
        }
    }

    accept_waiter* pop() noexcept {
        auto* w = head;
        if (!w) return nullptr;
        head = w->next_waiter;
        if (!head) tail = nullptr;
        w->queued = false;
        return w;
    }
    void deliver(slot* sl, accept_waiter* w) noexcept {
        try {
            w->result.emplace(std::move(*sl->stream));
        } catch (...) {
            w->ec = std::make_error_code(std::errc::not_enough_memory);
        }
        sl->stream.reset();
        sl->state = slot::phase::free;
        acc.context().post(w);
    }

    // An async_accept starts: a ready connection, or wait for one.
    void enqueue(accept_waiter* w) noexcept {
        std::lock_guard lk(mutex);
        if (closed) {
            w->ec = std::make_error_code(std::errc::operation_canceled);
        } else if (w->cancel_requested_) {
            w->stopped = true;
        } else if (auto* sl = find(slot::phase::ready)) {
            return deliver(sl, w);
        } else {
            w->queued = true;
            if (tail) tail->next_waiter = w;
            else head = w;
            tail = w;
            w->next_waiter = nullptr;
            return schedule_accept();
        }
        acc.context().post(w);
    }
    void cancel(accept_waiter* w) noexcept {
        std::lock_guard lk(mutex);
        if (!w->queued) {
            w->cancel_requested_ = true; // not queued yet: enqueue() will see it
            return;
        }
        accept_waiter* prev = nullptr;
        for (auto* cur = head; cur; prev = cur, cur = cur->next_waiter) {
            if (cur != w) continue;
            (prev ? prev->next_waiter : head) = cur->next_waiter;
            if (tail == w) tail = prev;
            break;
        }
        w->queued = false;
        w->stopped = true;
        acc.context().post(w);
    }

    void close() noexcept {
        {
            std::lock_guard lk(mutex);
            if (closed) return;
            closed = true;
            while (auto* w = pop()) {
                w->ec = std::make_error_code(std::errc::operation_canceled);
                acc.context().post(w);
            }
            for (auto& sl : slots)
                if (sl->state == slot::phase::ready) {
                    sl->stream.reset();
                    sl->state = slot::phase::free;
                }
        }
        stop.request_stop(); // the pending accept and the handshakes complete with set_stopped
        std::error_code ec;
        acc.close(ec);
    }
#else
    void close() noexcept {
        std::error_code ec;
        acc.close(ec);
    }
#endif
};

} // namespace detail

class listener {
public:
    listener(io_context& ctx, const preconnection& pc) : state_(std::make_shared<detail::listener_state>(ctx)) {
        std::error_code ec;
        open(pc, ec);
        if (ec) throw std::system_error(ec, "listen");
    }
    listener(io_context& ctx, const preconnection& pc, std::error_code& ec)
        : state_(std::make_shared<detail::listener_state>(ctx)) {
        open(pc, ec);
    }
    listener(listener&&) noexcept = default;
    listener& operator=(listener&& other) noexcept {
        if (this != &other) {
            close();
            state_ = std::move(other.state_);
        }
        return *this;
    }
    ~listener() { close(); }

    io_context& context() const noexcept { return state_->acc.context(); }
    ip::port_type local_port() const { return state_->acc.local_endpoint().port(); }
    ip::address local_address() const { return state_->acc.local_endpoint().address(); }
    bool secure() const noexcept { return state_->secure; }
#if defined(STDNET_LIB_TLS)
    // stdnet extension (#49): new identities for a secure listener (certificate renewal, names
    // added), without closing it: the handshakes that start afterwards present them, the
    // connections already accepted keep theirs. Precondition: secure(). Throws if the identities
    // cannot be copied (out of memory); no_local_identity if none is given.
    void renew(tls::credentials identity, std::vector<tls::named_identity> identities = {}) {
        if (!identity && std::ranges::none_of(identities, [](const tls::named_identity& n) { return static_cast<bool>(n.identity); }))
            throw std::system_error(make_error_code(tls::errc::no_local_identity), "listener::renew");
        if (!tls::default_engine::supports_credentials(identity) ||
            !std::ranges::all_of(identities, [](const tls::named_identity& n) { return tls::default_engine::supports_credentials(n.identity); }))
            throw std::system_error(make_error_code(tls::errc::invalid_credentials), "listener::renew"); // #52
        state_->renew(std::move(identity), std::move(identities));
    }
#endif

    // Stops listening. Pending async_accept operations complete with errc::operation_canceled;
    // handshakes in progress are abandoned.
    void close() noexcept {
        if (state_) state_->close();
    }
    ip::tcp::acceptor& acceptor() noexcept { return state_->acc; }
    detail::listener_state& state() noexcept { return *state_; }

private:
    void open(const preconnection& pc, std::error_code& ec) {
        auto proto = pc.select(ec);
        if (ec) return;
        if (*proto != transport_protocol::tcp) {
            ec = make_error_code(error::not_supported);
            return;
        }
        if (!pc.security().is_disabled()) {
#if defined(STDNET_LIB_TLS)
            // An identity, a named one that holds credentials (as renew() requires), or a PSK.
            const auto& named = pc.security().named_identities();
            if (!pc.security().local_identity() && !pc.security().pre_shared_key() &&
                std::ranges::none_of(named, [](const tls::named_identity& n) { return static_cast<bool>(n.identity); })) {
                ec = make_error_code(tls::errc::no_local_identity);
                return;
            }
            state_->init_secure(pc.security(), state_);
            if (!tls::detail::credentials_usable<tls::default_engine>(*state_->config)) { // the key types (#52)
                ec = make_error_code(tls::errc::invalid_credentials);
                return;
            }
            if (!tls::default_engine::can_authenticate_client(*state_->config)) { // nothing to check a client certificate with
                ec = make_error_code(tls::errc::no_trust_policy);
                return;
            }
#endif
        }
        auto& acc = state_->acc;
        ip::tcp::endpoint ep(ip::address_v6::any(), 0);
        bool dual_stack = true;
        if (pc.local()) {
            const auto& l = *pc.local();
            ip::port_type port = l.port().value_or(0);
            if (!l.port() && l.service()) {
                auto r = ip::resolve<ip::tcp>("", *l.service(), ip::resolve_flags::passive, ec);
                if (ec) return;
                port = r.front().port();
            }
            if (l.address()) {
                ep = ip::tcp::endpoint(*l.address(), port);
                dual_stack = false;
            } else if (l.hostname()) {
                auto r = ip::resolve<ip::tcp>(*l.hostname(), "", ip::resolve_flags::passive, ec);
                if (ec) return;
                ep = ip::tcp::endpoint(r.front().address(), port);
                dual_stack = false;
            } else {
                ep.port(port);
            }
        }
        if (acc.open(ep.protocol(), ec)) {
            if (!dual_stack) return;
            // No IPv6 on this host: fall back to IPv4 "any".
            ep = ip::tcp::endpoint(ip::address_v4::any(), ep.port());
            dual_stack = false;
            if (acc.open(ep.protocol(), ec)) return;
        }
        if (dual_stack) acc.set_option(ip::v6_only(false), ec);
        if (acc.set_option(socket_base::reuse_address(true), ec)) return;
        if (acc.bind(ep, ec)) return;
        acc.listen(socket_base::max_listen_connections, ec);
    }

    std::shared_ptr<detail::listener_state> state_;
};

inline listener listen(io_context& ctx, const preconnection& pc) { return listener(ctx, pc); }

namespace detail {

struct to_connection {
    connection operator()(ip::tcp::socket s) const noexcept { return connection(std::move(s)); }
};

template <class Rcvr>
struct secure_accept_op : accept_waiter {
    listener_state* st;
    Rcvr rcvr;
    struct on_stop {
        secure_accept_op* self;
        void operator()() const noexcept {
#if defined(STDNET_LIB_TLS)
            self->st->cancel(self);
#endif
        }
    };
    stop_hook<Rcvr, on_stop> hook;

    secure_accept_op(listener_state* s, Rcvr r) : st(s), rcvr(std::move(r)) {
        complete_fn_ = &do_complete;
        ctx = &s->acc.context();
#if defined(STDNET_LIB_TLS)
        keep = s->weak_self.lock();
#endif
    }
    secure_accept_op(secure_accept_op&&) = delete;

    void start() & noexcept {
        if (hook.stop_requested(rcvr)) {
            stopped = true;
            ctx->post(this);
            return;
        }
        hook.arm(rcvr, on_stop{this});
#if defined(STDNET_LIB_TLS)
        st->enqueue(this);
#endif
    }
    static void do_complete(op_base* b) noexcept {
        auto* self = static_cast<secure_accept_op*>(b);
        if (resume_on_start_context(b, self->ctx, self->rcvr, &finish)) return;
        finish(b);
    }
    static void finish(op_base* b) noexcept {
        auto* self = static_cast<secure_accept_op*>(b);
        self->hook.disarm(); // no more cancel() into the listener state
        const auto keep = std::move(self->keep); // the state may go once the waiter is delivered
        if (self->stopped) ex::set_stopped(std::move(self->rcvr));
        else if (self->ec) ex::set_error(std::move(self->rcvr), self->ec);
        else ex::set_value(std::move(self->rcvr), std::move(*self->result));
    }
};

struct listener_accept_sender {
    using sender_concept = ex::sender_t;
    using completion_signatures = io_completions<connection>;
    listener_state* st;

    template <class Rcvr>
    struct op {
        using plain_op = decltype(ex::connect(ex::then(async_accept(std::declval<ip::tcp::acceptor&>()), to_connection{}),
                                              std::declval<Rcvr>()));
        op_slot<plain_op> plain;
        op_slot<secure_accept_op<Rcvr>> secure;
        op(listener_state* st, Rcvr r) {
            if (st->secure) secure.emplace(st, std::move(r));
            else plain.emplace(emplacer{[&] { return ex::connect(ex::then(async_accept(st->acc), to_connection{}), std::move(r)); }});
        }
        op(op&&) = delete;
        void start() & noexcept {
            if (secure) secure->start();
            else ex::start(*plain);
        }
    };

    template <class Rcvr>
    op<Rcvr> connect(Rcvr r) const {
        return op<Rcvr>(st, std::move(r));
    }
    io_env get_env() const noexcept { return {&st->acc.context()}; }
};

} // namespace detail

// Completes with set_value(connection) for the next incoming connection. On a secure listener,
// the connection's TLS handshake is complete; handshakes run concurrently inside the listener
// (at most max_concurrent_handshakes, each within handshake_timeout), and a failed handshake only
// drops that connection.
inline detail::listener_accept_sender async_accept(listener& l) noexcept { return {&l.state()}; }

} // namespace stdnet
