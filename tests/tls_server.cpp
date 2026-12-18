// SPDX-License-Identifier: Apache-2.0 WITH LLVM-exception
// TLS interoperability test server (#33), driven by tests/tls_interop.py with OpenSSL clients.
//
//   tls_server cert.pem key.pem taps|stream timeout_ms max_handshakes [tickets] [psk=IDENTITY:HEX]
//
// tickets: a session cache (resumption tickets, #46); psk=: an external PSK (#46). Both serve
// tlsfuzzer's resumption and PSK scripts (#53).
// Prints the port, then serves on four threads until standard input closes. GET / answers a short body, GET /big
// one MiB, POST answers the number of body bytes received. A connection whose first bytes cannot begin
// an HTTP request is an echo: what each receive returns is sent back (tlsfuzzer's lengths script expects
// its data back, as from openssl s_server -rev). Connection failures are written to standard error as
// "connection: <message>".
#include <charconv>
#include <coroutine>
#include <cstdio>
#include <exception>
#include <format>
#include <fstream>
#include <iostream>
#include <optional>
#include <sstream>
#include <string>
#include <thread>
#include <vector>

#include <network>

namespace net = stdnet;
namespace ex = stdnet::ex;
using net::ip::tcp;

namespace {

// Whether `data`, the first bytes of a connection, can still begin a request of one of the methods served.
inline bool may_be_http(std::string_view data) {
    for (std::string_view method : {"GET ", "POST ", "HEAD "})
        if (method.starts_with(data.substr(0, method.size())) && (data.size() < method.size() || data.starts_with(method))) return true;
    return false;
}

template <class Stream>
ex::task<void> serve_http(Stream& stream) {
    std::string request;
    char buf[16384];
    for (bool first = true;; first = false) {
        std::size_t head_end;
        while ((head_end = request.find("\r\n\r\n")) == std::string::npos) {
            std::size_t n = co_await net::async_receive(stream, net::buffer(buf));
            if (n == 0) co_return;
            request.append(buf, n);
            if (first && !may_be_http(request)) { // an echo, to the end of the stream
                co_await net::async_send(stream, net::buffer(std::string_view(request)));
                for (;;) {
                    n = co_await net::async_receive(stream, net::buffer(buf));
                    if (n == 0) co_return;
                    co_await net::async_send(stream, net::buffer(buf, n));
                }
            }
        }
        head_end += 4;
        std::size_t length = 0;
        if (auto p = request.find("Content-Length: "); p != std::string::npos && p < head_end)
            std::from_chars(request.data() + p + 16, request.data() + head_end, length);
        while (request.size() < head_end + length) {
            std::size_t n = co_await net::async_receive(stream, net::buffer(buf));
            if (n == 0) co_return;
            request.append(buf, n);
        }
        std::string body;
        if (request.starts_with("GET /big")) body.assign(1 << 20, 'x');
        else if (request.starts_with("POST")) body = std::format("{}", length);
        else body = "hello";
        bool keep_alive = request.find("Connection: close") == std::string::npos;
        std::string head = std::format("HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: {}\r\n\r\n", body.size(),
                                       keep_alive ? "keep-alive" : "close");
        std::array<net::const_buffer, 2> response{net::buffer(std::string_view(head)), net::buffer(std::string_view(body))};
        co_await net::async_send(stream, response);
        request.erase(0, head_end + length);
        if (!keep_alive) co_return;
    }
}

template <class Sndr>
auto log_errors(Sndr&& sndr) {
    return ex::upon_error(std::forward<Sndr>(sndr), [](std::exception_ptr e) noexcept {
        try {
            std::rethrow_exception(e);
        } catch (const std::exception& x) {
            std::fprintf(stderr, "connection: %s\n", x.what());
            std::fflush(stderr);
        }
    });
}

ex::task<void> serve_connection(net::connection c) {
    co_await serve_http(c);
    c.close();
}

ex::task<void> taps_loop(net::listener& l, ex::counting_scope& scope, net::io_context::scheduler_type sch) {
    for (;;) {
        net::connection c = co_await net::async_accept(l);
        ex::spawn(ex::starts_on(sch, log_errors(serve_connection(std::move(c)))), scope.get_token());
    }
}

ex::task<void> serve_stream(tcp::socket s, std::shared_ptr<const net::tls::engine_config> config, std::chrono::milliseconds t) {
    net::tls::stream<tcp::socket> tls(std::move(s), std::move(config));
    co_await net::tls::async_handshake(tls, net::tls::role::server, t);
    co_await serve_http(tls);
    co_await net::tls::async_shutdown(tls);
}

ex::task<void> stream_loop(tcp::acceptor& acc, std::shared_ptr<const net::tls::engine_config> config, std::chrono::milliseconds t,
                           ex::counting_scope& scope, net::io_context::scheduler_type sch) {
    for (;;) {
        tcp::socket s = co_await net::async_accept(acc);
        ex::spawn(ex::starts_on(sch, log_errors(serve_stream(std::move(s), config, t))), scope.get_token());
    }
}

std::string read_file(const char* path) {
    std::ifstream f(path, std::ios::binary);
    std::stringstream ss;
    ss << f.rdbuf();
    return ss.str();
}

} // namespace

int main(int argc, char** argv) {
    if (argc < 6) return 2;
    auto identity = net::tls::credentials::from_pem(read_file(argv[1]), read_file(argv[2]));
    std::optional<net::tls::session_cache> cache;
    net::tls::pre_shared_key psk;
    for (int i = 6; i < argc; ++i) {
        const std::string_view option = argv[i];
        if (option == "tickets") {
            cache.emplace();
        } else if (option.starts_with("psk=") && option.find(':') != option.npos) {
            const auto colon = option.find(':');
            psk.identity = std::string(option.substr(4, colon - 4));
            for (auto hex = option.substr(colon + 1); hex.size() >= 2; hex.remove_prefix(2)) {
                unsigned value = 0;
                std::from_chars(hex.data(), hex.data() + 2, value, 16);
                psk.key.push_back(static_cast<std::byte>(value));
            }
        } else {
            return 2;
        }
    }
    const bool stream_mode = std::string_view(argv[3]) == "stream";
    const std::chrono::milliseconds timeout(std::stoi(argv[4]));
    const auto max_handshakes = static_cast<std::size_t>(std::stoi(argv[5]));

    net::io_context ctx;
    ex::counting_scope scope;
    auto sch = ctx.get_scheduler();
    std::optional<net::listener> l;
    std::optional<tcp::acceptor> acc;
    if (stream_mode) {
        auto config = std::make_shared<net::tls::engine_config>();
        config->identity = identity;
        config->alpn = {"http/1.1"};
        if (cache) config->sessions = cache->native();
        config->psk = psk;
        acc.emplace(ctx, tcp::endpoint(net::ip::address_v4::loopback(), 0));
        std::cout << acc->local_endpoint().port() << std::endl;
        ex::spawn(ex::starts_on(sch, log_errors(stream_loop(*acc, config, timeout, scope, sch))), scope.get_token());
    } else {
        auto sp = net::security_parameters{}
                      .local_identity(identity)
                      .alpn({"http/1.1"})
                      .handshake_timeout(timeout)
                      .max_concurrent_handshakes(max_handshakes);
        if (cache) sp.session_cache(*cache);
        if (psk) sp.pre_shared_key(psk);
        l.emplace(net::listen(ctx, net::preconnection(net::local_endpoint().with_address(net::ip::address_v4::loopback()),
                                                      net::transport_properties::reliable_stream(), std::move(sp))));
        std::cout << l->local_port() << std::endl;
        ex::spawn(ex::starts_on(sch, log_errors(taps_loop(*l, scope, sch))), scope.get_token());
    }
    // Several threads run the context, so that the sanitizers see concurrent completions.
    std::vector<std::thread> io;
    for (int i = 0; i != 4; ++i) io.emplace_back([&] { ctx.run(); });
    std::cin.get(); // until standard input closes
    // Orderly shutdown: closing the listener ends the accept loop, then every task completes.
    if (l) l->close();
    if (acc) {
        std::error_code ec;
        acc->close(ec);
    }
    ex::sync_wait(scope.join());
    ctx.stop();
    for (auto& t : io) t.join();
    return 0;
}
