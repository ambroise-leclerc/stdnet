// Fetches a page with the property-based (TAPS) API: the program states what it needs (a reliable
// stream to host:port, secure or not) and lets the library resolve and pick the transport.
//
//   taps_get localhost 8443 / server-cert.pem    HTTPS: TLS 1.3, the server authenticated by the
//                                                public key of its pinned certificate
//   taps_get example.com 443 / web-pki           HTTPS: the server validated with the Web PKI
//                                                (STDNET_TLS_ENGINE=openssl, the system's roots)
//   taps_get localhost 8080 /                    HTTP: cleartext, requested explicitly
//
// With https_hello and the test identity: https_hello tests/fixtures/tls/cert.pem
// tests/fixtures/tls/key.pem 8443, then taps_get localhost 8443 / tests/fixtures/tls/cert.pem
#include <coroutine> // std::coroutine_traits must be visible to define a coroutine, also after import stdnet;
#include <cstdio>
#include <format>
#include <fstream>
#include <optional>
#include <sstream>
#include <string>
#include <string_view>
#include <thread>

// STDNET_EXAMPLE_MODULE: the same program built with the named module (#34).
#if defined(STDNET_EXAMPLE_MODULE)
import stdnet;
#else
#include <network>
#endif

namespace net = stdnet;
namespace ex = stdnet::ex;

namespace {

ex::task<std::string> get(net::io_context::scheduler_type sch, std::string host, net::ip::port_type port,
                          std::string path, std::optional<net::tls::certificate> pin, bool web_pki) {
    // Secure by default: security_parameters{} requires TLS, and the client must be able to
    // authenticate the server (a pin, or the Web PKI of the OpenSSL and mbedTLS engines; the
    // built-in engine refuses with no_trust_policy). Cleartext has to be asked for.
    auto security = pin       ? net::security_parameters{}.pinned_server_certificate({*pin}).alpn({"http/1.1"})
                    : web_pki ? net::security_parameters{}.alpn({"http/1.1"})
                              : net::security_parameters::disabled();
    net::preconnection pc(net::remote_endpoint().with_hostname(host).with_port(port),
                          net::transport_properties::reliable_stream(), std::move(security));

    net::connection conn = co_await net::initiate(sch, std::move(pc)); // TCP, then the TLS handshake

    std::string request = std::format("GET {} HTTP/1.1\r\nHost: {}\r\nConnection: close\r\n\r\n", path, host);
    co_await net::async_send(conn, net::buffer(std::string_view(request)));

    std::string response;
    char buf[4096];
    // 0: the end of the stream (with TLS, an authenticated one: the server's close_notify).
    while (std::size_t n = co_await net::async_receive(conn, net::buffer(buf))) response.append(buf, n);
    conn.close();
    co_return response;
}

// Reads the certificate to pin. A template, so that the TLS branch is only instantiated where TLS
// is available (STDNET_TLS_ENGINE=none declares the names but deletes them).
template <class Certificate = net::tls::certificate>
std::optional<Certificate> load_pin(const char* path) {
    if constexpr (net::tls::available) {
        std::ifstream file(path, std::ios::binary);
        std::stringstream pem;
        pem << file.rdbuf();
        std::error_code ec;
        auto pin = Certificate::from_pem(pem.str(), ec);
        if (!ec) return pin;
        std::fprintf(stderr, "%s: %s\n", path, ec.message().c_str());
    } else {
        std::fprintf(stderr, "HTTPS needs TLS, which this build does not provide\n");
    }
    return std::nullopt;
}

} // namespace

int main(int argc, char** argv) {
    std::string host = argc > 1 ? argv[1] : "localhost";
    auto port = static_cast<net::ip::port_type>(argc > 2 ? std::stoi(argv[2]) : 80);
    std::string path = argc > 3 ? argv[3] : "/";
    std::optional<net::tls::certificate> pin;
    const bool web_pki = argc > 4 && std::string_view(argv[4]) == "web-pki";
    if (argc > 4 && !web_pki && !(pin = load_pin(argv[4]))) return 1;

    net::io_context ctx;
    // Drive the I/O on a second thread while sync_wait runs the coroutine on this one.
    auto guard = ctx.make_work_guard();
    std::thread io([&] { ctx.run(); });
    int rc = 0;
    try {
        auto [response] = ex::sync_wait(get(ctx.get_scheduler(), host, port, path, pin, web_pki)).value();
        std::fwrite(response.data(), 1, response.size(), stdout);
    } catch (const std::exception& e) {
        std::fprintf(stderr, "error: %s\n", e.what());
        rc = 1;
    }
    guard.reset();
    io.join();
    return rc;
}
