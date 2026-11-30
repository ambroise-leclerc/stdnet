// SPDX-License-Identifier: Apache-2.0 WITH LLVM-exception
// TLS client interoperability program (#33 phase 2), driven by tests/tls_client_interop.py against
// `openssl s_server`.
//
//   tls_client taps|stream host port pin.pem alpn|- path [identity-cert.pem identity-key.pem]
//
// Connects with the built-in engine, authenticating the server by the public key of pin.pem,
// sends `GET path HTTP/1.0`, and writes "alpn: <protocol>" then the response to standard output
// until the server's close_notify. A failure is written to standard error as "error: <message>"
// and the exit code is 1.
#include <coroutine>
#include <cstdio>
#include <exception>
#include <format>
#include <fstream>
#include <iostream>
#include <sstream>
#include <string>
#include <thread>
#include <vector>

#include <network>

namespace net = stdnet;
namespace ex = stdnet::ex;
using net::ip::tcp;

namespace {

struct options {
    bool stream = false;
    std::string host;
    net::ip::port_type port = 0;
    net::tls::certificate pin;
    bool any = false; // "-" for the pin: any server, accepted by the trust-verification sender (#53)
    std::vector<std::string> alpn;
    std::string path;
    net::tls::credentials identity; // presented through the identity challenge (#47), if set
    std::shared_ptr<int> asked = std::make_shared<int>(0);
};

// The identity challenge (#47): presents the configured identity, and counts the requests.
net::tls::identity_challenge challenge(const options& o) {
    return [identity = o.identity, asked = o.asked](const net::tls::identity_request&) {
        ++*asked;
        return ex::just(identity);
    };
}

// Writes the negotiated protocol, sends the request and copies the response until close_notify.
template <class Stream>
ex::task<std::string> exchange(Stream& s, std::string_view alpn, const options& o) {
    std::string out = std::format("alpn: {}\n", alpn);
    if (o.identity) out += std::format("identity asked: {}\n", *o.asked);
    const auto request = std::format("GET {} HTTP/1.0\r\nHost: {}\r\n\r\n", o.path, o.host);
    co_await net::async_send(s, net::buffer(std::string_view(request)));
    char buf[16384];
    try {
        while (std::size_t n = co_await net::async_receive(s, net::buffer(buf))) out.append(buf, n);
    } catch (const std::system_error& e) {
        // Public servers and some peers' example servers (bssl server -www) end without close_notify
        // once they have answered: a truncation after the response is reported in the output, for
        // the caller to judge (#53), not an error.
        if (e.code() != net::tls::errc::truncated_stream || out.find("HTTP/") == out.npos) throw;
        out += "\n[no close_notify]\n";
    }
    co_return out;
}

// Any server (the public-servers job, #53): the built-in engine does no Web PKI, so the trust
// decision accepts every chain; the handshake itself is what is tested.
bool accept_any(const net::tls::trust_request&) { return true; }

ex::task<std::string> run_taps(net::io_context::scheduler_type sch, const options& o) {
    net::security_parameters sp;
    sp.alpn(o.alpn);
    if (o.any) sp.trust_verification([](const net::tls::trust_request& r) { return ex::just(accept_any(r)); });
    else sp.pinned_server_certificate({o.pin});
    if (o.identity) sp.identity_challenge(challenge(o));
    net::preconnection pc(net::remote_endpoint().with_hostname(o.host).with_port(o.port),
                          net::transport_properties::reliable_stream(), std::move(sp));
    net::connection c = co_await net::initiate(sch, std::move(pc));
    auto out = co_await exchange(c, c.alpn(), o);
    c.close();
    co_return out;
}

ex::task<std::string> run_stream(net::io_context::scheduler_type sch, const options& o) {
    auto config = std::make_shared<net::tls::engine_config>();
    if (!o.any) config->pinned_certificates = {o.pin};
    else config->verify_trust = [](const net::tls::trust_request& r) { return ex::just(accept_any(r)); };
    config->alpn = o.alpn;
    config->server_name = o.host;
    if (o.identity) config->identity_challenge = challenge(o);
    tcp::socket socket(sch.context());
    auto endpoints = net::ip::resolve<tcp>(o.host, std::to_string(o.port));
    co_await net::async_connect(socket, endpoints.front());
    net::tls::stream<tcp::socket> s(std::move(socket), config);
    co_await net::tls::async_handshake(s, net::tls::role::client, std::chrono::seconds(10));
    auto out = co_await exchange(s, s.alpn(), o);
    co_await net::tls::async_shutdown(s);
    co_return out;
}

std::string read_file(const char* path) {
    std::ifstream f(path, std::ios::binary);
    std::stringstream ss;
    ss << f.rdbuf();
    return ss.str();
}

} // namespace

int main(int argc, char** argv) {
    if (argc != 7 && argc != 9) return 2;
    options o;
    o.stream = std::string_view(argv[1]) == "stream";
    o.host = argv[2];
    o.port = static_cast<net::ip::port_type>(std::stoi(argv[3]));
    o.any = std::string_view(argv[4]) == "-";
    if (!o.any) o.pin = net::tls::certificate::from_pem(read_file(argv[4]));
    if (std::string_view(argv[5]) != "-") o.alpn = {argv[5]};
    o.path = argv[6];
    if (argc == 9) o.identity = net::tls::credentials::from_pem(read_file(argv[7]), read_file(argv[8]));

    net::io_context ctx;
    auto guard = ctx.make_work_guard();
    std::thread io([&] { ctx.run(); });
    int rc = 0;
    try {
        auto sch = ctx.get_scheduler();
        auto [out] = ex::sync_wait(ex::starts_on(sch, o.stream ? run_stream(sch, o) : run_taps(sch, o))).value();
        std::fwrite(out.data(), 1, out.size(), stdout);
    } catch (const std::system_error& e) {
        std::fprintf(stderr, "error: %s\n", e.code().message().c_str());
        rc = 1;
    } catch (const std::exception& e) {
        std::fprintf(stderr, "error: %s\n", e.what());
        rc = 1;
    }
    guard.reset();
    io.join();
    return rc;
}
