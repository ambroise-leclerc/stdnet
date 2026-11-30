// SPDX-License-Identifier: Apache-2.0 WITH LLVM-exception
// A TLS 1.3 handshake between a client and a server engine in memory (#33 phase 3, #54): pinning,
// ALPN, one record of data and close_notify. Shared by the bare-metal footprint program
// (footprint.cpp, under QEMU) and the ESP-IDF and pico-sdk applications (esp-idf/, pico/), with
// whatever engine they build (the built-in one, or the mbedTLS one on the SDK's mbedTLS).
#pragma once

#include <stdnet/tls/engine.hpp>

#include <cstring>
#include <memory>
#include <new>
#include <span>
#include <string_view>

namespace embedded_tls {

namespace tls = stdnet::tls;

// Moves what `from` has to send into what `to` can receive, as a transport would.
template <class E>
void move(E& from, E& to) {
    for (auto out = from.send_buffer(); !out.empty(); out = from.send_buffer()) {
        auto room = to.receive_buffer();
        if (room.empty()) return;
        const auto n = std::min(room.size(), out.size());
        std::memcpy(room.data(), out.data(), n);
        from.sent(n);
        to.received(n);
    }
}

// The handshake, the data and the close; 0 on success, else a code that names the failing step.
// The engines are built in the caller's storage (two engines of the default limits take 150 KiB,
// more than some stacks). `random` is the target's generator (esp_fill_random, the RP2040's ROSC).
template <class Engine>
int handshake_in_memory(const char* certificate_pem, const char* key_pem, bool (*random)(std::span<std::byte>) noexcept,
                        void* client_storage, void* server_storage) {
    std::error_code ec;
    auto server_config = std::make_shared<tls::engine_config>();
    server_config->identity = tls::credentials::from_pem(certificate_pem, key_pem, ec);
    server_config->alpn = {"coap", "mqtt"};
    server_config->random = random;
    auto client_config = std::make_shared<tls::engine_config>();
    client_config->pinned_certificates.push_back(tls::certificate::from_pem(certificate_pem, ec));
    client_config->alpn = {"mqtt"};
    client_config->server_name = "localhost";
    client_config->random = random;
    if (ec || !server_config->identity) return 10;
    auto& client = *new (client_storage) Engine(client_config);
    auto& server = *new (server_storage) Engine(server_config);
    struct destroy {
        Engine& e;
        ~destroy() { e.~Engine(); }
    } destroy_client{client}, destroy_server{server};
    client.set_role(tls::role::client);
    server.set_role(tls::role::server);
    for (int i = 0; i != 16 && !(client.handshake_complete() && server.handshake_complete()); ++i) {
        move(client, server);
        move(server, client);
    }
    if (!client.handshake_complete() || !server.handshake_complete() || client.alpn() != "mqtt") return 11;
    constexpr std::string_view message = "PUBLISH sensors/temperature 21.5";
    auto room = client.write_buffer();
    if (room.size() < message.size()) return 12;
    std::memcpy(room.data(), message.data(), message.size());
    client.commit(message.size());
    move(client, server);
    const auto data = server.read_buffer();
    if (data.size() != message.size() || std::memcmp(data.data(), message.data(), message.size()) != 0) return 12;
    server.consume(data.size());
    client.shutdown();
    move(client, server);
    return server.peer_closed() ? 0 : 13;
}

} // namespace embedded_tls
