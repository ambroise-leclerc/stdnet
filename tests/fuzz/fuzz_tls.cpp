// SPDX-License-Identifier: Apache-2.0 WITH LLVM-exception
// libFuzzer target of the TLS parsers and of the server engine (#33): the ClientHello parser,
// record headers and protection, and the whole engine fed with arbitrary bytes, in arbitrary
// fragments. Nothing may read out of bounds, leak, or crash.
//
//   clang++ -fsanitize=fuzzer,address,undefined ...; ./fuzz_tls corpus/ -max_total_time=60
#include <network>

#include <cstdint>
#include <cstring>
#include <fstream>
#include <memory>
#include <sstream>

namespace tls = stdnet::tls;
namespace d = stdnet::tls::detail;

namespace {
std::shared_ptr<const tls::engine_config> make_config() {
    auto read = [](const char* path) {
        std::ifstream f(path, std::ios::binary);
        std::stringstream ss;
        ss << f.rdbuf();
        return ss.str();
    };
    auto c = std::make_shared<tls::engine_config>();
    c->identity = tls::credentials::from_pem(read(STDNET_FUZZ_FIXTURES "/cert.pem"), read(STDNET_FUZZ_FIXTURES "/key.pem"));
    c->alpn = {"http/1.1"};
    // Deterministic randomness: the fuzzer must be reproducible.
    c->random = [](std::span<std::byte> out) noexcept {
        std::memset(out.data(), 0x42, out.size());
        return true;
    };
    return c;
}
} // namespace

extern "C" int LLVMFuzzerTestOneInput(const std::uint8_t* data, std::size_t size) {
    static const auto config = make_config();
    const d::view input(data, size);

    d::client_hello hello;
    (void)d::parse_client_hello(input, false, hello);
    (void)d::parse_client_hello(input, true, hello);
    d::record_header_info info;
    if (size >= 5 && d::parse_record_header(input.first(5), true, info) == d::no_error && info.type == d::application_data &&
        info.size == size - 5) {
        d::traffic t;
        t.install(d::zeros);
        std::vector<d::byte> payload(input.begin() + 5, input.end());
        d::byte type = 0;
        std::size_t plain = 0;
        (void)t.open(input.first(5), payload, type, plain);
    }
    std::vector<std::vector<d::byte>> chain{std::vector<d::byte>(input.begin(), input.end())};
    std::error_code ec;
    (void)d::make_identity(chain, input, false, ec);

    // The engine, fed in fragments whose sizes come from the first byte.
    auto engine = std::make_unique<tls::server_engine>(config);
    const std::size_t step = size ? 1 + data[0] % 64 : 1;
    for (std::size_t at = 0; at < size && !engine->failed();) {
        auto room = engine->receive_buffer();
        if (room.empty()) break;
        const auto n = std::min({room.size(), step, size - at});
        std::memcpy(room.data(), data + at, n);
        engine->received(n);
        at += n;
        while (!engine->send_buffer().empty()) engine->sent(engine->send_buffer().size());
        if (auto r = engine->read_buffer(); !r.empty()) engine->consume(r.size());
    }
    engine->received_eof();
    return 0;
}
