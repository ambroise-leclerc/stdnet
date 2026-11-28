// SPDX-License-Identifier: Apache-2.0 WITH LLVM-exception
// [net.tls.engine] -- the TLS engine concept and the built-in TLS 1.3 server engine.
//
// An engine is a sans-I/O state machine: the caller moves bytes between it and the transport
// (receive_buffer/received, send_buffer/sent) and between it and the application
// (read_buffer/consume, write_buffer/commit). It never performs I/O, never blocks, never throws,
// and reports errors as tls::errc values. The adaptors of <stdnet/tls/stream.hpp> and the TAPS
// connection drive any type modelling the concept with async_receive/async_send; another engine
// (mbedTLS, OpenSSL, a future std::net one) only has to model it.
//
// Built-in engine profile (extracted from WebFront, see docs/TLS.md): TLS 1.3 only, server only,
// TLS_CHACHA20_POLY1305_SHA256, x25519, ecdsa_secp256r1_sha256, HelloRetryRequest, KeyUpdate,
// close_notify, middlebox-compatibility change_cipher_spec, ALPN from the configuration, SNI
// ignored, no resumption, no 0-RTT (offered early data is skipped), no client certificates.
// Buffers are fixed and part of the engine: the record path does not allocate.
#pragma once

#include "credentials.hpp"

#include <concepts>
#include <cstddef>
#include <memory>
#include <span>
#include <string>
#include <string_view>
#include <system_error>
#include <vector>

#if defined(_WIN32)
#include "../detail/platform.hpp" // <winsock2.h> with NOMINMAX and WIN32_LEAN_AND_MEAN
#include <bcrypt.h>
#if defined(_MSC_VER)
#pragma comment(lib, "bcrypt")
#endif
#else
#include <unistd.h>
#if defined(__APPLE__)
#include <sys/random.h>
#endif
#endif

namespace stdnet::inline STDNET_CONFIG_NAMESPACE::tls {

enum class role { client, server };

// Customisation point for randomness: fills the span, returns false on failure. The default uses
// the operating system (getentropy, BCryptGenRandom); embedded targets provide their own
// (esp_fill_random, a TRNG...).
using random_source = bool (*)(std::span<std::byte>) noexcept;

inline bool system_random(std::span<std::byte> out) noexcept {
#if defined(_WIN32)
    return BCryptGenRandom(nullptr, reinterpret_cast<PUCHAR>(out.data()), static_cast<ULONG>(out.size()),
                           BCRYPT_USE_SYSTEM_PREFERRED_RNG) == 0;
#else
    while (!out.empty()) { // getentropy() is limited to 256 bytes per call
        const auto n = out.size() < 256 ? out.size() : 256;
        if (::getentropy(out.data(), n) != 0) return false;
        out = out.subspan(n);
    }
    return true;
#endif
}

// What an engine needs to know about one side of a connection.
struct engine_config {
    credentials identity;           // required for a server
    std::vector<std::string> alpn;  // server preference order; empty: ALPN not negotiated
    random_source random = &system_random;
};

// [net.tls.engine.concept]
template <class E>
concept engine = requires(E& e, const E& ce, std::size_t n) {
    // transport -> engine
    { e.receive_buffer() } noexcept -> std::same_as<std::span<std::byte>>;
    { e.received(n) } noexcept;
    { e.received_eof() } noexcept;
    // engine -> transport
    { e.send_buffer() } noexcept -> std::same_as<std::span<const std::byte>>;
    { e.sent(n) } noexcept;
    // engine -> application
    { e.read_buffer() } noexcept -> std::same_as<std::span<const std::byte>>;
    { e.consume(n) } noexcept;
    // application -> engine
    { e.write_buffer() } noexcept -> std::same_as<std::span<std::byte>>;
    { e.commit(n) } noexcept;
    { e.shutdown() } noexcept;
    // state
    { ce.handshake_complete() } noexcept -> std::same_as<bool>;
    { ce.peer_closed() } noexcept -> std::same_as<bool>;
    { ce.failed() } noexcept -> std::same_as<bool>;
    { ce.error() } noexcept -> std::same_as<std::error_code>;
    { ce.alpn() } noexcept -> std::same_as<std::string_view>;
    { ce.role() } noexcept -> std::same_as<role>;
    // more bytes from the peer are needed to make progress, and there is room for them
    { ce.wants_input() } noexcept -> std::same_as<bool>;
    // close_notify has been handed to the transport (send_buffer drained)
    { ce.close_sent() } noexcept -> std::same_as<bool>;
};

// [net.tls.server_engine]
class server_engine {
public:
    static constexpr std::size_t input_capacity = detail::record_header + detail::max_ciphertext;
    static constexpr std::size_t output_capacity = detail::record_header + detail::max_plaintext + 256;
    static constexpr std::size_t max_handshake_message = 16384; // ClientHello included
    static constexpr std::size_t max_early_data = 64 * 1024;   // offered 0-RTT data skipped

    explicit server_engine(std::shared_ptr<const engine_config> config) noexcept : config_(std::move(config)) {
        if (!config_ || !config_->identity) fail(errc::no_local_identity, false);
    }
    server_engine(const server_engine&) = delete;
    server_engine& operator=(const server_engine&) = delete;

    // ---- transport -> engine
    std::span<std::byte> receive_buffer() noexcept {
        if (state_ == state::failed || eof_) return {};
        return std::as_writable_bytes(std::span(in_).subspan(in_end_));
    }
    void received(std::size_t n) noexcept {
        in_end_ += n;
        process();
    }
    void received_eof() noexcept {
        eof_ = true;
        if (state_ == state::failed) return;
        if (state_ != state::established || !peer_closed_) fail(errc::truncated_stream, false);
    }

    // ---- engine -> transport
    std::span<const std::byte> send_buffer() noexcept {
        fill_output();
        return std::as_bytes(std::span(out_).subspan(out_begin_, out_end_ - out_begin_));
    }
    void sent(std::size_t n) noexcept {
        out_begin_ += n;
        if (out_begin_ == out_end_) out_begin_ = out_end_ = 0;
    }

    // ---- engine -> application: decrypted application data
    std::span<const std::byte> read_buffer() const noexcept {
        return std::as_bytes(std::span(in_).subspan(app_begin_, app_end_ - app_begin_));
    }
    void consume(std::size_t n) noexcept {
        app_begin_ += n;
        if (app_begin_ == app_end_) {
            app_begin_ = app_end_ = 0;
            process(); // records received behind the one just delivered
        }
    }

    // ---- application -> engine: plaintext of one record, sealed in place by commit()
    std::span<std::byte> write_buffer() noexcept {
        if (state_ != state::established || close_queued_ || flight_index_ != flight_count_) return {};
        if (update_requested_) {
            // Answer the peer's KeyUpdate(update_requested) before the next application record.
            constexpr std::array<detail::byte, 5> key_update{24, 0, 0, 1, 0};
            if (!seal_record(detail::handshake_record, key_update)) return {};
            write_secret_ = {detail::expand_label(write_secret_, "traffic upd")};
            write_.install(write_secret_);
            update_requested_ = false;
        }
        const auto free = output_capacity - out_end_;
        constexpr auto overhead = detail::record_header + detail::record_overhead;
        if (free <= overhead) return {};
        const auto size = std::min(detail::max_plaintext, free - overhead);
        return std::as_writable_bytes(std::span(out_).subspan(out_end_ + detail::record_header, size));
    }
    void commit(std::size_t n) noexcept {
        if (n == 0 || state_ != state::established) return;
        std::size_t size = 0;
        if (auto e = write_.seal(detail::application_data, std::span(out_).subspan(out_end_), n, size); e != detail::no_error)
            return fail(e, false);
        out_end_ += size;
    }

    // Queues close_notify after the data already committed. Data written afterwards is refused.
    void shutdown() noexcept {
        if (state_ == state::failed || close_queued_) return;
        close_queued_ = true;
        flight_count_ = flight_index_ = flight_offset_ = 0; // nothing more of an unfinished handshake
    }

    // ---- state
    bool handshake_complete() const noexcept { return state_ == state::established; }
    // close_notify received and every byte before it consumed: read side at its authenticated end.
    bool peer_closed() const noexcept { return peer_closed_ && app_begin_ == app_end_; }
    bool failed() const noexcept { return state_ == state::failed; }
    bool close_sent() const noexcept { return close_written_ && out_begin_ == out_end_; }
    std::error_code error() const noexcept { return state_ == state::failed ? make_error_code(error_) : std::error_code{}; }
    std::string_view alpn() const noexcept {
        return selected_alpn_ < 0 ? std::string_view{} : std::string_view(config_->alpn[static_cast<std::size_t>(selected_alpn_)]);
    }
    // The engine needs bytes from the peer to make progress (and has room for them).
    bool wants_input() const noexcept {
        return state_ != state::failed && !eof_ && app_begin_ == app_end_ && !peer_closed_ && in_end_ != input_capacity;
    }
    tls::role role() const noexcept { return tls::role::server; }

private:
    using byte = detail::byte;
    using view = detail::view;
    enum class state : unsigned char { wait_hello, wait_second_hello, wait_finished, established, failed };

    // A handshake message to send, possibly over several records.
    struct segment {
        const byte* data;
        std::size_t size;
        byte type;
        bool encrypted;
        bool install_application_keys; // after its last record: the server's application keys
    };

    void fail(errc e, bool send_alert = true) noexcept {
        if (state_ == state::failed) return;
        state_ = state::failed;
        error_ = e;
        flight_count_ = flight_index_ = flight_offset_ = 0;
        app_begin_ = app_end_ = 0;
        auto value = static_cast<int>(e);
        if (e == errc::entropy_unavailable || e == errc::no_local_identity) value = static_cast<int>(errc::internal_error);
        if (send_alert && value < 256 && !close_written_) pending_alert_ = static_cast<byte>(value);
    }

    // ---- input

    void process() noexcept {
        while (state_ != state::failed && app_begin_ == app_end_) {
            const auto available = in_end_ - in_begin_;
            if (available < detail::record_header) break;
            const view header(in_.data() + in_begin_, detail::record_header);
            const bool encrypted = state_ == state::wait_finished || state_ == state::established || early_skip_ != 0;
            detail::record_header_info info;
            if (auto e = detail::parse_record_header(header, encrypted, info); e != detail::no_error) return fail(e);
            if (available < detail::record_header + info.size) break;
            const std::span<byte> payload(in_.data() + in_begin_ + detail::record_header, info.size);
            in_begin_ += detail::record_header + info.size;
            on_record(info.type, header, payload);
        }
        compact();
    }

    void compact() noexcept {
        if (app_begin_ != app_end_ || in_begin_ == 0) return;
        const auto n = in_end_ - in_begin_;
        std::copy_n(in_.data() + in_begin_, n, in_.data());
        in_begin_ = 0;
        in_end_ = n;
    }

    void on_record(byte type, view header, std::span<byte> payload) noexcept {
        // RFC 8446 appendix D.4: a client may send this compatibility record at any time after its
        // first ClientHello and before its Finished; each one is dropped.
        if (type == detail::change_cipher_spec) {
            if (state_ != state::wait_hello && state_ != state::established && payload.size() == 1 && payload[0] == 1) return;
            return fail(errc::unexpected_message);
        }
        if (state_ == state::wait_hello || state_ == state::wait_second_hello) {
            if (type == detail::application_data && early_skip_ != 0) return skip_early(payload.size());
            early_skip_ = 0; // rejected early data can only precede a ClientHello
            if (type == detail::alert) return on_alert(payload);
            if (type != detail::handshake_record) return fail(errc::unexpected_message);
            return on_handshake_fragment(payload);
        }
        // Protected states.
        if (type == detail::alert && state_ == state::wait_finished) return on_alert(payload); // client failed on our hello
        if (type != detail::application_data) return fail(errc::unexpected_message);
        byte inner = 0;
        std::size_t size = 0;
        if (auto e = read_.open(header, payload, inner, size); e != detail::no_error) {
            if (e == errc::bad_record_mac && early_skip_ != 0) return skip_early(payload.size());
            return fail(e);
        }
        early_skip_ = 0;
        const auto plaintext = payload.first(size);
        if (state_ == state::wait_finished) {
            if (inner == detail::handshake_record) return on_handshake_fragment(plaintext);
            if (inner == detail::alert) return on_alert(plaintext);
            return fail(errc::unexpected_message);
        }
        on_established_record(inner, plaintext);
    }

    void skip_early(std::size_t size) noexcept {
        const auto wire = size + detail::record_header;
        if (wire > early_skip_) return fail(errc::unexpected_message);
        early_skip_ -= wire;
    }

    void on_alert(view body) noexcept {
        if (body.size() != 2) return fail(errc::decode_error);
        if (body[1] == static_cast<byte>(errc::user_canceled)) return note_skipped();
        if (body[1] == 0 && state_ == state::established) {
            if (update_size_ != 0) return fail(errc::unexpected_message);
            peer_closed_ = true;
            return;
        }
        // A fatal alert (or close_notify during the handshake): no reply.
        fail(body[1] == 0 ? errc::truncated_stream : static_cast<errc>(body[1]), false);
    }

    void note_skipped() noexcept {
        // Bounds the work an attacker can cause with empty records, warnings and key updates.
        if (++skipped_ > 32) fail(errc::unexpected_message);
    }

    void on_established_record(byte inner, std::span<byte> plaintext) noexcept {
        if (peer_closed_) return fail(errc::unexpected_message); // nothing may follow close_notify
        if (inner == detail::alert) {
            if (update_size_ != 0) return fail(errc::unexpected_message);
            return on_alert(plaintext);
        }
        if (inner == detail::handshake_record) return on_key_update(plaintext);
        if (inner != detail::application_data || update_size_ != 0) return fail(errc::unexpected_message);
        if (plaintext.empty()) return note_skipped();
        skipped_ = 0;
        app_begin_ = static_cast<std::size_t>(plaintext.data() - in_.data());
        app_end_ = app_begin_ + plaintext.size();
    }

    void on_key_update(view input) noexcept {
        constexpr std::array<byte, 4> header{24, 0, 0, 1};
        if (input.empty() || input.size() > update_.size() - update_size_) return fail(errc::unexpected_message);
        std::ranges::copy(input, update_.begin() + static_cast<std::ptrdiff_t>(update_size_));
        update_size_ += input.size();
        const auto n = std::min(update_size_, header.size());
        if (!std::ranges::equal(view(update_).first(n), view(header).first(n))) return fail(errc::unexpected_message);
        if (update_size_ == update_.size()) {
            if (update_.back() > 1) return fail(errc::illegal_parameter);
            read_secret_ = {detail::expand_label(read_secret_, "traffic upd")};
            read_.install(read_secret_);
            update_requested_ |= update_.back() == 1;
            update_size_ = 0;
        }
        note_skipped();
    }

    // Handshake messages may span records, one message at a time.
    void on_handshake_fragment(view input) noexcept {
        if (input.empty() || input.size() > hs_.size() - hs_size_) return fail(errc::decode_error);
        std::ranges::copy(input, hs_.begin() + static_cast<std::ptrdiff_t>(hs_size_));
        hs_size_ += input.size();
        if (hs_size_ < 4) return;
        const auto expected = 4 + (std::size_t{hs_[1]} << 16 | std::size_t{hs_[2]} << 8 | hs_[3]);
        if (expected > hs_.size() || hs_size_ > expected) return fail(errc::decode_error);
        if (hs_size_ < expected) return;
        const view message(hs_.data(), hs_size_);
        hs_size_ = 0;
        if (state_ == state::wait_finished) return on_finished(message);
        on_client_hello(message);
    }

    void on_client_hello(view message) noexcept {
        const bool retry = state_ == state::wait_second_hello;
        detail::client_hello hello;
        if (auto e = detail::parse_client_hello(message, retry, hello); e != detail::no_error) return fail(e);
        if (!retry && hello.early_data) early_skip_ = max_early_data;
        if (!retry && hello.share.empty()) return send_retry(message, hello);
        if (retry) {
            early_skip_ = 0;
            if (hello.invariant != first_invariant_ || hello.share.empty() || hello.share_count != 1)
                return fail(errc::illegal_parameter);
        }
        respond(message, hello, retry);
    }

    void send_retry(view message, const detail::client_hello& hello) noexcept {
        first_invariant_ = hello.invariant;
        // The transcript restarts with message_hash(ClientHello1) (RFC 8446 §4.4.1).
        const auto first = detail::hash(message);
        std::array<byte, 4 + 32> message_hash{254, 0, 0, 32};
        std::ranges::copy(first, message_hash.begin() + 4);
        transcript_.update(message_hash);
        scratch_.clear();
        if (!server_hello(hello.session, detail::retry_random, {})) return fail(errc::internal_error);
        transcript_.update(scratch_.span());
        queue({scratch_.data(), scratch_.size(), detail::handshake_record, false, false});
        if (!hello.session.empty()) queue({compatibility_ccs.data(), 1, detail::change_cipher_spec, false, false});
        state_ = state::wait_second_hello;
    }

    void respond(view message, const detail::client_hello& hello, bool retry) noexcept {
        const auto& id = *config_->identity.native();
        if (!hello.alpn.empty() && !config_->alpn.empty()) {
            selected_alpn_ = detail::select_alpn(hello.alpn, config_->alpn);
            if (selected_alpn_ < 0) return fail(errc::no_application_protocol);
        }
        transcript_.update(message);
        detail::digest random{}, public_key{};
        detail::secret<> scalar{}, shared{};
        if (!config_->random(std::as_writable_bytes(std::span(random))) ||
            !config_->random(std::as_writable_bytes(std::span(scalar))))
            return fail(errc::entropy_unavailable);
        public_key = detail::x25519(scalar, detail::digest{9});
        shared = {detail::x25519(scalar, hello.share.first<32>())};
        if (detail::equal_secret(shared, detail::zeros)) return fail(errc::illegal_parameter);

        scratch_.clear();
        const auto hello_at = scratch_.size();
        if (!server_hello(hello.session, random, public_key)) return fail(errc::internal_error);
        const auto hello_size = scratch_.size() - hello_at;
        transcript_.update(view(scratch_.data() + hello_at, hello_size));

        // Key schedule (RFC 8446 §7.1).
        const auto empty = detail::hash();
        const detail::secret<> early{detail::hmac(detail::zeros, {detail::zeros})};
        const detail::secret<> derived{detail::expand_label(early, "derived", empty)};
        const detail::secret<> handshake_secret{detail::hmac(derived, {shared})};
        const auto after_hello = transcript_.result();
        const detail::secret<> client_handshake{detail::expand_label(handshake_secret, "c hs traffic", after_hello)};
        const detail::secret<> server_handshake{detail::expand_label(handshake_secret, "s hs traffic", after_hello)};
        read_.install(client_handshake);
        write_.install(server_handshake);

        // EncryptedExtensions
        const auto extensions_at = scratch_.size();
        {
            const auto protocol = alpn();
            const std::size_t alpn_size = protocol.empty() ? 0 : 2 + 2 + 2 + 1 + protocol.size();
            scratch_.put(8, 1);
            scratch_.put(2 + alpn_size, 3);
            scratch_.put(alpn_size, 2);
            if (!protocol.empty()) {
                scratch_.put(16, 2);                   // application_layer_protocol_negotiation
                scratch_.put(2 + 1 + protocol.size(), 2);
                scratch_.put(1 + protocol.size(), 2);  // ProtocolNameList
                scratch_.vector(detail::bytes(protocol), 1);
            }
        }
        const auto extensions_size = scratch_.size() - extensions_at;
        transcript_.update(view(scratch_.data() + extensions_at, extensions_size));
        transcript_.update(id.certificate_message);

        // CertificateVerify (RFC 8446 §4.4.3)
        const auto verify_at = scratch_.size();
        {
            detail::sha256 content;
            std::array<byte, 64> spaces;
            spaces.fill(0x20);
            content.update(spaces);
            content.update(detail::bytes("TLS 1.3, server CertificateVerify"));
            content.update(std::array<byte, 1>{0});
            content.update(transcript_.result());
            const auto signature = detail::sign(id.key, content.result());
            scratch_.put(15, 1);
            scratch_.put(4 + signature.size, 3);
            scratch_.put(detail::signature_scheme, 2);
            scratch_.vector(signature.span(), 2);
        }
        const auto verify_size = scratch_.size() - verify_at;
        transcript_.update(view(scratch_.data() + verify_at, verify_size));

        // Finished
        const auto finished_at = scratch_.size();
        {
            const detail::secret<> finished_key{detail::expand_label(server_handshake, "finished")};
            scratch_.put(20, 1);
            scratch_.put(32, 3);
            scratch_.append(detail::hmac(finished_key, {transcript_.result()}));
        }
        transcript_.update(view(scratch_.data() + finished_at, 4 + 32));
        if (!scratch_.ok()) return fail(errc::internal_error);

        const detail::secret<> master_salt{detail::expand_label(handshake_secret, "derived", empty)};
        const detail::secret<> master{detail::hmac(master_salt, {detail::zeros})};
        const auto after_finished = transcript_.result();
        read_secret_ = {detail::expand_label(master, "c ap traffic", after_finished)};
        write_secret_ = {detail::expand_label(master, "s ap traffic", after_finished)};
        const detail::secret<> client_finished_key{detail::expand_label(client_handshake, "finished")};
        expected_finished_ = {detail::hmac(client_finished_key, {after_finished})};

        queue({scratch_.data() + hello_at, hello_size, detail::handshake_record, false, false});
        if (!retry && !hello.session.empty()) queue({compatibility_ccs.data(), 1, detail::change_cipher_spec, false, false});
        queue({scratch_.data() + extensions_at, extensions_size, detail::handshake_record, true, false});
        queue({id.certificate_message.data(), id.certificate_message.size(), detail::handshake_record, true, false});
        queue({scratch_.data() + verify_at, verify_size, detail::handshake_record, true, false});
        queue({scratch_.data() + finished_at, 4 + 32, detail::handshake_record, true, true});
        state_ = state::wait_finished;
    }

    bool server_hello(view session, view random, view public_key) noexcept {
        // ServerHello, or a HelloRetryRequest when public_key is empty (RFC 8446 §4.1.3, §4.1.4).
        const std::size_t key_share = public_key.empty() ? 2 : 2 + 2 + public_key.size();
        const std::size_t extensions = 4 + 2 + 4 + key_share;
        const std::size_t body = 2 + 32 + 1 + session.size() + 2 + 1 + 2 + extensions;
        scratch_.put(2, 1);
        scratch_.put(body, 3);
        scratch_.put(0x0303, 2);
        scratch_.append(random);
        scratch_.vector(session, 1);
        scratch_.put(detail::suite, 2);
        scratch_.put(0, 1);
        scratch_.put(extensions, 2);
        scratch_.put(43, 2); // supported_versions: TLS 1.3
        scratch_.put(2, 2);
        scratch_.put(0x0304, 2);
        scratch_.put(51, 2); // key_share
        scratch_.put(key_share, 2);
        scratch_.put(detail::group, 2);
        if (!public_key.empty()) scratch_.vector(public_key, 2);
        return scratch_.ok();
    }

    void on_finished(view message) noexcept {
        detail::reader r{message};
        if (r.number(1) != 20) return fail(errc::unexpected_message);
        const auto verification = r.vector(3);
        if (!r.end()) return fail(errc::decode_error);
        if (!detail::equal_secret(expected_finished_, verification)) return fail(errc::decrypt_error);
        read_.install(read_secret_);
        state_ = state::established;
    }

    // ---- output

    void queue(segment s) noexcept { flight_[flight_count_++] = s; }

    // Writes one record with `body` at the end of the output; false if there is no room.
    bool seal_record(byte type, view body) noexcept {
        const auto need = detail::record_header + body.size() + (write_encrypted_ ? detail::record_overhead : 0);
        if (output_capacity - out_end_ < need) return false;
        auto record = std::span(out_).subspan(out_end_);
        std::ranges::copy(body, record.begin() + detail::record_header);
        if (write_encrypted_) {
            std::size_t size = 0;
            if (auto e = write_.seal(type, record, body.size(), size); e != detail::no_error) {
                fail(e, false);
                return false;
            }
        } else {
            record[0] = type;
            record[1] = 3;
            record[2] = 3;
            record[3] = static_cast<byte>(body.size() >> 8);
            record[4] = static_cast<byte>(body.size());
        }
        out_end_ += need;
        return true;
    }

    void fill_output() noexcept {
        while (flight_index_ != flight_count_ && state_ != state::failed) {
            const auto& s = flight_[flight_index_];
            const auto chunk = std::min(s.size - flight_offset_, detail::max_plaintext);
            write_encrypted_ = s.encrypted;
            if (!seal_record(s.type, view(s.data + flight_offset_, chunk))) break;
            flight_offset_ += chunk;
            if (flight_offset_ != s.size) continue;
            if (s.install_application_keys) write_.install(write_secret_);
            ++flight_index_;
            flight_offset_ = 0;
        }
        if (flight_index_ == flight_count_) flight_count_ = flight_index_ = 0;
        if (pending_alert_) {
            const std::array<byte, 2> body{static_cast<byte>(*pending_alert_ == 0 ? 1 : 2), *pending_alert_};
            if (seal_record(detail::alert, body)) {
                pending_alert_.reset();
                close_written_ = true;
            }
        } else if (close_queued_ && !close_written_ && state_ != state::failed && flight_count_ == 0) {
            if (seal_record(detail::alert, std::array<byte, 2>{1, 0})) close_written_ = true;
        }
    }

    static constexpr std::array<byte, 1> compatibility_ccs{1};

    std::shared_ptr<const engine_config> config_;
    state state_ = state::wait_hello;
    errc error_ = detail::no_error;
    bool eof_ = false;
    bool peer_closed_ = false;
    bool close_queued_ = false;
    bool close_written_ = false;
    bool update_requested_ = false;
    bool write_encrypted_ = false;
    int selected_alpn_ = -1;
    std::optional<byte> pending_alert_;
    unsigned skipped_ = 0;
    std::size_t early_skip_ = 0;

    detail::sha256 transcript_;
    detail::digest first_invariant_{};
    detail::traffic read_, write_;
    detail::secret<> read_secret_{}, write_secret_{}, expected_finished_{};

    std::array<segment, 6> flight_{};
    std::size_t flight_count_ = 0, flight_index_ = 0, flight_offset_ = 0;
    detail::bounded_buffer<1024> scratch_;

    std::array<byte, 5> update_{};
    std::size_t update_size_ = 0;
    std::array<byte, max_handshake_message> hs_{};
    std::size_t hs_size_ = 0;

    std::array<byte, input_capacity> in_{};
    std::size_t in_begin_ = 0, in_end_ = 0, app_begin_ = 0, app_end_ = 0;
    std::array<byte, output_capacity> out_{};
    std::size_t out_begin_ = 0, out_end_ = 0;
};

static_assert(engine<server_engine>);

} // namespace stdnet::inline STDNET_CONFIG_NAMESPACE::tls
