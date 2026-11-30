// SPDX-License-Identifier: Apache-2.0 WITH LLVM-exception
// [net.tls] -- TLS 1.3 wire format: bounded reader, ClientHello parser, record protection.
//
// Extracted from WebFront's built-in TLS and reworked to report errors as values: a parse
// function returns the alert to send (errc), `no_error` on success. Every length is checked; the
// reader never reads past its input (fuzzed, see tests/fuzz_tls.cpp).
#pragma once

#include "../errc.hpp"
#include "aes_gcm.hpp"
#include "crypto.hpp"

#include <optional>
#include <string>
#include <utility>

namespace stdnet::inline STDNET_CONFIG_NAMESPACE::tls::detail {

// Parsing never produces close_notify, so its value doubles as "no error".
inline constexpr errc no_error = errc::close_notify;

inline constexpr unsigned suite = 0x1303;           // TLS_CHACHA20_POLY1305_SHA256
inline constexpr unsigned aes_suite = 0x1301;       // TLS_AES_128_GCM_SHA256 (#50)
inline constexpr unsigned group = 29;               // x25519
inline constexpr unsigned group_p256 = 23;          // secp256r1 (#51)
inline constexpr unsigned rsa_pss_scheme = 0x0804;  // rsa_pss_rsae_sha256 (#51)
inline constexpr unsigned rsa_pkcs1_scheme = 0x0401; // rsa_pkcs1_sha256: certificates only (#51)
inline constexpr unsigned signature_scheme = 0x0403; // ecdsa_secp256r1_sha256
inline constexpr std::size_t max_plaintext = 16384;
inline constexpr std::size_t max_ciphertext = max_plaintext + 256;
inline constexpr std::size_t record_header = 5;
inline constexpr std::size_t record_overhead = 1 + 16; // inner content type + Poly1305 tag
inline constexpr std::size_t max_credential_bytes = 256 * 1024;
inline constexpr digest zeros{};
inline constexpr digest retry_random{0xcf, 0x21, 0xad, 0x74, 0xe5, 0x9a, 0x61, 0x11, 0xbe, 0x1d, 0x8c,
                                     0x02, 0x1e, 0x65, 0xb8, 0x91, 0xc2, 0xa2, 0x11, 0x16, 0x7a, 0xbb,
                                     0x8c, 0x5e, 0x07, 0x9e, 0x09, 0xe2, 0xc8, 0xa8, 0x33, 0x9c};

enum record_type : byte { change_cipher_spec = 20, alert = 21, handshake_record = 22, application_data = 23 };

// Reads big-endian numbers and length-prefixed vectors. The first overrun makes the reader
// failed: later reads return empty views and zeros, and `ok()` stays false.
struct reader {
    view remaining;
    bool failed = false;

    view take(std::size_t length) noexcept {
        if (failed || length > remaining.size()) {
            failed = true;
            remaining = {};
            return {};
        }
        const auto value = remaining.first(length);
        remaining = remaining.subspan(length);
        return value;
    }
    unsigned number(unsigned width) noexcept {
        unsigned value = 0;
        for (auto b : take(width)) value = (value << 8) | b;
        return value;
    }
    view vector(unsigned width) noexcept { return take(number(width)); }
    bool empty() const noexcept { return remaining.empty(); }
    bool ok() const noexcept { return !failed; }
    // Requires the input to be consumed exactly.
    bool end() noexcept {
        if (!remaining.empty()) failed = true;
        return !failed;
    }
    // DER TLV with a definite length (at most three length bytes, canonical).
    view der(byte type) noexcept {
        if (number(1) != type) return fail();
        auto size = number(1);
        if (size & 128) {
            const auto width = size & 127;
            if (width == 0 || width > 3) return fail();
            size = number(width);
            if (size < (width == 1 ? 128u : 1u << (8 * (width - 1)))) return fail();
        }
        if (size > max_credential_bytes) return fail();
        return take(size);
    }

private:
    view fail() noexcept {
        failed = true;
        remaining = {};
        return {};
    }
};

// One INTEGER of a DER ECDSA-Sig-Value: positive, minimally encoded, at most 32 bytes of value.
inline bool der_scalar(view encoded, integer& out) noexcept {
    if (encoded.empty() || encoded.front() >= 128) return false;
    if (encoded.size() > 1 && encoded.front() == 0) {
        if (encoded[1] < 128) return false; // non-minimal
        encoded = encoded.subspan(1);
    }
    if (encoded.size() > 32) return false;
    digest padded{};
    std::ranges::copy(encoded, padded.begin() + static_cast<std::ptrdiff_t>(32 - encoded.size()));
    out = decode(padded);
    return true;
}

// Verifies a DER-encoded (strict) ECDSA P-256 signature of a SHA-256 digest.
inline bool verify_signature(std::span<const byte, 64> public_key, const digest& message_hash, view signature) noexcept {
    reader input{signature};
    reader sequence{input.der(0x30)};
    const auto r_der = sequence.der(2), s_der = sequence.der(2);
    if (!input.end() || !sequence.end()) return false;
    integer r, s;
    return der_scalar(r_der, r) && der_scalar(s_der, s) && verify(public_key, message_hash, r, s);
}

// Returns 1 if `value` is in the list, 0 if not, -1 if the list is malformed.
inline int contains(view list, unsigned width, unsigned value) noexcept {
    if (list.empty() || list.size() % width != 0) return -1;
    reader elements{list};
    while (!elements.empty())
        if (elements.number(width) == value) return 1;
    return 0;
}

struct client_hello {
    view session;
    view share;          // the x25519 key share, empty if not offered
    view share_p256;     // the secp256r1 key share (65 bytes), empty if not offered (#51)
    view groups;         // supported_groups
    view alpn;           // ProtocolNameList, empty if the extension is absent
    digest invariant{};  // hash of the fields a second ClientHello must repeat (RFC 8446 §4.1.2)
    unsigned share_count = 0;
    unsigned record_size_limit = 0; // RFC 8449, 0 if the extension is absent
    bool early_data = false;
    // pre_shared_key (RFC 8446 §4.2.11, #46): the identities and the binders, and the offset in
    // the message of the binders list (its length prefix), where the truncated ClientHello that the
    // binders sign ends. psk_dhe: psk_key_exchange_modes offers psk_dhe_ke.
    bool signature_algorithms = false; // the extension is present (it may not be, with a PSK: #53)
    bool ecdsa = false;                // it offers ecdsa_secp256r1_sha256, the scheme the server signs with
    view suites;      // cipher_suites, validated (#50)
    view server_name; // server_name (RFC 6066), the host_name entry, empty if absent (#49)
    view psk_identities;
    view psk_binders;
    std::size_t binders_offset = 0;
    unsigned psk_count = 0;
    bool psk_dhe = false;
};

// The identity and the binder at `index` of a parsed pre_shared_key extension.
struct offered_psk {
    view identity;
    std::uint32_t obfuscated_age = 0;
    view binder;
};
inline bool psk_at(const client_hello& hello, unsigned index, offered_psk& out) noexcept {
    reader identities{hello.psk_identities}, binders{hello.psk_binders};
    for (unsigned i = 0; i <= index; ++i) {
        out.identity = identities.vector(2);
        out.obfuscated_age = static_cast<std::uint32_t>(identities.number(4));
        out.binder = binders.vector(1);
    }
    return identities.ok() && binders.ok();
}

// Parses a ClientHello handshake message (with its 4-byte header). `retry` is true for the
// second ClientHello after a HelloRetryRequest.
inline errc parse_client_hello(view message, bool retry, client_hello& result) noexcept {
    reader header{message};
    if (header.number(1) != 1) return header.ok() ? errc::unexpected_message : errc::decode_error;
    reader hello{header.vector(3)};
    if (!header.end()) return errc::decode_error;
    const auto original = hello.remaining;
    const auto legacy_version = hello.number(2);
    if (!hello.ok()) return errc::decode_error;
    if (legacy_version != 0x0303) return errc::protocol_version;
    hello.take(32); // random
    result = {};
    result.session = hello.vector(1);
    if (result.session.size() > 32) return errc::decode_error;
    result.suites = hello.vector(2);
    const int offered_chacha = contains(result.suites, 2, suite);
    if (offered_chacha < 0) return errc::decode_error;
    const bool offered_suite = offered_chacha == 1 || contains(result.suites, 2, aes_suite) == 1;
    const auto compression = hello.vector(1);
    if (!hello.ok()) return errc::decode_error;
    if (compression.size() != 1 || compression.front() != 0) return errc::illegal_parameter;
    sha256 invariant;
    invariant.update(original.first(original.size() - hello.remaining.size()));
    reader extensions{hello.vector(2)};
    if (!hello.end()) return errc::decode_error;

    bool supports_tls13 = false, signature = false, supported_group = false;
    // Any number of extensions (tlsfuzzer sends a thousand, #53), but no type twice, known or not
    // (RFC 8446 §4.2): a filter of 1024 buckets (type mod 1024, 128 bytes); a bucket already taken
    // leads to an exact scan of the extensions before this one. The 64-bit mask answers has() for
    // the types this parser reads (all below 64).
    std::uint64_t seen = 0;
    std::array<std::uint64_t, 16> buckets{};
    const auto has = [&](unsigned kind) { return kind < 64 && ((seen >> kind) & 1) != 0; };
    const view block = extensions.remaining;
    const auto repeated = [&](unsigned kind, const byte* here) {
        reader earlier{view(block.data(), static_cast<std::size_t>(here - block.data()))};
        while (!earlier.empty()) {
            if (earlier.number(2) == kind) return true;
            earlier.vector(2);
        }
        return false;
    };
    view shares, groups;
    while (!extensions.empty()) {
        const auto encoded = extensions.remaining;
        const auto kind = extensions.number(2);
        reader extension{extensions.vector(2)};
        if (!extensions.ok()) return errc::decode_error;
        auto& bucket = buckets[(kind & 1023) / 64];
        const std::uint64_t bit = std::uint64_t{1} << (kind % 64);
        if ((bucket & bit) && repeated(kind, encoded.data())) return errc::illegal_parameter;
        bucket |= bit;
        if (kind < 64) seen |= std::uint64_t{1} << kind;
        int found = 1;
        switch (kind) {
        case 43: // supported_versions
            found = contains(extension.vector(1), 2, 0x0304);
            supports_tls13 = found == 1;
            break;
        case 13: // signature_algorithms
            found = contains(extension.vector(2), 2, signature_scheme);
            signature = found == 1;
            break;
        case 10: // supported_groups: x25519 or secp256r1 (#51)
            groups = extension.vector(2);
            found = contains(groups, 2, group);
            supported_group = found == 1 || contains(groups, 2, group_p256) == 1;
            break;
        case 51: // key_share
            shares = extension.vector(2);
            break;
        case 42: // early_data
            result.early_data = true;
            break;
        case 0: { // server_name (RFC 6066 §3): the host_name, kept for the choice of identity (#49)
            reader names{extension.vector(2)};
            if (!extension.ok() || names.empty()) return errc::decode_error;
            while (!names.empty()) {
                const auto type = names.number(1);
                const auto name = names.vector(2);
                if (!names.ok() || name.empty()) return errc::decode_error;
                if (type == 0 && result.server_name.empty()) result.server_name = name;
            }
            break;
        }
        case 45: { // psk_key_exchange_modes
            const auto modes = extension.vector(1);
            if (modes.empty()) return errc::decode_error;
            result.psk_dhe = std::ranges::find(modes, byte{1}) != modes.end(); // psk_dhe_ke
            break;
        }
        case 44: // cookie: never sent by this server
            return errc::illegal_parameter;
        case 28: // record_size_limit (RFC 8449 §4): at least 64; a larger one than 2^14 + 1 is capped
            result.record_size_limit = extension.number(2);
            if (!extension.ok()) return errc::decode_error;
            if (result.record_size_limit < 64) return errc::illegal_parameter;
            break;
        case 41: { // pre_shared_key: must be last (RFC 8446 §4.2.11)
            if (!extensions.empty()) return errc::illegal_parameter;
            result.psk_identities = extension.vector(2);
            result.binders_offset = static_cast<std::size_t>(extension.remaining.data() - message.data());
            result.psk_binders = extension.vector(2);
            if (!extension.ok() || result.psk_identities.empty() || result.psk_binders.empty()) return errc::decode_error;
            reader identities{result.psk_identities}, binders{result.psk_binders};
            while (!identities.empty()) {
                if (identities.vector(2).empty()) return errc::decode_error;
                identities.number(4); // obfuscated_ticket_age
                const auto binder = binders.vector(1);
                if (!identities.ok() || !binders.ok() || binder.size() < 32) return errc::decode_error;
                ++result.psk_count;
            }
            if (!binders.empty()) return errc::illegal_parameter; // as many binders as identities
            break;
        }
        case 16: { // application_layer_protocol_negotiation
            result.alpn = extension.vector(2);
            reader protocols{result.alpn};
            if (result.alpn.empty()) return errc::decode_error;
            while (!protocols.empty())
                if (protocols.vector(1).empty()) return errc::decode_error;
            if (!protocols.ok()) return errc::decode_error;
            break;
        }
        default: break;
        }
        if (found < 0) return errc::decode_error;
        if (kind == 43 || kind == 13 || kind == 10 || kind == 51 || kind == 42 || kind == 45 || kind == 16 || kind == 28 || kind == 41 ||
            kind == 0)
            if (!extension.end()) return errc::decode_error;
        if (kind != 51 && kind != 21 && kind != 41 && kind != 42)
            invariant.update(encoded.first(encoded.size() - extensions.remaining.size()));
    }
    if (!supports_tls13) return errc::protocol_version;
    // signature_algorithms may be left out when a PSK is offered (RFC 8446 §9.2, tlsfuzzer's
    // psk_dhe_ke, #53): the engine then requires a PSK it accepts.
    const bool has_psk = has(41);
    if ((!has(13) && !has_psk) || !has(51)) return errc::missing_extension;
    if (!offered_suite || (!signature && !has_psk) || !supported_group) return errc::handshake_failure;
    result.signature_algorithms = has(13);
    result.ecdsa = signature;
    if (has_psk && !has(45)) return errc::missing_extension;
    if (result.early_data && (retry || !has_psk)) return errc::illegal_parameter;
    reader keys{shares};
    std::size_t group_offset = 0;
    while (!keys.empty()) {
        const auto kind = keys.number(2);
        const auto key = keys.vector(2);
        if (!keys.ok()) return errc::decode_error;
        // Key shares are an ordered subsequence of supported_groups.
        while (group_offset < groups.size() && reader{groups.subspan(group_offset)}.number(2) != kind) group_offset += 2;
        if (group_offset == groups.size() || key.empty()) return errc::illegal_parameter;
        group_offset += 2;
        ++result.share_count;
        if (kind == group) {
            if (key.size() != 32 || !result.share.empty()) return errc::illegal_parameter;
            result.share = key;
        } else if (kind == group_p256) {
            if (key.size() != 65 || !result.share_p256.empty()) return errc::illegal_parameter;
            result.share_p256 = key;
        }
    }
    result.groups = groups;
    result.invariant = invariant.result();
    return no_error;
}

// Selects the first protocol of the server's preference list that the client offered
// (RFC 7301 §3.2). Returns the index in `server`, or -1.
template <class Protocols>
int select_alpn(view client_list, const Protocols& server) noexcept {
    for (std::size_t i = 0; i != server.size(); ++i) {
        reader protocols{client_list};
        while (!protocols.empty())
            if (std::ranges::equal(protocols.vector(1), bytes(server[i]))) return static_cast<int>(i);
    }
    return -1;
}

struct record_header_info {
    byte type = 0;
    std::size_t size = 0;
};

// `max_body`: the largest record body the caller can hold (a smaller one with RFC 8449).
inline errc parse_record_header(view header, bool encrypted, record_header_info& out, std::size_t max_body = max_ciphertext) noexcept {
    reader input{header};
    out.type = static_cast<byte>(input.number(1));
    const auto version = input.number(2);
    out.size = input.number(2);
    if (!input.end()) return errc::decode_error;
    // TLSPlaintext's legacy_record_version is ignored (RFC 8446 §5.1); protected records carry 0x0303.
    // An unprotected application_data record is unexpected_message (the engine says so), whatever its
    // version (tlsfuzzer's zero-length-data, #53).
    if (encrypted && out.type == application_data && version != 0x0303) return errc::protocol_version;
    const auto limit = encrypted && out.type == application_data ? max_body : std::min(max_plaintext, max_body);
    if (out.size > limit) return errc::record_overflow;
    // RFC 8446 §5.1: no zero-length Handshake or Alert fragment (unexpected_message, as protected
    // ones are by §5.4, #53). Zero-length application data is allowed: unprotected, the engine
    // refuses it as unexpected_message (tlsfuzzer's zero-length-data); protected, it cannot hold a
    // tag (decode_error).
    if (out.size == 0 && (out.type == handshake_record || out.type == alert)) return errc::unexpected_message;
    if ((out.size == 0 && encrypted) || (encrypted && out.type == application_data && out.size < record_overhead))
        return errc::decode_error;
    return no_error;
}

inline bool record_nonce(nonce& iv, std::uint64_t sequence) noexcept {
    if (sequence == UINT64_MAX) return false;
    for (unsigned i = 0; i != 8; ++i) iv[11 - i] ^= static_cast<byte>(sequence >> (8 * i));
    return true;
}

// One direction of record protection (RFC 8446 §5.2) with TLS_CHACHA20_POLY1305_SHA256 or
// TLS_AES_128_GCM_SHA256 (#50): the suite is chosen once, before the first key is installed.
class traffic {
public:
    void use_suite(unsigned s) noexcept { suite_ = s; }
    unsigned suite_code() const noexcept { return suite_; }

    void install(view secret_value) noexcept {
        if (suite_ == aes_suite) {
            const secret<> k{expand_label(secret_value, "key", {}, 16)};
            aes_.emplace(std::span<const byte, 16>(k.data(), 16));
        } else {
            key_ = {expand_label(secret_value, "key")};
        }
        const secret<> expanded{expand_label(secret_value, "iv", {}, 12)};
        std::ranges::copy(view(expanded).first(12), iv_.begin());
        sequence_ = 0;
    }

    // `record` holds 5 header bytes then `size` bytes of plaintext, with room for the inner type
    // and the tag after them. Writes the protected record in place; returns its size.
    errc seal(byte type, std::span<byte> record, std::size_t size, std::size_t& out_size) noexcept {
        if (size > max_plaintext || record.size() < record_header + size + record_overhead) return errc::internal_error;
        auto iv = iv_;
        if (!record_nonce(iv, sequence_)) return errc::sequence_exhausted;
        ++sequence_;
        const auto length = size + record_overhead;
        record[0] = application_data;
        record[1] = record[2] = 3;
        record[3] = static_cast<byte>(length >> 8);
        record[4] = static_cast<byte>(length);
        record[record_header + size] = type;
        auto payload = record.subspan(record_header, size + 1);
        if (suite_ == aes_suite) {
            const auto t = aes_->seal(iv, view(record).first(record_header), payload);
            std::ranges::copy(t, record.begin() + static_cast<std::ptrdiff_t>(record_header + size + 1));
        } else {
            chacha_xor(key_, iv, payload);
            const auto t = poly_tag(key_, iv, view(record).first(record_header), payload);
            std::ranges::copy(t, record.begin() + static_cast<std::ptrdiff_t>(record_header + size + 1));
        }
        out_size = record_header + length;
        return no_error;
    }

    // Authenticates and decrypts `payload` (the record body) in place. On success, the plaintext
    // is payload[0, size) and `type` its inner content type. `limit`: the largest content this
    // side accepts (its record_size_limit minus one, RFC 8449).
    errc open(view header, std::span<byte> payload, byte& type, std::size_t& size, std::size_t limit = max_plaintext) noexcept {
        if (payload.size() < record_overhead) return errc::decode_error;
        auto iv = iv_;
        if (!record_nonce(iv, sequence_)) return errc::sequence_exhausted;
        const auto length = payload.size() - 16;
        // The whole TLSInnerPlaintext (content, type and padding) is at most the limit plus one:
        // 2^14 + 1 (RFC 8446 §5.4), or an advertised record_size_limit (RFC 8449 §4). tlsfuzzer's
        // record-layer-limits checks it (#53).
        if (length > limit + 1) return errc::record_overflow;
        const auto ciphertext = payload.first(length);
        if (suite_ == aes_suite) {
            if (!aes_->open(iv, header, ciphertext, view(payload).subspan(length))) return errc::bad_record_mac;
        } else {
            const auto expected = poly_tag(key_, iv, header, ciphertext);
            if (!equal_secret(expected, view(payload).subspan(length))) return errc::bad_record_mac;
            chacha_xor(key_, iv, ciphertext);
        }
        ++sequence_;
        // The content type is the last non-zero byte. The whole record is scanned, whatever the
        // padding: the time depends on the record's length only, not on the length of its padding
        // (RFC 8446 §5.4, implementation note; the padding hides the content's length).
        std::size_t found = 0, position = 0;
        byte inner = 0;
        for (std::size_t i = 0; i != length; ++i) {
            const std::size_t mask = std::size_t{0} - ((unsigned{payload[i]} + 0xffu) >> 8); // payload[i] != 0
            position ^= (position ^ i) & mask;
            inner = static_cast<byte>(inner ^ ((inner ^ payload[i]) & mask));
            found |= mask;
        }
        // The content type and the length of the content are handed to the record layer: public.
        STDNET_TLS_DECLASSIFY(&found, sizeof(found));
        STDNET_TLS_DECLASSIFY(&inner, sizeof(inner));
        STDNET_TLS_DECLASSIFY(&position, sizeof(position));
        if (found == 0) return errc::unexpected_message; // no inner content type
        if (position > limit) return errc::record_overflow;
        type = inner;
        size = position;
        return no_error;
    }

    // RFC 8446 §5.5: AES-GCM keeps its confidentiality bound for about 2^24.5 full-size records per
    // key; the sender updates its keys (KeyUpdate) after 2^24. ChaCha20-Poly1305's bound is beyond
    // the 64-bit sequence number.
    static constexpr std::uint64_t aes_record_limit = std::uint64_t{1} << 24;
    bool needs_update() const noexcept { return suite_ == aes_suite && sequence_ >= aes_record_limit; }
    // The records protected with the current key (tests skip ahead with advance()).
    std::uint64_t sequence() const noexcept { return sequence_; }
    void advance(std::uint64_t records) noexcept { sequence_ += records; }

private:
    unsigned suite_ = suite;
    secret<> key_{};
    std::optional<aes128_gcm> aes_; // the key schedule, in place (no allocation)
    nonce iv_{};
    std::uint64_t sequence_ = 0;
};

} // namespace stdnet::inline STDNET_CONFIG_NAMESPACE::tls::detail
