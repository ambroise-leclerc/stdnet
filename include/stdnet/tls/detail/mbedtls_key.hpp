// SPDX-License-Identifier: Apache-2.0 WITH LLVM-exception
// [net.tls] -- the decryption of an encrypted PKCS#8 key with mbedTLS (#52). Included by
// credentials.hpp when mbedTLS is the configured engine (called directly, whatever the
// initialisation order), and by mbedtls.hpp.
#pragma once

#include "wire.hpp"

#include <mbedtls/pk.h>
#include <psa/crypto.h>

#include <string_view>
#include <vector>

namespace stdnet::inline STDNET_CONFIG_NAMESPACE::tls::detail {

// An encrypted PKCS#8 key (#52, PBES2), decrypted by mbedTLS's parser and written back as SEC 1
// or PKCS#1; registered for tls::credentials::from_pem when this header is included (unless the
// OpenSSL engine's header registered its own first).
inline bool mbedtls_decrypt_key(view encrypted, std::string_view passphrase, std::vector<byte>& out) {
    mbedtls_pk_context key;
    mbedtls_pk_init(&key);
    const auto random = [](void*, unsigned char* data, std::size_t size) {
        return psa_generate_random(data, size) == PSA_SUCCESS ? 0 : MBEDTLS_ERR_PK_BAD_INPUT_DATA;
    };
    if (psa_crypto_init() != PSA_SUCCESS ||
        mbedtls_pk_parse_key(&key, encrypted.data(), encrypted.size(), reinterpret_cast<const unsigned char*>(passphrase.data()),
                             passphrase.size(), random, nullptr) != 0) {
        mbedtls_pk_free(&key);
        return false;
    }
    std::vector<byte> buffer;
    bool ok = false;
#if defined(__cpp_exceptions) || defined(_CPPUNWIND)
    try {
#endif
        buffer.resize(8192); // an RSA-8192 key in PKCS#1 fits
        const int size = mbedtls_pk_write_key_der(&key, buffer.data(), buffer.size());
        if (size > 0) { // written at the end of the buffer
            out.assign(buffer.end() - size, buffer.end());
            ok = true;
        }
#if defined(__cpp_exceptions) || defined(_CPPUNWIND)
    } catch (...) { // an allocation failure (without exceptions, as on a part, it ends the program)
    }
#endif
    wipe(buffer.data(), buffer.size());
    mbedtls_pk_free(&key);
    return ok;
}
} // namespace stdnet::inline STDNET_CONFIG_NAMESPACE::tls::detail
