// SPDX-License-Identifier: Apache-2.0 WITH LLVM-exception
// [net.tls] -- the decryption of an encrypted PKCS#8 key with OpenSSL (#52). Included by
// credentials.hpp when OpenSSL is the configured engine (called directly, whatever the
// initialisation order), and by openssl.hpp.
#pragma once

#include "wire.hpp"

#include <openssl/err.h>
#include <openssl/pkcs12.h>
#include <openssl/x509.h>

#include <string_view>
#include <vector>

namespace stdnet::inline STDNET_CONFIG_NAMESPACE::tls::detail {

// An encrypted PKCS#8 key (#52, PBES2 and the older schemes OpenSSL reads), decrypted into its
// PrivateKeyInfo; registered for tls::credentials::from_pem when this header is included.
inline bool openssl_decrypt_key(view encrypted, std::string_view passphrase, std::vector<byte>& out) {
    if (passphrase.size() > 1024) return false;
    const auto* p = encrypted.data();
    X509_SIG* sealed = d2i_X509_SIG(nullptr, &p, static_cast<long>(encrypted.size()));
    if (!sealed) return false;
    PKCS8_PRIV_KEY_INFO* info = PKCS8_decrypt(sealed, passphrase.data(), static_cast<int>(passphrase.size()));
    X509_SIG_free(sealed);
    if (!info) {
        ERR_clear_error();
        return false;
    }
    unsigned char* der = nullptr;
    const int size = i2d_PKCS8_PRIV_KEY_INFO(info, &der);
    PKCS8_PRIV_KEY_INFO_free(info);
    if (size <= 0) return false;
    bool ok = true;
    try {
        out.assign(der, der + size);
    } catch (...) {
        ok = false;
    }
    OPENSSL_clear_free(der, static_cast<std::size_t>(size));
    return ok;
}
} // namespace stdnet::inline STDNET_CONFIG_NAMESPACE::tls::detail
