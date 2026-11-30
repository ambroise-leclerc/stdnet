Public test identity (ECDSA P-256) for `localhost` and `127.0.0.1`, taken from WebFront's TLS
fixtures. The unencrypted key is committed on purpose so that the tests are repeatable: never
use it outside tests. `key.pem` (PKCS#8) and `key-sec1.pem` (SEC 1) encode the same key.

`other-cert.pem` / `other-key.pem` are a second, unrelated P-256 identity (`other.test`), used by the
client tests for a pin that does not match the server.

`ca-cert.pem` is a test root (P-256, `stdnet test CA`, valid for 100 years) and
`ca-leaf-cert.pem` / `ca-leaf-key.pem` an identity it issued for `localhost` and `127.0.0.1`, used
by the Web PKI tests of the OpenSSL and mbedTLS engines (#33 phase 3). The root's key was
discarded after signing.

`rsa-cert.pem` / `rsa-key.pem` are a self-signed RSA-2048 identity (`sha256WithRSAEncryption`, for
`localhost` and `127.0.0.1`, valid for 100 years), served by `openssl s_server` in the client
interoperability tests of the built-in engine's RSA-PSS verification (#51).

`rsa-key-pkcs1.pem` is the same RSA key as `rsa-key.pem` in PKCS#1 (`RSA PRIVATE KEY`), and
`rsa-key-encrypted.pem` / `key-encrypted.pem` are the RSA and P-256 keys as encrypted PKCS#8
(PBES2, PBKDF2 with HMAC-SHA-256, AES-256-CBC), passphrase `stdnet-test`. `ed25519-cert.pem` /
`ed25519-key.pem` are a self-signed Ed25519 identity for `localhost` and `127.0.0.1`. All are used
by the credentials tests (#52).

`wycheproof_rsa.txt` holds RSA-PSS (SHA-256, MGF1-SHA-256, 32-byte salt) and PKCS#1 v1.5 (SHA-256)
verification vectors for 2048- and 4096-bit keys, converted from Project Wycheproof
(C2SP/wycheproof, `testvectors_v1`, Apache License 2.0) by keeping each group's key and each
test's message, signature and expected result.
