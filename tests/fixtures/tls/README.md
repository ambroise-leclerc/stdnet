Public test identity (ECDSA P-256) for `localhost` and `127.0.0.1`, taken from WebFront's TLS
fixtures. The unencrypted key is committed on purpose so that the tests are repeatable: never
use it outside tests. `key.pem` (PKCS#8) and `key-sec1.pem` (SEC 1) encode the same key.

`other-cert.pem` / `other-key.pem` are a second, unrelated P-256 identity (`other.test`), used by the
client tests for a pin that does not match the server.

`ca-cert.pem` is a test root (P-256, `stdnet test CA`, valid for 100 years) and
`ca-leaf-cert.pem` / `ca-leaf-key.pem` an identity it issued for `localhost` and `127.0.0.1`, used
by the Web PKI tests of the OpenSSL and mbedTLS engines (#33 phase 3). The root's key was
discarded after signing.
