Public test identity (ECDSA P-256) for `localhost` and `127.0.0.1`, taken from WebFront's TLS
fixtures. The unencrypted key is committed on purpose so that the tests are repeatable: never
use it outside tests. `key.pem` (PKCS#8) and `key-sec1.pem` (SEC 1) encode the same key.

`other-cert.pem` / `other-key.pem` are a second, unrelated P-256 identity (`other.test`), used by the
client tests for a pin that does not match the server.
