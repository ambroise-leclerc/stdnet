Public test identity (ECDSA P-256) for `localhost` and `127.0.0.1`, taken from WebFront's TLS
fixtures. The unencrypted key is committed on purpose so that the tests are repeatable: never
use it outside tests. `key.pem` (PKCS#8) and `key-sec1.pem` (SEC 1) encode the same key.
