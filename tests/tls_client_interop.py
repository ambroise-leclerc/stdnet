"""TLS client interoperability (#33 phase 2): tests/tls_client.cpp against `openssl s_server`.

usage: tls_client_interop.py <tls_client> <openssl> <fixtures> taps|stream
"""
import os
import socket
import subprocess
import sys
import tempfile
import time
from pathlib import Path


def fail(message):
    raise SystemExit(f"FAILED: {message}")


def free_port():
    with socket.socket(socket.AF_INET6 if socket.has_ipv6 else socket.AF_INET) as s:
        s.bind(("", 0))
        return s.getsockname()[1]


class Server:
    """An `openssl s_server` for one test case, listening on every address (IPv4 and IPv6)."""

    def __init__(self, openssl, fixtures, options, cwd=None, identity=("cert.pem", "key.pem")):
        self.port = free_port()
        self.process = subprocess.Popen(
            [openssl, "s_server", "-accept", str(self.port), "-cert", str(fixtures / identity[0]),
             "-key", str(fixtures / identity[1]), *options],
            stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, cwd=cwd)
        deadline = time.monotonic() + 10
        while time.monotonic() < deadline:  # ready once it accepts
            try:
                socket.create_connection(("localhost", self.port), timeout=1).close()
                return
            except OSError:
                time.sleep(0.05)
        self.process.kill()
        fail(f"s_server did not start: {self.process.communicate()[0]!r}")

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        self.process.kill()
        self.output = self.process.communicate()[0]


def run_client(program, mode, port, pin, alpn="-", path="/", identity=()):
    return subprocess.run([program, mode, "localhost", str(port), str(pin), alpn, path, *map(str, identity)],
                          capture_output=True, timeout=30)


def expect_ok(result, what, needle):
    if result.returncode != 0 or needle not in result.stdout:
        fail(f"{what}: exit {result.returncode}, {result.stdout[-1500:]!r}, {result.stderr[-1500:]!r}")


def expect_error(result, what, needle):
    if result.returncode != 1 or needle not in result.stderr:
        fail(f"{what}: expected {needle!r}, exit {result.returncode}, {result.stdout[-500:]!r}, {result.stderr[-1500:]!r}")


def main():
    program, openssl, fixtures, mode = sys.argv[1:5]
    engine = sys.argv[5] if len(sys.argv) > 5 else "builtin"  # STDNET_TLS_ENGINE
    fixtures = Path(fixtures)
    pin = fixtures / "cert.pem"
    tls13 = ["-tls1_3", "-ciphersuites", "TLS_CHACHA20_POLY1305_SHA256"]

    # Status page (-www), session tickets after the handshake, ALPN, no ALPN.
    with Server(openssl, fixtures, [*tls13, "-www", "-alpn", "http/1.1"]) as server:
        result = run_client(program, mode, server.port, pin, "http/1.1")
        expect_ok(result, "basic exchange", b"HTTP/1.0 200 ok")
        if b"alpn: http/1.1\n" not in result.stdout:
            fail(f"ALPN not negotiated: {result.stdout[:200]!r}")
        if b"TLS_CHACHA20_POLY1305_SHA256" not in result.stdout:
            fail("the status page does not show the suite")
        expect_ok(run_client(program, mode, server.port, pin), "no ALPN", b"HTTP/1.0 200 ok")

    # A one MiB file (-HTTP serves the files of its working directory): many records.
    with tempfile.TemporaryDirectory() as directory:
        payload = os.urandom(1 << 20)
        (Path(directory) / "big").write_bytes(payload)
        with Server(openssl, fixtures, [*tls13, "-HTTP"], cwd=directory) as server:
            result = run_client(program, mode, server.port, pin, path="/big")
            # s_server -HTTP sends the file as is, without a response head.
            if result.returncode != 0 or result.stdout != b"alpn: \n" + payload:
                fail(f"1 MiB download: exit {result.returncode}, {len(result.stdout)} bytes, {result.stderr[-1500:]!r}")

    # A HelloRetryRequest cannot be obtained from s_server here: the client offers only x25519,
    # with its key share, and `-stateless` does not work over TCP (OpenSSL's own s_client fails).
    # tests/test_tls.cpp answers a HelloRetryRequest with a cookie at the engine level.

    # CertificateRequest (-verify asks, does not require): the client answers with no certificate.
    with Server(openssl, fixtures, [*tls13, "-www", "-verify", "1"]) as server:
        expect_ok(run_client(program, mode, server.port, pin), "CertificateRequest", b"HTTP/1.0 200 ok")

    # A client certificate (#47): s_server requires one (-Verify) and trusts the self-signed
    # other-cert; the identity challenge is asked once and presents it.
    identity = (fixtures / "other-cert.pem", fixtures / "other-key.pem")
    requiring = [*tls13, "-www", "-Verify", "1", "-verify_return_error", "-CAfile", str(fixtures / "other-cert.pem")]
    with Server(openssl, fixtures, requiring) as server:
        result = run_client(program, mode, server.port, pin, identity=identity)
        if engine == "mbedtls":  # no identity challenge with mbedTLS: refused before connecting
            if result.returncode == 0:
                fail("client certificate: mbedTLS accepted an identity challenge")
        else:
            expect_ok(result, "client certificate", b"HTTP/1.0 200 ok")
            if b"identity asked: 1" not in result.stdout:
                fail(f"client certificate: the challenge was not asked once: {result.stdout[:200]!r}")
    # Required, and the client has none to present: the handshake fails.
    with Server(openssl, fixtures, requiring) as server:
        if run_client(program, mode, server.port, pin).returncode == 0:
            fail("a required client certificate: the handshake succeeded without one")

    # An RSA server (#51): RSA-PSS CertificateVerify, pinned on its RSA key, for every engine.
    with Server(openssl, fixtures, [*tls13, "-www"], identity=("rsa-cert.pem", "rsa-key.pem")) as server:
        expect_ok(run_client(program, mode, server.port, fixtures / "rsa-cert.pem"), "RSA server", b"HTTP/1.0 200 ok")
    with Server(openssl, fixtures, [*tls13, "-www"], identity=("rsa-cert.pem", "rsa-key.pem")) as server:
        expect_error(run_client(program, mode, server.port, pin), "RSA server, ECDSA pin", b"unknown_ca")

    # A server with secp256r1 only (#51): a client whose first share is X25519 retries with P-256.
    with Server(openssl, fixtures, [*tls13, "-groups", "P-256", "-www"]) as server:
        expect_ok(run_client(program, mode, server.port, pin), "secp256r1 server", b"HTTP/1.0 200 ok")

    # A pin of another key: the server is refused (unknown_ca) before any data is sent.
    with Server(openssl, fixtures, [*tls13, "-www"]) as server:
        expect_error(run_client(program, mode, server.port, fixtures / "other-cert.pem"), "wrong pin", b"unknown_ca")

    # AES-128-GCM only (every engine has it, the built-in one since #50); a server without the
    # client's suite (the built-in engine has no AES-256-GCM), or a TLS 1.2 one: refused with the
    # right alert.
    with Server(openssl, fixtures, ["-tls1_3", "-ciphersuites", "TLS_AES_128_GCM_SHA256", "-www"]) as server:
        expect_ok(run_client(program, mode, server.port, pin), "AES-128-GCM suite", b"HTTP/1.0 200 ok")
    with Server(openssl, fixtures, ["-tls1_3", "-ciphersuites", "TLS_AES_256_GCM_SHA384", "-www"]) as server:
        if engine == "builtin":
            expect_error(run_client(program, mode, server.port, pin), "no common suite", b"handshake_failure")
        else:
            expect_ok(run_client(program, mode, server.port, pin), "AES-256-GCM suite", b"HTTP/1.0 200 ok")
    with Server(openssl, fixtures, ["-tls1_2", "-www"]) as server:
        expect_error(run_client(program, mode, server.port, pin), "TLS 1.2 server", b"protocol_version")

    # ALPN without a common protocol: the server refuses (alert 120).
    with Server(openssl, fixtures, [*tls13, "-www", "-alpn", "h2"]) as server:
        expect_error(run_client(program, mode, server.port, pin, "http/1.1"), "ALPN mismatch", b"no_application_protocol")

    print(f"tls client interop ({mode}): ok")


if __name__ == "__main__":
    main()
