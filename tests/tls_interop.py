"""TLS interoperability (#33): tests/tls_server.cpp against independent OpenSSL clients.

usage: tls_interop.py <tls_server> <openssl> <fixtures> taps|stream
"""
import re
import select
import socket
import ssl
import struct
import subprocess
import sys
import threading
import time
from contextlib import ExitStack
from pathlib import Path

CCS = bytes.fromhex("140303000101")  # change_cipher_spec, RFC 8446 appendix D.4
REQUEST = b"GET / HTTP/1.1\r\nHost: localhost\r\n\r\n"
CLOSE = b"GET / HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n"


def fail(message):
    raise SystemExit(f"FAILED: {message}")


def read_exactly(source, count):
    data = b""
    while len(data) < count:
        chunk = source.recv(count - len(data))
        if not chunk:
            break
        data += chunk
    return data


def relay_with_ccs(port, copies):
    """A relay that repeats a compatibility record after each plaintext client record."""
    listener = socket.socket()
    listener.bind(("127.0.0.1", 0))
    listener.listen(1)

    def serve():
        with listener, listener.accept()[0] as client, socket.create_connection(("127.0.0.1", port), timeout=10) as server:
            def backward():
                try:
                    while chunk := server.recv(4096):
                        client.sendall(chunk)
                    client.shutdown(socket.SHUT_WR)
                except OSError:
                    pass
            threading.Thread(target=backward, daemon=True).start()
            injecting = True
            try:
                while header := read_exactly(client, 5):
                    if len(header) < 5:
                        break
                    record = header + read_exactly(client, struct.unpack(">H", header[3:])[0])
                    server.sendall(record)
                    if header[0] == 0x17:
                        injecting = False
                    elif injecting:
                        server.sendall(CCS * copies)
                server.shutdown(socket.SHUT_WR)
            except OSError:
                pass

    threading.Thread(target=serve, daemon=True).start()
    return listener.getsockname()[1]


def read_response(stream):
    head = b""
    while b"\r\n\r\n" not in head:
        chunk = stream.recv(4096)
        if not chunk:
            fail(f"connection closed in the response head: {head!r}")
        head += chunk
    head, body = head.split(b"\r\n\r\n", 1)
    length = int(re.search(rb"Content-Length: (\d+)", head).group(1))
    while len(body) < length:
        chunk = stream.recv(65536)
        if not chunk:
            fail("connection closed in the response body")
        body += chunk
    return head, body


def exercise(port, openssl, certificate, mode, engine, diagnostics):
    context = ssl.create_default_context(cafile=str(certificate))
    context.minimum_version = ssl.TLSVersion.TLSv1_3
    context.set_alpn_protocols(["h2", "http/1.1"])

    def connect(target=port):
        return context.wrap_socket(socket.create_connection(("127.0.0.1", target), timeout=10), server_hostname="127.0.0.1")

    # Keep-alive, ALPN, the negotiated suite.
    with connect() as peer:
        # The built-in engine has one suite; OpenSSL and mbedTLS negotiate the client's choice.
        if peer.version() != "TLSv1.3" or (engine == "builtin" and peer.cipher()[0] != "TLS_CHACHA20_POLY1305_SHA256"):
            fail(f"unexpected protocol {peer.version()} {peer.cipher()}")
        if peer.selected_alpn_protocol() != "http/1.1":
            fail(f"ALPN: {peer.selected_alpn_protocol()}")
        for _ in range(2):
            peer.sendall(REQUEST)
            head, body = read_response(peer)
            if not head.startswith(b"HTTP/1.1 200") or body != b"hello":
                fail(f"keep-alive response {head!r} {body!r}")
        # Large transfers in both directions (several records each way).
        peer.sendall(b"GET /big HTTP/1.1\r\nHost: x\r\n\r\n")
        if len(read_response(peer)[1]) != 1 << 20:
            fail("1 MiB download")
        upload = b"y" * 300000
        peer.sendall(b"POST /up HTTP/1.1\r\nHost: x\r\nContent-Length: %d\r\n\r\n" % len(upload) + upload)
        if read_response(peer)[1] != b"300000":
            fail("300 kB upload")
        # close_notify from the client: the server answers with its own.
        peer.unwrap()

    # secp256r1 alone (#51): every engine accepts its share at once.
    p256 = subprocess.run(
        [openssl, "s_client", "-connect", f"127.0.0.1:{port}", "-tls1_3", "-groups", "P-256",
         "-CAfile", str(certificate), "-verify_return_error", "-quiet", "-msg"],
        input=CLOSE, capture_output=True, timeout=10)
    if p256.stdout.count(b", ServerHello") != 1 or b"HTTP/1.1 200 OK" not in p256.stdout:
        fail(f"secp256r1: {p256.stdout[-2000:]!r} {p256.stderr[-2000:]!r}")

    # HelloRetryRequest: the client sends an X448 share only and the built-in engine, which has
    # X25519 and secp256r1, asks it to retry (OpenSSL accepts X448 at once; mbedTLS may retry).
    retry = subprocess.run(
        [openssl, "s_client", "-connect", f"127.0.0.1:{port}", "-tls1_3", "-groups", "X448:X25519",
         "-CAfile", str(certificate), "-verify_return_error", "-quiet", "-msg"],
        input=CLOSE, capture_output=True, timeout=10)
    hellos = retry.stdout.count(b", ServerHello")
    if (hellos != 2 if engine == "builtin" else hellos not in (1, 2)) or b"HTTP/1.1 200 OK" not in retry.stdout:
        fail(f"HelloRetryRequest: {retry.stdout[-2000:]!r} {retry.stderr[-2000:]!r}")

    # AES-128-GCM (#50): a client that offers only it gets it (every engine has it).
    aes = subprocess.run(
        [openssl, "s_client", "-connect", f"127.0.0.1:{port}", "-tls1_3", "-ciphersuites", "TLS_AES_128_GCM_SHA256",
         "-CAfile", str(certificate), "-verify_return_error", "-brief", "-ign_eof"],
        input=CLOSE, capture_output=True, timeout=10)
    if b"TLS_AES_128_GCM_SHA256" not in aes.stdout + aes.stderr or b"HTTP/1.1 200 OK" not in aes.stdout:
        fail(f"AES-128-GCM: {aes.stdout[-2000:]!r} {aes.stderr[-2000:]!r}")

    # Repeated compatibility records around the HelloRetryRequest are dropped (a property of the
    # built-in engine; OpenSSL and mbedTLS accept one).
    if engine == "builtin":
        relay = relay_with_ccs(port, 3)
        repeated = subprocess.run(
            [openssl, "s_client", "-connect", f"127.0.0.1:{relay}", "-tls1_3", "-groups", "X448:X25519",
             "-CAfile", str(certificate), "-verify_return_error", "-quiet", "-msg"],
            input=CLOSE, capture_output=True, timeout=10)
        if b"HTTP/1.1 200 OK" not in repeated.stdout:
            fail(f"repeated change_cipher_spec: {repeated.stdout[-2000:]!r} {repeated.stderr[-2000:]!r}")

    # An ALPN offer without a common protocol: fatal no_application_protocol (120).
    refused = subprocess.run(
        [openssl, "s_client", "-connect", f"127.0.0.1:{port}", "-tls1_3", "-alpn", "h2", "-msg"],
        input=b"", capture_output=True, timeout=10)
    if not re.search(rb"<<< [^\n]*Alert[^\n]*\n[ \t]+02 78\b", refused.stdout):
        fail(f"expected alert 120: {refused.stdout[-2000:]!r}")

    # The transport ends without close_notify: a truncation, reported as an error.
    with connect() as peer:
        peer.sendall(b"POST /up HTTP/1.1\r\nHost: x\r\nContent-Length: 10\r\n\r\nabc")
        time.sleep(0.1)
        peer.shutdown(socket.SHUT_RDWR)  # SSLSocket.shutdown: no close_notify
    wait_for(diagnostics, "truncated", "truncated stream")

    # A stalled handshake is closed at the deadline (1 s in this test).
    with socket.create_connection(("127.0.0.1", port), timeout=10) as stalled:
        stalled.sendall(b"\x16\x03")
        start = time.monotonic()
        if stalled.recv(1) != b"" or time.monotonic() - start > 5:
            fail("a stalled handshake should be closed at its deadline")
    if mode == "stream":  # the TAPS listener drops a failed handshake without reporting it
        wait_for(diagnostics, "timed out", "handshake timeout")

    if mode == "taps":
        # Two handshake slots, both held by stalled peers: a real client still gets through once
        # the deadline frees a slot (the others wait in the backlog), and the slots are reused.
        with ExitStack() as stack:
            for _ in range(2):
                s = stack.enter_context(socket.create_connection(("127.0.0.1", port), timeout=10))
                s.sendall(b"\x16\x03")
            start = time.monotonic()
            with connect() as peer:
                peer.sendall(CLOSE)
                if not read_response(peer)[0].startswith(b"HTTP/1.1 200"):
                    fail("connection after the handshake slots were freed")
            if time.monotonic() - start > 5:
                fail("the backlog was not served after the handshake deadline")
        for _ in range(4):
            with connect() as peer:
                peer.sendall(CLOSE)
                read_response(peer)


def wait_for(diagnostics, needle, what):
    deadline = time.monotonic() + 5
    while time.monotonic() < deadline:
        if any(needle in line for line in diagnostics):
            return
        time.sleep(0.05)
    fail(f"missing {what} diagnostic in {diagnostics!r}")


def main():
    program, openssl, fixtures, mode = sys.argv[1:5]
    engine = sys.argv[5] if len(sys.argv) > 5 else "builtin"  # STDNET_TLS_ENGINE
    fixtures = Path(fixtures)
    certificate = fixtures / "cert.pem"
    with subprocess.Popen([program, str(certificate), str(fixtures / "key.pem"), mode, "1000", "2"],
                          stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True) as server:
        diagnostics = []

        def collect():
            for line in server.stderr:
                diagnostics.append(line)
        threading.Thread(target=collect, daemon=True).start()
        try:
            port = int(server.stdout.readline())
            exercise(port, openssl, certificate, mode, engine, diagnostics)
        finally:
            server.stdin.close()
            code = server.wait(timeout=10)
            if code != 0:
                time.sleep(0.2)
                fail(f"the server exited with {code}: {''.join(diagnostics)[-6000:]}")
    print(f"tls interop ({mode}, {engine}): ok")


if __name__ == "__main__":
    main()
