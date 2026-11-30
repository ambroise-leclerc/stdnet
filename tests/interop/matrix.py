#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0 WITH LLVM-exception
"""Interoperability matrix of the built-in TLS engine (#53).

The built-in server (tests/tls_server.cpp) against each peer's TLS 1.3 client, and the built-in
client (tests/tls_client.cpp) against each peer's TLS 1.3 server, for every suite and group the
peer lets a command line choose. The peer restricts itself to one suite and one group, so the
combination is what the handshake negotiates; stdnet's programs keep their defaults (both suites,
both groups, ECDSA P-256 and RSA-PSS).

  matrix.py --server build/tests/stdnet_tls_server --client build/tests/stdnet_tls_client
            --fixtures tests/fixtures/tls --peers go,gnutls,... [--go-peer PATH] [--markdown FILE]

Each peer's tools are found on PATH or given by option. A peer whose tools are missing is reported
as skipped (and fails the run when --require lists it). Exit status 1 if a combination fails that
is not in EXPECTED_FAILURES.
"""
import argparse
import os
import shutil
import socket
import subprocess
import sys
import tempfile
import time
from pathlib import Path

SUITES = ["chacha20", "aes128"]
GROUPS = ["x25519", "p256"]
REQUEST = b"GET / HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n"

# (peer, direction, suite, group) -> why it is expected to fail. Empty: every combination passes.
EXPECTED_FAILURES = {}


def free_port():
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def listening(port):
    """Whether a socket listens on port, read from /proc/net (Linux) without connecting: some example
    servers (wolfSSL's) take a probe connection for their client and exit when it fails. None when
    /proc/net is not there."""
    tables = [Path("/proc/net/tcp"), Path("/proc/net/tcp6")]
    if not any(t.exists() for t in tables):
        return None
    for table in tables:
        try:
            rows = table.read_text().splitlines()[1:]
        except OSError:
            continue
        for row in rows:
            fields = row.split()
            if len(fields) > 3 and fields[3] == "0A" and int(fields[1].rsplit(":", 1)[1], 16) == port:
                return True
    return False


def wait_for_port(port, process, timeout=15):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if process.poll() is not None:
            return False
        state = listening(port)
        if state:
            return True
        if state is None:
            try:
                socket.create_connection(("127.0.0.1", port), timeout=1).close()
                return True
            except OSError:
                pass
        time.sleep(0.1)
    return False


def make_identity(args):
    """A test CA and a localhost certificate it issued (ECDSA P-256), in the work directory: rustls
    (webpki) refuses a CA certificate as an end entity, as the self-signed fixture is. The peers
    trust ca.pem; the built-in client pins cert.pem."""
    out = Path(args.work) / "identity"
    out.mkdir()
    ssl = lambda *a: subprocess.run([args.openssl, *a], check=True, capture_output=True, cwd=out)
    ssl("req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256", "-nodes", "-keyout", "ca-key.pem",
        "-out", "ca.pem", "-subj", "/CN=stdnet interop CA", "-days", "7",
        "-addext", "basicConstraints=critical,CA:TRUE", "-addext", "keyUsage=critical,keyCertSign")
    ssl("req", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256", "-nodes", "-keyout", "key.pem", "-out", "leaf.csr",
        "-subj", "/CN=localhost")
    (out / "leaf.ext").write_text("basicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature\n"
                                  "extendedKeyUsage=serverAuth,clientAuth\nsubjectAltName=DNS:localhost,IP:127.0.0.1\n")
    ssl("x509", "-req", "-in", "leaf.csr", "-CA", "ca.pem", "-CAkey", "ca-key.pem", "-CAcreateserial", "-days", "7",
        "-extfile", "leaf.ext", "-out", "cert.pem")
    return out


class Peer:
    """A TLS implementation: its client and server commands for one suite and one group."""
    name = ""
    suites = SUITES  # those its command line can select; None: not selectable (the peer chooses)
    groups = GROUPS

    # The peer's server ends without close_notify: the built-in client then reports the truncation
    # after the response ("[no close_notify]"), which passes for this peer only.
    closes_without_notify = False
    # The peer's client does not exit after the response: a timeout after a complete response
    # passes for this peer only, and the report says so.
    lingers = False

    def __init__(self, args):
        self.args = args
        self.fixtures = Path(args.identity)  # cert.pem and key.pem, issued by ca.pem
        self.ca = self.fixtures / "ca.pem"

    def available(self):
        return True

    def client(self, port, suite, group):
        """(command, standard input) of a client that GETs / from 127.0.0.1:port, trusting ca.pem."""
        raise NotImplementedError

    def server(self, port, suite, group):
        """The command of a server on 127.0.0.1:port with cert.pem / key.pem answering HTTP 200."""
        raise NotImplementedError

    def client_succeeded(self, result):
        return result.returncode == 0 and b"200" in result.stdout

    def cwd(self):
        """The working directory of the peer's programs (None: the current one)."""
        return None


class GoPeer(Peer):
    name = "Go crypto/tls"
    suites = None  # Go does not let TLS 1.3 suites be chosen

    def available(self):
        return bool(self.args.go_peer) and Path(self.args.go_peer).exists()

    def client(self, port, suite, group):
        return [self.args.go_peer, "-mode", "client", "-addr", f"127.0.0.1:{port}", "-ca", str(self.ca),
                *(["-group", group] if group else [])], b""

    def server(self, port, suite, group):
        return [self.args.go_peer, "-mode", "server", "-addr", f"127.0.0.1:{port}", "-cert", str(self.fixtures / "cert.pem"),
                "-key", str(self.fixtures / "key.pem"), *(["-group", group] if group else [])]


class GnuTLSPeer(Peer):
    name = "GnuTLS"
    CIPHERS = {"chacha20": "CHACHA20-POLY1305", "aes128": "AES-128-GCM"}
    GROUPS_ = {"x25519": "GROUP-X25519", "p256": "GROUP-SECP256R1"}

    def available(self):
        return shutil.which("gnutls-cli") and shutil.which("gnutls-serv")

    def priority(self, suite, group):
        p = "NORMAL:-VERS-ALL:+VERS-TLS1.3"
        if suite:
            p += f":-CIPHER-ALL:+{self.CIPHERS[suite]}"
        if group:
            p += f":-GROUP-ALL:+{self.GROUPS_[group]}"
        return p

    def client(self, port, suite, group):
        return ["gnutls-cli", "--port", str(port), "--x509cafile", str(self.ca),
                "--verify-hostname", "localhost", "--priority", self.priority(suite, group), "127.0.0.1"], REQUEST

    def server(self, port, suite, group):
        return ["gnutls-serv", "--http", "--port", str(port), "--x509certfile", str(self.fixtures / "cert.pem"),
                "--x509keyfile", str(self.fixtures / "key.pem"), "--priority", self.priority(suite, group)]


class BoringSSLPeer(Peer):
    name = "BoringSSL"
    suites = None  # bssl does not choose TLS 1.3 suites
    closes_without_notify = True  # bssl server -www
    CURVES = {"x25519": "X25519", "p256": "P-256"}

    def available(self):
        return bool(self.args.bssl) and Path(self.args.bssl).exists()

    def client(self, port, suite, group):
        return [self.args.bssl, "client", "-connect", f"127.0.0.1:{port}", "-server-name", "localhost",
                "-root-certs", str(self.ca), "-min-version", "tls1.3",
                *(["-curves", self.CURVES[group]] if group else [])], REQUEST

    def server(self, port, suite, group):
        # bssl server takes the key and the certificate chain in one PEM file.
        bundle = Path(self.args.work) / "bssl-identity.pem"
        bundle.write_bytes((self.fixtures / "key.pem").read_bytes() + (self.fixtures / "cert.pem").read_bytes())
        # -loop: one connection per run otherwise (and the port probe would take it).
        return [self.args.bssl, "server", "-accept", str(port), "-key", str(bundle), "-min-version", "tls1.3", "-www", "-loop",
                *(["-curves", self.CURVES[group]] if group else [])]


class WolfSSLPeer(Peer):
    name = "wolfSSL"
    CIPHERS = {"chacha20": "TLS13-CHACHA20-POLY1305-SHA256", "aes128": "TLS13-AES128-GCM-SHA256"}
    groups = None  # its example programs pick the group from the suite and the key share they send

    def available(self):
        return bool(self.args.wolfssl) and (Path(self.args.wolfssl) / "examples/client/client").exists()

    def client(self, port, suite, group):
        return [str(Path(self.args.wolfssl) / "examples/client/client"), "-h", "127.0.0.1", "-p", str(port), "-v", "4",
                "-A", str(self.ca), "-g", *(["-l", self.CIPHERS[suite]] if suite else [])], b""

    def server(self, port, suite, group):
        return [str(Path(self.args.wolfssl) / "examples/server/server"), "-p", str(port), "-v", "4", "-i", "-g", "-d",
                "-c", str(self.fixtures / "cert.pem"), "-k", str(self.fixtures / "key.pem"),
                *(["-l", self.CIPHERS[suite]] if suite else [])]

    def client_succeeded(self, result):
        return result.returncode == 0 and (b"200" in result.stdout or b"HTTP" in result.stdout)

    def cwd(self):
        return self.args.wolfssl  # the examples look for their ./certs ("wolf root not found")


class RustlsPeer(Peer):
    name = "rustls"
    CIPHERS = {"chacha20": "TLS13_CHACHA20_POLY1305_SHA256", "aes128": "TLS13_AES_128_GCM_SHA256"}
    groups = None  # its example programs offer their default groups

    def available(self):
        return bool(self.args.rustls) and (Path(self.args.rustls) / "tlsclient-mio").exists()

    def client(self, port, suite, group):
        return [str(Path(self.args.rustls) / "tlsclient-mio"), "--cafile", str(self.ca), "--protover", "1.3",
                *(["--suite", self.CIPHERS[suite]] if suite else []), "--http", "--port", str(port), "127.0.0.1"], b""

    def server(self, port, suite, group):
        return [str(Path(self.args.rustls) / "tlsserver-mio"), "--certs", str(self.fixtures / "cert.pem"), "--key",
                str(self.fixtures / "key.pem"), "--protover", "1.3", *(["--suite", self.CIPHERS[suite]] if suite else []),
                "--port", str(port), "http"]

    def client_succeeded(self, result):
        return result.returncode == 0 and b"HTTP/1." in result.stdout


class NSSPeer(Peer):
    """NSS's tstclnt and selfserv (Fedora's nss-tools, unsupported-tools), with a certificate
    database built in the work directory."""
    name = "NSS"
    CIPHERS = {"chacha20": ":1303", "aes128": ":1301"}  # -c takes IANA code points
    lingers = True  # tstclnt prints the whole response, then waits (CI, #53)
    GROUPS_ = {"x25519": "x25519", "p256": "P256"}

    def tool(self, name):
        for d in [self.args.nss_tools, "/usr/lib64/nss/unsupported-tools", "/usr/lib/nss/unsupported-tools"]:
            if d and (Path(d) / name).exists():
                return str(Path(d) / name)
        return shutil.which(name)

    def available(self):
        return self.tool("tstclnt") and self.tool("selfserv") and shutil.which("certutil") and shutil.which("pk12util")

    def database(self):
        db = Path(self.args.work) / "nssdb"
        if (db / "cert9.db").exists():
            return db
        db.mkdir(parents=True, exist_ok=True)
        run = lambda *c: subprocess.run(list(c), check=True, capture_output=True)
        run("certutil", "-N", "-d", f"sql:{db}", "--empty-password")
        p12 = Path(self.args.work) / "identity.p12"
        run(self.args.openssl, "pkcs12", "-export", "-in", str(self.fixtures / "cert.pem"), "-inkey",
            str(self.fixtures / "key.pem"), "-name", "server", "-out", str(p12), "-passout", "pass:")
        run("pk12util", "-i", str(p12), "-d", f"sql:{db}", "-W", "")
        run("certutil", "-A", "-d", f"sql:{db}", "-n", "ca", "-t", "CT,,", "-a", "-i", str(self.ca))
        return db

    def client(self, port, suite, group):
        db = self.database()
        return [self.tool("tstclnt"), "-h", "127.0.0.1", "-p", str(port), "-a", "localhost", "-d", f"sql:{db}",
                "-V", "tls1.3:tls1.3", *(["-c", self.CIPHERS[suite]] if suite else []),
                *(["-I", self.GROUPS_[group]] if group else [])], REQUEST

    def server(self, port, suite, group):
        db = self.database()
        return [self.tool("selfserv"), "-p", str(port), "-d", f"sql:{db}", "-n", "server", "-V", "tls1.3:tls1.3", "-H", "1",
                *(["-c", self.CIPHERS[suite]] if suite else []), *(["-I", self.GROUPS_[group]] if group else [])]

    def client_succeeded(self, result):
        return result.returncode == 0 and b"200" in result.stdout


PEERS = {"go": GoPeer, "gnutls": GnuTLSPeer, "boringssl": BoringSSLPeer, "wolfssl": WolfSSLPeer, "rustls": RustlsPeer, "nss": NSSPeer}


def combinations(peer):
    for suite in peer.suites or [None]:
        for group in peer.groups or [None]:
            yield suite, group


def run_peer(peer, args, results):
    fixtures = Path(args.identity)
    # The built-in server against the peer's client.
    server = subprocess.Popen([args.server, str(fixtures / "cert.pem"), str(fixtures / "key.pem"), "taps", "10000", "16"],
                              stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    port = int(server.stdout.readline())
    try:
        for suite, group in combinations(peer):
            command, data = peer.client(port, suite, group)
            note = ""
            try:
                result = subprocess.run(command, input=data, capture_output=True, timeout=10 if peer.lingers else 30,
                                        cwd=peer.cwd())
                ok = peer.client_succeeded(result)
                detail = (result.stdout + result.stderr)[-600:]
            except subprocess.TimeoutExpired as e:
                output = (e.stdout or b"") + (e.stderr or b"")
                received = e.stdout or b""
                ok = peer.lingers and b" 200 " in received and received.rstrip().endswith(b"hello")
                note = "the client did not exit after the complete response" if ok else ""
                detail = b"timeout " + output[-600:]
            results.append((peer.name, "built-in server", suite, group, ok, detail, note))
    finally:
        server.stdin.close()
        server.wait(timeout=30)
    # The built-in client against the peer's server.
    for suite, group in combinations(peer):
        port = free_port()
        process = subprocess.Popen(peer.server(port, suite, group), stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                                   stderr=subprocess.STDOUT, cwd=peer.cwd())
        try:
            # A server that prints its port (the Go peer) may not bind the one given.
            if isinstance(peer, GoPeer):
                port = int(process.stdout.readline())
            if not wait_for_port(port, process):
                ok, note = False, ""
                detail = b"the peer's server did not start: " + (process.stdout.read() if process.poll() is not None else b"")
            else:
                try:
                    result = subprocess.run([args.client, "taps", "localhost", str(port), str(fixtures / "cert.pem"), "http/1.1", "/"],
                                            capture_output=True, timeout=30)
                    truncated = b"[no close_notify]" in result.stdout
                    ok = result.returncode == 0 and b" 200" in result.stdout and (peer.closes_without_notify or not truncated)
                    note = "the server ended without close_notify" if ok and truncated else ""
                    detail = (result.stdout + result.stderr)[-600:]
                except subprocess.TimeoutExpired:
                    ok, detail = False, b"timeout"
        finally:
            process.kill()
            process.wait()
        results.append((peer.name, "built-in client", suite, group, ok, detail, note))


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--server", required=True)
    parser.add_argument("--client", required=True)
    parser.add_argument("--fixtures", required=True)
    parser.add_argument("--peers", default=",".join(PEERS))
    parser.add_argument("--require", default="", help="peers that must be available")
    parser.add_argument("--go-peer")
    parser.add_argument("--bssl")
    parser.add_argument("--wolfssl", help="a wolfSSL build directory (examples/client/client)")
    parser.add_argument("--rustls", help="the directory of rustls' tlsclient-mio and tlsserver-mio")
    parser.add_argument("--nss-tools")
    parser.add_argument("--openssl", default="openssl")
    parser.add_argument("--markdown")
    args = parser.parse_args()
    # Absolute paths: some peers run in their own directory (wolfSSL's examples, in their tree).
    args.fixtures = str(Path(args.fixtures).resolve())
    args.server, args.client = str(Path(args.server).resolve()), str(Path(args.client).resolve())
    if args.go_peer:
        args.go_peer = str(Path(args.go_peer).resolve())
    with tempfile.TemporaryDirectory() as work:
        args.work = work
        args.identity = str(make_identity(args))
        results, skipped = [], []
        for key in args.peers.split(","):
            peer = PEERS[key](args)
            if not peer.available():
                skipped.append(peer.name)
                continue
            run_peer(peer, args, results)
    required = {PEERS[k].name for k in args.require.split(",") if k}
    report = ["## TLS interoperability matrix (built-in engine)", "",
              "| Peer | Direction | Suite | Group | Result |", "|---|---|---|---|---|"]
    failures = []
    for name, direction, suite, group, ok, detail, note in results:
        expected = EXPECTED_FAILURES.get((name, direction, suite, group))
        verdict = (f"pass ({note})" if note else "pass") if ok else (f"expected failure: {expected}" if expected else "**fail**")
        report.append(f"| {name} | {direction} | {suite or 'peer default'} | {group or 'peer default'} | {verdict} |")
        if not ok and not expected:
            failures.append(f"{name}, {direction}, {suite}, {group}: {detail.decode(errors='replace')}")
    if skipped:
        report += ["", "Skipped (tools not available): " + ", ".join(skipped)]
    missing = sorted(required & set(skipped))
    text = "\n".join(report) + "\n"
    print(text)
    if args.markdown:
        Path(args.markdown).write_text(text)
    for f in failures:
        print("FAILED:", f, file=sys.stderr)
    if missing:
        print("required peers not available:", ", ".join(missing), file=sys.stderr)
    return 1 if failures or missing else 0


if __name__ == "__main__":
    sys.exit(main())
