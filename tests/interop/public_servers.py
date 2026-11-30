#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0 WITH LLVM-exception
"""The built-in TLS client against public HTTPS servers (#53), to catch real-world extensions,
certificate shapes and server behaviours. A scheduled CI job, not a required check: the servers
change without notice.

  public_servers.py --client build/tests/stdnet_tls_client [--markdown FILE] [host ...]

The client accepts any chain through its trust-verification sender (the built-in engine does no
Web PKI): what is tested is the TLS 1.3 handshake and the record layer, up to an HTTP status line.
Exit status 1 if a server fails.
"""
import argparse
import subprocess
import sys
from pathlib import Path

# A spread of CDNs, cloud front ends and server stacks.
HOSTS = ["www.google.com", "www.cloudflare.com", "github.com", "www.microsoft.com", "www.amazon.com", "www.wikipedia.org",
         "www.apple.com", "www.facebook.com", "www.netflix.com", "letsencrypt.org", "www.mozilla.org", "www.openssl.org",
         "www.rust-lang.org", "go.dev", "www.python.org", "www.debian.org", "www.fastly.com", "www.akamai.com",
         "www.bbc.co.uk", "www.lemonde.fr"]


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--client", required=True)
    parser.add_argument("--markdown")
    parser.add_argument("hosts", nargs="*")
    args = parser.parse_args()
    report = ["## Built-in TLS client against public servers", "", "| Server | Result |", "|---|---|"]
    failures = 0
    for host in args.hosts or HOSTS:
        try:
            r = subprocess.run([args.client, "taps", host, "443", "-", "http/1.1", "/"], capture_output=True, timeout=60)
            out = r.stdout.decode(errors="replace")
            status = next((line.strip() for line in out.splitlines() if line.startswith("HTTP/")), "")
            if r.returncode == 0 and status:
                note = " (ended without close_notify)" if "[no close_notify]" in out else ""
                result = f"{status}{note}"
            else:
                failures += 1
                result = "**" + (r.stderr.decode(errors="replace").strip().splitlines() or ["failed"])[-1] + "**"
        except subprocess.TimeoutExpired:
            failures += 1
            result = "**timeout**"
        report.append(f"| {host} | {result} |")
        print(report[-1], flush=True)
    text = "\n".join(report) + "\n"
    if args.markdown:
        Path(args.markdown).write_text(text)
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main())
