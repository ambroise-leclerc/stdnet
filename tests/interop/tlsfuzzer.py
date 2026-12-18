#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0 WITH LLVM-exception
"""tlsfuzzer's TLS 1.3 scripts against the built-in server (#53).

  tlsfuzzer.py --server build/tests/stdnet_tls_server --fixtures tests/fixtures/tls --tlsfuzzer DIR
               [--scripts a,b,...] [--markdown FILE] [--long] [--timeout SECONDS]

Every script of SCRIPTS runs through tlsfuzzer_bootstrap.py (an ECDSA P-256 server: see there)
against tests/tls_server.cpp with a session cache and an external PSK. A script passes when its
failing cases all match one of its expected-failure patterns, each documented with its reason;
NOT_APPLICABLE lists the scripts that test what the built-in engine does not implement. Exit status
1 if a script has an unexpected failure.
"""
import argparse
import re
import subprocess
import sys
from pathlib import Path

PSK_IDENTITY = "stdnet"
PSK_HEX = bytes(range(32)).hex()

TLS12 = "TLS 1.2: the built-in engine is TLS 1.3 only"
LARGE = "a ClientHello above STDNET_TLS_MAX_HANDSHAKE (16 KiB): decode_error"
NO_MODES = ("no NewSessionTicket for a client that lists no psk_key_exchange_modes the engine supports (psk_dhe_ke; "
            "RFC 8446 §4.2.9: such tickets would be unusable)")

# script -> {"args": [...], "expect": [(pattern, reason), ...]}
SCRIPTS = {
    "ccs": {}, "conversation": {}, "empty-alert": {}, "finished-plaintext": {}, "hrr": {},
    "invalid-ciphers": {}, "keyshare-omitted": {}, "legacy-version": {}, "minerva": {}, "nociphers": {},
    "record-layer-limits": {}, "record-padding": {}, "unencrypted-alert": {}, "zero-content-type": {},
    "zero-length-data": {},
    "count-tickets": {"args": ["-t", "1"]},  # one ticket per handshake
    "connection-abort": {"expect": [(r"After NewSessionTicket", NO_MODES)]},
    "keyupdate": {},  # one KeyUpdate answers each request, at once (#53)
    "lengths": {},  # application data of 1 to 16384 bytes, echoed (a sample of 1000; every length with --long)
    "no-unknown-groups": {"args": ["--groups", "x25519,secp256r1"]},  # the server's order of preference
    "session-resumption": {"expect": [(r"TLS 1\.2", TLS12), (r"PSK_ONLY", NO_MODES)]},
    "psk_dhe_ke": {"args": ["--psk", PSK_HEX, "--psk-iden", PSK_IDENTITY],
                   "expect": [(r"ffdhe", "FFDHE groups are not implemented")]},
    "finished": {"expect": [(r"TLS_AES_256_GCM_SHA384", "TLS_AES_256_GCM_SHA384 is not implemented"),
                            (r"pad_(left|right) \d{5,}", "a Finished padded beyond STDNET_TLS_MAX_HANDSHAKE (16 KiB): decode_error")]},
    "symetric-ciphers": {"expect": [(r"TLS_AES_256_GCM_SHA384|TLS_AES_128_CCM", "AES-256-GCM and the CCM suites are not implemented")]},
    "ecdsa-support": {"expect": [(r"secp384r1|secp521r1|brainpool", "the server's key is P-256: other ECDSA schemes cannot sign")]},
    "signature-algorithms": {"args": ["-n", "0"],  # every case: a random sample of 100 hid one (#53)
                             "expect": [(r"\b\d{4,} ", LARGE)]},
    "large-number-of-extensions": {"expect": [(r"unassigned extensions", LARGE)]},
    "shuffled-extentions": {"expect": [(r"unassigned extensions", LARGE)]},
    "unrecognised-groups": {"expect": [(r"key_share of size (128|256)|FFDHE range, key_share of size 64", LARGE),
                                       (r"ffdhe2048", "FFDHE groups are not implemented")]},
    "serverhello-random": {"expect": [(r"ffdhe", "FFDHE groups are not implemented"), (r"TLS 1\.2", TLS12),
                                      (r"x448|secp384r1|secp521r1", "x448, secp384r1 and secp521r1 are not implemented")]},
    "crfg-curves": {"expect": [(r"x448", "x448 is not implemented")]},
    "ecdhe-curves": {"expect": [(r"x448|secp384r1|secp521r1", "x448, secp384r1 and secp521r1 are not implemented")]},
    "0rtt-garbage": {"expect": [(r"TLS 1\.2", TLS12)]},
    "multiple-ccs-messages": {"expect": [(r"CCS", "RFC 8446 §5: a change_cipher_spec received before the peer's Finished "
                                                  "MUST be dropped; the engine drops each one, tlsfuzzer expects the "
                                                  "second to be refused")]},
}

NOT_APPLICABLE = {
    "version-negotiation": TLS12, "non-support": "written for servers without TLS 1.3",
    "certificate-compression": "certificate compression (RFC 8879) is not implemented",
    "client-certificate-compression": "certificate compression (RFC 8879) is not implemented",
    "certificate-request": "needs a server that asks for client certificates", "certificate-verify": "needs client certificates",
    "ecdsa-in-certificate-verify": "needs client certificates", "ecdsa-brainpool-in-certificate-verify": "needs client certificates",
    "eddsa-in-certificate-verify": "needs client certificates", "mldsa-in-certificate-verify": "needs client certificates",
    "post-handshake-auth": "post-handshake authentication is not implemented",
    "ffdhe-groups": "FFDHE groups are not implemented", "ffdhe-sanity": "FFDHE groups are not implemented",
    "dhe-shared-secret-padding": "FFDHE groups are not implemented", "ecdhe-brainpool-curves": "brainpool curves are not implemented",
    "eddsa": "written for an EdDSA server", "pkcs-signature": "written for an RSA server", "rsa-signatures": "written for an RSA server",
    "rsapss-signatures": "written for an RSA server", "mlkem": "ML-KEM groups are not implemented",
    "psk_ke": "psk_ke (a PSK without (EC)DHE) is refused: the engine requires psk_dhe_ke (forward secrecy)",
    "obsolete-curves": "expects illegal_parameter for obsolete groups in key_share; RFC 8446 §4.2.8 makes that check a MAY, "
                       "and the engine ignores them (or answers handshake_failure when nothing else is offered)",
    "keyupdate-from-server": "needs a server that sends a KeyUpdate when an application request asks for one (GET "
                             "/keyupdate); the engine updates its keys when the peer asks or AES-GCM reaches its limit",
}


def failed_cases(output):
    """The names listed after tlsfuzzer's FAILED: line."""
    names, listing = [], False
    for line in output.splitlines():
        if line.strip() == "FAILED:":
            listing = True
            continue
        if listing:
            m = re.match(r"\s+'(.*)'$", line)
            if not m:
                break
            names.append(m.group(1))
    return names


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--server", required=True)
    parser.add_argument("--fixtures", required=True)
    parser.add_argument("--tlsfuzzer", required=True, help="a tlsfuzzer checkout")
    parser.add_argument("--scripts", help="comma-separated subset of SCRIPTS")
    parser.add_argument("--long", action="store_true", help="every case of the sampled scripts (lengths: 16384 lengths)")
    parser.add_argument("--timeout", type=int, help="seconds per script (default 900, 3600 for every length with --long)")
    parser.add_argument("--markdown")
    args = parser.parse_args()
    scripts = dict(SCRIPTS)
    if args.long:
        scripts["lengths"] = {"args": ["-n", "0"], "timeout": 3600}
    if args.scripts:
        scripts = {k: scripts[k] for k in args.scripts.split(",")}
    fixtures = Path(args.fixtures).resolve()
    # Absolute paths: the scripts run in the tlsfuzzer checkout, and receive their own path.
    args.tlsfuzzer = str(Path(args.tlsfuzzer).resolve())
    args.server = str(Path(args.server).resolve())
    bootstrap = Path(__file__).resolve().with_name("tlsfuzzer_bootstrap.py") # the scripts run in the tlsfuzzer checkout
    server = subprocess.Popen([args.server, str(fixtures / "cert.pem"), str(fixtures / "key.pem"), "taps", "10000", "64",
                               "tickets", f"psk={PSK_IDENTITY}:{PSK_HEX}"],
                              stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL)
    port = int(server.stdout.readline())
    report = ["## tlsfuzzer (TLS 1.3 scripts) against the built-in server", "",
              "| Script | Passed | Expected failures | Unexpected failures |", "|---|---|---|---|"]
    unexpected_total = 0
    try:
        for name, spec in scripts.items():
            command = [sys.executable, str(bootstrap), args.tlsfuzzer, str(Path(args.tlsfuzzer) / "scripts" / f"test-tls13-{name}.py"),
                       "-h", "127.0.0.1", "-p", str(port), *spec.get("args", [])]
            timeout = args.timeout or spec.get("timeout", 900)
            try:
                r = subprocess.run(command, capture_output=True, text=True, timeout=timeout, cwd=args.tlsfuzzer)
                output = r.stdout + r.stderr
            except subprocess.TimeoutExpired:
                report.append(f"| {name} | – | – | **timeout** after {timeout} s |")
                print(report[-1], flush=True)
                print(f"  unexpected failure in {name}: no result within {timeout} s", file=sys.stderr)
                unexpected_total += 1
                continue
            passed = re.search(r"^PASS: (\d+)", output, re.M)
            failed = failed_cases(output)
            expected, unexpected = [], []
            for case in failed:
                reason = next((why for pattern, why in spec.get("expect", []) if re.search(pattern, case)), None)
                (expected if reason else unexpected).append((case, reason))
            if not passed and not failed:
                unexpected.append(("(the script did not run)", None))
            elif r.returncode != 0 and not failed:
                unexpected.append((f"(the script exited with code {r.returncode} and no failing case listed)", None))
            unexpected_total += len(unexpected)
            reasons = sorted({why for _, why in expected})
            report.append(f"| {name} | {passed.group(1) if passed else '–'} | "
                          f"{len(expected)}{': ' + '; '.join(reasons) if reasons else ''} | "
                          f"{'**' + str(len(unexpected)) + '**' if unexpected else 0} |")
            print(report[-1], flush=True)
            for case, _ in unexpected:
                print(f"  unexpected failure in {name}: {case}", file=sys.stderr)
    finally:
        server.stdin.close()
        server.wait(timeout=30)
    report += ["", "Not applicable:", ""] + [f"* {name}: {why}" for name, why in NOT_APPLICABLE.items()]
    text = "\n".join(report) + "\n"
    if args.markdown:
        Path(args.markdown).write_text(text)
    return 1 if unexpected_total else 0


if __name__ == "__main__":
    sys.exit(main())
