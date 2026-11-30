# SPDX-License-Identifier: Apache-2.0 WITH LLVM-exception
"""Runs one tlsfuzzer script against a server with an ECDSA P-256 certificate (#53).

tlsfuzzer's TLS 1.3 scripts are written for an RSA server: their ClientHellos offer RSA-PSS (and
PKCS#1 for certificates) only. The built-in engine signs with ECDSA P-256, so this bootstrap adds
ecdsa_secp256r1_sha256 to every signature_algorithms list that offers RSA-PSS and no elliptic
scheme, in place of its last RSA scheme, so that lengths and offsets do not move (the scripts pad messages to exact sizes
and fuzz bytes at fixed positions); it leaves the other lists (empty or deliberately malformed
ones, ECDSA tests) as the script wrote them. What the scripts test (record layer, alerts,
malformed messages, extensions) is unchanged.

  python tlsfuzzer_bootstrap.py TLSFUZZER_DIR SCRIPT.py [script arguments...]
"""
import runpy
import sys

tlsfuzzer_dir, script = sys.argv[1], sys.argv[2]
sys.path.insert(0, tlsfuzzer_dir)

from tlslite.constants import SignatureScheme  # noqa: E402
from tlslite.extensions import SignatureAlgorithmsExtension  # noqa: E402

RSA_ONLY = {SignatureScheme.rsa_pss_rsae_sha256, SignatureScheme.rsa_pss_rsae_sha384, SignatureScheme.rsa_pss_rsae_sha512,
            SignatureScheme.rsa_pss_pss_sha256, SignatureScheme.rsa_pss_pss_sha384, SignatureScheme.rsa_pss_pss_sha512,
            SignatureScheme.rsa_pkcs1_sha256, SignatureScheme.rsa_pkcs1_sha384, SignatureScheme.rsa_pkcs1_sha512,
            SignatureScheme.rsa_pkcs1_sha1}
RSA_PSS = {SignatureScheme.rsa_pss_rsae_sha256, SignatureScheme.rsa_pss_rsae_sha384, SignatureScheme.rsa_pss_rsae_sha512,
           SignatureScheme.rsa_pss_pss_sha256, SignatureScheme.rsa_pss_pss_sha384, SignatureScheme.rsa_pss_pss_sha512}
_create = SignatureAlgorithmsExtension.create


def elliptic(scheme):
    """ECDSA (any hash) or EdDSA: a list that holds one tests those and stays as it is."""
    return scheme[1] == 3 or scheme in {(8, 7), (8, 8)}


def create(self, sigalgs=None):
    # A modern RSA list (with an RSA-PSS scheme), possibly with unallocated schemes the server must
    # tolerate (0x0A01...): its last RSA scheme becomes ecdsa_secp256r1_sha256. Legacy-only lists
    # (PKCS#1, SHA-1) are what some tests send to be refused, and stay as they are.
    schemes = [tuple(s) for s in sigalgs or []]
    if any(s in RSA_PSS for s in schemes) and not any(elliptic(s) for s in schemes):
        last = max(i for i, s in enumerate(schemes) if s in RSA_ONLY)
        sigalgs = list(sigalgs)
        sigalgs[last] = SignatureScheme.ecdsa_secp256r1_sha256
    return _create(self, sigalgs)


SignatureAlgorithmsExtension.create = create
sys.argv = [script] + sys.argv[3:]
runpy.run_path(script, run_name="__main__")
