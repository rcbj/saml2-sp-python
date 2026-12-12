# SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
# SPDX-License-Identifier: MIT
"""Verifying a Security Event Token (a compact JWS) against the transmitter's published keys.

Every algorithm sigalgs verifies: RSA, ECDSA (with ES256K), EdDSA on Ed25519 and Ed448, ML-DSA,
SLH-DSA and composite ML-DSA. The key must fit the algorithm (kty, crv, and alg for AKP keys).
"""

from __future__ import annotations

import base64
import json
import re

from saml2_sp.errors import SamlError
from saml2_sp.sigalgs import JWS_ALGS, jws_key, key_fits

ALGS = {alg: {"kty": kty} for alg, kty in JWS_ALGS.items()}
SUPPORTED_JWS_ALGS = list(ALGS)
_B64URL = re.compile(r"^[A-Za-z0-9_-]*$")


def _b64url(value: str, what: str) -> bytes:
    if not _B64URL.match(value or ""):
        raise SamlError("signature", f"the SET's {what} is not base64url")
    pad = "=" * ((4 - len(value) % 4) % 4)
    return base64.urlsafe_b64decode(value + pad)


def verify_compact_jws(token: str, keys: list[dict]) -> dict:
    parts = token.split(".")
    if len(parts) != 3:
        raise SamlError("signature", "the SET is not a compact JWS")
    header_b, payload_b, sig_b = parts
    try:
        header = json.loads(_b64url(header_b, "header").decode("utf-8"))
        payload = json.loads(_b64url(payload_b, "payload").decode("utf-8"))
    except SamlError:
        raise
    except Exception as err:
        raise SamlError("signature", "the SET's header or payload is not JSON") from err
    if not isinstance(header, dict) or not isinstance(payload, dict):
        raise SamlError("signature", "the SET's header or payload is not a JSON object")
    alg = str(header.get("alg") or "")
    spec = ALGS.get(alg)
    if spec is None:
        raise SamlError("signature", f"the SET is signed with {alg or '(no alg)'}, which this receiver does not verify ({', '.join(SUPPORTED_JWS_ALGS)})")
    if "crit" in header:
        raise SamlError("signature", "the SET's header has a crit member this receiver does not understand")
    kid = header["kid"] if isinstance(header.get("kid"), str) else None
    kty = spec["kty"]
    candidates = [
        key for key in keys
        if (kid is None or key.get("kid") == kid) and key.get("kty") == kty
        and (not key.get("use") or key.get("use") == "sig") and (not key.get("alg") or key.get("alg") == alg)
        and key_fits(key, alg)
    ]
    if not candidates:
        which = f" with kid {kid}" if kid else ""
        raise SamlError("signature", f"the transmitter publishes no {kty} signing key{which} for {alg}")
    data = f"{header_b}.{payload_b}".encode("ascii")
    signature = _b64url(sig_b, "signature")
    for jwk in candidates:
        try:
            verifier = jws_key(jwk, alg)
        except Exception as err:
            raise SamlError("signature", f"the transmitter's key {jwk.get('kid') or ''} cannot be read: {err}") from err
        if verifier.verify(data, signature):
            return {"header": header, "payload": payload}
    raise SamlError("signature", "the SET's signature does not verify against the transmitter's keys")
