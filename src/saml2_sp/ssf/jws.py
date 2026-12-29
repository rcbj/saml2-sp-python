# SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
# SPDX-License-Identifier: MIT
"""Verifying a Security Event Token (a compact JWS) against the transmitter's published keys.

Every algorithm sigalgs lists: RSA, ECDSA (with ES256K), EdDSA on Ed25519 and Ed448, ML-DSA,
SLH-DSA and composite ML-DSA. The key must fit the algorithm (kty, crv, and alg for AKP keys).
This module is the policy: which algorithms, which keys (by kid, from the JWKS only), and every
refusal and its message. The signature is checked by the JOSE provider (jose.py: joserfc, with
the post-quantum algorithms registered into it; providers.JWS says which side has each).
"""

from __future__ import annotations

import base64
import json
import logging
import re

from saml2_sp import jose
from saml2_sp.errors import SamlError
from saml2_sp.sigalgs import JWS_ALGS, KeyPolicyError, key_fits

_log = logging.getLogger(__name__)

ALGS = {alg: {"kty": kty} for alg, kty in JWS_ALGS.items()}
SUPPORTED_JWS_ALGS = list(ALGS)
_B64URL = re.compile(r"^[A-Za-z0-9_-]*$")


def _b64url(value: str, what: str) -> bytes:
    """Strict base64url: the value must be exactly what its octets encode to (no padding, and no
    unused bits set in the last character), so one token has one spelling."""
    if not _B64URL.match(value or "") or len(value) % 4 == 1:
        raise SamlError("signature", f"the SET's {what} is not base64url")
    raw = base64.urlsafe_b64decode(value + "=" * (-len(value) % 4))
    if base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii") != value:
        raise SamlError("signature", f"the SET's {what} is not base64url")
    return raw


def verify_compact_jws(token: str, keys: list[dict]) -> dict:
    parts = token.split(".")
    if len(parts) != 3:
        raise SamlError("signature", "the SET is not a compact JWS")
    header_b, payload_b, sig_b = parts
    if (len(header_b) > jose.MAX_HEADER_SEGMENT or len(payload_b) > jose.MAX_PAYLOAD_SEGMENT
            or len(sig_b) > jose.MAX_SIGNATURE_SEGMENT):
        raise SamlError("signature", "the SET is larger than this receiver accepts")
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
    _b64url(sig_b, "signature")
    for jwk in candidates:
        try:
            key = jose.import_key(jwk, alg)
        except KeyPolicyError as err:  # this library's own key-policy text
            raise SamlError("signature", f"the transmitter's key {jwk.get('kid') or ''} cannot be read: {err}") from err
        except Exception as err:  # noqa: BLE001 - a library's text never reaches the caller
            _log.debug("the transmitter's key %s cannot be read: %s: %s", jwk.get("kid"), type(err).__name__, err)
            raise SamlError("signature", f"the transmitter's key {jwk.get('kid') or ''} cannot be read") from None
        if jose.verify_compact(token, key, alg):
            return {"header": header, "payload": payload}
    raise SamlError("signature", "the SET's signature does not verify against the transmitter's keys")
