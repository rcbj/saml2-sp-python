# SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
# SPDX-License-Identifier: MIT
"""The JOSE provider: a compact JWS verified through joserfc, whichever side implements the algorithm.

joserfc parses the token (its sizes, its header, ``crit``), holds the allow-list (a registry per
call that allows exactly the one algorithm the caller chose) and runs the algorithm. The
algorithms ``providers.JWS`` puts on ``standard`` are joserfc's own, with joserfc's RSA, EC and
OKP keys. Those on ``iya`` (ML-DSA, SLH-DSA, the composites) are this package's code in
``sigalgs``, registered into joserfc once, at import, as ``JWSAlgModel``s, so the same parsing and
header checks run in front of them. joserfc has no AKP key type, so an AKP key is ours
(``sigalgs.jws_key``) and is handed to the registered model.

The policy (which keys are candidates, RSA of 2048 bits or more, the key fitting the algorithm,
the refusals and their messages) is ``ssf/jws.py``'s and ``sigalgs``', above this module.
"""

from __future__ import annotations

import threading

from joserfc import jws
from joserfc.errors import JoseError
from joserfc.jwk import ECKey, OKPKey, RSAKey
from joserfc.jws import JWSAlgModel, JWSRegistry
from joserfc.util import urlsafe_b64decode

from saml2_sp import providers, sigalgs

# A post-quantum signature is far longer than joserfc's defaults allow (SLH-DSA is 7856 octets).
_MAX_SIGNATURE_SEGMENT = 16384
_MAX_HEADER_SEGMENT = 4096


class _IyaKey:
    """An AKP key for a registered iya algorithm: the sigalgs verifier bound to one algorithm."""

    key_type = "AKP"

    def __init__(self, verifier: sigalgs.JwsKey) -> None:
        self.verifier = verifier


class _IyaAlgorithm(JWSAlgModel):
    """A JWS algorithm joserfc does not have, implemented by sigalgs. Verifies only."""

    key_type = "AKP"

    def __init__(self, name: str) -> None:
        self.name = name
        self.description = f"{name} (iya-sts client code, until joserfc has it)"

    def check_key(self, key) -> None:
        if not isinstance(key, _IyaKey) or key.verifier.alg != self.name:
            raise JoseError(f"Algorithm '{self.name}' requires its own AKP key")

    def sign(self, msg: bytes, key) -> bytes:
        raise JoseError("this library verifies Security Event Tokens and signs none")

    def verify(self, msg: bytes, sig: bytes, key) -> bool:
        return key.verifier.verify(msg, sig)


_REGISTERED = threading.Lock()


def _register_iya_algorithms() -> None:
    """Once, at import: JWSRegistry.algorithms is a class-level dictionary shared by every registry,
    so it is written here and never per call."""
    with _REGISTERED:
        for alg, row in providers.JWS.items():
            if row["provider"] == providers.IYA and alg not in JWSRegistry.algorithms:
                JWSRegistry.register(_IyaAlgorithm(alg))


_register_iya_algorithms()


def _registry(alg: str) -> JWSRegistry:
    """A registry that allows only ``alg``: the allow-list, per call."""
    registry = JWSRegistry(algorithms=[alg], strict_check_header=False)
    registry.max_signature_length = _MAX_SIGNATURE_SEGMENT
    registry.max_header_length = _MAX_HEADER_SEGMENT
    return registry


def import_key(jwk: dict, alg: str):
    """The provider's key for ``alg``. ValueError when it cannot be read or does not fit."""
    sigalgs.check_jwk(jwk, alg)
    if providers.provider(providers.JWS, alg) == providers.IYA:
        return _IyaKey(sigalgs.jws_key(jwk, alg))
    public = {name: jwk[name] for name in ("kty", "crv", "n", "e", "x", "y") if name in jwk}
    kty = jwk["kty"]
    try:
        if kty == "RSA":
            return RSAKey.import_key(public)
        if kty == "EC":
            return ECKey.import_key(public)
        return OKPKey.import_key(public)
    except Exception as err:
        raise ValueError(f"the {kty} key cannot be imported: {err}") from err


def verify_compact(token: str, key, alg: str) -> bool:
    """True when ``token`` is a compact JWS signed with ``alg`` that ``key`` verifies.

    joserfc extracts it and checks its header against a registry allowing only ``alg``; the
    algorithm (joserfc's, or the registered iya model) checks the key and the signature.
    """
    registry = _registry(alg)
    try:
        obj = jws.extract_compact(token.encode("ascii"), None, registry)
        headers = obj.headers()
        if headers.get("alg") != alg:
            return False
        if isinstance(key, _IyaKey):
            # joserfc's own validate_compact takes only its own key types, so for a registered
            # iya algorithm its steps are taken here, in its order: header, allow-list, key, signature.
            registry.check_header(headers)
            model = registry.get_alg(alg)
            model.check_key(key)
            segments = obj.segments
            signing_input = segments["header"] + b"." + segments["payload"]
            return bool(model.verify(signing_input, urlsafe_b64decode(segments["signature"]), key))
        return bool(jws.validate_compact(obj, key, registry=registry))
    except (JoseError, ValueError, TypeError, UnicodeError):
        return False
