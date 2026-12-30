# SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
# SPDX-License-Identifier: MIT
"""The JOSE provider: a compact JWS verified through joserfc, whichever side implements the algorithm.

joserfc parses the token (its sizes, its header, ``crit``), holds the allow-list (a registry per
call that allows exactly the one algorithm the caller chose) and runs the algorithm. The
algorithms ``providers.JWS`` puts on ``standard`` are joserfc's own, with joserfc's RSA, EC and
OKP keys. Those on ``iya`` (ML-DSA, SLH-DSA, the composites) are this package's code in
``sigalgs``, as ``JWSAlgModel``s in this library's own registry table (never joserfc's global
one), so the same parsing and header checks run in front of them. joserfc has no AKP key type,
so an AKP key is ours (``sigalgs.jws_key``) and is handed to the model.

The policy (which keys are candidates, RSA of 2048 bits or more, the key fitting the algorithm,
the refusals and their messages) is ``ssf/jws.py``'s and ``sigalgs``', above this module.
"""

from __future__ import annotations

import logging

from joserfc import jws
from joserfc.errors import InvalidKeyTypeError, JoseError, UnsupportedAlgorithmError
from joserfc.jwk import ECKey, OKPKey, RSAKey
from joserfc.jws import JWSAlgModel, JWSRegistry
from joserfc.util import urlsafe_b64decode

from saml2_sp import providers, sigalgs

_log = logging.getLogger(__name__)

# The largest encoded segments accepted, set here on purpose rather than left at joserfc's
# defaults (512, 128000 and 1024 octets): a header may carry an ML-DSA x5c chain, a SLH-DSA
# signature is 7856 octets (10475 encoded). ssf/jws.py refuses a longer token before parsing it.
MAX_HEADER_SEGMENT = 65536
MAX_PAYLOAD_SEGMENT = 262144
MAX_SIGNATURE_SEGMENT = 16384


class _IyaKey:
    """An AKP key for an iya algorithm: the sigalgs verifier bound to one algorithm."""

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
            raise InvalidKeyTypeError(f"Algorithm '{self.name}' requires its own AKP key")

    def sign(self, msg: bytes, key) -> bytes:
        raise JoseError("this library verifies Security Event Tokens and signs none")

    def verify(self, msg: bytes, sig: bytes, key) -> bool:
        return key.verifier.verify(msg, sig)


class _Registry(JWSRegistry):
    """This library's registry: its OWN table of algorithms, never joserfc's class-level one, so
    importing it changes nothing for any other joserfc user in the process, and another library
    registering a name first changes nothing here.

    The table is built once, at import, and only read afterwards: joserfc's own model for each
    ``standard`` row, an ``_IyaAlgorithm`` for each ``iya`` row (providers.JWS).
    """

    algorithms = {
        alg: (JWSRegistry.algorithms[alg] if row["provider"] == providers.STANDARD else _IyaAlgorithm(alg))
        for alg, row in providers.JWS.items()
    }
    recommended: list[str] = []
    max_header_length = MAX_HEADER_SEGMENT
    max_payload_length = MAX_PAYLOAD_SEGMENT
    max_signature_length = MAX_SIGNATURE_SEGMENT

    def get_alg(self, name: str) -> JWSAlgModel:
        """The allow-list, then the model. joserfc's own get_alg warns on EdDSA, which a caller
        running with warnings as errors would see as a failure; the allow-list is the same."""
        if name not in self.algorithms or not self.allowed or name not in self.allowed:
            raise UnsupportedAlgorithmError(f"Algorithm of '{name}' is not allowed")
        return self.algorithms[name]


def _registry(alg: str) -> _Registry:
    """A registry that allows only ``alg``: the allow-list, per call."""
    return _Registry(algorithms=[alg], strict_check_header=False)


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
    except Exception as err:  # noqa: BLE001 - the library's text stays in the log
        _log.debug("joserfc refused a %s key: %r", kty, err)
        raise ValueError(f"the {kty} key cannot be imported") from None


def verify_compact(token: str, key, alg: str) -> bool:
    """True when ``token`` is a compact JWS signed with ``alg`` that ``key`` verifies; False for
    anything else, whatever raised it.

    joserfc extracts it and checks its header against a registry allowing only ``alg``; the
    algorithm (joserfc's, or the iya model) checks the key and the signature.
    """
    registry = _registry(alg)
    try:
        obj = jws.extract_compact(token.encode("ascii"), None, registry)
        headers = obj.headers()
        if headers.get("alg") != alg:
            return False
        if isinstance(key, _IyaKey):
            # joserfc's own validate_compact takes only its own key types, so for an iya algorithm
            # its steps are taken here, in its order: header, allow-list, key, signature.
            registry.check_header(headers)
            model = registry.get_alg(alg)
            model.check_key(key)
            segments = obj.segments
            signing_input = segments["header"] + b"." + segments["payload"]
            return bool(model.verify(signing_input, urlsafe_b64decode(segments["signature"]), key))
        return bool(jws.validate_compact(obj, key, registry=registry))
    except Exception as err:  # noqa: BLE001 - every failure is a signature that does not verify
        _log.debug("a %s JWS did not verify: %r", alg, err)
        return False
