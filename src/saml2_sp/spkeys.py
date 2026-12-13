# SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
# SPDX-License-Identifier: MIT
"""This service provider's own keys: the XML signing key and the XML decryption key.

Signing (AuthnRequest over HTTP-POST and HTTP-Redirect, ArtifactResolve): the SignatureMethod
follows the key, or ``signatureAlgorithm`` names one that fits it.

======================  =====================  =================  ==========================
signatureAlgorithm      key                    DigestMethod       SignatureValue
======================  =====================  =================  ==========================
rsa-sha256 (RSA default) RSA, 2048 bits or more SHA-256            RSASSA-PKCS1-v1_5
rsa-sha384, rsa-sha512  RSA                    SHA-384, SHA-512   RSASSA-PKCS1-v1_5
ecdsa-sha256/384/512    P-256 / P-384 / P-521  SHA-256/384/512    raw r || s
ml-dsa-44/65/87         ML-DSA (RFC 9881)      SHA-256/384/512    pure, empty context
slh-dsa-sha2-128s       SLH-DSA (RFC 9909)     SHA-256            pure, empty context
slh-dsa-shake-128s      SLH-DSA (RFC 9909)     SHA-256            pure, empty context
======================  =====================  =================  ==========================

The URIs are RFC 9231's and, for ML-DSA and SLH-DSA, draft-eastlake-rfc9231bis-xmlsec-uris'
``http://www.w3.org/2026/08/xmldsig-more#`` names. The digests are the pairing iya-sts uses.

Decryption: RSA (2048 bits or more; RSA-OAEP), EC P-256/384/521 (ECDH-ES with ConcatKDF and
AES Key Wrap) or ML-KEM-512/768/1024 (RFC 9935 certificate; HKDF), see encryption.py.
"""

from __future__ import annotations

import base64
import re

from cryptography import x509
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec, rsa

from saml2_sp.errors import SamlError
from saml2_sp.pqkem import MlKemKey
from saml2_sp.sigalgs import certificate_spki
from saml2_sp.signer import MIN_RSA_BITS, _pkcs8_parts, load_signer, seed_of

MORE = "http://www.w3.org/2001/04/xmldsig-more#"
PQ = "http://www.w3.org/2026/08/xmldsig-more#"
SHA256 = "http://www.w3.org/2001/04/xmlenc#sha256"
SHA384 = "http://www.w3.org/2001/04/xmldsig-more#sha384"
SHA512 = "http://www.w3.org/2001/04/xmlenc#sha512"
DIGEST_NAMES = {SHA256: "sha256", SHA384: "sha384", SHA512: "sha512"}

# signatureAlgorithm -> SignatureMethod URI, DigestMethod URI, the JWS algorithm of the same key and hash
XML_SIGNING_METHODS = {
    "rsa-sha256": (MORE + "rsa-sha256", SHA256, "RS256"),
    "rsa-sha384": (MORE + "rsa-sha384", SHA384, "RS384"),
    "rsa-sha512": (MORE + "rsa-sha512", SHA512, "RS512"),
    "ecdsa-sha256": (MORE + "ecdsa-sha256", SHA256, "ES256"),
    "ecdsa-sha384": (MORE + "ecdsa-sha384", SHA384, "ES384"),
    "ecdsa-sha512": (MORE + "ecdsa-sha512", SHA512, "ES512"),
    "ml-dsa-44": (PQ + "ml-dsa-44", SHA256, "ML-DSA-44"),
    "ml-dsa-65": (PQ + "ml-dsa-65", SHA384, "ML-DSA-65"),
    "ml-dsa-87": (PQ + "ml-dsa-87", SHA512, "ML-DSA-87"),
    "slh-dsa-sha2-128s": (PQ + "slh-dsa-sha2-128s", SHA256, "SLH-DSA-SHA2-128s"),
    "slh-dsa-shake-128s": (PQ + "slh-dsa-shake-128s", SHA256, "SLH-DSA-SHAKE-128s"),
}
_BY_JWS = {jws: name for name, (_m, _d, jws) in XML_SIGNING_METHODS.items()}

_PQ_SIGNING_OIDS = {
    "ML-DSA-44": "2.16.840.1.101.3.4.3.17", "ML-DSA-65": "2.16.840.1.101.3.4.3.18",
    "ML-DSA-87": "2.16.840.1.101.3.4.3.19", "SLH-DSA-SHA2-128s": "2.16.840.1.101.3.4.3.20",
    "SLH-DSA-SHAKE-128s": "2.16.840.1.101.3.4.3.26",
}
MLKEM_OIDS = {"2.16.840.1.101.3.4.4.1": "ML-KEM-512", "2.16.840.1.101.3.4.4.2": "ML-KEM-768",
              "2.16.840.1.101.3.4.4.3": "ML-KEM-1024"}
EC_CURVES = {"secp256r1": "P-256", "secp384r1": "P-384", "secp521r1": "P-521"}


def _b64u(value: str) -> bytes:
    return base64.urlsafe_b64decode(value + "=" * (-len(value) % 4))


class SigningKey:
    """The SP's XML signing key: ``name`` (rsa-sha256, ml-dsa-65, ...), ``method`` and ``digest``
    URIs, ``digest_name``, and ``sign(octets)`` giving the SignatureValue octets."""

    def __init__(self, name: str, signer, certificate: x509.Certificate) -> None:
        self.name = name
        self.method, self.digest, _jws = XML_SIGNING_METHODS[name]
        self.digest_name = DIGEST_NAMES[self.digest]
        self.certificate = certificate
        self._signer = signer

    @property
    def kty(self) -> str:
        return self._signer.kty

    @property
    def crypto_key(self):
        """The cryptography key object (RSA, EC, ML-DSA), or None (SLH-DSA)."""
        return self._signer.key

    def sign(self, data: bytes) -> bytes:
        return self._signer.sign(data)


def _matches(signer, certificate: x509.Certificate) -> bool:
    jwk = signer.public_jwk
    if jwk["kty"] in ("RSA", "EC"):
        try:
            return signer.key.public_key().public_numbers() == certificate.public_key().public_numbers()
        except Exception:
            return False
    oid, raw, _absent = certificate_spki(certificate)
    return oid == _PQ_SIGNING_OIDS.get(signer.alg) and raw == _b64u(jwk.get("pub", ""))


def load_signing_key(key_pem: str, certificate: x509.Certificate, name: str | None = None) -> SigningKey:
    """The signing key from a PKCS#8 PEM (RSA, EC, ML-DSA, SLH-DSA) and its certificate."""
    if name is not None and name not in XML_SIGNING_METHODS:
        raise SamlError("config", f"signatureAlgorithm must be one of {', '.join(XML_SIGNING_METHODS)}, not {name}")
    try:
        signer = load_signer(key_pem)
    except ValueError as err:
        raise SamlError("config", f"privateKey cannot sign XML: {err}") from err
    if signer.alg not in _BY_JWS and signer.kty == "EC":
        raise SamlError("config", f"privateKey is a {signer.public_jwk.get('crv')} key; XML signing takes P-256, P-384 or P-521")
    if signer.alg not in _BY_JWS and not (signer.kty == "RSA"):
        raise SamlError("config", f"privateKey is a {signer.alg} key, which XML Signature has no method for; "
                        f"use RSA, EC P-256/384/521, ML-DSA or SLH-DSA")
    chosen = name or ("rsa-sha256" if signer.kty == "RSA" else _BY_JWS[signer.alg])
    try:
        signer = signer.with_alg(XML_SIGNING_METHODS[chosen][2])
    except ValueError as err:
        raise SamlError("config", f"signatureAlgorithm {chosen} does not fit privateKey: {err}") from err
    if not _matches(signer, certificate):
        raise SamlError("config", "the certificate is not for the private key")
    return SigningKey(chosen, signer, certificate)


class DecryptionKey:
    """The SP's XML decryption key: ``kind`` is ``rsa``, ``ec`` or ``ML-KEM-512/768/1024``."""

    def __init__(self, kind: str, key, certificate: x509.Certificate | None) -> None:
        self.kind = kind
        self.key = key
        self.certificate = certificate

    @property
    def curve(self) -> str | None:
        return EC_CURVES.get(self.key.curve.name) if self.kind == "ec" else None


def decryption_key_of(key) -> DecryptionKey:
    """Wrap a cryptography RSA or EC private key (or pass a DecryptionKey through)."""
    if isinstance(key, DecryptionKey):
        return key
    if isinstance(key, rsa.RSAPrivateKey):
        _check_rsa(key, "the decryption key")
        return DecryptionKey("rsa", key, None)
    if isinstance(key, ec.EllipticCurvePrivateKey):
        if key.curve.name not in EC_CURVES:
            raise SamlError("config", f"the decryption key's curve {key.curve.name} is not P-256, P-384 or P-521")
        return DecryptionKey("ec", key, None)
    raise SamlError("config", f"a {type(key).__name__} cannot decrypt XML here")


def _check_rsa(key, what: str) -> None:
    if key.key_size < MIN_RSA_BITS:
        raise SamlError("config", f"{what} is an RSA key of {key.key_size} bits; at least {MIN_RSA_BITS} are required")


def load_decryption_key(key_pem: str, certificate: x509.Certificate, what: str = "encryptionKey") -> DecryptionKey:
    """An RSA, EC or ML-KEM decryption key from a PKCS#8 PEM, checked against its certificate."""
    match = re.search(r"-----BEGIN PRIVATE KEY-----([\s\S]*?)-----END PRIVATE KEY-----", key_pem)
    oid = None
    if match:
        try:
            oid, private = _pkcs8_parts(base64.b64decode("".join(match.group(1).split())))
        except Exception:
            oid = None
    if oid in MLKEM_OIDS:
        name = MLKEM_OIDS[oid]
        cert_oid, raw, _absent = certificate_spki(certificate)
        if MLKEM_OIDS.get(cert_oid) != name:
            raise SamlError("config", f"the certificate is not for the {what} ({name})")
        try:
            return DecryptionKey(name, MlKemKey(name, seed_of(private, 64, name), raw), certificate)
        except ValueError as err:
            raise SamlError("config", f"the {what} cannot be used: {err}") from err
    try:
        key = serialization.load_pem_private_key(key_pem.encode("utf-8"), password=None)
    except Exception as err:
        raise SamlError("config", f"the {what} cannot be read: {err}") from err
    wrapped = decryption_key_of(key)
    try:
        same = key.public_key().public_numbers() == certificate.public_key().public_numbers()
    except Exception:
        same = False
    if not same:
        raise SamlError("config", f"the certificate is not for the {what}")
    wrapped.certificate = certificate
    return wrapped
