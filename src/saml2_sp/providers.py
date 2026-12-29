# SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
# SPDX-License-Identifier: MIT
"""The one table that chooses who implements each algorithm: ``standard`` or ``iya``.

``standard`` is a maintained library: joserfc for JWS, signxml for XML Signature, python-xmlsec
(xmlsec1) for XML Encryption. ``iya`` is this package's own code, kept for what those libraries
do not support in a released version yet (post-quantum, composite, and two classic gaps named
below). Every provider decision in the package reads this table and nothing else, so moving an
algorithm to its library is one row: change ``IYA`` to ``STANDARD`` once the release in its
``expected`` column is out and the interop vectors pass through it.

Our policy (key sizes, the algorithm lists, the refusals, the error messages) sits above both
providers, in ``ssf/jws.py``, ``signature.py`` and ``encryption.py``; the table does not change it.
"""

from __future__ import annotations

STANDARD = "standard"
IYA = "iya"

_PQ = "http://www.w3.org/2026/08/xmldsig-more#"
_MORE = "http://www.w3.org/2001/04/xmldsig-more#"
_XENC = "http://www.w3.org/2001/04/xmlenc#"
_XENC11 = "http://www.w3.org/2009/xmlenc11#"


def _std(library: str) -> dict:
    return {"provider": STANDARD, "library": library}


def _iya(why: str, expected: str) -> dict:
    return {"provider": IYA, "why": why, "expected": expected}


_JOSERFC_NO_PQ = "joserfc 1.8.0 has no post-quantum JWS algorithm or AKP key type"

# JWS alg -> provider (Security Event Tokens; ssf/jws.py).
JWS = {
    **{alg: _std("joserfc") for alg in (
        "RS256", "RS384", "RS512", "PS256", "PS384", "PS512",
        "ES256", "ES384", "ES512", "ES256K", "EdDSA", "Ed25519",
    )},
    **{alg: _iya(_JOSERFC_NO_PQ, "a joserfc release with RFC 9964 ML-DSA and the AKP key type")
       for alg in ("ML-DSA-44", "ML-DSA-65", "ML-DSA-87")},
    **{alg: _iya(_JOSERFC_NO_PQ, "a joserfc release with SLH-DSA (draft-ietf-cose-sphincs-plus)")
       for alg in ("SLH-DSA-SHA2-128s", "SLH-DSA-SHAKE-128s")},
    **{alg: _iya(_JOSERFC_NO_PQ, "a joserfc release with draft-ietf-jose-pq-composite-sigs")
       for alg in ("ML-DSA-44-ES256", "ML-DSA-65-ES256", "ML-DSA-65-ES384", "ML-DSA-87-ES384",
                   "ML-DSA-44-Ed25519", "ML-DSA-65-Ed25519", "ML-DSA-87-Ed448")},
}

# XML Signature SignatureMethod URI -> provider (signature.py: verify_signed, sign_enveloped).
XML_SIGNATURE = {
    **{_MORE + name: _std("signxml") for name in (
        "rsa-sha256", "rsa-sha384", "rsa-sha512", "ecdsa-sha256", "ecdsa-sha384", "ecdsa-sha512",
    )},
    **{_PQ + name: _std("signxml") for name in ("ml-dsa-44", "ml-dsa-65", "ml-dsa-87")},
    **{_PQ + name: _iya("signxml 5.6.1 has no SLH-DSA SignatureMethod and no way to add one",
                        "a signxml release with draft-eastlake-rfc9231bis-xmlsec-uris SLH-DSA")
       for name in ("slh-dsa-sha2-128s", "slh-dsa-shake-128s")},
}

# XML Encryption key management (the EncryptedKey's EncryptionMethod) -> provider (encryption.py).
XML_KEY_MANAGEMENT = {
    _XENC + "rsa-oaep-mgf1p": _std("python-xmlsec"),
    _XENC11 + "rsa-oaep": _std("python-xmlsec"),
    **{_XENC + name: _iya(
        "ECDH-ES: python-xmlsec 1.3.18 cannot enable xmlsec1's KeyValue key data, so the "
        "originator's dsig11:ECKeyValue in OriginatorKeyInfo is not read and the vector fails",
        "a python-xmlsec release that exposes the key-info read context's enabled key data")
       for name in ("kw-aes128", "kw-aes192", "kw-aes256")},
    **{_PQ + name: _iya("xmlsec1 1.3.13 has no ML-KEM key transport",
                        "an xmlsec1 release (and python-xmlsec wheels) with ML-KEM and HKDF")
       for name in ("ml-kem-512", "ml-kem-768", "ml-kem-1024")},
}

# XML Encryption content (the EncryptedData's EncryptionMethod) -> provider (encryption.py).
XML_CONTENT = {
    **{_XENC11 + name: _std("python-xmlsec") for name in ("aes128-gcm", "aes192-gcm", "aes256-gcm")},
    **{_XENC + name: _std("python-xmlsec") for name in ("aes128-cbc", "aes192-cbc", "aes256-cbc")},
}

TABLES = {
    "jws": JWS,
    "xml-signature": XML_SIGNATURE,
    "xml-key-management": XML_KEY_MANAGEMENT,
    "xml-content": XML_CONTENT,
}


def provider(table: dict, name: str) -> str | None:
    """``standard`` or ``iya`` for ``name`` in ``table``; None when the name is not in it."""
    row = table.get(name)
    return row["provider"] if row else None


def iya_rows() -> list[tuple[str, str, str, str]]:
    """Every row still on ``iya``: (table, name, why, the library release expected to add it)."""
    return [(kind, name, row["why"], row["expected"])
            for kind, table in TABLES.items() for name, row in table.items() if row["provider"] == IYA]
