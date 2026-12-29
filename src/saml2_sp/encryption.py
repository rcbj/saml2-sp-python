# SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
# SPDX-License-Identifier: MIT
"""Decrypting an EncryptedAssertion, EncryptedID or EncryptedAttribute (XML Encryption 1.1).

Key management, by the decryption key's type:

* RSA (2048 bits or more): ``xmlenc11#rsa-oaep`` (DigestMethod SHA-1/256/384/512 and MGF1
  SHA-1/256/384/512, each read on its own; SHA-1 when absent) and ``xmlenc#rsa-oaep-mgf1p``
  (MGF1 SHA-1, DigestMethod as given). RSA PKCS#1 v1.5 is refused.
* EC P-256/384/521: ``xmlenc11#ECDH-ES`` key agreement with ``xmlenc11#ConcatKDF``
  (SHA-256/384/512) and ``xmlenc#kw-aes128/192/256``.
* ML-KEM-512/768/1024: ``http://www.w3.org/2026/08/xmldsig-more#ml-kem-*`` with
  ``2021/04/xmldsig-more#hkdf`` (HMAC-SHA256/384/512, salt as given or absent); the HKDF output
  is the content key (draft-eastlake-rfc9231bis-xmlsec-uris; OUTBOUND_SPEC section 10).

Content: AES-128/192/256-GCM; AES-128/192/256-CBC only when ``allow_cbc`` (``allowCbcEncryption``)
is on, with XML Encryption's padding (only the last octet, 1 to 16, is read).

Providers (providers.XML_KEY_MANAGEMENT, providers.XML_CONTENT): RSA-OAEP key transport and every
content cipher are python-xmlsec's (xmlenc_standard); ECDH-ES with ConcatKDF and ML-KEM with HKDF are
this module's own code, because python-xmlsec cannot read the originator's ECKeyValue and xmlsec1
has no ML-KEM. Everything above them (what is accepted, the key fitting the method, the one error)
is this module's policy.

Every cryptographic failure (wrong key, altered key or content, tag, padding, a content key of the
wrong length, text that is not UTF-8) raises the same SamlError: DECRYPT_FAILED. A structural
refusal (an algorithm not accepted, CBC not allowed, a missing part) names what it refused.
"""

from __future__ import annotations

import base64
import binascii
import re

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.kdf.concatkdf import ConcatKDFHash
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from cryptography.hazmat.primitives.keywrap import aes_key_unwrap
from lxml import etree

from saml2_sp import xmlenc_standard
from saml2_sp.errors import SamlError
from saml2_sp.spkeys import DecryptionKey, decryption_key_of
from saml2_sp.xml import NS, attr, child, descendants, text

DECRYPT_FAILED = "the encrypted element cannot be decrypted with this service provider's key"

XENC11 = "http://www.w3.org/2009/xmlenc11#"
DSIG11 = "http://www.w3.org/2009/xmldsig11#"
MORE21 = "http://www.w3.org/2021/04/xmldsig-more#"
PQ = "http://www.w3.org/2026/08/xmldsig-more#"

GCM_CIPHERS = {
    XENC11 + "aes128-gcm": 16,
    XENC11 + "aes192-gcm": 24,
    XENC11 + "aes256-gcm": 32,
}
CBC_CIPHERS = {
    "http://www.w3.org/2001/04/xmlenc#aes128-cbc": 16,
    "http://www.w3.org/2001/04/xmlenc#aes192-cbc": 24,
    "http://www.w3.org/2001/04/xmlenc#aes256-cbc": 32,
}
OAEP_MGF1P = "http://www.w3.org/2001/04/xmlenc#rsa-oaep-mgf1p"
OAEP = XENC11 + "rsa-oaep"
ECDH_ES = XENC11 + "ECDH-ES"
CONCAT_KDF = XENC11 + "ConcatKDF"
HKDF_URI = MORE21 + "hkdf"
KEY_WRAPS = {
    "http://www.w3.org/2001/04/xmlenc#kw-aes128": 16,
    "http://www.w3.org/2001/04/xmlenc#kw-aes192": 24,
    "http://www.w3.org/2001/04/xmlenc#kw-aes256": 32,
}
MLKEM_METHODS = {PQ + "ml-kem-512": "ML-KEM-512", PQ + "ml-kem-768": "ML-KEM-768", PQ + "ml-kem-1024": "ML-KEM-1024"}
HKDF_PRFS = {
    "http://www.w3.org/2001/04/xmldsig-more#hmac-sha256": hashes.SHA256,
    "http://www.w3.org/2001/04/xmldsig-more#hmac-sha384": hashes.SHA384,
    "http://www.w3.org/2001/04/xmldsig-more#hmac-sha512": hashes.SHA512,
}
DIGESTS = {
    "http://www.w3.org/2000/09/xmldsig#sha1": "sha1",
    "http://www.w3.org/2001/04/xmlenc#sha256": "sha256",
    "http://www.w3.org/2001/04/xmldsig-more#sha384": "sha384",
    "http://www.w3.org/2001/04/xmlenc#sha512": "sha512",
}
MGFS = {
    XENC11 + "mgf1sha1": "sha1",
    XENC11 + "mgf1sha256": "sha256",
    XENC11 + "mgf1sha384": "sha384",
    XENC11 + "mgf1sha512": "sha512",
}
CURVE_OIDS = {"P-256": "1.2.840.10045.3.1.7", "P-384": "1.3.132.0.34", "P-521": "1.3.132.0.35"}
_CURVE = {"P-256": ec.SECP256R1, "P-384": ec.SECP384R1, "P-521": ec.SECP521R1}
_HASH = {"sha1": hashes.SHA1, "sha256": hashes.SHA256, "sha384": hashes.SHA384, "sha512": hashes.SHA512}


def key_transport_methods(kind: str) -> list[str]:
    """The key-management URIs this library accepts for a decryption key of ``kind``."""
    if kind == "rsa":
        return [OAEP, OAEP_MGF1P]
    if kind == "ec":
        return [ECDH_ES, *KEY_WRAPS]
    return [PQ + kind.lower()]


def content_methods(allow_cbc: bool) -> list[str]:
    """The content-encryption URIs accepted, strongest first."""
    gcm = list(reversed(GCM_CIPHERS))
    return gcm + (list(reversed(CBC_CIPHERS)) if allow_cbc else [])


class _Failed(Exception):
    """A cryptographic failure: reported only as DECRYPT_FAILED."""


def _refuse(message: str) -> None:
    raise SamlError("decryption", message)


def _b64(value: str) -> bytes:
    try:
        return base64.b64decode(re.sub(r"\s+", "", value or ""), validate=True)
    except (binascii.Error, ValueError):
        raise _Failed() from None


def _method(parent) -> tuple[etree._Element | None, str]:
    method = child(parent, NS["xenc"], "EncryptionMethod") if parent is not None else None
    return method, (attr(method, "Algorithm") or "") if method is not None else ""


def _first(parent, namespace: str, local: str):
    found = descendants(parent, namespace, local)
    return found[0] if found else None


def _cipher_value(encrypted_key) -> bytes:
    data = child(encrypted_key, NS["xenc"], "CipherData")
    value = child(data, NS["xenc"], "CipherValue") if data is not None else None
    if value is None:
        _refuse("the EncryptedKey has no CipherValue")
    return _b64(text(value))


def _oaep(method, alg: str, encrypted_key, key: DecryptionKey) -> bytes:
    digest_el = child(method, NS["ds"], "DigestMethod") if method is not None else None
    digest_uri = attr(digest_el, "Algorithm") if digest_el is not None else None
    digest = DIGESTS.get(digest_uri) if digest_uri else "sha1"
    if not digest:
        _refuse(f"the OAEP digest {digest_uri} is not supported")
    mgf = "sha1"
    if alg == OAEP and method is not None:
        mgf_el = child(method, XENC11, "MGF")
        mgf_uri = attr(mgf_el, "Algorithm") if mgf_el is not None else None
        if mgf_uri:
            mgf = MGFS.get(mgf_uri)
            if not mgf:
                _refuse(f"the OAEP mask generation function {mgf_uri} is not supported")
    _cipher_value(encrypted_key)
    if method is not None and child(method, NS["xenc"], "OAEPparams") is not None:
        # No OAEP label is accepted: an OAEPparams element is refused (before python-xmlsec, it was
        # ignored, and a message that used a label failed to decrypt).
        raise _Failed()
    try:
        return xmlenc_standard.unwrap_rsa(encrypted_key, key.key)
    except Exception:
        raise _Failed() from None


def _hex_bits(value: str | None, what: str) -> bytes:
    """A ConcatKDFParams attribute: hex, the first octet the count of padding bits (must be 0)."""
    try:
        raw = bytes.fromhex(value or "")
    except ValueError:
        _refuse(f"ConcatKDFParams {what} is not hex")
    if not raw or raw[0] != 0:
        _refuse(f"ConcatKDFParams {what} must start with 00 (whole octets)")
    return raw[1:]


def _ecdh(method_uri: str, encrypted_key, key: DecryptionKey) -> bytes:
    length = KEY_WRAPS[method_uri]
    agreement = _first(encrypted_key, NS["xenc"], "AgreementMethod")
    if agreement is None or attr(agreement, "Algorithm") != ECDH_ES:
        _refuse(f"{method_uri} needs an ECDH-ES AgreementMethod")
    kdm = child(agreement, XENC11, "KeyDerivationMethod")
    if kdm is None or attr(kdm, "Algorithm") != CONCAT_KDF:
        _refuse("ECDH-ES needs the ConcatKDF KeyDerivationMethod")
    params = child(kdm, XENC11, "ConcatKDFParams")
    if params is None:
        _refuse("ECDH-ES has no ConcatKDFParams")
    digest_el = child(params, NS["ds"], "DigestMethod")
    digest = DIGESTS.get(attr(digest_el, "Algorithm") if digest_el is not None else "")
    if digest not in ("sha256", "sha384", "sha512"):
        _refuse("ConcatKDF must digest with SHA-256, SHA-384 or SHA-512")
    other = b"".join(_hex_bits(params.get(name), name) for name in ("AlgorithmID", "PartyUInfo", "PartyVInfo"))
    for name in ("SuppPubInfo", "SuppPrivInfo"):
        if params.get(name) is not None:
            other += _hex_bits(params.get(name), name)
    originator = child(agreement, NS["xenc"], "OriginatorKeyInfo")
    ec_value = _first(originator, DSIG11, "ECKeyValue") if originator is not None else None
    if ec_value is None:
        _refuse("ECDH-ES has no originator ECKeyValue")
    named = child(ec_value, DSIG11, "NamedCurve")
    curve = key.curve
    if named is None or attr(named, "URI") != f"urn:oid:{CURVE_OIDS[curve]}":
        _refuse(f"the originator key is not on {curve}, the curve of this service provider's key")
    point = child(ec_value, DSIG11, "PublicKey")
    try:
        originator_key = ec.EllipticCurvePublicKey.from_encoded_point(_CURVE[curve](), _b64(text(point)))
        z = key.key.exchange(ec.ECDH(), originator_key)
        kek = ConcatKDFHash(_HASH[digest](), length, other).derive(z)
        return aes_key_unwrap(kek, _cipher_value(encrypted_key))
    except _Failed:
        raise
    except Exception:
        raise _Failed() from None


def _mlkem(method, method_uri: str, encrypted_key, key: DecryptionKey, cipher_uri: str, cipher_length: int) -> bytes:
    kdm = child(method, XENC11, "KeyDerivationMethod")
    if kdm is None or attr(kdm, "Algorithm") != HKDF_URI:
        _refuse(f"{method_uri} needs the HKDF KeyDerivationMethod")
    params = child(kdm, MORE21, "HKDFParams")
    if params is None:
        _refuse("HKDF has no HKDFParams")
    prf_el = child(params, MORE21, "PRF")
    prf = HKDF_PRFS.get(attr(prf_el, "Algorithm") if prf_el is not None else "")
    if prf is None:
        _refuse("the HKDF PRF must be hmac-sha256, hmac-sha384 or hmac-sha512")
    length_el = child(params, MORE21, "KeyLength")
    if length_el is None or text(length_el).strip() != str(cipher_length):
        _refuse(f"the HKDF KeyLength must be {cipher_length}, the key length of {cipher_uri}")
    info_el = child(params, MORE21, "Info")
    salt_el = child(params, MORE21, "Salt")
    info = _b64(text(info_el)) if info_el is not None else b""
    salt = _b64(text(salt_el)) if salt_el is not None else None
    ciphertext = _cipher_value(encrypted_key)
    try:
        shared = key.key.decapsulate(ciphertext)
        return HKDF(prf(), cipher_length, salt, info).derive(shared)
    except Exception:
        raise _Failed() from None


def _content_key(encrypted_key, key: DecryptionKey, cipher_uri: str, cipher_length: int) -> bytes:
    method, alg = _method(encrypted_key)
    if alg in (OAEP, OAEP_MGF1P):
        if key.kind != "rsa":
            _refuse(f"the content key is wrapped with {alg}, which needs an RSA key; this service provider's key is {key.kind}")
        return _oaep(method, alg, encrypted_key, key)
    if alg in KEY_WRAPS:
        if key.kind != "ec":
            _refuse(f"the content key is wrapped with ECDH-ES and {alg}, which needs an EC key; this service provider's key is {key.kind}")
        return _ecdh(alg, encrypted_key, key)
    if alg in MLKEM_METHODS:
        if key.kind != MLKEM_METHODS[alg]:
            _refuse(f"the content key is encapsulated with {MLKEM_METHODS[alg]}; this service provider's key is {key.kind}")
        return _mlkem(method, alg, encrypted_key, key, cipher_uri, cipher_length)
    _refuse(f"the content key is wrapped with {alg or '(none)'}; accepted are RSA-OAEP, ECDH-ES with AES Key Wrap, and ML-KEM")
    return b""


def _decrypt_content(data, blob: bytes, content_key: bytes, gcm: bool) -> bytes:
    """The content, by python-xmlsec (providers.XML_CONTENT). The length checks are ours."""
    if gcm and len(blob) < 12 + 16:
        raise _Failed()
    if not gcm and (len(blob) < 32 or len(blob) % 16):
        raise _Failed()
    try:
        return xmlenc_standard.decrypt_content(data, content_key)
    except Exception:
        raise _Failed() from None


def decrypt_element(encrypted: etree._Element, key, allow_cbc: bool = False) -> str:
    """The plaintext XML of an Encrypted* element, with this SP's DecryptionKey (or RSA/EC key)."""
    if key is None:
        _refuse("this service provider has no decryption key: its privateKey only signs; "
                "set encryptionKey and encryptionCertificate to receive encrypted assertions")
    key = decryption_key_of(key)
    data = child(encrypted, NS["xenc"], "EncryptedData")
    if data is None:
        _refuse(f"<{etree.QName(encrypted).localname}> has no EncryptedData")
    _m, alg = _method(data)
    if alg in GCM_CIPHERS:
        gcm, length = True, GCM_CIPHERS[alg]
    elif alg in CBC_CIPHERS:
        if not allow_cbc:
            _refuse(f"the content is encrypted with {alg}, which is unauthenticated and refused unless allowCbcEncryption is on")
        gcm, length = False, CBC_CIPHERS[alg]
    else:
        _refuse(f"the content is encrypted with {alg or '(none)'}, which is not supported")
    encrypted_keys = descendants(encrypted, NS["xenc"], "EncryptedKey")
    if not encrypted_keys:
        _refuse(f"<{etree.QName(encrypted).localname}> carries no EncryptedKey")
    cipher_data = child(data, NS["xenc"], "CipherData")
    cipher_value = child(cipher_data, NS["xenc"], "CipherValue") if cipher_data is not None else None
    if cipher_value is None:
        _refuse(f"<{etree.QName(encrypted).localname}> has no CipherValue")
    try:
        content_key = _content_key(encrypted_keys[0], key, alg, length)
        if len(content_key) != length:
            raise _Failed()
        return _decrypt_content(data, _b64(text(cipher_value)), content_key, gcm).decode("utf-8")
    except (_Failed, UnicodeDecodeError):
        raise SamlError("decryption", DECRYPT_FAILED) from None
