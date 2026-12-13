# SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
# SPDX-License-Identifier: MIT
"""A test-only XML encryptor (the identity provider's side), in the shapes iya-sts sends
(OUTBOUND_SPEC section 10): ML-KEM with HKDF-SHA256, ECDH-ES with ConcatKDF and kw-aes256,
RSA-OAEP with any digest and MGF1 pairing; AES-GCM, or AES-CBC with chosen padding octets."""

from __future__ import annotations

import base64
import os

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, mlkem, padding
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.concatkdf import ConcatKDFHash
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from cryptography.hazmat.primitives.keywrap import aes_key_wrap

from saml2_sp.sigalgs import certificate_spki

XENC = "http://www.w3.org/2001/04/xmlenc#"
XENC11 = "http://www.w3.org/2009/xmlenc11#"
CIPHERS = {"aes256-gcm": (XENC11 + "aes256-gcm", 32), "aes128-gcm": (XENC11 + "aes128-gcm", 16),
           "aes256-cbc": (XENC + "aes256-cbc", 32), "aes128-cbc": (XENC + "aes128-cbc", 16)}
DIGEST_URIS = {"sha1": "http://www.w3.org/2000/09/xmldsig#sha1", "sha256": XENC + "sha256",
               "sha384": "http://www.w3.org/2001/04/xmldsig-more#sha384", "sha512": XENC + "sha512"}
_H = {"sha1": hashes.SHA1, "sha256": hashes.SHA256, "sha384": hashes.SHA384, "sha512": hashes.SHA512}
_CURVE_OIDS = {"secp256r1": "1.2.840.10045.3.1.7", "secp384r1": "1.3.132.0.34", "secp521r1": "1.3.132.0.35"}
_MLKEM = {"2.16.840.1.101.3.4.4.1": "ml-kem-512", "2.16.840.1.101.3.4.4.2": "ml-kem-768", "2.16.840.1.101.3.4.4.3": "ml-kem-1024"}


def _b64(raw: bytes) -> str:
    return base64.b64encode(raw).decode()


def _cert_body(certificate) -> str:
    return _b64(certificate.public_bytes(serialization.Encoding.DER))


def _content(plaintext: bytes, cipher: str, key: bytes, pad_octets: bytes | None = None) -> bytes:
    if cipher.endswith("gcm"):
        iv = os.urandom(12)
        return iv + AESGCM(key).encrypt(iv, plaintext, None)
    iv = os.urandom(16)
    pad = 16 - len(plaintext) % 16
    filler = pad_octets if pad_octets is not None else bytes([pad]) * (pad - 1)
    padded = plaintext + filler[: pad - 1].ljust(pad - 1, b"\0") + bytes([pad])
    encryptor = Cipher(algorithms.AES(key), modes.CBC(iv)).encryptor()
    return iv + encryptor.update(padded) + encryptor.finalize()


def encrypt(plaintext: str, certificate, cipher: str = "aes256-gcm", oaep_digest: str = "sha256",
            oaep_mgf: str | None = "sha256", mgf1p: bool = False, pad_octets: bytes | None = None,
            content_key: bytes | None = None, wrapper: str = "EncryptedAssertion") -> str:
    """An Encrypted* element for the certificate's key (RSA, EC or ML-KEM)."""
    cipher_uri, length = CIPHERS[cipher]
    oid, raw, _ = certificate_spki(certificate)
    if oid in _MLKEM:
        name = _MLKEM[oid]
        if name == "ml-kem-512":
            from pqcrypto.kem import ml_kem_512
            ciphertext, shared = ml_kem_512.encaps(raw)
        else:
            cls = mlkem.MLKEM768PublicKey if name == "ml-kem-768" else mlkem.MLKEM1024PublicKey
            shared, ciphertext = cls.from_public_bytes(raw).encapsulate()
        kem = f"http://www.w3.org/2026/08/xmldsig-more#{name}"
        info = f"{kem}|{cipher_uri}".encode()
        key = HKDF(hashes.SHA256(), length, None, info).derive(shared)
        method = (f'<xenc:EncryptionMethod Algorithm="{kem}"><xenc11:KeyDerivationMethod xmlns:xenc11="{XENC11}" '
                  'Algorithm="http://www.w3.org/2021/04/xmldsig-more#hkdf"><dsig-more:HKDFParams '
                  'xmlns:dsig-more="http://www.w3.org/2021/04/xmldsig-more#"><dsig-more:PRF '
                  'Algorithm="http://www.w3.org/2001/04/xmldsig-more#hmac-sha256"/>'
                  f'<dsig-more:Info>{_b64(info)}</dsig-more:Info><dsig-more:KeyLength>{length}</dsig-more:KeyLength>'
                  '</dsig-more:HKDFParams></xenc11:KeyDerivationMethod></xenc:EncryptionMethod>'
                  f'<ds:KeyInfo><ds:X509Data><ds:X509Certificate>{_cert_body(certificate)}</ds:X509Certificate></ds:X509Data></ds:KeyInfo>')
        wrapped = ciphertext
    else:
        public = certificate.public_key()
        key = content_key or os.urandom(length)
        if isinstance(public, ec.EllipticCurvePublicKey):
            ephemeral = ec.generate_private_key(public.curve)
            z = ephemeral.exchange(ec.ECDH(), public)
            kw = XENC + "kw-aes256"
            kek = ConcatKDFHash(hashes.SHA256(), 32, kw.encode()).derive(z)
            wrapped = aes_key_wrap(kek, key)
            point = ephemeral.public_key().public_bytes(serialization.Encoding.X962, serialization.PublicFormat.UncompressedPoint)
            method = (f'<xenc:EncryptionMethod Algorithm="{kw}"/><ds:KeyInfo><xenc:AgreementMethod Algorithm="{XENC11}ECDH-ES">'
                      f'<xenc11:KeyDerivationMethod xmlns:xenc11="{XENC11}" Algorithm="{XENC11}ConcatKDF">'
                      f'<xenc11:ConcatKDFParams AlgorithmID="00{kw.encode().hex().upper()}" PartyUInfo="00" PartyVInfo="00">'
                      f'<ds:DigestMethod Algorithm="{XENC}sha256"/></xenc11:ConcatKDFParams></xenc11:KeyDerivationMethod>'
                      '<xenc:OriginatorKeyInfo><ds:KeyValue><dsig11:ECKeyValue xmlns:dsig11="http://www.w3.org/2009/xmldsig11#">'
                      f'<dsig11:NamedCurve URI="urn:oid:{_CURVE_OIDS[public.curve.name]}"/><dsig11:PublicKey>{_b64(point)}</dsig11:PublicKey>'
                      '</dsig11:ECKeyValue></ds:KeyValue></xenc:OriginatorKeyInfo><xenc:RecipientKeyInfo><ds:X509Data>'
                      f'<ds:X509Certificate>{_cert_body(certificate)}</ds:X509Certificate></ds:X509Data></xenc:RecipientKeyInfo>'
                      '</xenc:AgreementMethod></ds:KeyInfo>')
        else:
            mgf = "sha1" if mgf1p else (oaep_mgf or "sha1")
            wrapped = public.encrypt(key, padding.OAEP(mgf=padding.MGF1(_H[mgf]()), algorithm=_H[oaep_digest](), label=None))
            digest = f'<ds:DigestMethod Algorithm="{DIGEST_URIS[oaep_digest]}"/>'
            if mgf1p:
                method = f'<xenc:EncryptionMethod Algorithm="{XENC}rsa-oaep-mgf1p">{digest}</xenc:EncryptionMethod>'
            else:
                mgf_el = f'<xenc11:MGF xmlns:xenc11="{XENC11}" Algorithm="{XENC11}mgf1{oaep_mgf}"/>' if oaep_mgf else ""
                method = f'<xenc:EncryptionMethod Algorithm="{XENC11}rsa-oaep">{digest}{mgf_el}</xenc:EncryptionMethod>'
    blob = _content(plaintext.encode(), cipher, key, pad_octets)
    return (f'<saml:{wrapper} xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion">'
            f'<xenc:EncryptedData xmlns:xenc="{XENC}" Type="{XENC}Element">'
            f'<xenc:EncryptionMethod Algorithm="{cipher_uri}"/>'
            f'<ds:KeyInfo xmlns:ds="http://www.w3.org/2000/09/xmldsig#"><xenc:EncryptedKey>{method}'
            f'<xenc:CipherData><xenc:CipherValue>{_b64(wrapped)}</xenc:CipherValue></xenc:CipherData></xenc:EncryptedKey></ds:KeyInfo>'
            f'<xenc:CipherData><xenc:CipherValue>{_b64(blob)}</xenc:CipherValue></xenc:CipherData>'
            f'</xenc:EncryptedData></saml:{wrapper}>')
