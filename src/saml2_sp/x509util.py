# SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
# SPDX-License-Identifier: MIT
"""A self-signed certificate for a service provider's signing key. SAML uses it only as a public-key container."""

from __future__ import annotations

import base64
from datetime import datetime, timedelta, timezone

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import NameOID


class KeyPair:
    def __init__(self, private_key_pem: str, certificate_pem: str, certificate: x509.Certificate, private_key: rsa.RSAPrivateKey) -> None:
        self.private_key_pem = private_key_pem
        self.certificate_pem = certificate_pem
        self.certificate = certificate
        self.private_key = private_key

    @property
    def fingerprint256(self) -> str:
        digest = self.certificate.fingerprint(hashes.SHA256())
        return ":".join(f"{b:02X}" for b in digest)

    @property
    def valid_to(self) -> str:
        not_after = self.certificate.not_valid_after_utc
        return not_after.strftime("%b %d %H:%M:%S %Y GMT").replace(" 0", "  ")


SP_ORGANIZATION = "saml2-sp"


def create_self_signed_key_pair(common_name: str, days: int = 1095, bits: int = 3072,
                                organization: str | None = None, uri: str | None = None) -> KeyPair:
    """An RSA key and a self-signed certificate.

    The subject is ``CN=<common_name>`` and, with ``organization``,
    ``O=<organization>``; ``uri`` (a service provider's entityID) is a
    subjectAltName URI. The CLI names every SP certificate that way, never by
    a bare host such as CN=localhost.
    """
    private_key = rsa.generate_private_key(public_exponent=65537, key_size=bits)
    attributes = [x509.NameAttribute(NameOID.COMMON_NAME, common_name)]
    if organization:
        attributes.append(x509.NameAttribute(NameOID.ORGANIZATION_NAME, organization))
    name = x509.Name(attributes)
    not_before = datetime.now(timezone.utc) - timedelta(seconds=60)
    not_after = not_before + timedelta(days=days)
    certificate = (
        x509.CertificateBuilder()
        .subject_name(name)
        .issuer_name(name)
        .public_key(private_key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(not_before)
        .not_valid_after(not_after)
        .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
        .add_extension(
            x509.KeyUsage(
                digital_signature=True,
                content_commitment=False,
                key_encipherment=True,
                data_encipherment=False,
                key_agreement=False,
                key_cert_sign=False,
                crl_sign=False,
                encipher_only=False,
                decipher_only=False,
            ),
            critical=True,
        )
    )
    if uri:
        certificate = certificate.add_extension(
            x509.SubjectAlternativeName([x509.UniformResourceIdentifier(uri)]), critical=False)
    certificate = certificate.sign(private_key, hashes.SHA256())
    private_pem = private_key.private_bytes(
        serialization.Encoding.PEM,
        serialization.PrivateFormat.PKCS8,
        serialization.NoEncryption(),
    ).decode()
    der = certificate.public_bytes(serialization.Encoding.DER)
    body = base64.b64encode(der).decode()
    lines = [body[i:i + 64] for i in range(0, len(body), 64)]
    certificate_pem = "-----BEGIN CERTIFICATE-----\n" + "\n".join(lines) + "\n-----END CERTIFICATE-----\n"
    return KeyPair(private_pem, certificate_pem, certificate, private_key)


def load_private_key(pem: str):
    return serialization.load_pem_private_key(pem.encode("utf-8"), password=None)


def load_certificate(pem: str) -> x509.Certificate:
    return x509.load_pem_x509_certificate(pem.encode("utf-8"))


def certificate_pem(certificate: x509.Certificate) -> str:
    der = certificate.public_bytes(serialization.Encoding.DER)
    body = base64.b64encode(der).decode()
    lines = [body[i:i + 64] for i in range(0, len(body), 64)]
    return "-----BEGIN CERTIFICATE-----\n" + "\n".join(lines) + "\n-----END CERTIFICATE-----\n"


def private_key_pem(key) -> str:
    return key.private_bytes(
        serialization.Encoding.PEM,
        serialization.PrivateFormat.PKCS8,
        serialization.NoEncryption(),
    ).decode()


# --- post-quantum and encryption key pairs -----------------------------------------------------
# cryptography builds certificates for RSA, EC and ML-DSA keys but has no SLH-DSA and no
# ML-KEM-512, and an ML-KEM key cannot sign its own certificate. These certificates are written
# here in DER: the TBSCertificate is signed by the given Signer (the key itself, or for an
# encryption key the service provider's signing key, whose subject is then the issuer).

SIGNING_KEY_ALGS = {
    "rsa": "RS256", "ec-p256": "ES256", "ec-p384": "ES384", "ec-p521": "ES512",
    "ml-dsa-44": "ML-DSA-44", "ml-dsa-65": "ML-DSA-65", "ml-dsa-87": "ML-DSA-87",
    "slh-dsa-sha2-128s": "SLH-DSA-SHA2-128s", "slh-dsa-shake-128s": "SLH-DSA-SHAKE-128s",
}
ENCRYPTION_KEY_ALGS = ("ml-kem-512", "ml-kem-768", "ml-kem-1024", "rsa", "ec-p256", "ec-p384", "ec-p521")
_SIG_OIDS = {
    "RS256": "1.2.840.113549.1.1.11", "ES256": "1.2.840.10045.4.3.2", "ES384": "1.2.840.10045.4.3.3",
    "ES512": "1.2.840.10045.4.3.4", "ML-DSA-44": "2.16.840.1.101.3.4.3.17", "ML-DSA-65": "2.16.840.1.101.3.4.3.18",
    "ML-DSA-87": "2.16.840.1.101.3.4.3.19", "SLH-DSA-SHA2-128s": "2.16.840.1.101.3.4.3.20",
    "SLH-DSA-SHAKE-128s": "2.16.840.1.101.3.4.3.26",
}
_MLKEM_OIDS = {"ML-KEM-512": "2.16.840.1.101.3.4.4.1", "ML-KEM-768": "2.16.840.1.101.3.4.4.2",
               "ML-KEM-1024": "2.16.840.1.101.3.4.4.3"}


def _pem(der: bytes, label: str) -> str:
    body = base64.b64encode(der).decode()
    return f"-----BEGIN {label}-----\n" + "\n".join(body[i:i + 64] for i in range(0, len(body), 64)) + f"\n-----END {label}-----\n"


def _name(common_name: str, organization: str | None) -> x509.Name:
    attributes = [x509.NameAttribute(NameOID.COMMON_NAME, common_name)]
    if organization:
        attributes.append(x509.NameAttribute(NameOID.ORGANIZATION_NAME, organization))
    return x509.Name(attributes)


def _der_certificate(subject: x509.Name, issuer: x509.Name, spki: bytes, issuer_signer, days: int,
                     key_encipherment: bool, uri: str | None) -> x509.Certificate:
    import os

    from cryptography.hazmat.primitives.asymmetric.utils import encode_dss_signature

    from saml2_sp.signer import _der, _oid_der

    def time(value: datetime) -> bytes:
        if value.year < 2050:
            return _der(0x17, value.strftime("%y%m%d%H%M%SZ").encode())
        return _der(0x18, value.strftime("%Y%m%d%H%M%SZ").encode())

    alg = issuer_signer.alg
    oid = _SIG_OIDS[alg]
    sig_alg = _der(0x30, _oid_der(oid) + (_der(0x05, b"") if alg == "RS256" else b""))
    not_before = datetime.now(timezone.utc).replace(microsecond=0) - timedelta(seconds=60)
    usage = b"\x03\x02\x05\x20" if key_encipherment else b"\x03\x02\x07\x80"  # keyEncipherment / digitalSignature
    extensions = [
        _der(0x30, _oid_der("2.5.29.19") + _der(0x01, b"\xff") + _der(0x04, _der(0x30, b""))),
        _der(0x30, _oid_der("2.5.29.15") + _der(0x01, b"\xff") + _der(0x04, usage)),
    ]
    if uri:
        extensions.append(_der(0x30, _oid_der("2.5.29.17") + _der(0x04, _der(0x30, _der(0x86, uri.encode())))))
    serial = int.from_bytes(os.urandom(16), "big") >> 1
    tbs = _der(0x30, b"".join([
        _der(0xA0, _der(0x02, b"\x02")),
        _der(0x02, serial.to_bytes((serial.bit_length() + 8) // 8, "big")),
        sig_alg,
        issuer.public_bytes(),
        _der(0x30, time(not_before) + time(not_before + timedelta(days=days))),
        subject.public_bytes(),
        spki,
        _der(0xA3, _der(0x30, b"".join(extensions))),
    ]))
    signature = issuer_signer.sign(tbs)
    if alg.startswith("ES"):
        half = len(signature) // 2
        signature = encode_dss_signature(int.from_bytes(signature[:half], "big"), int.from_bytes(signature[half:], "big"))
    der = _der(0x30, tbs + sig_alg + _der(0x03, b"\x00" + signature))
    return x509.load_der_x509_certificate(der)


def _spki(oid: str, raw: bytes) -> bytes:
    from saml2_sp.signer import _der, _oid_der
    return _der(0x30, _der(0x30, _oid_der(oid)) + _der(0x03, b"\x00" + raw))


def create_signing_key_pair(alg: str, common_name: str, days: int = 1095, organization: str | None = None,
                            uri: str | None = None, bits: int = 3072) -> KeyPair:
    """A signing key of ``alg`` (SIGNING_KEY_ALGS) and its self-signed certificate."""
    from saml2_sp.signer import _b64u_decode, generate_signer, load_signer, private_pem

    if alg == "rsa":
        return create_self_signed_key_pair(common_name, days, bits, organization, uri)
    if alg not in SIGNING_KEY_ALGS:
        raise ValueError(f"the key algorithm must be one of {', '.join(SIGNING_KEY_ALGS)}")
    signer = generate_signer(SIGNING_KEY_ALGS[alg])
    name = _name(common_name, organization)
    if signer.kty == "AKP":
        spki = _spki(_SIG_OIDS[signer.alg], _b64u_decode(signer.public_jwk["pub"], "pub"))
    else:
        spki = signer.key.public_key().public_bytes(serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)
    certificate = _der_certificate(name, name, spki, signer, days, False, uri)
    key_pem = private_pem(signer)
    load_signer(key_pem)  # the PEM reads back
    return KeyPair(key_pem, certificate_pem(certificate), certificate, signer.key)


def create_encryption_key_pair(alg: str, common_name: str, signing_key_pem: str, signing_certificate: x509.Certificate,
                               days: int = 1095, organization: str | None = None, uri: str | None = None) -> KeyPair:
    """A decryption key of ``alg`` (ENCRYPTION_KEY_ALGS) and a certificate for it (keyUsage
    keyEncipherment) issued by the service provider's signing certificate and key."""
    import os

    from cryptography.hazmat.primitives.asymmetric import ec

    from saml2_sp.pqkem import MlKemKey
    from saml2_sp.signer import _der, _oid_der, load_signer

    if alg not in ENCRYPTION_KEY_ALGS:
        raise ValueError(f"the encryption key algorithm must be one of {', '.join(ENCRYPTION_KEY_ALGS)}")
    issuer_signer = load_signer(signing_key_pem)
    if issuer_signer.kty == "RSA":
        issuer_signer = issuer_signer.with_alg("RS256")
    if issuer_signer.alg not in _SIG_OIDS:
        raise ValueError(f"a {issuer_signer.alg} key cannot issue the encryption certificate")
    if alg.startswith("ml-kem"):
        name = alg.upper()
        seed = os.urandom(64)
        raw = MlKemKey(name, seed).public
        spki = _spki(_MLKEM_OIDS[name], raw)
        private = _der(0x30, _der(0x02, b"\x00") + _der(0x30, _oid_der(_MLKEM_OIDS[name])) + _der(0x04, _der(0x80, seed)))
        key_pem, key = _pem(private, "PRIVATE KEY"), None
    else:
        if alg == "rsa":
            key = rsa.generate_private_key(65537, 3072)
        else:
            key = ec.generate_private_key({"ec-p256": ec.SECP256R1, "ec-p384": ec.SECP384R1, "ec-p521": ec.SECP521R1}[alg]())
        spki = key.public_key().public_bytes(serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)
        key_pem = private_key_pem(key)
    certificate = _der_certificate(_name(common_name, organization), signing_certificate.subject, spki,
                                   issuer_signer, days, True, uri)
    return KeyPair(key_pem, certificate_pem(certificate), certificate, key)
