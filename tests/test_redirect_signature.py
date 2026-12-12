# SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
# SPDX-License-Identifier: MIT
"""The HTTP-Redirect query signature (#60): the XML Signature methods, each bound to its own key type.

Every query is signed here over the raw `SAMLResponse=..&RelayState=..&SigAlg=..` octets and read through
read_redirect with the signer's certificate as the configured identity provider certificate.
"""

from __future__ import annotations

import base64
import datetime
from functools import cache

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, ed25519, mldsa, padding, rsa
from cryptography.hazmat.primitives.asymmetric.utils import decode_dss_signature
from cryptography.x509.oid import NameOID
from pqcrypto.sign import slh_dsa_sha2_128s

from saml2_sp.bindings import deflate_raw, read_redirect, uri_escape
from saml2_sp.errors import SamlError
from saml2_sp.sigalgs import _der
from saml2_sp.signature import QUERY_SIGNATURE_ALGORITHMS, SIGNATURE_ALGORITHMS

MORE = "http://www.w3.org/2001/04/xmldsig-more#"
PQ = "http://www.w3.org/2026/08/xmldsig-more#"
XML = '<samlp:Response xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol" ID="_q" Version="2.0"/>'
_NAME = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "redirect-signer")])
_MLDSA = {"ml-dsa-44": mldsa.MLDSA44PrivateKey, "ml-dsa-65": mldsa.MLDSA65PrivateKey, "ml-dsa-87": mldsa.MLDSA87PrivateKey}
_SHA = {"sha256": hashes.SHA256, "sha384": hashes.SHA384, "sha512": hashes.SHA512}


def _certificate(public_key, signing_key) -> x509.Certificate:
    now = datetime.datetime.now(datetime.timezone.utc)
    builder = (
        x509.CertificateBuilder().subject_name(_NAME).issuer_name(_NAME).public_key(public_key)
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - datetime.timedelta(minutes=1)).not_valid_after(now + datetime.timedelta(days=1))
    )
    algorithm = hashes.SHA256() if isinstance(signing_key, (rsa.RSAPrivateKey, ec.EllipticCurvePrivateKey)) else None
    return builder.sign(signing_key, algorithm)


def _tlv(tag: int, body: bytes) -> bytes:
    n = len(body)
    length = bytes([n]) if n < 0x80 else bytes([0x80 | ((n.bit_length() + 7) // 8)]) + n.to_bytes((n.bit_length() + 7) // 8, "big")
    return bytes([tag]) + length + body


def _slh_dsa_certificate(public: bytes) -> x509.Certificate:
    """A certificate whose subjectPublicKeyInfo is id-slh-dsa-sha2-128s (RFC 9909), parameters absent.

    cryptography cannot put an SLH-DSA key in a certificate, so an Ed25519 certificate has its key swapped.
    The certificate's own signature is not what is tested: the configured certificate is trusted as is.
    """
    placeholder = ed25519.Ed25519PrivateKey.generate()
    der = _certificate(placeholder.public_key(), placeholder).public_bytes(serialization.Encoding.DER)
    _tag, cert_body, cert_end = _der(der, 0)
    _tag, tbs_body, tbs_end = _der(der, cert_body)
    fields, at = [], tbs_body
    while at < tbs_end:
        _tag, _body, end = _der(der, at)
        fields.append(der[at:end])
        at = end
    oid = bytes.fromhex("0609608648016503040314")  # 2.16.840.1.101.3.4.3.20
    fields[6] = _tlv(0x30, _tlv(0x30, oid) + _tlv(0x03, b"\x00" + public))  # [0] version first, so SPKI is 7th
    tbs = _tlv(0x30, b"".join(fields))
    return x509.load_der_x509_certificate(_tlv(0x30, tbs + der[tbs_end:cert_end]))


class Signer:
    def __init__(self, certificate: x509.Certificate, sign):
        self.certificate = certificate
        self.sign = sign


@cache
def rsa_signer(bits: int) -> Signer:
    key = rsa.generate_private_key(public_exponent=65537, key_size=bits)
    return Signer(_certificate(key.public_key(), key), lambda data, h: key.sign(data, padding.PKCS1v15(), _SHA[h]()))


@cache
def ec_signer(curve: str, encoding: str = "raw") -> Signer:
    key = ec.generate_private_key({"P-256": ec.SECP256R1(), "P-384": ec.SECP384R1()}[curve])
    size = (key.curve.key_size + 7) // 8

    def sign(data, h):
        der = key.sign(data, ec.ECDSA(_SHA[h]()))
        if encoding == "der":
            return der
        r, s = decode_dss_signature(der)
        return r.to_bytes(size, "big") + s.to_bytes(size, "big")
    return Signer(_certificate(key.public_key(), key), sign)


@cache
def mldsa_signer(name: str) -> Signer:
    key = _MLDSA[name].generate()
    return Signer(_certificate(key.public_key(), key), lambda data, _h: key.sign(data))


@cache
def slh_dsa_signer() -> Signer:
    public, secret = slh_dsa_sha2_128s.keygen()
    return Signer(_slh_dsa_certificate(public), lambda data, _h: slh_dsa_sha2_128s.sign(secret, data))


def signed_query(sig_alg: str, signer: Signer, hash_name: str | None = None, relay_state: str = "/back") -> str:
    parts = [
        f"SAMLResponse={uri_escape(base64.b64encode(deflate_raw(XML.encode())).decode())}",
        f"RelayState={uri_escape(relay_state)}",
        f"SigAlg={uri_escape(sig_alg)}",
    ]
    if hash_name is None:
        hash_name = "sha384" if sig_alg.endswith("384") else "sha512" if sig_alg.endswith("512") else "sha256"
    signature = signer.sign("&".join(parts).encode(), hash_name)
    return "&".join(parts) + f"&Signature={uri_escape(base64.b64encode(signature).decode())}"


def read(query: str, signer: Signer) -> dict:
    return read_redirect(query, "SAMLResponse", [signer.certificate])


def refused(query: str, signer: Signer, pattern: str = "does not verify") -> None:
    with pytest.raises(SamlError, match=pattern) as caught:
        read(query, signer)
    assert caught.value.code == "signature"


VALID = [
    (MORE + "rsa-sha256", lambda: rsa_signer(2048)),
    (MORE + "rsa-sha384", lambda: rsa_signer(2048)),
    (MORE + "rsa-sha512", lambda: rsa_signer(2048)),
    (MORE + "rsa-sha256", lambda: rsa_signer(3072)),
    (MORE + "rsa-sha512", lambda: rsa_signer(4096)),
    (MORE + "ecdsa-sha256", lambda: ec_signer("P-256")),
    (MORE + "ecdsa-sha384", lambda: ec_signer("P-384")),
    (MORE + "ecdsa-sha256", lambda: ec_signer("P-256", "der")),
    (PQ + "ml-dsa-44", lambda: mldsa_signer("ml-dsa-44")),
    (PQ + "ml-dsa-65", lambda: mldsa_signer("ml-dsa-65")),
    (PQ + "ml-dsa-87", lambda: mldsa_signer("ml-dsa-87")),
    (PQ + "slh-dsa-sha2-128s", slh_dsa_signer),
]


def _id(case) -> str:
    return case[0].rsplit("#", 1)[-1] if isinstance(case, tuple) else str(case)


@pytest.mark.parametrize("case", VALID, ids=[f"{_id(c)}-{i}" for i, c in enumerate(VALID)])
def test_a_query_signed_with_a_method_and_its_own_key_verifies(case):
    sig_alg, make = case
    signer = make()
    message = read(signed_query(sig_alg, signer), signer)
    assert message == {"xml": XML, "relay_state": "/back", "signed": True}


def test_the_redirect_binding_accepts_exactly_the_xml_signature_methods():
    assert set(QUERY_SIGNATURE_ALGORITHMS) == set(SIGNATURE_ALGORITHMS)
    assert {sig_alg for sig_alg, _ in VALID} == set(SIGNATURE_ALGORITHMS)


def test_rsa_under_2048_bits_is_refused():
    signer = rsa_signer(1024)
    for method in ("rsa-sha256", "rsa-sha384", "rsa-sha512"):
        refused(signed_query(MORE + method, signer), signer)


@pytest.mark.parametrize("encoding", ["raw", "der"])
def test_an_rsa_sigalg_never_verifies_with_an_ec_key(encoding):
    signer = ec_signer("P-256", encoding)
    refused(signed_query(MORE + "rsa-sha256", signer, "sha256"), signer)


@pytest.mark.parametrize(
    "sig_alg, make, hash_name",
    [
        (PQ + "ml-dsa-44", lambda: mldsa_signer("ml-dsa-65"), None),
        (PQ + "ml-dsa-87", lambda: mldsa_signer("ml-dsa-44"), None),
        (PQ + "slh-dsa-sha2-128s", lambda: mldsa_signer("ml-dsa-44"), None),
        (PQ + "ml-dsa-44", slh_dsa_signer, None),
        (MORE + "ecdsa-sha256", lambda: rsa_signer(2048), "sha256"),
        (MORE + "rsa-sha256", lambda: mldsa_signer("ml-dsa-44"), None),
    ],
    ids=["ml-dsa-44-with-65", "ml-dsa-87-with-44", "slh-dsa-with-ml-dsa", "ml-dsa-with-slh-dsa", "ecdsa-with-rsa", "rsa-with-ml-dsa"],
)
def test_a_method_never_verifies_with_another_kind_of_key(sig_alg, make, hash_name):
    signer = make()
    refused(signed_query(sig_alg, signer, hash_name), signer)


@pytest.mark.parametrize("sig_alg", ["http://www.w3.org/2000/09/xmldsig#rsa-sha1", MORE + "ecdsa-sha1", MORE + "rsa-sha224", "urn:unknown"])
def test_a_sigalg_outside_the_xml_methods_is_refused(sig_alg):
    signer = rsa_signer(2048)
    refused(signed_query(sig_alg, signer, "sha256"), signer, "which is refused")


def test_a_signature_by_another_key_of_the_right_kind_is_refused():
    other_key = mldsa.MLDSA65PrivateKey.generate()
    signer, other = mldsa_signer("ml-dsa-65"), Signer(_certificate(other_key.public_key(), other_key), None)
    refused(signed_query(PQ + "ml-dsa-65", signer), other)


def test_a_changed_relay_state_is_refused_for_every_method():
    for sig_alg, make in VALID:
        signer = make()
        query = signed_query(sig_alg, signer).replace("RelayState=%2Fback", "RelayState=%2Felse")
        refused(query, signer)
