# SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
# SPDX-License-Identifier: MIT
"""What the wrapper refuses above the standard libraries, and what it leaves alone in them.

joserfc's class-level registry is never changed by this library; base64url segments and JWK
members are decoded strictly; a size limit has its own message; EdDSA verifies with warnings as
errors; ML-DSA XML signatures require the empty context; a CBC pad octet of 0 fails to decrypt;
text after a signed or encrypted element is not part of it.
"""

from __future__ import annotations

import base64
import json
import re
import subprocess
import sys
import warnings
from pathlib import Path

import pytest
from joserfc import jws as joserfc_jws
from joserfc.jwk import RSAKey
from joserfc.jws import JWSAlgModel, JWSRegistry
from lxml import etree
from signxml import SignatureConstructionMethod, XMLSigner

from saml2_sp import jose
from saml2_sp.encryption import DECRYPT_FAILED, decrypt_element
from saml2_sp.errors import SamlError
from saml2_sp.signature import sign_enveloped, verify_signed
from saml2_sp.spkeys import DecryptionKey, load_decryption_key, load_signing_key
from saml2_sp.ssf.jws import verify_compact_jws
from saml2_sp.x509util import create_self_signed_key_pair, create_signing_key_pair, load_certificate
from saml2_sp.xml import NS, parse_xml
import xmlenc_encrypt

FIXTURES = Path(__file__).parent / "fixtures"
JWS = FIXTURES / "sig-interop" / "jws"
_B64 = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_"


def _vector(name: str) -> dict:
    return json.loads((JWS / f"{name}.json").read_text())


def _spare_bit(value: str) -> str:
    """The same octets spelled differently: an unused low bit of the last character set."""
    unused = {2: 4, 3: 2}[len(value) % 4]
    index = _B64.index(value[-1])
    assert index % (1 << unused) == 0
    return value[:-1] + _B64[index + 1]


# --- joserfc's registry belongs to whoever else uses joserfc in the process --------------------

def test_importing_the_library_leaves_joserfc_s_registry_alone():
    assert not any(isinstance(model, jose._IyaAlgorithm) for model in JWSRegistry.algorithms.values())
    # joserfc's own list, read in a process that never imported this library.
    alone = subprocess.run([sys.executable, "-c", "import json; from joserfc.jws import JWSRegistry; "
                            "print(json.dumps(list(JWSRegistry.recommended)))"],
                           capture_output=True, text=True, check=True)
    assert list(JWSRegistry.recommended) == json.loads(alone.stdout)
    key = RSAKey.generate_key(2048)
    assert JWSRegistry.guess_algorithm(key, JWSRegistry.Strategy.SECURITY) is not None
    token = joserfc_jws.serialize_compact({"alg": "RS256"}, b"plain", key)
    assert joserfc_jws.deserialize_compact(token, key).payload == b"plain"


class _Squatter(JWSAlgModel):
    name = "ML-DSA-65"
    description = "another library's model"

    def sign(self, msg, key):
        raise AssertionError("never called")

    def verify(self, msg, sig, key):
        raise AssertionError("never called")


def test_another_library_registering_a_name_changes_nothing_here():
    vector = _vector("ML-DSA-65")
    added = "ML-DSA-65" not in JWSRegistry.algorithms
    JWSRegistry.algorithms.setdefault("ML-DSA-65", _Squatter())
    try:
        assert verify_compact_jws(vector["token"], vector["jwks"]["keys"])["payload"] == vector["payload"]
    finally:
        if added:
            del JWSRegistry.algorithms["ML-DSA-65"]


def test_eddsa_verifies_with_warnings_as_errors():
    vector = _vector("EdDSA-ed25519")
    with warnings.catch_warnings():
        warnings.simplefilter("error")
        assert verify_compact_jws(vector["token"], vector["jwks"]["keys"])["payload"] == vector["payload"]


# --- base64url segments are decoded strictly -------------------------------------------------

@pytest.mark.parametrize("name", ["ES256", "RS256", "ML-DSA-44", "SLH-DSA-SHA2-128s", "ML-DSA-65-ES256-draft07"])
@pytest.mark.parametrize("segment", [0, 1, 2])
def test_a_non_canonical_segment_is_refused(name, segment):
    vector = _vector(name)
    parts = vector["token"].split(".")
    if len(parts[segment]) % 4 not in (2, 3):
        pytest.skip("this segment has no unused bits")
    parts[segment] = _spare_bit(parts[segment])
    with pytest.raises(SamlError) as caught:
        verify_compact_jws(".".join(parts), vector["jwks"]["keys"])
    assert caught.value.code == "signature"


@pytest.mark.parametrize("name,member", [("ES256", "x"), ("ES256", "y"), ("EdDSA-ed25519", "x"), ("RS256", "n"),
                                         ("ML-DSA-44", "pub"), ("SLH-DSA-SHA2-128s", "pub")])
def test_a_non_canonical_jwk_member_is_refused(name, member):
    vector = _vector(name)
    jwk = dict(vector["jwks"]["keys"][0])
    if len(jwk[member]) % 4 not in (2, 3):
        pytest.skip("this member has no unused bits")
    jwk[member] = _spare_bit(jwk[member])
    with pytest.raises(SamlError, match="cannot be read"):
        verify_compact_jws(vector["token"], [jwk])


def test_a_key_a_library_cannot_read_gets_the_fixed_message(caplog):
    """A composite key whose ECDSA point is off the curve: cryptography's text stays in the log."""
    vector = _vector("ML-DSA-44-ES256-draft07")
    jwk = dict(vector["jwks"]["keys"][0])
    pub = bytearray(base64.urlsafe_b64decode(jwk["pub"] + "=" * (-len(jwk["pub"]) % 4)))
    pub[-1] ^= 0x01  # the last octet of y: the point is no longer on P-256
    jwk["pub"] = base64.urlsafe_b64encode(bytes(pub)).rstrip(b"=").decode()
    with caplog.at_level("DEBUG", logger="saml2_sp.ssf.jws"):
        with pytest.raises(SamlError) as caught:
            verify_compact_jws(vector["token"], [jwk])
    assert caught.value.code == "signature"
    assert str(caught.value) == f"the transmitter's key {jwk['kid']} cannot be read"
    assert "cannot be read" in caplog.text


def test_a_set_over_the_size_limit_has_its_own_message():
    vector = _vector("ES256")
    head, _body, sig = vector["token"].split(".")
    body = base64.urlsafe_b64encode(json.dumps({"x": "a" * jose.MAX_PAYLOAD_SEGMENT}).encode()).rstrip(b"=").decode()
    with pytest.raises(SamlError, match="larger than this receiver accepts"):
        verify_compact_jws(f"{head}.{body}.{sig}", vector["jwks"]["keys"])


def test_a_crit_member_is_refused_even_when_null():
    vector = _vector("ES256")
    head_b = vector["token"].split(".")[0]
    head = json.loads(base64.urlsafe_b64decode(head_b + "=" * (-len(head_b) % 4)))
    head["crit"] = None
    encoded = base64.urlsafe_b64encode(json.dumps(head).encode()).rstrip(b"=").decode()
    token = ".".join([encoded, *vector["token"].split(".")[1:]])
    with pytest.raises(SamlError, match="crit"):
        verify_compact_jws(token, vector["jwks"]["keys"])


# --- ML-DSA XML signatures require the empty context -----------------------------------------

def _ml_dsa_assertion(context: bytes):
    pair = create_signing_key_pair("ml-dsa-65", "idp.test", 30, "saml2-sp", None, 3072)
    key = load_signing_key(pair.private_key_pem, pair.certificate)
    xml = ('<saml:Assertion xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion" ID="_ctx" Version="2.0" '
           'IssueInstant="2026-12-29T00:00:00Z"><saml:Issuer>https://idp.test</saml:Issuer>'
           '<ds:Signature xmlns:ds="http://www.w3.org/2000/09/xmldsig#" Id="placeholder"/></saml:Assertion>')
    signer = XMLSigner(method=SignatureConstructionMethod.enveloped, signature_algorithm=key.method,
                       digest_algorithm=key.digest, c14n_algorithm="http://www.w3.org/2001/10/xml-exc-c14n#",
                       signature_context=context)
    signer.namespaces = {"ds": NS["ds"]}
    signed = signer.sign(etree.fromstring(xml), key=key.crypto_key, cert=[pair.certificate_pem],
                         reference_uri="#_ctx", id_attribute="ID")
    return parse_xml(etree.tostring(signed, encoding="unicode")), pair.certificate


def test_an_ml_dsa_xml_signature_with_the_empty_context_verifies():
    root, cert = _ml_dsa_assertion(b"")
    assert verify_signed(root, [cert], "the assertion")


def test_an_ml_dsa_xml_signature_with_another_context_is_refused():
    root, cert = _ml_dsa_assertion(b"other-protocol")
    with pytest.raises(SamlError, match="empty context"):
        verify_signed(root, [cert], "the assertion")


def test_the_standard_provider_itself_requires_the_empty_context():
    from saml2_sp import xmldsig_standard

    root, cert = _ml_dsa_assertion(b"other-protocol")
    with pytest.raises(Exception):
        xmldsig_standard.verify(root, cert, ["http://www.w3.org/2001/04/xmldsig-more#sha384"])


# --- text after an element is not part of it ---------------------------------------------------

@pytest.mark.parametrize("alg", ["rsa", "slh-dsa-sha2-128s"])
def test_text_after_a_signed_assertion_does_not_change_its_verification(alg):
    pair = create_signing_key_pair(alg, "idp.test", 30, "saml2-sp", None, 3072)
    key = load_signing_key(pair.private_key_pem, pair.certificate)
    assertion = ('<saml:Assertion xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion" ID="_tail" Version="2.0" '
                 'IssueInstant="2026-12-29T00:00:00Z"><saml:Issuer>https://idp.test</saml:Issuer></saml:Assertion>')
    signed = sign_enveloped(assertion, "_tail", key, pair.certificate)
    root = parse_xml(f'<wrapper>{signed}trailing text &amp; more</wrapper>')
    assert verify_signed(root[0], [pair.certificate], "the assertion")


def test_text_after_the_encrypted_parts_does_not_change_decryption():
    vector = json.loads((FIXTURES / "outbound" / "xmlenc" / "enc-rsa__aes256-gcm__rsa-oaep.json").read_text())
    key = load_decryption_key(vector["recipient_private_key_pem"], load_certificate(vector["recipient_certificate_pem"]))
    xml = vector["encrypted_xml"].replace("</xenc:EncryptedKey>", "</xenc:EncryptedKey>tail &lt;").replace(
        "</xenc:EncryptedData>", "</xenc:EncryptedData>tail &lt;")
    assert decrypt_element(parse_xml(xml, "the encrypted assertion"), key) == vector["plaintext_xml"]


# --- AES-CBC padding --------------------------------------------------------------------------

def test_a_cbc_pad_octet_of_zero_fails_with_the_one_error():
    pair = create_self_signed_key_pair("enc.test", 30, 2048)
    key = DecryptionKey("rsa", pair.private_key, pair.certificate)
    xml = xmlenc_encrypt.encrypt("<a>1</a>", pair.certificate, cipher="aes256-cbc")
    value = re.findall(r"<xenc:CipherValue>([^<]+)</xenc:CipherValue>", xml)[-1]
    raw = bytearray(base64.b64decode(value))
    raw[-17] ^= 0x08  # "<a>1</a>" pads with 8; this makes the last plaintext octet 0
    bad = xml.replace(value, base64.b64encode(bytes(raw)).decode())
    with pytest.raises(SamlError) as caught:
        decrypt_element(parse_xml(bad, "the encrypted assertion"), key, allow_cbc=True)
    assert str(caught.value) == DECRYPT_FAILED
