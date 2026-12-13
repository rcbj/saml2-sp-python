# SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
# SPDX-License-Identifier: MIT
"""What the service provider signs and decrypts.

* AuthnRequest over HTTP-POST (enveloped) and HTTP-Redirect (SigAlg), and ArtifactResolve, signed
  with every method in spkeys.XML_SIGNING_METHODS, each checked with the library's own verifier.
* Every iya-sts XML Encryption vector in tests/fixtures/outbound/xmlenc decrypts; a wrong key,
  altered content and bad CBC padding fail with the one error; ML-KEM, ECDH-ES and RSA-OAEP
  (digest and MGF1 independent) end to end through the ACS; CBC only when allowed.
* Metadata publishes the encryption certificate by key type, with exactly the accepted methods.
* #63: an RSA privateKey or encryptionKey under 2048 bits is refused.

With OUTBOUND_ARTIFACTS=<dir> the signed requests are also written there in the input format of
sig-interop-vectors/outbound/tools/sts-verify.mjs.
"""

from __future__ import annotations

import base64
import hashlib
import json
import os
import re
from pathlib import Path
from urllib.parse import unquote

import pytest
from cryptography.hazmat.primitives.asymmetric import ec, rsa
from lxml import etree

from saml2_sp import SamlError, ServiceProvider
from saml2_sp import artifact as artifact_module
from saml2_sp.bindings import inflate_raw
from saml2_sp.cli import main as cli_main
from saml2_sp.encryption import DECRYPT_FAILED, decrypt_element
from saml2_sp.metadata import encryption_methods
from saml2_sp.pqkem import MlKemKey
from saml2_sp.sigalgs import verify_xml_signature
from saml2_sp.signature import SIGNATURE_ALGORITHMS, verify_signed
from saml2_sp.spkeys import XML_SIGNING_METHODS, DecryptionKey, load_decryption_key
from saml2_sp.x509util import (create_encryption_key_pair, create_self_signed_key_pair, create_signing_key_pair,
                               load_certificate, private_key_pem)
from saml2_sp.xml import NS, parse_xml
from stub_idp import ACS, SP_ENTITY, artifact_for, idp_metadata, response_xml, signed_assertion
import xmlenc_encrypt

VECTORS = Path(__file__).parent / "fixtures" / "outbound" / "xmlenc"
FILES = sorted(VECTORS.glob("*.json"))
EXC = "http://www.w3.org/2001/10/xml-exc-c14n#"

# signatureAlgorithm -> the generate-keys --alg that makes a fitting key
KEY_FOR = {
    "rsa-sha256": "rsa", "rsa-sha384": "rsa", "rsa-sha512": "rsa",
    "ecdsa-sha256": "ec-p256", "ecdsa-sha384": "ec-p384", "ecdsa-sha512": "ec-p521",
    "ml-dsa-44": "ml-dsa-44", "ml-dsa-65": "ml-dsa-65", "ml-dsa-87": "ml-dsa-87",
    "slh-dsa-sha2-128s": "slh-dsa-sha2-128s", "slh-dsa-shake-128s": "slh-dsa-shake-128s",
}
_PAIRS: dict = {}


def _pair(alg: str):
    if alg not in _PAIRS:
        _PAIRS[alg] = create_signing_key_pair(alg, "sp.test", 30, "saml2-sp", SP_ENTITY, 3072)  # product iya-sts wants 3072
    return _PAIRS[alg]


def _config(extra: dict | None = None, alg: str = "rsa") -> dict:
    pair = _pair(alg)
    out = {"entityId": SP_ENTITY, "acsUrl": ACS, "privateKey": pair.private_key_pem,
           "certificate": pair.certificate_pem, "idpMetadata": idp_metadata()}
    out.update(extra or {})
    return out


def _write(name: str, artifact: dict) -> None:
    out = os.environ.get("OUTBOUND_ARTIFACTS")
    if out:
        Path(out).mkdir(parents=True, exist_ok=True)
        (Path(out) / f"{name}.json").write_text(json.dumps(artifact, indent=1))


def _check_enveloped(xml: str, certificate, method: str) -> None:
    """The enveloped signature verifies with the library's verifier: digest and SignatureValue."""
    root = parse_xml(xml, "the signed message")
    signature = root.find(f"{{{NS['ds']}}}Signature")
    assert signature is not None and signature.getparent() is root
    info = signature.find(f"{{{NS['ds']}}}SignedInfo")
    assert info.find(f"{{{NS['ds']}}}CanonicalizationMethod").get("Algorithm") == EXC
    assert info.find(f"{{{NS['ds']}}}SignatureMethod").get("Algorithm") == XML_SIGNING_METHODS[method][0]
    ref = info.find(f"{{{NS['ds']}}}Reference")
    assert ref.get("URI") == f"#{root.get('ID')}"
    digest_uri = ref.find(f"{{{NS['ds']}}}DigestMethod").get("Algorithm")
    assert digest_uri == XML_SIGNING_METHODS[method][1]
    copy = etree.fromstring(etree.tostring(root))
    copy.remove(copy.find(f"{{{NS['ds']}}}Signature"))
    name = {"http://www.w3.org/2001/04/xmlenc#sha256": "sha256", "http://www.w3.org/2001/04/xmldsig-more#sha384": "sha384",
            "http://www.w3.org/2001/04/xmlenc#sha512": "sha512"}[digest_uri]
    digest = hashlib.new(name, etree.tostring(copy, method="c14n", exclusive=True)).digest()
    assert base64.b64decode(ref.find(f"{{{NS['ds']}}}DigestValue").text) == digest
    signed = etree.tostring(info, method="c14n", exclusive=True)
    value = base64.b64decode(signature.find(f"{{{NS['ds']}}}SignatureValue").text)
    assert verify_xml_signature(certificate, XML_SIGNING_METHODS[method][0], signed, value)
    if XML_SIGNING_METHODS[method][0] in SIGNATURE_ALGORITHMS:
        assert verify_signed(root, [certificate], "the request") is not None


@pytest.mark.parametrize("method", list(XML_SIGNING_METHODS))
def test_an_authn_request_is_signed_with_every_method(method):
    pair = _pair(KEY_FOR[method])
    sp = ServiceProvider.create(_config({"signatureAlgorithm": method}, KEY_FOR[method]))
    posted = sp.login(relay_state="r1", request_binding="post")
    xml = base64.b64decode(posted.fields["SAMLRequest"]).decode()
    _check_enveloped(xml, pair.certificate, method)
    redirect = sp.login(relay_state="r1", request_binding="redirect")
    query = redirect.url.split("?", 1)[1]
    signed, signature = query.split("&Signature=")
    assert f"SigAlg={XML_SIGNING_METHODS[method][0]}" in unquote(signed)
    assert verify_xml_signature(pair.certificate, XML_SIGNING_METHODS[method][0], signed.encode(),
                                base64.b64decode(unquote(signature)))
    message = inflate_raw(base64.b64decode(unquote(signed.split("&")[0].split("=", 1)[1]))).decode()
    assert "<ds:Signature" not in message
    common = {"root": "AuthnRequest", "sp_certificate_pem": pair.certificate_pem, "expect": "accepted",
              "method": method, "sig_alg": XML_SIGNING_METHODS[method][0]}
    _write(f"post--{method}", {"kind": "saml_post", "xml": xml, "message_field": "SAMLRequest",
                               "description": f"saml2-sp-python AuthnRequest over HTTP-POST, {method}", **common})
    _write(f"redirect--{method}", {"kind": "saml_redirect", "query": query, "message_field": "SAMLRequest",
                                   "description": f"saml2-sp-python AuthnRequest over HTTP-Redirect, {method}", **common})


@pytest.mark.parametrize("method", ["rsa-sha256", "ecdsa-sha384", "ml-dsa-65", "slh-dsa-shake-128s"])
def test_an_artifact_resolve_is_signed_with_the_key_s_method(method, monkeypatch):
    pair = _pair(KEY_FOR[method])
    sp = ServiceProvider.create(_config({"signatureAlgorithm": method, "responseBinding": "artifact"}, KEY_FOR[method]))
    sent = {}

    def capture(url, **kwargs):
        sent["body"] = kwargs["body"]
        raise SamlError("artifact", "captured")

    monkeypatch.setattr(artifact_module, "send", capture)
    with pytest.raises(SamlError, match="captured"):
        sp.acs("POST", "/saml/acs", {"SAMLart": artifact_for()}, request_id="_r")
    envelope = parse_xml(sent["body"], "the SOAP envelope")
    resolve = envelope.find(f".//{{{NS['samlp']}}}ArtifactResolve")
    xml = etree.tostring(resolve).decode()
    _check_enveloped(xml, pair.certificate, method)
    _write(f"artifact-resolve--{method}", {
        "kind": "saml_post", "xml": xml, "root": "ArtifactResolve", "message_field": "SAMLRequest",
        "sp_certificate_pem": pair.certificate_pem, "expect": "accepted", "method": method,
        "description": f"saml2-sp-python ArtifactResolve (SOAP, enveloped signature), {method}"})


def test_the_method_comes_from_the_key_and_an_explicit_one_must_fit():
    assert ServiceProvider.create(_config(None, "ec-p384")).config.signing_key.name == "ecdsa-sha384"
    assert ServiceProvider.create(_config(None, "ml-dsa-87")).config.signing_key.name == "ml-dsa-87"
    assert ServiceProvider.create(_config(None, "rsa")).config.signing_key.name == "rsa-sha256"
    with pytest.raises(SamlError, match="does not fit privateKey"):
        ServiceProvider.create(_config({"signatureAlgorithm": "ecdsa-sha256"}, "ec-p384"))
    with pytest.raises(SamlError, match="does not fit privateKey"):
        ServiceProvider.create(_config({"signatureAlgorithm": "ml-dsa-44"}, "rsa"))
    with pytest.raises(SamlError, match="signatureAlgorithm must be one of"):
        ServiceProvider.create(_config({"signatureAlgorithm": "rsa-sha1"}))
    with pytest.raises(SamlError, match="the certificate is not for the private key"):
        ServiceProvider.create(_config({"certificate": _pair("ml-dsa-44").certificate_pem}, "ml-dsa-65"))


def test_every_signing_method_has_a_case():
    assert set(KEY_FOR) == set(XML_SIGNING_METHODS)


def test_an_rsa_key_under_2048_bits_is_refused():
    small = create_self_signed_key_pair("sp.test", 30, 1024)
    with pytest.raises(SamlError, match="1024 bits"):
        ServiceProvider.create(_config({"privateKey": small.private_key_pem, "certificate": small.certificate_pem}))
    with pytest.raises(SamlError, match="1024 bits"):
        ServiceProvider.create(_config({"encryptionKey": small.private_key_pem, "encryptionCertificate": small.certificate_pem}, "ml-dsa-44"))
    with pytest.raises(SamlError, match="secp256k1|curve"):
        key = ec.generate_private_key(ec.SECP256K1())
        ServiceProvider.create(_config({"privateKey": private_key_pem(key)}))


# --- decryption ------------------------------------------------------------------------------

def _vector(path):
    return json.loads(path.read_text())


def _encrypted(xml: str):
    return parse_xml(xml, "the encrypted assertion")


@pytest.mark.parametrize("path", FILES, ids=lambda p: p.stem)
def test_every_iya_sts_xmlenc_vector_decrypts(path):
    vector = _vector(path)
    key = load_decryption_key(vector["recipient_private_key_pem"], load_certificate(vector["recipient_certificate_pem"]))
    assert decrypt_element(_encrypted(vector["encrypted_xml"]), key) == vector["plaintext_xml"]


def _other_key(key: DecryptionKey) -> DecryptionKey:
    if key.kind == "rsa":
        return DecryptionKey("rsa", rsa.generate_private_key(65537, 2048), None)
    if key.kind == "ec":
        return DecryptionKey("ec", ec.generate_private_key(key.key.curve), None)
    return DecryptionKey(key.kind, MlKemKey(key.kind, os.urandom(64)), None)


@pytest.mark.parametrize("path", FILES, ids=lambda p: p.stem)
def test_a_wrong_key_or_altered_content_fails_with_the_one_error(path):
    vector = _vector(path)
    key = load_decryption_key(vector["recipient_private_key_pem"], load_certificate(vector["recipient_certificate_pem"]))
    with pytest.raises(SamlError) as caught:
        decrypt_element(_encrypted(vector["encrypted_xml"]), _other_key(key))
    assert str(caught.value) == DECRYPT_FAILED
    values = re.findall(r"<xenc:CipherValue>([^<]+)</xenc:CipherValue>", vector["encrypted_xml"])
    for value in values:
        raw = bytearray(base64.b64decode(value))
        raw[len(raw) // 2] ^= 1
        altered = vector["encrypted_xml"].replace(value, base64.b64encode(bytes(raw)).decode())
        with pytest.raises(SamlError) as caught:
            decrypt_element(_encrypted(altered), key)
        assert str(caught.value) == DECRYPT_FAILED


def test_every_key_kind_has_a_vector():
    kinds = set()
    for path in FILES:
        vector = _vector(path)
        kinds.add(load_decryption_key(vector["recipient_private_key_pem"], load_certificate(vector["recipient_certificate_pem"])).kind)
    assert kinds == {"rsa", "ec", "ML-KEM-512", "ML-KEM-768", "ML-KEM-1024"}


RSA = create_self_signed_key_pair("enc.test", 30, 2048)
RSA_KEY = DecryptionKey("rsa", RSA.private_key, RSA.certificate)


@pytest.mark.parametrize("digest,mgf", [("sha256", "sha1"), ("sha1", "sha256"), ("sha512", "sha256"), ("sha384", "sha384"), ("sha256", None)])
def test_rsa_oaep_digest_and_mgf1_are_independent(digest, mgf):
    xml = xmlenc_encrypt.encrypt("<a>1</a>", RSA.certificate, oaep_digest=digest, oaep_mgf=mgf)
    assert decrypt_element(_encrypted(xml), RSA_KEY) == "<a>1</a>"
    xml = xmlenc_encrypt.encrypt("<a>1</a>", RSA.certificate, oaep_digest=digest, mgf1p=True)
    assert decrypt_element(_encrypted(xml), RSA_KEY) == "<a>1</a>"


def test_cbc_is_refused_by_default_and_its_padding_follows_xml_encryption():
    xml = xmlenc_encrypt.encrypt("<a>1</a>", RSA.certificate, cipher="aes256-cbc", pad_octets=b"\x99\x01\x02\x03\x04\x05\x06\x07")
    with pytest.raises(SamlError, match="refused unless allowCbcEncryption is on"):
        decrypt_element(_encrypted(xml), RSA_KEY)
    # Only the last octet of the padding is defined: arbitrary filler is accepted.
    assert decrypt_element(_encrypted(xml), RSA_KEY, allow_cbc=True) == "<a>1</a>"
    # A last octet out of range fails with the same error as a wrong key: no padding oracle.
    key = os.urandom(32)
    bad = xmlenc_encrypt.encrypt("<a>1</a>", RSA.certificate, cipher="aes256-cbc", content_key=key)
    raw = bytearray(base64.b64decode(re.findall(r"<xenc:CipherValue>([^<]+)</xenc:CipherValue>", bad)[-1]))
    raw[-17] ^= 0x40  # flips the last plaintext octet through the previous block
    value = re.findall(r"<xenc:CipherValue>([^<]+)</xenc:CipherValue>", bad)[-1]
    bad = bad.replace(value, base64.b64encode(bytes(raw)).decode())
    with pytest.raises(SamlError) as caught:
        decrypt_element(_encrypted(bad), RSA_KEY, allow_cbc=True)
    assert str(caught.value) == DECRYPT_FAILED


@pytest.mark.parametrize("enc_alg", ["ml-kem-512", "ml-kem-768", "ml-kem-1024", "ec-p256", "ec-p384", "rsa"])
@pytest.mark.parametrize("cipher", ["aes256-gcm", "aes128-gcm"])
def test_an_encrypted_assertion_is_read_through_the_acs(enc_alg, cipher):
    signing = _pair("ml-dsa-65")
    enc = create_encryption_key_pair(enc_alg, "enc.test", signing.private_key_pem, signing.certificate, 30, "saml2-sp")
    sp = ServiceProvider.create(_config({"encryptionKey": enc.private_key_pem, "encryptionCertificate": enc.certificate_pem,
                                         "wantAssertionsEncrypted": True}, "ml-dsa-65"))
    made = signed_assertion({"in_response_to": "_r"})
    xml = response_xml({"in_response_to": "_r", "sign": True,
                        "assertion": xmlenc_encrypt.encrypt(made["xml"], enc.certificate, cipher=cipher)})
    who = sp.acs("POST", "/saml/acs", {"SAMLResponse": base64.b64encode(xml.encode()).decode()}, request_id="_r")
    assert who.name_id == "alice-1234" and who.encrypted is True


def test_a_post_quantum_signing_key_alone_has_no_decryption_key():
    sp = ServiceProvider.create(_config(None, "ml-dsa-44"))
    assert sp.config.decryption_key is None
    assert 'use="encryption"' not in sp.metadata()
    made = signed_assertion({"in_response_to": "_r"})
    xml = response_xml({"in_response_to": "_r", "sign": True, "assertion": xmlenc_encrypt.encrypt(made["xml"], RSA.certificate)})
    with pytest.raises(SamlError, match="no decryption key"):
        sp.acs("POST", "/saml/acs", {"SAMLResponse": base64.b64encode(xml.encode()).decode()}, request_id="_r")


def _descriptors(xml: str) -> dict:
    root = etree.fromstring(xml.encode())
    out = {}
    for descriptor in root.iter(f"{{{NS['md']}}}KeyDescriptor"):
        cert = descriptor.find(f".//{{{NS['ds']}}}X509Certificate").text
        methods = [m.get("Algorithm") for m in descriptor.findall(f"{{{NS['md']}}}EncryptionMethod")]
        out[descriptor.get("use")] = (cert, methods)
    return out


@pytest.mark.parametrize("enc_alg", ["ml-kem-768", "rsa", "ec-p256"])
def test_metadata_publishes_the_encryption_certificate_by_key_type(enc_alg):
    signing = _pair("ml-dsa-65")
    enc = create_encryption_key_pair(enc_alg, "enc.test", signing.private_key_pem, signing.certificate, 30, "saml2-sp")
    for allow_cbc in (False, True):
        sp = ServiceProvider.create(_config({"encryptionKey": enc.private_key_pem, "encryptionCertificate": enc.certificate_pem,
                                             "allowCbcEncryption": allow_cbc}, "ml-dsa-65"))
        found = _descriptors(sp.metadata())
        assert "".join(signing.certificate_pem.splitlines()[1:-1]) == found["signing"][0]
        if enc_alg == "ec-p256":  # rcbj/iya-sts#2710: iya-sts refuses SP metadata with an EC encryption key
            assert "encryption" not in found
            continue
        assert "".join(enc.certificate_pem.splitlines()[1:-1]) == found["encryption"][0]
        kind = sp.config.decryption_key.kind
        assert found["encryption"][1] == encryption_methods(kind, allow_cbc)
        assert any("cbc" in m for m in found["encryption"][1]) is allow_cbc
    rsa_only = _descriptors(ServiceProvider.create(_config()).metadata())
    assert rsa_only["encryption"][0] == rsa_only["signing"][0]
    assert "http://www.w3.org/2009/xmlenc11#rsa-oaep" in rsa_only["encryption"][1]


def test_generate_keys_writes_every_signing_and_encryption_algorithm(tmp_path, capsys):
    for alg in ("ml-dsa-65", "slh-dsa-sha2-128s", "ec-p256"):
        key, cert = tmp_path / f"{alg}.key", tmp_path / f"{alg}.crt"
        cli_main(["generate-keys", "--key", str(key), "--cert", str(cert), "--alg", alg, "--entity-id", SP_ENTITY])
        assert oct(key.stat().st_mode & 0o777) == "0o600"
        for enc_alg in ("ml-kem-512", "ml-kem-1024", "ec-p384"):
            ekey, ecert = tmp_path / f"{alg}-{enc_alg}.key", tmp_path / f"{alg}-{enc_alg}.crt"
            cli_main(["generate-encryption-keys", "--signing-key", str(key), "--signing-cert", str(cert),
                      "--key", str(ekey), "--cert", str(ecert), "--alg", enc_alg])
            sp = ServiceProvider.create(_config({"privateKey": key.read_text(), "certificate": cert.read_text(),
                                                 "encryptionKey": ekey.read_text(), "encryptionCertificate": ecert.read_text()}))
            assert sp.config.decryption_key.kind in (enc_alg.upper(), "ec")
            made = xmlenc_encrypt.encrypt("<a>2</a>", sp.config.decryption_key.certificate)
            assert decrypt_element(_encrypted(made), sp.config.decryption_key) == "<a>2</a>"
    with pytest.raises(SystemExit, match="already exists"):
        cli_main(["generate-keys", "--key", str(tmp_path / "ml-dsa-65.key"), "--cert", str(tmp_path / "ml-dsa-65.crt")])


def test_keys_openssl_3_5_makes_are_read():
    """tests/fixtures/outbound/openssl: an ML-DSA-65 signing pair and an ML-KEM-768 encryption pair
    made with the README's OpenSSL 3.5 commands (seed-and-expanded PKCS#8). Test keys only."""
    folder = Path(__file__).parent / "fixtures" / "outbound" / "openssl"
    sp = ServiceProvider.create(_config({
        "privateKey": (folder / "sp.key").read_text(), "certificate": (folder / "sp.crt").read_text(),
        "encryptionKey": (folder / "enc.key").read_text(), "encryptionCertificate": (folder / "enc.crt").read_text()}))
    assert sp.config.signing_key.name == "ml-dsa-65" and sp.config.decryption_key.kind == "ML-KEM-768"
    made = xmlenc_encrypt.encrypt("<a>3</a>", sp.config.decryption_key.certificate)
    assert decrypt_element(_encrypted(made), sp.config.decryption_key) == "<a>3</a>"
