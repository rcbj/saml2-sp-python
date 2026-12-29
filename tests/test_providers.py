# SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
# SPDX-License-Identifier: MIT
"""The algorithm table (providers.py): every algorithm has one provider, every ``iya`` row names the
library release expected to take it over, and both providers work side by side under load.

Moving a row to ``standard`` is the checklist: the release in its ``expected`` column is out, the
row flips, and this file and the interop vectors (test_signature_algorithms.py, test_outbound.py)
pass through the library.
"""

from __future__ import annotations

import json
import sys
import threading
from pathlib import Path

import pytest
from cryptography import x509
from joserfc.jws import JWSRegistry
from signxml import SignatureMethod

from saml2_sp import jose, providers
from saml2_sp.encryption import decrypt_element
from saml2_sp.sigalgs import JWS_ALGS, XML_SIGNATURE_METHODS, XML_SIGNING_ONLY_METHODS
from saml2_sp.signature import verify_signed
from saml2_sp.spkeys import load_decryption_key
from saml2_sp.ssf.jws import verify_compact_jws
from saml2_sp.xml import parse_xml

FIXTURES = Path(__file__).parent / "fixtures"

# Every row still on iya, and what it waits for. A row that moves is deleted here in the same change.
IYA_ROWS = {
    ("jws", "ML-DSA-44"), ("jws", "ML-DSA-65"), ("jws", "ML-DSA-87"),
    ("jws", "SLH-DSA-SHA2-128s"), ("jws", "SLH-DSA-SHAKE-128s"),
    ("jws", "ML-DSA-44-ES256"), ("jws", "ML-DSA-65-ES256"), ("jws", "ML-DSA-65-ES384"),
    ("jws", "ML-DSA-87-ES384"), ("jws", "ML-DSA-44-Ed25519"), ("jws", "ML-DSA-65-Ed25519"),
    ("jws", "ML-DSA-87-Ed448"),
    ("xml-signature", "http://www.w3.org/2026/08/xmldsig-more#slh-dsa-sha2-128s"),
    ("xml-signature", "http://www.w3.org/2026/08/xmldsig-more#slh-dsa-shake-128s"),
    ("xml-key-management", "http://www.w3.org/2001/04/xmlenc#kw-aes128"),
    ("xml-key-management", "http://www.w3.org/2001/04/xmlenc#kw-aes192"),
    ("xml-key-management", "http://www.w3.org/2001/04/xmlenc#kw-aes256"),
    ("xml-key-management", "http://www.w3.org/2026/08/xmldsig-more#ml-kem-512"),
    ("xml-key-management", "http://www.w3.org/2026/08/xmldsig-more#ml-kem-768"),
    ("xml-key-management", "http://www.w3.org/2026/08/xmldsig-more#ml-kem-1024"),
}


def test_every_iya_row_is_listed_with_the_release_expected_to_add_it():
    rows = providers.iya_rows()
    assert {(kind, name) for kind, name, _why, _expected in rows} == IYA_ROWS
    for _kind, name, why, expected in rows:
        assert why and expected, f"{name} has no reason or expected release"


def test_every_algorithm_has_exactly_one_provider():
    assert set(providers.JWS) == set(JWS_ALGS)
    assert set(providers.XML_SIGNATURE) == set(XML_SIGNATURE_METHODS) | set(XML_SIGNING_ONLY_METHODS)


def test_a_standard_row_is_the_library_s_own_and_an_iya_row_is_not():
    """A standard JWS row is joserfc's own model; an iya one is ours, registered. A standard XML
    Signature row is a signxml SignatureMethod. When a library gains an iya row, this fails, which
    is the prompt to flip it."""
    for alg, row in providers.JWS.items():
        model = jose._Registry.algorithms[alg]
        ours = isinstance(model, jose._IyaAlgorithm)
        assert ours == (row["provider"] == providers.IYA), alg
        if not ours:
            assert model is JWSRegistry.algorithms[alg], alg
        else:
            assert not isinstance(JWSRegistry.algorithms.get(alg), jose._IyaAlgorithm), alg
    known = {method.value for method in SignatureMethod}
    for uri, row in providers.XML_SIGNATURE.items():
        assert (uri in known) == (row["provider"] == providers.STANDARD), uri


def _vector(path: Path) -> dict:
    return json.loads(path.read_text())


def _jws(name: str):
    vector = _vector(FIXTURES / "sig-interop" / "jws" / f"{name}.json")
    return lambda: verify_compact_jws(vector["token"], vector["jwks"]["keys"])["payload"] == vector["payload"]


def _jws_refused(name: str):
    vector = _vector(FIXTURES / "sig-interop" / "jws" / f"{name}.json")

    def check():
        try:
            verify_compact_jws(vector["token"], vector["jwks"]["keys"])
        except Exception:
            return True
        return False
    return check


def _xml(name: str):
    vector = _vector(FIXTURES / "sig-interop" / "xml" / f"{name}.json")
    cert = x509.load_pem_x509_certificate(vector["certificate_pem"].encode("ascii"))
    text = vector.get("assertion_xml") or vector["response_xml"]
    return lambda: verify_signed(parse_xml(text, "the vector"), [cert], "the vector") is not None


def _xmlenc(name: str):
    vector = _vector(FIXTURES / "outbound" / "xmlenc" / f"{name}.json")
    key = load_decryption_key(vector["recipient_private_key_pem"],
                              x509.load_pem_x509_certificate(vector["recipient_certificate_pem"].encode("ascii")))
    return lambda: decrypt_element(parse_xml(vector["encrypted_xml"], "the vector"), key) == vector["plaintext_xml"]


CHECKS = [
    _jws("ES256"), _jws("RS256"), _jws("ES256K"), _jws("EdDSA-ed448"), _jws("ML-DSA-44"),
    _jws("ML-DSA-65-ES256-draft07"), _jws("SLH-DSA-SHA2-128s"), _jws_refused("ES256--sig-flipped"),
    _jws_refused("ML-DSA-44--sig-flipped"),
    _xml("rsa-sha256"), _xml("ecdsa-sha384"), _xml("ml-dsa-65"), _xml("slh-dsa-sha2-128s"),
    _xmlenc("enc-rsa__aes256-gcm__rsa-oaep"), _xmlenc("enc-ec-p256__aes256-gcm"),
    _xmlenc("ml-kem-768__aes256-gcm"), _xmlenc("ml-kem-512__aes256-gcm"),
]


@pytest.fixture
def _switch_often():
    before = sys.getswitchinterval()
    sys.setswitchinterval(1e-6)
    yield
    sys.setswitchinterval(before)


def test_standard_and_iya_rows_verify_and_decrypt_in_parallel(_switch_often):
    """Threads start on one barrier and each runs every check, standard and iya mixed, in its own
    order: the libraries' process-wide registries are written only at import, so nothing a call
    does reaches another."""
    threads = 12
    barrier = threading.Barrier(threads)
    failures: list = []

    def run(index: int) -> None:
        barrier.wait()
        order = CHECKS[index % len(CHECKS):] + CHECKS[:index % len(CHECKS)]
        for _round in range(2):
            for number, check in enumerate(order):
                try:
                    if not check():
                        failures.append((index, number))
                except Exception as error:  # noqa: BLE001 - every failure is collected
                    failures.append((index, number, repr(error)))

    workers = [threading.Thread(target=run, args=(i,)) for i in range(threads)]
    for worker in workers:
        worker.start()
    for worker in workers:
        worker.join(120)
    assert not any(worker.is_alive() for worker in workers)
    assert not failures, failures


def test_python_xmlsec_imports_with_this_lxml():
    """python-xmlsec refuses to import unless lxml uses the libxml2 it was built with; the pins in
    pyproject.toml keep the two together (the CI job lowest-xml-libraries checks the low end)."""
    import xmlsec

    assert xmlsec.get_libxml_version()
