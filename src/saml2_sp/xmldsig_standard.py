# SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
# SPDX-License-Identifier: MIT
"""The standard side of the XML Signature provider: signxml.

signxml canonicalizes, resolves the one Reference, applies its Transforms, checks the digest and
the SignatureValue, and returns the subtree it verified, which is the only thing signature.py
reads afterwards. It serves the SignatureMethods ``providers.XML_SIGNATURE`` puts on
``standard``: RSA PKCS#1 v1.5, ECDSA (raw r || s, XML Signature 1.1) and ML-DSA (pure, empty
context, draft-eastlake-rfc9231bis-xmlsec-uris' URIs, which are signxml's).

A verifier or signer is made per call: signxml keeps per-call state on the instance, so one
shared between threads would mix two calls' settings.
"""

from __future__ import annotations

from cryptography import x509
from lxml import etree
from signxml import (
    CanonicalizationMethod,
    DigestAlgorithm,
    SignatureConfiguration,
    SignatureConstructionMethod,
    SignatureMethod,
    XMLSigner,
    XMLVerifier,
)

from saml2_sp import providers
from saml2_sp.xml import NS, children, q

EXC_C14N = "http://www.w3.org/2001/10/xml-exc-c14n#"

_METHODS = frozenset(
    SignatureMethod(uri) for uri, row in providers.XML_SIGNATURE.items() if row["provider"] == providers.STANDARD
)


def verify(el: etree._Element, cert: x509.Certificate, digests: list[str]) -> etree._Element:
    """The subtree signxml verified with ``cert``: ``el`` as signed, its enveloped Signature removed.

    Raises when it does not verify. ``el``'s Signature must be its own child (``location``), with
    exactly one Reference. The certificate is the one configured or published in metadata, never
    the one in KeyInfo (``x509_cert``). Its validity period is not checked, as it was not before:
    SAML trusts a metadata certificate by its key, and the time signxml checks it at is the
    certificate's own notBefore. A Reference with no c14n Transform is canonicalized with
    inclusive Canonical XML 1.0 (XMLDSig section 4.4.3.2), signxml's default being 1.1.
    """
    config = SignatureConfiguration(
        require_x509=True,
        location="./",
        expect_references=1,
        signature_methods=_METHODS,
        digest_algorithms=frozenset(DigestAlgorithm(uri) for uri in digests),
        default_reference_c14n_method=CanonicalizationMethod.CANONICAL_XML_1_0,
        verification_time=cert.not_valid_before_utc,
        # Pure ML-DSA with the EMPTY context only: without this, signxml would verify with
        # whatever SignatureContext the document itself names.
        signature_context=b"",
    )
    # The same detached copy signxml would make, without the element's tail: text after the element
    # in its document is not part of it (signxml's own copy would keep it and fail to parse).
    detached = etree.fromstring(etree.tostring(el, with_tail=False))
    result = XMLVerifier().verify(detached, x509_cert=cert, expect_config=config, id_attribute="ID")
    if result.signed_xml is None:
        raise ValueError("the signed data is not XML")
    return result.signed_xml


def sign(target: etree._Element, element_id: str, key, certificate_pem: str) -> etree._Element:
    """``target`` with an enveloped signature right after its saml:Issuer, made by signxml: exclusive
    c14n, one Reference ``#element_id`` with the enveloped-signature and exclusive c14n Transforms,
    KeyInfo carrying the certificate. ``key`` is a spkeys.SigningKey with a cryptography key."""
    placeholder = etree.Element(q(NS["ds"], "Signature"), {"Id": "placeholder"}, nsmap={"ds": NS["ds"]})
    issuer = next(iter(children(target, NS["saml"], "Issuer")), None)
    if issuer is not None:
        issuer.addnext(placeholder)
    else:
        target.insert(0, placeholder)
    signer = XMLSigner(
        method=SignatureConstructionMethod.enveloped,
        signature_algorithm=key.method,
        digest_algorithm=key.digest,
        c14n_algorithm=EXC_C14N,
    )
    signer.namespaces = {"ds": NS["ds"]}
    return signer.sign(target, key=key.crypto_key, cert=[certificate_pem], reference_uri=f"#{element_id}", id_attribute="ID")
