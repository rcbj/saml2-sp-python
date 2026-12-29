# SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
# SPDX-License-Identifier: MIT
"""The iya side of the XML Signature provider: this package's own enveloped-signature code.

It is what signature.py did before signxml, moved and not rewritten, and it now serves only the
SignatureMethods ``providers.XML_SIGNATURE`` puts on ``iya`` (SLH-DSA, which signxml has no
method for). Exclusive and inclusive canonicalization are lxml's; the signature primitive is
``sigalgs.verify_xml_signature`` (SLH-DSA is pqcrypto's). signature.py has already checked the
structure (one Reference to this element, the methods, the transforms) before either side runs.
"""

from __future__ import annotations

import base64
import hashlib
import hmac

from lxml import etree

from saml2_sp.errors import SamlError
from saml2_sp.sigalgs import verify_xml_signature
from saml2_sp.xml import NS, attr, child, children, q

EXC_C14N = "http://www.w3.org/2001/10/xml-exc-c14n#"
C14N = "http://www.w3.org/TR/2001/REC-xml-c14n-20010315"
ENVELOPED = "http://www.w3.org/2000/09/xmldsig#enveloped-signature"
CANONICALIZATIONS = {
    EXC_C14N,
    "http://www.w3.org/2001/10/xml-exc-c14n#WithComments",
    C14N,
    "http://www.w3.org/TR/2001/REC-xml-c14n-20010315#WithComments",
}

_HASH = {"sha256": hashlib.sha256, "sha384": hashlib.sha384, "sha512": hashlib.sha512}


def inclusive_prefixes(transform: etree._Element) -> list[str] | None:
    for child_el in transform:
        if not isinstance(child_el.tag, str):
            continue
        name = etree.QName(child_el)
        if name.localname == "InclusiveNamespaces":
            return (child_el.get("PrefixList") or "").split()
    return None


def c14n(el: etree._Element, algorithm: str, prefixes: list[str] | None = None) -> bytes:
    comments = algorithm.endswith("WithComments")
    exclusive = "xml-exc-c14n" in algorithm
    if exclusive:
        return etree.tostring(el, method="c14n", exclusive=True, with_comments=comments, inclusive_ns_prefixes=prefixes)
    return etree.tostring(el, method="c14n", exclusive=False, with_comments=comments)


def _apply_transforms(el: etree._Element, signature: etree._Element, transform_els: list[etree._Element]) -> bytes:
    node: etree._Element | None = el
    data: bytes | None = None
    if not transform_els:
        return c14n(el, C14N)
    for index, transform in enumerate(transform_els):
        alg = attr(transform, "Algorithm") or ""
        if data is not None:
            node = etree.fromstring(data)
            data = None
        assert node is not None
        if alg == ENVELOPED:
            copied = etree.fromstring(etree.tostring(node, with_tail=False))
            for sig in children(copied, NS["ds"], "Signature"):
                # The enveloped transform removes the Signature that contains this Reference.
                value = "".join(children(sig, NS["ds"], "SignatureValue")[0].itertext()) if children(sig, NS["ds"], "SignatureValue") else ""
                original = "".join(children(signature, NS["ds"], "SignatureValue")[0].itertext()) if children(signature, NS["ds"], "SignatureValue") else ""
                if value.replace(" ", "") == original.replace(" ", "") or sig.getparent() is copied:
                    sig.getparent().remove(sig)
                    break
            node = copied
            continue
        if alg in CANONICALIZATIONS:
            # The Reference is always a same-document "#id", whose comments are omitted before any
            # transform (XMLDSig section 4.4.3.3), so #WithComments keeps none: as signxml does.
            data = c14n(node, alg.replace("#WithComments", ""), inclusive_prefixes(transform))
            node = None
            if index == len(transform_els) - 1:
                return data
            continue
        raise SamlError("signature", f"the signature uses the transform {alg or '(none)'}, which is refused")
    if data is not None:
        return data
    assert node is not None
    return c14n(node, C14N)


def _text(el: etree._Element | None) -> str:
    if el is None:
        return ""
    return "".join(el.itertext()).strip()


def verify(el: etree._Element, certs: list, what: str, sig_alg: str, digest_name: str) -> etree._Element:
    """The element, its enveloped Signature removed, once the signature verifies with one of certs."""
    sig_el = child(el, NS["ds"], "Signature")
    signed_info = child(sig_el, NS["ds"], "SignedInfo")
    ref = children(signed_info, NS["ds"], "Reference")[0]
    transforms_el = child(ref, NS["ds"], "Transforms")
    transform_els = children(transforms_el, NS["ds"], "Transform") if transforms_el is not None else []
    reference = _apply_transforms(el, sig_el, transform_els)
    digest_value = child(ref, NS["ds"], "DigestValue")
    try:
        got = base64.b64decode(_text(digest_value))
    except Exception as err:
        raise SamlError("signature", f"{what}'s signature does not verify against the identity provider's certificate: the digest is not base64") from err
    want = _HASH[digest_name](reference).digest()
    if not hmac.compare_digest(got, want):
        raise SamlError("signature", f"{what}'s signature does not verify against the identity provider's certificate: the signature does not verify")
    method = child(signed_info, NS["ds"], "CanonicalizationMethod")
    c14n_alg = attr(method, "Algorithm") or ""
    info_prefixes = inclusive_prefixes(method) if method is not None else None
    signed_bytes = c14n(signed_info, c14n_alg, info_prefixes)
    signature_value = child(sig_el, NS["ds"], "SignatureValue")
    try:
        sig_bytes = base64.b64decode(_text(signature_value))
    except Exception as err:
        raise SamlError("signature", f"{what}'s signature does not verify against the identity provider's certificate: the signature value is not base64") from err
    if not any(verify_xml_signature(cert, sig_alg, signed_bytes, sig_bytes) for cert in certs):
        raise SamlError("signature", f"{what}'s signature does not verify against the identity provider's certificate: the signature does not verify")
    copied = etree.fromstring(etree.tostring(el, with_tail=False))
    for sig in list(children(copied, NS["ds"], "Signature")):
        copied.remove(sig)
    return copied


def sign(target: etree._Element, element_id: str, key, certificate_body: str) -> etree._Element:
    """Put an enveloped signature on ``target`` (right after its saml:Issuer): exclusive c14n, one
    Reference ``#element_id`` with the enveloped-signature and exclusive c14n Transforms, KeyInfo
    with the certificate. ``key`` is a spkeys.SigningKey."""
    reference = etree.tostring(target, method="c14n", exclusive=True, with_comments=False)
    digest = base64.b64encode(_HASH[key.digest_name](reference).digest()).decode("ascii")
    signature = _signature_element(element_id, digest, certificate_body, key)
    issuer = None
    for candidate in children(target, NS["saml"], "Issuer"):
        issuer = candidate
        break
    if issuer is not None:
        issuer.addnext(signature)
    else:
        target.insert(0, signature)
    signed_info = children(signature, NS["ds"], "SignedInfo")[0]
    signed_bytes = etree.tostring(signed_info, method="c14n", exclusive=True, with_comments=False)
    value = base64.b64encode(key.sign(signed_bytes)).decode("ascii")
    children(signature, NS["ds"], "SignatureValue")[0].text = value
    return target


def _signature_element(element_id: str, digest: str, certificate_body: str, key) -> etree._Element:
    nsmap = {"ds": NS["ds"]}
    signature = etree.Element(q(NS["ds"], "Signature"), nsmap=nsmap)
    signed_info = etree.SubElement(signature, q(NS["ds"], "SignedInfo"))
    method_c14n = etree.SubElement(signed_info, q(NS["ds"], "CanonicalizationMethod"))
    method_c14n.set("Algorithm", EXC_C14N)
    method = etree.SubElement(signed_info, q(NS["ds"], "SignatureMethod"))
    method.set("Algorithm", key.method)
    ref = etree.SubElement(signed_info, q(NS["ds"], "Reference"))
    ref.set("URI", f"#{element_id}")
    transforms = etree.SubElement(ref, q(NS["ds"], "Transforms"))
    enveloped = etree.SubElement(transforms, q(NS["ds"], "Transform"))
    enveloped.set("Algorithm", ENVELOPED)
    exc = etree.SubElement(transforms, q(NS["ds"], "Transform"))
    exc.set("Algorithm", EXC_C14N)
    digest_method = etree.SubElement(ref, q(NS["ds"], "DigestMethod"))
    digest_method.set("Algorithm", key.digest)
    digest_value = etree.SubElement(ref, q(NS["ds"], "DigestValue"))
    digest_value.text = digest
    etree.SubElement(signature, q(NS["ds"], "SignatureValue"))
    key_info = etree.SubElement(signature, q(NS["ds"], "KeyInfo"))
    data = etree.SubElement(key_info, q(NS["ds"], "X509Data"))
    cert = etree.SubElement(data, q(NS["ds"], "X509Certificate"))
    cert.text = certificate_body
    return signature
