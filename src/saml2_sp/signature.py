# SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
# SPDX-License-Identifier: MIT
"""XML signatures: the policy, above the XML Signature provider that checks them.

Once a signature verifies, the element is read from the XML the provider reports it verified, never
from a sibling that arrived beside it. A signature is accepted only as an enveloped signature of
its own parent, with exactly one Reference, to that parent's ID, in a document where no two
elements share an ID.

SignatureMethod: rsa-sha256/384/512, ecdsa-sha256/384 (raw r || s), ml-dsa-44/65/87 and
slh-dsa-sha2-128s (pure, empty context), verified with the configured certificate's key, of the
type and size the method needs (sigalgs.xml_key_fits). ``providers.XML_SIGNATURE`` says who checks
each: signxml (xmldsig_standard) or this package's own code (xmldsig_iya, SLH-DSA only). The
HTTP-Redirect query signature (SigAlg) takes the same methods through sigalgs.verify_xml_signature
(QUERY_SIGNATURE_ALGORITHMS is SIGNATURE_ALGORITHMS).
"""

from __future__ import annotations

from lxml import etree

from saml2_sp import providers, xmldsig_iya, xmldsig_standard
from saml2_sp.errors import SamlError
from saml2_sp.sigalgs import XML_SIGNATURE_METHODS, xml_key_fits, xml_signature_name
from saml2_sp.xml import NS, assert_unique_ids, attr, child, children, pem_body

EXC_C14N = "http://www.w3.org/2001/10/xml-exc-c14n#"
EXC_C14N_COMMENTS = "http://www.w3.org/2001/10/xml-exc-c14n#WithComments"
C14N = "http://www.w3.org/TR/2001/REC-xml-c14n-20010315"
C14N_COMMENTS = "http://www.w3.org/TR/2001/REC-xml-c14n-20010315#WithComments"
ENVELOPED = "http://www.w3.org/2000/09/xmldsig#enveloped-signature"

# XML Signature methods: SignatureMethod URI -> short name (rsa-sha256, ecdsa-sha384, ml-dsa-65, ...).
SIGNATURE_ALGORITHMS = {uri: xml_signature_name(uri) for uri in XML_SIGNATURE_METHODS}
# The HTTP-Redirect binding's SigAlg values: exactly the XML Signature methods, verified by the same
# sigalgs.verify_xml_signature (key type bound to the method, RSA 2048 bits or more).
QUERY_SIGNATURE_ALGORITHMS = SIGNATURE_ALGORITHMS
DIGEST_ALGORITHMS = {
    "http://www.w3.org/2001/04/xmlenc#sha256": "sha256",
    "http://www.w3.org/2001/04/xmldsig-more#sha384": "sha384",
    "http://www.w3.org/2001/04/xmlenc#sha512": "sha512",
}
TRANSFORMS = {ENVELOPED, EXC_C14N, EXC_C14N_COMMENTS, C14N, C14N_COMMENTS}
CANONICALIZATIONS = {EXC_C14N, EXC_C14N_COMMENTS, C14N, C14N_COMMENTS}
RSA_SHA256 = "http://www.w3.org/2001/04/xmldsig-more#rsa-sha256"
SHA256 = "http://www.w3.org/2001/04/xmlenc#sha256"


def is_signed(el: etree._Element) -> bool:
    return len(children(el, NS["ds"], "Signature")) > 0


def _algorithm(parent: etree._Element, local: str) -> str:
    found = child(parent, NS["ds"], local)
    if found is None:
        return ""
    return attr(found, "Algorithm") or ""


def verify_signed(el: etree._Element, certs: list, what: str) -> str | None:
    sig_el = child(el, NS["ds"], "Signature")
    if sig_el is None:
        return None
    element_id = attr(el, "ID")
    if not element_id:
        raise SamlError("signature", f"{what} is signed but has no ID for the signature to refer to")
    signed_info = child(sig_el, NS["ds"], "SignedInfo")
    if signed_info is None:
        raise SamlError("signature", f"{what}'s signature has no SignedInfo")
    c14n_alg = _algorithm(signed_info, "CanonicalizationMethod")
    if c14n_alg not in CANONICALIZATIONS:
        raise SamlError("signature", f"{what}'s signature uses the canonicalization {c14n_alg or '(none)'}, which is refused")
    sig_alg = _algorithm(signed_info, "SignatureMethod")
    if sig_alg not in SIGNATURE_ALGORITHMS:
        raise SamlError("signature", f"{what}'s signature uses {sig_alg or '(none)'}, which is refused (accepted: {', '.join(SIGNATURE_ALGORITHMS.values())}; SHA-1 is not)")
    method_el = child(signed_info, NS["ds"], "SignatureMethod")
    if method_el is not None and any(isinstance(c.tag, str) for c in method_el):
        # A SignatureMethod takes no parameters here: ML-DSA XML signatures require the empty
        # context, and no accepted method has another parameter.
        raise SamlError("signature", f"{what}'s SignatureMethod carries parameters, which are refused (ML-DSA XML signatures require the empty context)")
    refs = children(signed_info, NS["ds"], "Reference")
    if len(refs) != 1:
        raise SamlError("signature", f"{what}'s signature has {len(refs)} references; exactly one is accepted")
    ref = refs[0]
    if attr(ref, "URI") != f"#{element_id}":
        raise SamlError("signature", f"{what}'s signature refers to {attr(ref, 'URI') or '(nothing)'}, not to {what} itself (#{element_id})")
    digest_alg = _algorithm(ref, "DigestMethod")
    digest_name = DIGEST_ALGORITHMS.get(digest_alg)
    if not digest_name:
        raise SamlError("signature", f"{what}'s signature digests with {digest_alg or '(none)'}, which is refused")
    transforms_el = child(ref, NS["ds"], "Transforms")
    transform_els = children(transforms_el, NS["ds"], "Transform") if transforms_el is not None else []
    for transform in transform_els:
        alg = attr(transform, "Algorithm") or ""
        if alg not in TRANSFORMS:
            raise SamlError("signature", f"{what}'s signature uses the transform {alg or '(none)'}, which is refused")
    if not certs:
        raise SamlError("signature", f"no signing certificate is known for the identity provider, so {what} cannot be verified")
    # No two elements of the document may share an ID, so the one Reference names one element.
    assert_unique_ids(el.getroottree().getroot())
    does_not_verify = f"{what}'s signature does not verify against the identity provider's certificate: the signature does not verify"
    if providers.provider(providers.XML_SIGNATURE, sig_alg) == providers.IYA:
        verified = xmldsig_iya.verify(el, certs, what, sig_alg, digest_name)
    else:
        verified = None
        for cert in certs:
            if not xml_key_fits(cert, sig_alg):
                continue
            try:
                verified = xmldsig_standard.verify(el, cert, list(DIGEST_ALGORITHMS))
                break
            except Exception:
                continue
        if verified is None:
            raise SamlError("signature", does_not_verify)
    for sig in list(children(verified, NS["ds"], "Signature")):
        verified.remove(sig)
    return etree.tostring(verified, method="c14n", exclusive=True, with_comments=False).decode("utf-8")


def re_compact(el: etree._Element | None) -> str:
    if el is None:
        return ""
    return "".join(el.itertext()).strip()


def sign_enveloped(xml: str, element_id: str, key, certificate) -> str:
    from saml2_sp.xml import parse_xml

    root = parse_xml(xml, "the message to sign")
    target = _element_by_id(root, element_id)
    if target is None:
        raise SamlError("signature", f"no element has ID {element_id}")
    key = signing_key_of(key, certificate)
    if providers.provider(providers.XML_SIGNATURE, key.method) == providers.STANDARD and key.crypto_key is not None:
        parent = target.getparent()
        signed = xmldsig_standard.sign(target, element_id, key, _cert_pem(certificate if certificate is not None else key.certificate))
        if parent is None:
            root = signed
        else:
            parent.replace(target, signed)
    else:
        xmldsig_iya.sign(target, element_id, key, _cert_body(certificate if certificate is not None else key.certificate))
    return etree.tostring(root, encoding="unicode")


def _element_by_id(root: etree._Element, element_id: str) -> etree._Element | None:
    for el in root.iter():
        if not isinstance(el.tag, str):
            continue
        for name in ("ID", "Id", "id"):
            if el.get(name) == element_id:
                return el
    return None


def signing_key_of(key, certificate=None):
    """A spkeys.SigningKey, or an RSA private key (2048 bits or more) as rsa-sha256."""
    from saml2_sp.spkeys import SigningKey, load_signing_key
    from saml2_sp.x509util import private_key_pem

    if isinstance(key, SigningKey):
        return key
    if certificate is None:
        from saml2_sp.signer import load_signer

        try:
            signer = load_signer(key)
        except ValueError as err:
            raise SamlError("signature", str(err)) from err
        if signer.kty != "RSA":
            raise SamlError("signature", "a bare key must be RSA; pass a SigningKey for any other")
        return SigningKey("rsa-sha256", signer.with_alg("RS256"), None)
    return load_signing_key(private_key_pem(key), certificate)


def _cert_pem(certificate) -> str:
    from saml2_sp.x509util import certificate_pem
    return certificate_pem(certificate)


def _cert_body(certificate) -> str:
    return pem_body(_cert_pem(certificate))
