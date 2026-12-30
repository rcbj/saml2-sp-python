# SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
# SPDX-License-Identifier: MIT
"""The standard side of the XML Encryption provider: python-xmlsec (xmlsec1 over OpenSSL).

encryption.py has already read the element, refused what is not accepted and chosen the rows;
this module only runs xmlsec1 on a detached copy, with the key set on the context, so nothing in
the document's KeyInfo picks a key:

* ``unwrap_rsa``: an ``xenc:EncryptedKey`` with ``xmlenc#rsa-oaep-mgf1p`` or ``xmlenc11#rsa-oaep``
  (its DigestMethod and MGF read by xmlsec1), decrypted with the RSA private key.
* ``decrypt_content``: an ``xenc:EncryptedData`` with AES-GCM or AES-CBC, decrypted with the
  content key, whichever key management produced it, to the plaintext octets.

A context is made per call and the key is copied into it, so concurrent calls share nothing.
Every failure is raised as it comes; encryption.py turns each into its one error.
"""

from __future__ import annotations

import xmlsec
from cryptography.hazmat.primitives import serialization
from lxml import etree

from saml2_sp.xml import NS, child


def _detached(el: etree._Element) -> etree._Element:
    # with_tail=False: text after the element in its document is not part of it.
    copied = etree.fromstring(etree.tostring(el, with_tail=False))
    key_info = child(copied, NS["ds"], "KeyInfo")
    if key_info is not None:
        copied.remove(key_info)
    return copied


def unwrap_rsa(encrypted_key: etree._Element, private_key) -> bytes:
    """The content key an RSA-OAEP EncryptedKey carries."""
    pem = private_key.private_bytes(
        serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()
    )
    ctx = xmlsec.EncryptionContext()
    ctx.key = xmlsec.Key.from_memory(pem, xmlsec.KeyFormat.PEM)
    result = ctx.decrypt(_detached(encrypted_key))
    if not isinstance(result, (bytes, bytearray)):
        raise ValueError("the EncryptedKey did not decrypt to octets")
    return bytes(result)


def decrypt_content(encrypted_data: etree._Element, content_key: bytes) -> bytes:
    """The plaintext octets of an EncryptedData, with its content key (AES, 16, 24 or 32 octets)."""
    copied = _detached(encrypted_data)
    # Without Type, xmlsec1 hands back the octets rather than splicing them into a document.
    copied.attrib.pop("Type", None)
    ctx = xmlsec.EncryptionContext()
    ctx.key = xmlsec.Key.from_binary_data(xmlsec.constants.KeyDataAes, content_key)
    result = ctx.decrypt(copied)
    if not isinstance(result, (bytes, bytearray)):
        raise ValueError("the EncryptedData did not decrypt to octets")
    return bytes(result)
