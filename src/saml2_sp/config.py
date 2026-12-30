# SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
# SPDX-License-Identifier: MIT
"""The configuration: seven settings, four of them with defaults. The rest is in the identity provider's metadata."""

from __future__ import annotations

import json
import math
import os
import re

from cryptography.hazmat.primitives.asymmetric import ec, rsa

from saml2_sp.errors import SamlError
from saml2_sp.spkeys import _check_rsa, decryption_key_of, load_decryption_key, load_signing_key
from saml2_sp.x509util import certificate_pem, load_certificate, load_private_key, private_key_pem

_REQUEST = ("redirect", "post")
_RESPONSE = ("post", "redirect", "artifact")


class ResolvedConfig:
    """The configuration with its files read and its defaults filled in.

    ``signals`` is present only when CAEP and RISC are off. Omitted means on: test ``signals not in config``.
    """

    def __init__(self, **fields: object) -> None:
        self.__dict__.update(fields)

    def __contains__(self, key: object) -> bool:
        return key in self.__dict__

    def __repr__(self) -> str:
        """The settings with every private key, secret and password replaced."""
        from saml2_sp.token_cache import redact
        return f"ResolvedConfig({redact(dict(self.__dict__))!r})"

    __str__ = __repr__

    def ssf_tls(self) -> dict:
        """The TLS options for the Shared Signals receiver's calls to the
        transmitter, as ``SignalsReceiver(tls=...)`` takes them.

        Its own client certificate and key (``ssf.clientCertificate`` and
        ``ssf.clientKey``, e.g. one the identity provider's realm issued to
        the application), else this service provider's key pair, which also
        signs AuthnRequests and decrypts assertions. ``idpCa`` is the trust
        anchor either way. As Rust's ``Config::ssf_tls``.
        """
        cert = getattr(self, "ssf_client_certificate", None)
        key = getattr(self, "ssf_client_key", None)
        if not cert or not key:
            cert = getattr(self, "certificate_pem", None)
            key = getattr(self, "private_key_pem", None)
        tls: dict = {"cert": cert, "key": key}
        ca = getattr(self, "idp_ca", None)
        if ca:
            tls["ca"] = ca
        return tls

    def ssf_client_is_separate(self) -> bool:
        """Whether the receiver has a TLS client identity of its own rather than the SP key pair."""
        return bool(getattr(self, "ssf_client_certificate", None) and getattr(self, "ssf_client_key", None))


def _expand(value: str) -> str:
    seen = 0
    while value.startswith("env:") or value.startswith("file:"):
        seen += 1
        if seen > 4:
            raise SamlError("config", f"the placeholder {value} is nested too deeply")
        if value.startswith("env:"):
            name = value[4:]
            if not name or name not in os.environ:
                raise SamlError("config", f"environment variable {name or value} is not set")
            value = os.environ[name]
            continue
        value = value[5:]
    return value


def _looks_like_pem(value: str) -> bool:
    return "-----BEGIN " in value


def material(value: str, base_dir: str, what: str) -> str:
    value = _expand(value)
    if _looks_like_pem(value):
        return value
    path = value if os.path.isabs(value) else os.path.abspath(os.path.join(base_dir, value))
    try:
        with open(path, encoding="utf-8") as handle:
            return handle.read()
    except OSError as err:
        raise SamlError("config", f"{what} is neither a PEM nor a readable file ({path})") from err


def _absolute_url(value: object, what: str) -> str:
    if not isinstance(value, str) or not value.strip():
        raise SamlError("config", f"{what} is required")
    if not re.match(r"https?://", value):
        raise SamlError("config", f"{what} must be an absolute http(s) URL, not {value}")
    return value


def _one_of(value: object, allowed: tuple[str, ...], default: str, what: str) -> str:
    if value is None or value == "":
        return default
    if value not in allowed:
        raise SamlError("config", f"{what} must be one of {', '.join(allowed)}, not {value}")
    return str(value)


def _number(value: object) -> bool:
    return isinstance(value, (int, float)) and not isinstance(value, bool) and math.isfinite(value)


def resolve_config(config: dict, base_dir: str | None = None) -> ResolvedConfig:
    if not isinstance(config, dict):
        raise SamlError("config", "the configuration must be an object")
    base = base_dir or os.getcwd()
    entity_id = config.get("entityId")
    if not isinstance(entity_id, str) or not entity_id.strip():
        raise SamlError("config", "entityId is required")
    acs_url = _absolute_url(config.get("acsUrl"), "acsUrl")
    if not isinstance(config.get("privateKey"), str) or not isinstance(config.get("certificate"), str):
        raise SamlError("config", "privateKey and certificate are required: every AuthnRequest is signed")
    try:
        key_pem = material(config["privateKey"], base, "privateKey")
        cert_pem = material(config["certificate"], base, "certificate")
        certificate = load_certificate(cert_pem)
    except SamlError:
        raise
    except Exception as err:
        raise SamlError("config", f"the private key or certificate cannot be read: {err}") from err
    algorithm = config.get("signatureAlgorithm")
    if algorithm is not None and not isinstance(algorithm, str):
        raise SamlError("config", "signatureAlgorithm must be a string")
    signing_key = load_signing_key(key_pem, certificate, algorithm)
    private_key = signing_key.crypto_key
    if signing_key.kty == "RSA":
        _check_rsa(private_key, "privateKey")
    has_key = config.get("encryptionKey") is not None
    has_cert = config.get("encryptionCertificate") is not None
    if has_key != has_cert:
        raise SamlError("config", "encryptionKey and encryptionCertificate go together: give both, or neither to decrypt with privateKey")
    if has_key:
        if not isinstance(config["encryptionKey"], str) or not isinstance(config["encryptionCertificate"], str):
            raise SamlError("config", "encryptionKey and encryptionCertificate must be a PEM, a file path or a placeholder")
        try:
            enc_key_pem = material(config["encryptionKey"], base, "encryptionKey")
            enc_certificate = load_certificate(material(config["encryptionCertificate"], base, "encryptionCertificate"))
        except SamlError:
            raise
        except Exception as err:
            raise SamlError("config", f"the encryption key or certificate cannot be read: {err}") from err
        decryption_key = load_decryption_key(enc_key_pem, enc_certificate)
    elif signing_key.kty in ("RSA", "EC"):
        decryption_key = decryption_key_of(private_key)
        decryption_key.certificate = certificate
    else:
        decryption_key = None
    allow_cbc = config.get("allowCbcEncryption", False)
    if allow_cbc is None:
        allow_cbc = False
    if not isinstance(allow_cbc, bool):
        raise SamlError("config", "allowCbcEncryption must be true or false")
    idp_metadata = config.get("idpMetadata")
    if not isinstance(idp_metadata, str) or not idp_metadata.strip():
        raise SamlError("config", "idpMetadata is required")
    idp_metadata = _expand(idp_metadata.strip())
    if not re.match(r"https?://", idp_metadata) and not idp_metadata.startswith("<"):
        idp_metadata = idp_metadata if os.path.isabs(idp_metadata) else os.path.abspath(os.path.join(base, idp_metadata))
    skew = config["clockSkewSeconds"] if "clockSkewSeconds" in config and config["clockSkewSeconds"] is not None else 60
    if not _number(skew) or skew < 0 or skew > 600:
        raise SamlError("config", "clockSkewSeconds must be a number from 0 to 600")
    if "signals" in config and not isinstance(config["signals"], bool):
        raise SamlError("config", "signals must be true or false")
    fields: dict[str, object] = {
        "entity_id": entity_id,
        "acs_url": acs_url,
        "private_key": private_key,
        "private_key_pem": private_key_pem(private_key) if private_key is not None else key_pem,
        "signing_key": signing_key,
        "decryption_key": decryption_key,
        "allow_cbc_encryption": allow_cbc,
        "certificate": certificate,
        "certificate_pem": certificate_pem(certificate),
        "idp_metadata": idp_metadata,
        "request_binding": _one_of(config.get("requestBinding"), _REQUEST, "redirect", "requestBinding"),
        "response_binding": _one_of(config.get("responseBinding"), _RESPONSE, "post", "responseBinding"),
        "clock_skew_ms": int(skew) * 1000,
        "want_assertions_signed": True if config.get("wantAssertionsSigned") is None else config.get("wantAssertionsSigned"),
        "want_assertions_encrypted": False if config.get("wantAssertionsEncrypted") is None else config.get("wantAssertionsEncrypted"),
        "allow_unsolicited": False if config.get("allowUnsolicited") is None else config.get("allowUnsolicited"),
    }
    if config.get("signals") is False:
        fields["signals"] = False
    idp_ca = None
    if config.get("idpCa"):
        idp_ca = material(config["idpCa"], base, "idpCa")
        fields["idp_ca"] = idp_ca
    from saml2_sp.pep import section as pep_section
    pep = pep_section(config, base, idp_ca)
    if pep is not None:
        fields["pep"] = pep
    pair = _ssf_client(config.get("ssf"), base)
    if pair is not None:
        fields["ssf_client_certificate"] = pair[0]
        fields["ssf_client_key"] = pair[1]
    if config.get("idpEntityId"):
        fields["idp_entity_id"] = config["idpEntityId"]
    if config.get("nameIdFormat"):
        fields["name_id_format"] = config["nameIdFormat"]
    return ResolvedConfig(**fields)


def _ssf_text(block: dict, name: str) -> str | None:
    value = block.get(name)
    if value is None:
        return None
    if not isinstance(value, str):
        raise SamlError("config", f"ssf.{name} must be a PEM, a file path or a placeholder")
    text = value.strip()
    return text or None


def _ssf_client(ssf, base: str) -> tuple[str, str] | None:
    """``ssf.clientCertificate`` and ``ssf.clientKey``: both or neither.

    PEM text, a path relative to the configuration, or a placeholder. The pair
    must parse as a certificate and a PKCS#8 key (RSA or EC). A key that is
    not the certificate's is refused by the TLS handshake, not here.
    """
    if not isinstance(ssf, dict):
        return None
    cert = _ssf_text(ssf, "clientCertificate")
    key = _ssf_text(ssf, "clientKey")
    if cert is None and key is None:
        return None
    if cert is None or key is None:
        raise SamlError("config", "ssf.clientCertificate and ssf.clientKey go together: give both, or neither to use the SP key pair")
    cert_pem = material(cert, base, "ssf.clientCertificate")
    key_pem = material(key, base, "ssf.clientKey")
    _require_tls_client_identity(cert_pem, key_pem)
    return cert_pem, key_pem


def _require_tls_client_identity(cert_pem: str, key_pem: str) -> None:
    try:
        certificates = load_certificate(cert_pem)
        if certificates is None:
            raise ValueError("no certificate")
        if "BEGIN PRIVATE KEY" not in key_pem:
            raise ValueError("the key is not PKCS#8")
        key = load_private_key(key_pem)
        if not isinstance(key, (rsa.RSAPrivateKey, ec.EllipticCurvePrivateKey)):
            raise ValueError("the key is not RSA or EC")
    except SamlError:
        raise
    except Exception as err:
        raise SamlError("config", f"ssf.clientCertificate and ssf.clientKey are not a usable TLS client identity: {err}") from err


def read_config_file(path: str, overrides: dict | None = None) -> ResolvedConfig:
    try:
        with open(path, encoding="utf-8") as handle:
            parsed = json.load(handle)
    except Exception as err:
        raise SamlError("config", f"{path} cannot be read as JSON: {err}") from err
    defined = {k: v for k, v in (overrides or {}).items() if v is not None}
    if not isinstance(parsed, dict):
        raise SamlError("config", "the configuration must be an object")
    return resolve_config({**parsed, **defined}, os.path.dirname(os.path.abspath(path)))
