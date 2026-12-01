# SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
# SPDX-License-Identifier: MIT
"""Wires the shared ``iya-pep`` package into this service provider.

The PEP knows no SAML. This module fills the ``pep`` section's defaults,
refuses a key this library already uses, and turns a validated sign-in into
the PEP's subject. The engine is not vendored: ``import iya_pep``.
"""

from __future__ import annotations

import os

from saml2_sp.errors import SamlError

# Attributes read as ``amr``, in order. The Microsoft claim is AD FS.
AMR_ATTRIBUTES = (
    "amr",
    "http://schemas.microsoft.com/claims/authnmethodsreferences",
)

_POLICY_EVENT = "urn:iya:sts:secevent:event-type:pep-policies-changed"


# How to enable the PEP, named by the refusal below. iya-pep is an optional
# extra (``pep``), as Rust's ``pep`` feature is optional.
INSTALL_HINT = (
    'install the optional iya-pep package: pip install "saml2-sp[pep]" '
    '-r requirements-pep.txt (the exact iya-pep-python commit this library is tested with)'
)


def _engine():
    import iya_pep
    return iya_pep


def require_engine():
    """The package, or a configuration error naming how to install it.

    A ``pep`` section is refused at load when the package is missing, as
    Rust refuses one in a build without its ``pep`` feature.
    """
    try:
        return _engine()
    except ImportError as err:
        raise SamlError("config", "pep is configured, and the iya-pep package is not installed: " + INSTALL_HINT) from err


def policies_changed_event() -> str:
    try:
        return _engine().POLICIES_CHANGED_EVENT
    except ImportError:
        return _POLICY_EVENT


def section(config: dict | None, base_dir: str | None, idp_ca_pem: str | None):
    """The ``pep`` section with this library's defaults, or None when there is none.

    ``pdpUrl`` and ``application`` are filled later, once the identity
    provider's entityID is known.
    """
    if config is None or "pep" not in config or config.get("pep") is None:
        return None
    raw = config.get("pep")
    if not isinstance(raw, dict):
        raise SamlError("config", "pep must be an object")
    require_engine()
    mapped = dict(raw)
    key = mapped.get("assertionKey")
    if isinstance(key, str):
        expanded = _expand_plain(key)
        if expanded and not os.path.isabs(expanded):
            root = base_dir or ""
            mapped["assertionKey"] = os.path.abspath(os.path.join(root, expanded))
        else:
            mapped["assertionKey"] = expanded
    if "signals" not in mapped:
        receiver = isinstance(config.get("ssf"), dict) and config.get("signals") is not False
        mapped["signals"] = receiver
    if "tlsCa" not in mapped and idp_ca_pem:
        mapped["tlsCa"] = idp_ca_pem
    return mapped


def _expand_plain(value: str) -> str:
    """Placeholders only. A path stays a path: the PEP reads the file itself."""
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


def _detail(err: BaseException) -> str:
    detail = getattr(err, "detail", None)
    if callable(detail):
        detail = detail()
    if isinstance(detail, str) and detail:
        return detail
    return str(err)


def build(section_map: dict, idp_entity_id: str | None, entity_id: str | None, sp_key_pem: str | None, ssf_client_key_pem: str | None):
    """Build the PEP. Sends nothing; ``Pep.start`` does."""
    iya = require_engine()
    pep_config = iya.PepConfig
    try:
        if hasattr(pep_config, "from_json"):
            config = pep_config.from_json(section_map, idp_entity_id or "", entity_id or "")
        else:
            config = pep_config.fromJson(section_map, idp_entity_id or "", entity_id or "")
    except Exception as err:
        detail = _detail(err)
        if "pdpUrl" not in section_map and detail.startswith("pep.pdpUrl"):
            detail = detail + ": the identity provider's entityID is not iya-sts's URL, so name the service in pep.pdpUrl"
        raise SamlError("config", detail) from err
    pep_type = iya.Pep
    try:
        pep = pep_type.create(config) if hasattr(pep_type, "create") else pep_type(config)
    except Exception as err:
        raise SamlError("config", _detail(err)) from err
    thumb = key_thumbprint(pep)
    if same_thumbprint(sp_key_pem, thumb):
        raise SamlError("config", "pep.assertionKey is the service provider's privateKey (its signing, decryption and TLS client key); the PEP needs a key of its own")
    if ssf_client_key_pem and same_thumbprint(ssf_client_key_pem, thumb):
        raise SamlError("config", "pep.assertionKey is ssf.clientKey (the Shared Signals receiver's TLS client key); the PEP needs a key of its own")
    return pep


def pep_config(pep):
    config = pep.config
    return config() if callable(config) else config


def key_thumbprint(pep) -> str:
    attr = getattr(pep, "key_thumbprint", None)
    if attr is None:
        attr = getattr(pep, "keyThumbprint")
    return attr() if callable(attr) else attr


def wants_events(pep) -> bool:
    """Whether a receiver given this PEP asks for ``pep-policies-changed``."""
    config = pep_config(pep)
    mode = _text(getattr(config, "mode", None)).lower()
    cache = getattr(config, "permit_cache_ms", None)
    if cache is None:
        cache = getattr(config, "permitCacheMs", 0)
    return mode.endswith("local") or int(cache or 0) > 0


def _text(value) -> str:
    if value is None:
        return ""
    for name in ("as_string", "asString"):
        attr = getattr(value, name, None)
        if callable(attr):
            return str(attr())
    raw = getattr(value, "value", None)
    if isinstance(raw, str):
        return raw
    return str(value)


def subject_of(login):
    """The PEP's subject for a validated sign-in. No request header is read."""
    subject_id = login.username() if hasattr(login, "username") else None
    if not subject_id:
        subject_id = getattr(login, "name_id", None) or ""
    attributes = getattr(login, "attributes", None) or {}
    properties: dict = {}
    for name in sorted(attributes):
        properties[name] = _one_or_many(attributes.get(name))
    friendly = getattr(login, "attribute_friendly_names", None) or {}
    for name in sorted(attributes):
        label = friendly.get(name)
        if label and label not in properties:
            properties[label] = _one_or_many(attributes.get(name))
    for name in AMR_ATTRIBUTES:
        if name in attributes:
            values = attributes.get(name) or []
            properties["amr"] = list(values)
            break
    acr = getattr(login, "authn_context_class_ref", None)
    if acr:
        properties["acr"] = acr
    instant = getattr(login, "authn_instant", None)
    if instant is not None:
        epoch_ms = int(instant.timestamp() * 1000)
        if epoch_ms > 0:
            properties["auth_time"] = int(instant.timestamp())
    subject = _engine().Subject
    if hasattr(subject, "user"):
        return subject.user(subject_id, properties)
    made = subject()
    made.id = subject_id
    made.properties = properties
    return made


def _one_or_many(values):
    if not values:
        return []
    if len(values) == 1:
        return values[0]
    return list(values)


def _decision(kind: str, why: str):
    try:
        decision = _engine().Decision
        if kind == "deny":
            return decision.deny(why)
        return decision.unavailable(why)
    except ImportError:
        return _Closed(kind, why)


class _Closed:
    """A Deny or Unavailable when the engine is not installed. Never a Permit."""

    def __init__(self, kind: str, why: str) -> None:
        self._kind = "DENY" if kind == "deny" else "UNAVAILABLE"
        self._why = why

    def why(self) -> str:
        return self._why

    def http_status(self) -> int:
        return 403

    def is_permit(self) -> bool:
        return False

    def kind(self) -> str:
        return self._kind

    def obligations(self):
        return []


def deny(why: str):
    """A Deny that did not ask the engine: no session, or one that has ended."""
    return _decision("deny", why)


def unavailable(why: str):
    """No PEP is configured, so nothing is permitted."""
    return _decision("unavailable", why)


def http_status(decision) -> int:
    """200 only for a Permit. A Deny, Unavailable, or anything else is 403."""
    return 200 if is_permit(decision) else 403


def is_permit(decision) -> bool:
    attr = getattr(decision, "is_permit", None)
    if attr is None:
        attr = getattr(decision, "isPermit", None)
    if callable(attr):
        return bool(attr())
    if isinstance(attr, bool):
        return attr
    return decision_kind(decision) == "PERMIT"


def decision_why(decision) -> str:
    attr = getattr(decision, "why", None)
    if callable(attr):
        return str(attr() or "")
    return "" if attr is None else str(attr)


def decision_kind(decision) -> str:
    attr = getattr(decision, "kind", None)
    kind = attr() if callable(attr) else attr
    name = getattr(kind, "name", None) or getattr(kind, "value", None) or kind
    text = str(name or "").upper()
    if "PERMIT" in text and "UNAVAILABLE" not in text:
        return "PERMIT"
    if "DENY" in text:
        return "DENY"
    if "UNAVAILABLE" in text:
        return "UNAVAILABLE"
    return text


def obligations_of(decision) -> list:
    attr = getattr(decision, "obligations", None)
    values = attr() if callable(attr) else attr
    return list(values or [])


def to_json(value):
    """The event body the PEP's ``on_policy_event`` takes."""
    return {} if value is None else value


def on_policy_event(pep, payload) -> None:
    body = to_json(payload)
    if hasattr(pep, "on_policy_event"):
        pep.on_policy_event(body)
        return
    pep.onPolicyEvent(body)


def set_event_stream(pep, state) -> None:
    if hasattr(pep, "set_event_stream"):
        pep.set_event_stream(state)
        return
    pep.setEventStream(state)


def stream_state(name: str):
    """``requested``, ``excluded`` or ``down`` as the package's enum."""
    event_stream = _engine().EventStream
    key = name.upper()
    if hasattr(event_stream, key):
        return getattr(event_stream, key)
    return event_stream[key]


def stream_name(state) -> str:
    for name in ("as_string", "asString"):
        attr = getattr(state, name, None)
        if callable(attr):
            return str(attr())
    return str(getattr(state, "value", state))


def access_of(action: str, resource_type: str, resource_id: str):
    access = _engine().Access
    if hasattr(access, "of"):
        return access.of(action, resource_type, resource_id)
    return access(action, resource_type, resource_id)


_STATUS_NAMES = {
    "holds_policy": "holdsPolicy",
    "policy_count": "policyCount",
    "sync_token": "syncToken",
    "event_stream": "eventStream",
    "events_received": "eventsReceived",
    "last_error": "lastError",
    "key_thumbprint": "keyThumbprint",
    "pdp_url": "pdpUrl",
    "protocol_version": "protocolVersion",
    "permit_cache_entries": "permitCacheEntries",
    "records_queued": "recordsQueued",
    "catalogue_token": "catalogueToken",
    "catalogue_subject_properties": "catalogueSubjectProperties",
    "since_policy_update": "sincePolicyUpdate",
    "since_last_pull": "sinceLastPull",
    "until_next_pull": "untilNextPull",
    "since_last_heartbeat": "sinceLastHeartbeat",
    "until_next_heartbeat": "untilNextHeartbeat",
    "since_last_event": "sinceLastEvent",
    "pulls_changed": "pullsChanged",
    "pull_failures": "pullFailures",
    "heartbeat_failures": "heartbeatFailures",
    "records_shipped": "recordsShipped",
    "records_dropped": "recordsDropped",
    "events_ignored": "eventsIgnored",
    "mean_decision_micros": "meanDecisionMicros",
    "max_decision_micros": "maxDecisionMicros",
    "permit_cache_hits": "permitCacheHits",
    "uptime": "uptimeMs",
}


def status_map(pep) -> dict:
    """``pep.status()`` as a map a health page can write. It holds no secret."""
    try:
        status = pep.status() if callable(getattr(pep, "status", None)) else pep.status
    except Exception:
        return {"error": "status could not be read"}
    if isinstance(status, dict):
        raw = dict(status)
    elif hasattr(status, "model_dump"):
        raw = status.model_dump(by_alias=True)
    elif hasattr(status, "__dict__"):
        raw = {key: value for key, value in vars(status).items() if not key.startswith("_")}
    else:
        raw = {}
    out = {}
    for key, value in raw.items():
        name = _STATUS_NAMES.get(key, key)
        out[name] = _status_value(name, value)
    if "mode" in out:
        out["mode"] = _text(out["mode"]).lower() or out["mode"]
    if "eventStream" in out:
        out["eventStream"] = stream_name(out["eventStream"]) if not isinstance(out["eventStream"], str) else out["eventStream"]
    return out


def _status_value(name: str, value):
    if name == "mode":
        return _text(value).lower()
    if name == "eventStream" and not isinstance(value, (str, type(None))):
        return stream_name(value)
    return value


def same_thumbprint(pem: str | None, thumbprint: str | None) -> bool:
    """True when ``pem``'s JWK thumbprint (RFC 7638) is ``thumbprint``.

    The thumbprint is the package's ``iya_pep.jwk_thumbprint`` of the key's
    public JWK, as Rust's library takes it of the SP key's (``rsa_jwk``). It
    fails closed: an empty PEP thumbprint, or a key of this library's that
    cannot be read, cannot be compared, so the configuration is refused
    rather than taken as "different".
    """
    if not thumbprint:
        raise SamlError("config", "the PEP key's thumbprint could not be computed, so it cannot be compared with the service provider's keys")
    if not pem:
        return False
    own = _engine().jwk_thumbprint(public_jwk(pem))
    if not own:
        raise SamlError("config", "a key of the service provider's could not be read for its thumbprint, so the PEP's key cannot be compared with it")
    return own == thumbprint


def public_jwk(pem: str) -> dict | None:
    """The public JWK of a PEM private key (RSA, EC or Ed25519), or None.

    Any size or curve: a key the PEP itself could not use is still compared,
    and the comparison is what decides.
    """
    import base64

    from cryptography.hazmat.primitives.asymmetric import ec, ed25519, rsa
    from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat, load_pem_private_key

    def b64(data: bytes) -> str:
        return base64.urlsafe_b64encode(data).decode("ascii").rstrip("=")

    def uint(value: int, size: int | None = None) -> bytes:
        length = size if size is not None else max(1, (value.bit_length() + 7) // 8)
        return value.to_bytes(length, "big")

    try:
        key = load_pem_private_key(pem.encode("utf-8"), password=None)
    except Exception:
        return None
    if isinstance(key, rsa.RSAPrivateKey):
        numbers = key.public_key().public_numbers()
        return {"kty": "RSA", "n": b64(uint(numbers.n)), "e": b64(uint(numbers.e))}
    if isinstance(key, ec.EllipticCurvePrivateKey):
        curves = {"secp256r1": "P-256", "secp384r1": "P-384", "secp521r1": "P-521"}
        crv = curves.get(key.curve.name)
        if crv is None:
            return None
        size = (key.curve.key_size + 7) // 8
        numbers = key.public_key().public_numbers()
        return {"kty": "EC", "crv": crv, "x": b64(uint(numbers.x, size)), "y": b64(uint(numbers.y, size))}
    if isinstance(key, ed25519.Ed25519PrivateKey):
        raw = key.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)
        return {"kty": "OKP", "crv": "Ed25519", "x": b64(raw)}
    return None
