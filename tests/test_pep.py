# SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
# SPDX-License-Identifier: MIT
"""The embedded PEP's SAML wiring. Nothing here starts iya-sts.

The stub PDP and the AuthZEN table need the iya-pep package, the optional
``pep`` extra. The test image installs it from requirements-pep.txt, and these
tests import it outright, so none of them is skipped.
"""

from __future__ import annotations

import json
import sys
import threading
import urllib.error
import urllib.parse
import urllib.request
from datetime import datetime, timedelta, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

import pytest
from cryptography.hazmat.primitives.asymmetric import ec

from saml2_sp.config import resolve_config
from saml2_sp.errors import SamlError
from saml2_sp.pep import http_status, is_permit, subject_of
from saml2_sp.response import SamlLogin
from saml2_sp.service_provider import ServiceProvider
from saml2_sp.ssf.receiver import SignalsReceiver
from saml2_sp.ssf.session_index import MemorySessionIndex
from saml2_sp.x509util import private_key_pem
from stub_idp import ACS, IDP_ENTITY, SP_CERT, SP_ENTITY, SP_KEY, idp_metadata

ROOT = Path(__file__).resolve().parents[1]
AUTHZEN = ROOT / "src" / "authzen"
SESSION = "L-authzen"
FORBIDDEN = {3000, 8081, *range(18481, 18496)}

READ_ONLY = (
    '<Policy xmlns="urn:oasis:names:tc:xacml:3.0:core:schema:wd-17" PolicyId="orders" Version="1.0" '
    'RuleCombiningAlgId="urn:oasis:names:tc:xacml:3.0:rule-combining-algorithm:deny-unless-permit">'
    "<Target/><Rule RuleId=\"read\" Effect=\"Permit\"><Target><AnyOf><AllOf>"
    '<Match MatchId="urn:oasis:names:tc:xacml:1.0:function:string-equal">'
    '<AttributeValue DataType="http://www.w3.org/2001/XMLSchema#string">read</AttributeValue>'
    '<AttributeDesignator Category="urn:oasis:names:tc:xacml:3.0:attribute-category:action" '
    'AttributeId="urn:oasis:names:tc:xacml:1.0:action:action-id" '
    'DataType="http://www.w3.org/2001/XMLSchema#string" MustBePresent="false"/>'
    "</Match></AllOf></AnyOf></Target></Rule></Policy>"
)

TOKEN = b'{"access_token":"pep-token","token_type":"DPoP","expires_in":300}'
REGISTERED = b'{"registered":true}'
HEARTBEAT = b'{"acknowledged":true,"current":true}'
AUDIT = b'{"acknowledged":0}'
PERMIT = b'{"decision":true}'
UNAUTHORIZED = b'{"error":"invalid_token"}'
NOT_NOW = b'{"error":"server_error","error_description":"not now"}'
NOT_FOUND = b'{"error":"not_found"}'


def _base() -> dict:
    return {
        "entityId": SP_ENTITY,
        "acsUrl": ACS,
        "privateKey": SP_KEY,
        "certificate": SP_CERT,
        "idpMetadata": idp_metadata(),
    }


def _ec_key(directory: Path, name: str) -> Path:
    pem = private_key_pem(ec.generate_private_key(ec.SECP256R1()))
    path = directory / name
    path.write_text(pem, encoding="utf-8")
    return path


def _login() -> SamlLogin:
    login = SamlLogin()
    login.name_id = "alice"
    login.attributes = {"uid": ["alice"]}
    return login


def _tracked(local_id: str, expires_at=None) -> dict:
    return {"local_id": local_id, "person": "alice", "email": None, "idp_session": None, "expires_at": expires_at}


class _Pdp(ThreadingHTTPServer):
    """A loopback PDP. The port is ephemeral and is refused when it is reserved."""

    def __init__(self) -> None:
        super().__init__(("127.0.0.1", 0), _PdpHandler)
        port = self.server_address[1]
        if port in FORBIDDEN:
            self.server_close()
            pytest.skip(f"the stub PDP landed on reserved port {port}")
        self.policies_up = True
        self.policy_count = 0
        self.evaluation = 0
        self.catalogue = b"{}"
        self.policies = b"{}"
        self.table = None
        self.realm = ""
        self._thread = threading.Thread(target=self.serve_forever, name="saml-pdp", daemon=True)
        self._thread.start()

    def stop(self) -> None:
        self.shutdown()
        self.server_close()


class _PdpHandler(BaseHTTPRequestHandler):
    def log_message(self, fmt, *args) -> None:
        return

    def do_GET(self) -> None:
        self._answer()

    def do_POST(self) -> None:
        self._answer()

    def _answer(self) -> None:
        server = self.server
        try:
            length = int(self.headers.get("content-length") or 0)
            raw = self.rfile.read(length) if length else b""
            path = _route(self.path, server.realm)
            if path == "/xacml/pep/policies":
                server.policy_count += 1
            if path == "/access/v1/evaluation":
                server.evaluation += 1
            authorization = self.headers.get("Authorization") or ""
            if path != "/oauth2/token" and not authorization.startswith("DPoP "):
                _send(self, 401, "application/json", UNAUTHORIZED)
                return
            if path == "/oauth2/token":
                _send(self, 200, "application/json", TOKEN)
            elif path == "/xacml/pep/register":
                _send(self, 201, "application/json", REGISTERED)
            elif path == "/xacml/pep/heartbeat":
                _send(self, 200, "application/json", HEARTBEAT)
            elif path == "/xacml/pep/authzen-catalogue":
                _send(self, 200, "application/json", server.catalogue)
            elif path == "/xacml/pep/policies":
                if server.policies_up:
                    _send(self, 200, "application/json", server.policies)
                else:
                    _send(self, 503, "application/json", NOT_NOW)
            elif path == "/xacml/pip":
                _send(self, 200, "application/xml", _pip(server.table, raw.decode("utf-8", "replace")).encode())
            elif path == "/admin-api/pep-audit":
                _send(self, 200, "application/json", AUDIT)
            elif path == "/access/v1/evaluation":
                _send(self, 200, "application/json", PERMIT)
            else:
                _send(self, 404, "application/json", NOT_FOUND)
        except Exception as err:
            body = str(err).encode()
            try:
                self.send_response(500)
                self.send_header("content-length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)
            except Exception:
                return


def _route(raw: str, realm: str) -> str:
    path = urllib.parse.urlsplit(raw).path or "/"
    prefix = f"/realm/{realm}" if realm else ""
    if prefix and path.startswith(prefix):
        path = path[len(prefix):] or "/"
    return path


def _send(handler, status: int, content_type: str, body: bytes) -> None:
    handler.send_response(status)
    handler.send_header("content-type", content_type)
    handler.send_header("content-length", str(len(body)))
    handler.end_headers()
    handler.wfile.write(body)


def _xml(value: str) -> str:
    return value.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;").replace('"', "&quot;")


def _after(text: str, marker: str, start: int) -> int:
    return text.find(marker, start)


def _subject_id(query: str) -> str:
    """The subject id in a PIP query.

    A scan, not a regular expression. The query is caller-supplied XML, and a
    quantified pattern over it is polynomial.
    """
    at = query.find('subject-id"')
    if at < 0:
        return ""
    tag_end = query.find(">", at)
    if tag_end < 0:
        return ""
    value_at = query.find("<AttributeValue", tag_end)
    if value_at < 0:
        return ""
    open_end = query.find(">", value_at)
    close = query.find("<", open_end + 1) if open_end >= 0 else -1
    if open_end < 0 or close < 0:
        return ""
    return query[open_end + 1:close].strip()


def _designators(query: str):
    """Each AttributeDesignator's category, id, and data type, in order."""
    start = 0
    while True:
        at = _after(query, "<AttributeDesignator", start)
        if at < 0:
            return
        tag_end = query.find(">", at)
        if tag_end < 0:
            return
        tag = query[at:tag_end]
        category = _attr(tag, "Category", 0)
        attribute = (
            _attr(tag, "AttributeId", category[1]) if category else None
        )
        data_type = (
            _attr(tag, "DataType", attribute[1]) if attribute else None
        )
        if category and attribute and data_type:
            yield category[0], attribute[0], data_type[0]
        start = tag_end + 1


def _attr(tag: str, name: str, start: int):
    marker = name + '="'
    at = tag.find(marker, start)
    if at < 0:
        return None
    value_at = at + len(marker)
    end = tag.find('"', value_at)
    if end < 0:
        return None
    return tag[value_at:end], end + 1


def _pip(table, query: str) -> str:
    if not table:
        return '<PIPResponse xmlns="urn:sts:xacml:pip:1.0"></PIPResponse>'
    person = (table.get("directory") or {}).get(_subject_id(query), {})
    out = ['<PIPResponse xmlns="urn:sts:xacml:pip:1.0">']
    for category, attribute, data_type in _designators(query):
        value = person.get(attribute) if isinstance(person, dict) else None
        if not isinstance(value, str):
            continue
        out.append(
            '<Attributes xmlns="urn:oasis:names:tc:xacml:3.0:core:schema:wd-17" Category="'
            + _xml(category) + '"><Attribute AttributeId="'
            + _xml(attribute)
            + '" IncludeInResult="false"><AttributeValue DataType="'
            + _xml(data_type) + '">' + _xml(value)
            + "</AttributeValue></Attribute></Attributes>"
        )
    out.append("</PIPResponse>")
    return "".join(out)


def _wait_held(pep, seconds: float) -> None:
    import time
    deadline = time.time() + seconds
    while time.time() < deadline:
        if pep.status().holds_policy:
            return
        time.sleep(0.1)


def test_username_prefers_the_first_attribute_then_falls_through():
    login = SamlLogin()
    assert login.username() is None
    login.attributes = {
        "uid": [""],
        "http://schemas.xmlsoap.org/ws/2005/05/identity/claims/name": ["adfs"],
    }
    assert login.username() == "adfs"
    login.attributes["preferred_username"] = ["preferred"]
    assert login.username() == "preferred"
    login.attributes["username"] = ["real"]
    assert login.username() == "real"
    login.attributes["urn:oid:0.9.2342.19200300.100.1.1"] = ["ldap"]
    assert login.username() == "real"


def test_http_status_is_200_only_for_a_permit():
    class Permit:
        def is_permit(self):
            return True

        def http_status(self):
            return 500

    class Denied:
        def is_permit(self):
            return False

        def http_status(self):
            return 200

    assert http_status(Permit()) == 200
    assert is_permit(Permit()) is True
    assert http_status(Denied()) == 403
    assert is_permit(Denied()) is False


def test_pep_section_defaults_do_not_build_a_pep(tmp_path):
    ca = "-----BEGIN CERTIFICATE-----\nMIIB\n-----END CERTIFICATE-----\n"
    config = _base()
    config["idpCa"] = ca
    config["ssf"] = {"transmitter": "https://idp.test"}
    config["pep"] = {"name": "pep-test", "assertionKey": "generated/pep-key.pem"}
    resolved = resolve_config(config, str(tmp_path))
    assert resolved.pep["signals"] is True
    assert resolved.pep["tlsCa"] == ca
    assert str(resolved.pep["assertionKey"]).endswith("/generated/pep-key.pem")
    config["signals"] = False
    assert resolve_config(config, str(tmp_path)).pep["signals"] is False
    del config["pep"]
    assert getattr(resolve_config(config, str(tmp_path)), "pep", None) is None
    config["pep"] = "no"
    with pytest.raises(SamlError, match="pep must be an object"):
        resolve_config(config, str(tmp_path))


def test_ssf_client_certificate_and_key_go_together():
    missing = _base()
    missing["ssf"] = {"transmitter": "https://idp.test", "clientKey": SP_KEY}
    with pytest.raises(SamlError, match="go together"):
        resolve_config(missing, None)
    both = _base()
    both["ssf"] = {"transmitter": "https://idp.test", "clientCertificate": SP_CERT, "clientKey": SP_KEY}
    resolved = resolve_config(both, None)
    assert "PRIVATE KEY" in resolved.ssf_client_key
    assert "CERTIFICATE" in resolved.ssf_client_certificate


def test_an_untracked_or_expired_session_is_denied_without_a_pep():
    provider = ServiceProvider.create(_base())
    assert provider.pep() is None
    login = SamlLogin()
    login.name_id = "alice"
    sessions = MemorySessionIndex()
    from saml2_sp.pep import access_of
    try:
        access = access_of("read", "order", "42")
    except ImportError:
        access = object()
    missing = provider.decide_session(sessions, "sid", login, access)
    assert http_status(missing) == 403
    assert missing.why() == "no signed-in session"
    sessions.add(_tracked("sid", datetime.now(timezone.utc) - timedelta(seconds=5)))
    expired = provider.decide_session(sessions, "sid", login, access)
    assert expired.why() == "no signed-in session"
    sessions.add(_tracked("live"))
    open_session = provider.decide_session(sessions, "live", login, access)
    assert http_status(open_session) == 403
    assert open_session.why() == "no pep section is configured"
    assert is_permit(open_session) is False


def test_add_subjects_defaults_on_and_the_application_is_kept():
    assert SignalsReceiver.add_subjects_setting(None) is True
    assert SignalsReceiver.add_subjects_setting({}) is True
    assert SignalsReceiver.add_subjects_setting({"addSubjects": None}) is True
    assert SignalsReceiver.add_subjects_setting({"addSubjects": False}) is False
    with pytest.raises(SamlError, match="ssf.addSubjects must be true or false"):
        SignalsReceiver.add_subjects_setting({"addSubjects": "yes"})

    class _Config:
        application = "https://sp.test/app"
        mode = "local"
        permit_cache_ms = 0

    class _Pep:
        def config(self):
            return _Config()

        def key_thumbprint(self):
            return "pep-thumb"

    receiver = SignalsReceiver("https://idp.test", lambda _ids: None)
    receiver.pep(_Pep())
    receiver._queue_application_subject()
    assert receiver._subject_calls[0] == (True, "opaque", "https://sp.test/app")
    login = SamlLogin()
    login.attributes = {"http://schemas.xmlsoap.org/ws/2005/05/identity/claims/nameidentifier": ["alice"]}
    receiver.track("sid", login)
    receiver.untrack("sid")
    opaque = [call for call in receiver._subject_calls if call[1] == "opaque"]
    assert opaque == [(True, "opaque", "https://sp.test/app")]
    assert any(call[0] is False and call[1] == "iss_sub" for call in receiver._subject_calls)


def test_a_protected_page_is_401_without_a_sign_in():
    sys.path.insert(0, str(ROOT))
    import demo.app as demo

    class Quiet(demo.Handler):
        def log_message(self, fmt, *args) -> None:
            return

    server = ThreadingHTTPServer(("127.0.0.1", 0), Quiet)
    port = server.server_address[1]
    if port in FORBIDDEN:
        server.server_close()
        pytest.skip(f"the demo landed on reserved port {port}")
    thread = threading.Thread(target=server.serve_forever, name="saml-demo", daemon=True)
    thread.start()
    try:
        for path in ("/attribute-protected", "/orders/42", "/pep-status"):
            try:
                urllib.request.urlopen(f"http://127.0.0.1:{port}{path}")
            except urllib.error.HTTPError as err:
                assert err.code == 401, path
                page = err.read().decode()
                if path == "/pep-status":
                    assert "signedIn" in page
                else:
                    assert "Sign in first" in page
            else:
                raise AssertionError(path + " answered without a sign-in")
    finally:
        server.shutdown()
        server.server_close()


def test_subject_id_is_the_username_else_the_name_id():
    login = SamlLogin()
    login.name_id = "transient-handle"
    login.attributes = {"mail": ["a@b.test"], "amr": ["pwd"]}
    login.attribute_friendly_names = {"mail": "email"}
    login.authn_context_class_ref = "urn:example:acr"
    login.authn_instant = datetime.fromtimestamp(1_700_000_000, timezone.utc)
    subject = subject_of(login)
    assert subject.id == "transient-handle"
    assert subject.properties["mail"] == "a@b.test"
    assert subject.properties["email"] == "a@b.test"
    assert subject.properties["acr"] == "urn:example:acr"
    assert subject.properties["auth_time"] == 1_700_000_000
    assert subject.properties["amr"] == ["pwd"]
    login.attributes["uid"] = ["alice"]
    assert subject_of(login).id == "alice"


def test_the_pep_key_must_differ_from_the_sp_key_and_the_receiver_key(tmp_path):
    from saml2_sp.pep import build
    from saml2_sp.x509util import create_self_signed_key_pair

    key = tmp_path / "pep-key.pem"
    key.write_text(SP_KEY, encoding="utf-8")
    section = {"name": "pep-test", "assertionKey": str(key), "pdpUrl": "https://idp.test/saml2"}
    with pytest.raises(SamlError, match="privateKey"):
        build(section, "https://idp.test/saml2", SP_ENTITY, SP_KEY, None)
    other = create_self_signed_key_pair("other.test", 1, 2048).private_key_pem
    with pytest.raises(SamlError, match="ssf.clientKey"):
        build(section, "https://idp.test/saml2", SP_ENTITY, other, SP_KEY)


def test_the_key_comparison_uses_the_package_thumbprint_helper(monkeypatch):
    import iya_pep

    import saml2_sp.pep as pep_module

    # The library keeps no thumbprint code of its own: it builds the public
    # JWK and asks the package, as Rust's does with rsa_jwk.
    assert not hasattr(pep_module, "_jwk_thumbprint")
    assert not hasattr(pep_module, "_package_thumbprint")
    seen = []

    def helper(jwk):
        seen.append(jwk)
        return "thumb"

    monkeypatch.setattr(iya_pep, "jwk_thumbprint", helper)
    assert pep_module.same_thumbprint(SP_KEY, "thumb") is True
    assert pep_module.same_thumbprint(SP_KEY, "other") is False
    assert [jwk["kty"] for jwk in seen] == ["RSA", "RSA"]


def test_the_key_comparison_fails_closed(monkeypatch):
    import iya_pep

    import saml2_sp.pep as pep_module

    for empty in ("", None):
        with pytest.raises(SamlError, match="thumbprint could not be computed"):
            pep_module.same_thumbprint(SP_KEY, empty)
    with pytest.raises(SamlError, match="could not be read"):
        pep_module.same_thumbprint("-----BEGIN PRIVATE KEY-----\nnot a key\n-----END PRIVATE KEY-----\n", "thumb")
    monkeypatch.setattr(iya_pep, "jwk_thumbprint", lambda jwk: None)
    with pytest.raises(SamlError, match="could not be read"):
        pep_module.same_thumbprint(SP_KEY, "thumb")


def test_a_key_the_pep_could_not_use_is_still_compared():
    from cryptography.hazmat.primitives import serialization

    import saml2_sp.pep as pep_module

    p384 = ec.generate_private_key(ec.SECP384R1()).private_bytes(
        serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()).decode()
    jwk = pep_module.public_jwk(p384)
    assert jwk["crv"] == "P-384" and len(jwk["x"]) == 64
    assert pep_module.same_thumbprint(p384, "not-it") is False


def test_a_pep_section_without_the_package_is_refused_at_load(monkeypatch):
    # The package is an optional extra: a pep section without it is refused
    # with how to install it, as Rust refuses one without its pep feature.
    monkeypatch.setitem(sys.modules, "iya_pep", None)
    config = {
        "entityId": SP_ENTITY, "acsUrl": ACS, "privateKey": SP_KEY, "certificate": SP_CERT,
        "idpMetadata": idp_metadata(), "pep": {"name": "pep-test", "assertionKey": "/k.pem"},
    }
    with pytest.raises(SamlError) as caught:
        resolve_config(config, None)
    assert caught.value.code == "config"
    assert "iya-pep package is not installed" in str(caught.value)
    assert "saml2-sp[pep]" in str(caught.value)
    del config["pep"]
    assert resolve_config(config, None).entity_id == SP_ENTITY


def test_local_mode_fails_closed_then_decides_in_process(tmp_path):
    server = _Pdp()
    provider = None
    try:
        server.policies_up = False
        server.catalogue = json.dumps({
            "syncToken": "c1",
            "rows": [{"object": "subject", "property": "acr", "attributeId": "urn:example:acr"}],
            "settings": {"obligationsProfile": False},
        }).encode()
        server.policies = json.dumps({
            "syncToken": "p1",
            "policies": [{
                "policyId": "orders",
                "kind": "Policy",
                "version": "1.0",
                "isRoot": True,
                "document": READ_ONLY,
            }],
        }).encode()
        key = _ec_key(tmp_path, "local.pem")
        config = _base()
        config["pep"] = {
            "name": "pep-local",
            "mode": "local",
            "pollIntervalMs": 1000,
            "heartbeatIntervalMs": 60000,
            "assertionKey": str(key),
            "pdpUrl": f"http://127.0.0.1:{server.server_address[1]}",
        }
        provider = ServiceProvider.create(config)
        assert provider.pep() is not None
        assert provider.pep().config().signals is False
        from saml2_sp.pep import access_of, decision_kind
        closed = provider.decide(_login(), access_of("read", "order", "42"))
        assert decision_kind(closed) == "UNAVAILABLE"
        server.policies_up = True
        _wait_held(provider.pep(), 8)
        assert provider.pep().status().holds_policy, provider.pep().status().last_error
        assert is_permit(provider.decide(_login(), access_of("read", "order", "42")))
        assert decision_kind(provider.decide(_login(), access_of("write", "order", "42"))) == "DENY"
        assert server.evaluation == 0
        assert server.policy_count >= 2
    finally:
        if provider is not None and provider.pep() is not None:
            try:
                provider.pep().stop()
            except Exception:
                pass
        server.stop()


def _text_resource(name: str) -> str:
    return (AUTHZEN / name).read_text(encoding="utf-8")


def _policy_row(table: dict, key: str, root: bool) -> dict:
    policy = table["policies"][key]
    document = _text_resource(policy["xacml"])
    assert policy["policyId"] in document
    return {
        "name": policy.get("name") or key,
        "policyId": policy["policyId"],
        "kind": policy["kind"],
        "version": "1.0",
        "isRoot": root,
        "description": "",
        "document": document,
    }


def _catalogue_body(table: dict, phase: str) -> bytes:
    body = {
        "syncToken": "azn-c",
        "realm": "azn",
        "rows": table["catalogue"],
        "fgaApplications": [SP_ENTITY] if phase == "application" else [],
        "settings": {"obligationsProfile": True},
    }
    return json.dumps(body).encode()


def _policies_body(table: dict, phase: str) -> bytes:
    if phase == "root":
        rows = [_policy_row(table, "root", True)]
        source = "root"
    else:
        rows = [_policy_row(table, "application", True), _policy_row(table, "shared", False)]
        source = "application"
    return json.dumps({
        "syncToken": "azn-" + phase,
        "scope": "bound-application",
        "source": source,
        "policies": rows,
        "withheld": [],
        "note": "",
    }).encode()


def _subject_roots(table: dict) -> int:
    roots = set()
    for row in table["catalogue"]:
        if row.get("object") != "subject":
            continue
        property_path = row.get("property") or ""
        roots.add(property_path.split(".", 1)[0])
    return len(roots)


def _merge_attributes(base: dict, extra) -> dict:
    out = {key: list(value) for key, value in (base or {}).items()}
    if not isinstance(extra, dict):
        return out
    for key, value in extra.items():
        if value is None:
            out.pop(key, None)
        elif isinstance(value, list):
            out[key] = [item for item in value if isinstance(item, str)]
        else:
            out[key] = [str(value)]
    return out


def _case_login(table: dict, case: dict) -> SamlLogin:
    base = table["logins"][case["login"]]
    login = SamlLogin()
    login.name_id = base.get("nameId") or ""
    login.name_id_format = "urn:oasis:names:tc:SAML:2.0:nameid-format:transient"
    login.session_index = "IDP-AZN"
    login.authn_instant = datetime.fromtimestamp(1_760_000_000, timezone.utc)
    login.authn_context_class_ref = case.get("acr") if "acr" in case else base.get("acr") or ""
    login.attributes = _merge_attributes(base.get("attributes"), case.get("attributes"))
    friendly = dict(base.get("friendlyNames") or {})
    if isinstance(case.get("friendlyNames"), dict):
        friendly.update(case["friendlyNames"])
    login.attribute_friendly_names = friendly
    login.issuer = IDP_ENTITY
    return login


def _case_access(spec: dict):
    from saml2_sp.pep import access_of
    access = access_of(spec.get("action") or "", spec.get("type") or "", spec.get("id") or "")
    access.resource_properties = dict(spec.get("resource") or {})
    access.action_properties = dict(spec.get("actionProperties") or {})
    access.context = dict(spec.get("context") or {})
    return access


def _expected(decision, expect: dict) -> bool:
    from saml2_sp.pep import decision_kind, obligations_of
    kind = decision_kind(decision)
    wanted = expect.get("decision")
    got = {"PERMIT": "Permit", "DENY": "Deny", "UNAVAILABLE": "Unavailable"}.get(kind, kind)
    if got != wanted:
        return False
    if wanted != "Permit":
        return True
    wanted_obligations = expect.get("obligations") or []
    obligations = obligations_of(decision)
    if len(obligations) != len(wanted_obligations):
        return False
    for item, spec in zip(obligations, wanted_obligations):
        if item.kind != spec.get("type"):
            return False
        if (spec.get("properties") or {}) != (item.properties or {}):
            return False
    return True


def _ask(provider, table: dict, case: dict):
    login = _case_login(table, case)
    access = _case_access(case.get("access") or {})
    session = case.get("session")
    if not isinstance(session, str):
        return provider.decide(login, access)
    index = MemorySessionIndex()
    if session == "tracked":
        index.add({"local_id": SESSION, "person": "azn", "email": None, "idp_session": "IDP-AZN", "expires_at": None})
    return provider.decide_session(index, SESSION, login, access)


def test_the_table_decides_as_it_says_offline(tmp_path):
    table = json.loads((AUTHZEN / "cases.json").read_text(encoding="utf-8"))
    assert isinstance(table.get("cases"), list) and table["cases"]
    failures = []
    run = 0
    for phase in ("root", "application"):
        server = _Pdp()
        server.realm = "azn"
        server.table = table
        server.catalogue = _catalogue_body(table, phase)
        server.policies = _policies_body(table, phase)
        provider = None
        try:
            key = _ec_key(tmp_path, phase + ".pem")
            config = _base()
            config["pep"] = {
                "name": "pep-azn",
                "mode": "local",
                "assertionKey": str(key),
                "pdpUrl": f"http://127.0.0.1:{server.server_address[1]}/realm/azn",
                "heartbeatIntervalMs": 60000,
                "pollIntervalMs": 60000,
                "decisionRecords": False,
                "supportedObligations": list(table.get("supportedObligations") or []),
            }
            provider = ServiceProvider.create(config)
            _wait_held(provider.pep(), 20)
            assert provider.pep().status().holds_policy, provider.pep().status().last_error
            assert provider.pep().status().catalogue_subject_properties == _subject_roots(table)
            for case in table["cases"]:
                if (case.get("phase") or "root") != phase:
                    continue
                run += 1
                decision = _ask(provider, table, case)
                matches = _expected(decision, case.get("expect") or {})
                defect = case.get("knownLocalDefect")
                if isinstance(defect, str):
                    if matches:
                        failures.append(case["name"] + ": local now answers as expected; remove knownLocalDefect")
                elif not matches:
                    from saml2_sp.pep import decision_kind, decision_why
                    failures.append(
                        f"{case['name']} [{phase}]: {decision_kind(decision)} ({decision_why(decision)}), the table says {case.get('expect')}"
                    )
        finally:
            if provider is not None and provider.pep() is not None:
                try:
                    provider.pep().stop()
                except Exception:
                    pass
            server.stop()
    assert run == len(table["cases"])
    assert not failures, str(len(failures)) + " of " + str(run) + " cases:\n" + "\n".join(failures)


def test_attribute_protected_asks_read_whatever_the_method():
    # As in Rust: the page is one attribute-gated read, so a POST asks read too.
    sys.path.insert(0, str(ROOT))
    import demo.app as demo

    asked = []

    class Recording(demo.Handler):
        def log_message(self, fmt, *args) -> None:
            return

        def _protected(self, action, resource_type, resource_id) -> None:
            asked.append((action, resource_type, resource_id))
            self._send(200, "ok", {"content-type": "text/plain"})

    server = ThreadingHTTPServer(("127.0.0.1", 0), Recording)
    port = server.server_address[1]
    if port in FORBIDDEN:
        server.server_close()
        pytest.skip(f"the demo landed on reserved port {port}")
    thread = threading.Thread(target=server.serve_forever, name="saml-demo-read", daemon=True)
    thread.start()
    try:
        urllib.request.urlopen(f"http://127.0.0.1:{port}/attribute-protected").read()
        urllib.request.urlopen(urllib.request.Request(f"http://127.0.0.1:{port}/attribute-protected", data=b"", method="POST")).read()
        urllib.request.urlopen(urllib.request.Request(f"http://127.0.0.1:{port}/orders/42", data=b"", method="POST")).read()
    finally:
        server.shutdown()
        server.server_close()
    assert asked == [
        ("read", "attribute-protected", "attr1"),
        ("read", "attribute-protected", "attr1"),
        ("write", "order", "42"),
    ]


def test_ssf_tls_is_the_receivers_own_identity_else_the_sp_key_pair():
    from saml2_sp.x509util import create_self_signed_key_pair

    base = {"entityId": SP_ENTITY, "acsUrl": ACS, "privateKey": SP_KEY, "certificate": SP_CERT, "idpMetadata": idp_metadata()}
    plain = resolve_config(dict(base), None)
    assert plain.ssf_tls() == {"cert": plain.certificate_pem, "key": plain.private_key_pem}
    assert plain.ssf_client_is_separate() is False
    ca = create_self_signed_key_pair("ca.test", 1, 2048).certificate_pem
    client = create_self_signed_key_pair("client.test", 1, 2048)
    own = resolve_config(dict(base, idpCa=ca, ssf={"transmitter": "https://idp.test", "clientCertificate": client.certificate_pem, "clientKey": client.private_key_pem}), None)
    tls = own.ssf_tls()
    assert tls["cert"].strip() == client.certificate_pem.strip()
    assert tls["key"].strip() == client.private_key_pem.strip()
    assert tls["ca"] == ca
    assert own.ssf_client_is_separate() is True
