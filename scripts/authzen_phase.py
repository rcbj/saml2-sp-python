#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
# SPDX-License-Identifier: MIT
"""One AuthZEN phase: central and local must agree with each other and the table.

scripts/live_authzen.py runs this inside the demo image (AUTHZEN_LIVE names a
JSON file). It does not start iya-sts and it is not the unit suite.
"""

from __future__ import annotations

import json
import os
import sys
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

from saml2_sp.pep import access_of, decision_kind, decision_why, obligations_of  # noqa: E402
from saml2_sp.response import SamlLogin  # noqa: E402
from saml2_sp.service_provider import ServiceProvider  # noqa: E402
from saml2_sp.ssf.session_index import MemorySessionIndex, tracked_from  # noqa: E402

TABLE = ROOT / "src" / "authzen" / "cases.json"
SESSION = "L-authzen"


def _kind_name(decision) -> str:
    kind = decision_kind(decision)
    if kind == "PERMIT":
        return "Permit"
    if kind == "DENY":
        return "Deny"
    return "Unavailable"


def _props(node):
    if not isinstance(node, dict):
        return {}
    return dict(node)


def _access(spec: dict):
    access = access_of(spec.get("action") or "", spec.get("type") or "", spec.get("id") or "")
    pairs = (
        (("resource_properties", "resourceProperties"), _props(spec.get("resource"))),
        (("action_properties", "actionProperties"), _props(spec.get("actionProperties"))),
        (("context",), _props(spec.get("context"))),
    )
    for names, value in pairs:
        if not value:
            continue
        for name in names:
            if hasattr(access, name):
                setattr(access, name, value)
                break
    return access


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


def _login(table: dict, case: dict) -> SamlLogin:
    base = (table.get("logins") or {}).get(case.get("login") or "") or {}
    attributes = _merge_attributes(base.get("attributes"), case.get("attributes"))
    friendly = dict(base.get("friendlyNames") or {})
    if isinstance(case.get("friendlyNames"), dict):
        friendly.update(case["friendlyNames"])
    acr = case["acr"] if "acr" in case else base.get("acr") or ""
    return SamlLogin(
        name_id=base.get("nameId") or "",
        name_id_format="urn:oasis:names:tc:SAML:2.0:nameid-format:transient",
        session_index="IDP-AZN",
        authn_instant=datetime.fromtimestamp(1_760_000_000, timezone.utc),
        authn_context_class_ref=acr or None,
        attributes=attributes,
        attribute_friendly_names=friendly,
        issuer="",
    )


def _expected(decision, expect: dict) -> bool:
    if not isinstance(expect, dict):
        return False
    if _kind_name(decision) != expect.get("decision"):
        return False
    if expect.get("decision") != "Permit":
        return True
    wanted = expect.get("obligations") or []
    got = obligations_of(decision)
    if len(got) != len(wanted):
        return False
    for item, spec in zip(got, wanted):
        kind = getattr(item, "kind", None) or getattr(item, "type", None)
        if kind != spec.get("type"):
            return False
        props = getattr(item, "properties", None) or {}
        if hasattr(props, "items") and not isinstance(props, dict):
            props = dict(props)
        if (spec.get("properties") or {}) != (props or {}):
            return False
    return True


def _provider(saml: dict, pep: dict):
    config = dict(saml)
    config["pep"] = {
        "name": pep["name"],
        "mode": pep.get("mode"),
        "assertionKey": pep["assertionKey"],
        "pollIntervalMs": 1000,
        "heartbeatIntervalMs": 60000,
        "decisionRecords": False,
    }
    if pep.get("mode"):
        config["pep"]["mode"] = pep["mode"]
    return ServiceProvider.create(config)


def _ask(provider, table, case):
    login = _login(table, case)
    access = _access(case.get("access") or {})
    session = case.get("session")
    if not isinstance(session, str):
        return provider.decide(login, access)
    index = MemorySessionIndex()
    if session == "tracked":
        index.add(tracked_from(SESSION, login, None, None))
    return provider.decide_session(index, SESSION, login, access)


def main() -> int:
    path = os.environ.get("AUTHZEN_LIVE")
    if not path:
        raise SystemExit("AUTHZEN_LIVE is not set")
    settings = json.loads(Path(path).read_text(encoding="utf-8"))
    phase = settings["phase"]
    table = json.loads(TABLE.read_text(encoding="utf-8"))
    saml = settings["saml"]
    providers = {}
    try:
        for mode, pep in (settings.get("peps") or {}).items():
            providers[mode] = _provider(saml, {**pep, "mode": mode})
        if "local" in providers:
            import time
            deadline = time.time() + 30
            while time.time() < deadline:
                status = providers["local"].pep().status()
                holds = getattr(status, "holds_policy", None)
                if holds is None:
                    holds = getattr(status, "holdsPolicy", None)
                if callable(holds):
                    holds = holds()
                if holds:
                    break
                time.sleep(0.2)
            else:
                raise RuntimeError("the local PEP did not hold a policy")
        mismatches = []
        run = 0
        equal_pair = 0
        equal_expected = 0
        for case in table.get("cases") or []:
            case_phase = case.get("phase") or "root"
            if case_phase != phase:
                continue
            run += 1
            answers = {mode: _ask(provider, table, case) for mode, provider in providers.items()}
            names = {mode: _kind_name(decision) for mode, decision in answers.items()}
            pair = len(set(names.values())) == 1
            if pair:
                equal_pair += 1
            expect = case.get("expect") or {}
            matches = all(_expected(decision, expect) for decision in answers.values())
            defect = case.get("knownLocalDefect")
            if defect and matches:
                mismatches.append({"case": case.get("name"), "phase": phase, "detail": "local now answers as expected; remove knownLocalDefect"})
            elif not defect and (not pair or not matches):
                mismatches.append({
                    "case": case.get("name"),
                    "phase": phase,
                    "central": names.get("central"),
                    "local": names.get("local"),
                    "expected": expect.get("decision"),
                    "why": {mode: decision_why(decision) for mode, decision in answers.items()},
                })
            elif matches:
                equal_expected += 1
        result = {
            "phase": phase,
            "casesRun": run,
            "centralEqualsLocal": equal_pair,
            "equalExpected": equal_expected,
            "mismatches": mismatches,
        }
    finally:
        for provider in providers.values():
            pep = provider.pep()
            if pep is not None:
                try:
                    pep.stop()
                except Exception:
                    pass
    Path(settings["out"]).write_text(json.dumps(result, indent=2) + "\n", encoding="utf-8")
    print(json.dumps(result), flush=True)
    return 0 if not result["mismatches"] else 1


if __name__ == "__main__":
    try:
        sys.exit(main())
    except Exception as err:
        print(str(err), file=sys.stderr)
        sys.exit(1)
