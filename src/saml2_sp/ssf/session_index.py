# SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
# SPDX-License-Identifier: MIT
"""Which of the application's own sessions belong to which person and identity-provider session."""

from __future__ import annotations

import logging
import threading
from datetime import datetime, timezone

from saml2_sp.token_cache import MemoryRecordStore, RandomCacheKeyProvider, SealedCache

DEFAULT_SUBJECT_ATTRIBUTE = "http://schemas.xmlsoap.org/ws/2005/05/identity/claims/nameidentifier"
MAIL_ATTRIBUTES = [
    "urn:oid:0.9.2342.19200300.100.1.3",
    "mail",
    "email",
    "http://schemas.xmlsoap.org/ws/2005/05/identity/claims/emailaddress",
]
EMAIL_NAMEID = "urn:oasis:names:tc:SAML:1.1:nameid-format:emailAddress"


NAMESPACE = "saml2-sp/sessions"
_log = logging.getLogger("saml2_sp")


def _ms(when: datetime) -> int:
    if when.tzinfo is None:
        when = when.replace(tzinfo=timezone.utc)
    return int(when.timestamp() * 1000)


def _names(entry: dict) -> list[tuple[str, str]]:
    return [("sub", entry.get("person")), ("email", entry.get("email")), ("sid", entry.get("idp_session"))]


class MemorySessionIndex:
    """The application's sessions by person, email and identity-provider session.

    Each session is a sealed entry (AES-256-GCM) under an HMAC of its local id, in a store of
    records, with secondary indexes by HMAC of the person, the email and the IdP session (see
    token_cache.py and docs/session-state.md). By default the store is this process's memory and
    the key is random, made when the index is built.

    store: a record store (get/set/delete, optionally compare_and_set) that several processes
    share, so a Shared Signals event received by one removes the session for all; give it a
    cache_key_provider, or its entries stay unencrypted (one warning).
    absolute_lifetime_ms (default 30 days) and idle_timeout_ms (default 0: off) are checked at
    every read, beside the session's own expires_at; 0 turns one off. The idle
    timeout is off by default because the receiver's lookups are not a use: an entry the
    application never reads would otherwise expire, and a later revocation could not find it. contains() is a use.
    max_entries bounds the built-in store at the insert: expired sessions go first, then the oldest.

    Thread-safe: every write is a compare-and-set.
    """

    def __init__(self, max_entries: int = 100_000, store=None, cache_key_provider=None, idle_timeout_ms=None,
                 absolute_lifetime_ms=None, namespace: str = NAMESPACE, clock=None) -> None:
        if store is None:
            store = MemoryRecordStore()
        if cache_key_provider is None and isinstance(store, MemoryRecordStore):
            cache_key_provider = RandomCacheKeyProvider()
        elif cache_key_provider is None:
            _log.warning("saml2_sp: the session index store you supplied keeps sessions unencrypted; "
                         "pass cache_key_provider= to seal them")
        self._cache = SealedCache(store, key_provider=cache_key_provider, namespace=namespace,
                                  idle_timeout_ms=0 if idle_timeout_ms is None else idle_timeout_ms,
                                  absolute_lifetime_ms=absolute_lifetime_ms,
                                  index=_names, clock=clock)
        self._max = max_entries
        self._bound = threading.Lock()

    def __repr__(self) -> str:
        return f"MemorySessionIndex({self._cache!r})"

    __str__ = __repr__

    @property
    def cache(self) -> SealedCache:
        return self._cache

    def add(self, session: dict) -> None:
        stored = {key: value for key, value in session.items() if key != "expires_at"}
        if stored.get("email"):
            stored["email"] = stored["email"].lower()
        expires = session.get("expires_at")
        expires_at = None if expires is None else (_ms(expires) / 1000 if isinstance(expires, datetime) else float(expires) / 1000)
        if expires_at is not None:
            stored["expires_at_ms"] = int(expires_at * 1000)
        with self._bound:
            self._make_room(session["local_id"])
            self._cache.set(session["local_id"], stored, expires_at=expires_at)

    def _make_room(self, local_id: str) -> None:
        store = self._cache.store
        if not isinstance(store, MemoryRecordStore) or len(self._cache) < self._max:
            return
        if self._cache.get(local_id) is not None:
            return
        entries = [slot for slot in store.slots() if not slot.startswith("i.")]
        for slot in entries:
            self._cache._checked(slot, touch=False)
        while len(self._cache) >= self._max:
            oldest = None
            for slot in store.slots():
                if slot.startswith("i."):
                    continue
                body, _version = self._cache._read_slot(slot)
                if body is not None and (oldest is None or body["created_at"] < oldest[0]):
                    oldest = (body["created_at"], slot)
            if oldest is None:
                break
            self._cache.delete_slot(oldest[1])

    def remove(self, local_id: str) -> None:
        self._cache.delete(local_id)

    def take(self, local_id: str):
        """Remove ``local_id`` and return it, even when it has already expired."""
        slot = self._cache.slot(local_id)
        while True:
            body, version = self._cache._read_slot(slot)
            if body is None:
                return None
            if self._cache._cas(slot, version, None):
                self._cache._unlist(slot, body.get("entry"))
                return _session(body.get("entry") or {})

    def contains(self, local_id: str | None) -> bool:
        """Whether ``local_id`` is tracked and has not expired. Does not remove a live one."""
        if local_id is None:
            return False
        return self._cache.get(local_id) is not None

    def _find(self, kind: str, value) -> list[str]:
        if not value:
            return []
        return [str(entry["local_id"]) for entry in self._cache.entries_by(kind, value) if entry.get("local_id")]

    def by_person(self, person: str) -> list[str]:
        return self._find("sub", person)

    def by_email(self, email: str) -> list[str]:
        return self._find("email", email.lower() if isinstance(email, str) else email)

    def by_idp_session(self, idp_session: str) -> list[str]:
        return self._find("sid", idp_session)


def _session(entry: dict) -> dict:
    out = {key: value for key, value in entry.items() if key != "expires_at_ms"}
    ms = entry.get("expires_at_ms")
    out["expires_at"] = None if ms is None else datetime.fromtimestamp(ms / 1000, timezone.utc)
    return out


def tracked_from(local_id: str, login, subject_attribute: str | None = None, expires_at: datetime | None = None) -> dict:
    attribute = subject_attribute or DEFAULT_SUBJECT_ATTRIBUTE
    person = (getattr(login, "attributes", {}) or {}).get(attribute, [None])[0]
    email = next((getattr(login, "attributes", {}).get(name, [None])[0] for name in MAIL_ATTRIBUTES if getattr(login, "attributes", {}).get(name)), None)
    if email is None and getattr(login, "name_id_format", None) == EMAIL_NAMEID:
        email = getattr(login, "name_id", None)
    return {
        "local_id": local_id,
        "person": person,
        "email": email,
        "idp_session": getattr(login, "session_index", None),
        "expires_at": expires_at if expires_at is not None else getattr(login, "session_not_on_or_after", None),
    }
