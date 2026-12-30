# SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
# SPDX-License-Identifier: MIT
"""Which of the application's own sessions belong to which person and identity-provider session."""

from __future__ import annotations

import logging
import threading
from datetime import datetime, timezone

from saml2_sp.token_cache import _CAS_ATTEMPTS, CacheContentionError, KeyUnavailableError, MemoryRecordStore, SealedCache, warn_once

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
    cache_key_provider, or its entries stay unencrypted (one warning per
    process). Indexes built over the same MemoryRecordStore object share its random key, so they open each other's entries.
    absolute_lifetime_ms (default 30 days) and idle_timeout_ms (default 0: off) are checked at
    every read, beside the session's own expires_at; 0 turns one off. The idle
    timeout is off by default because the receiver's lookups are not a use: an entry the
    application never reads would otherwise expire, and a later revocation could not find it. contains() is a use.
    The absolute lifetime also ends the entry of a session that has no end of its own (no
    SessionNotOnOrAfter): after 30 days it is dropped, and a later event no longer finds it.
    max_entries bounds the built-in store at the insert: an ended entry goes first, then the
    oldest, found from the store's own order of ends and of creation (nothing is decrypted).

    Thread-safe: every write is a compare-and-set.
    """

    def __init__(self, max_entries: int = 100_000, store=None, cache_key_provider=None, idle_timeout_ms=None,
                 absolute_lifetime_ms=None, namespace: str = NAMESPACE, clock=None) -> None:
        if store is None:
            store = MemoryRecordStore()
        if cache_key_provider is None and isinstance(store, MemoryRecordStore):
            cache_key_provider = store.key_provider()
        elif cache_key_provider is None:
            warn_once(_log, "saml2_sp.session_index.unencrypted",
                         "saml2_sp: the session index store you supplied keeps sessions unencrypted; "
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
        """Bounded work per insert: an ended entry goes first, then the oldest by creation order."""
        store = self._cache.store
        if not isinstance(store, MemoryRecordStore) or len(self._cache) < self._max:
            return
        if store.get(self._cache.slot(local_id)) is not None:
            return  # a replacement takes no more room
        while len(self._cache) >= self._max:
            # An ended entry goes first (the store orders ends in a heap), then the oldest.
            oldest = store.expired_entry(self._cache.now()) or store.oldest_entry()
            if oldest is None:
                break
            if not self._cache.delete_slot(oldest):
                store.delete(oldest)  # already gone or unreadable: make sure it leaves the order

    def remove(self, local_id: str) -> None:
        self._cache.delete(local_id)

    # take() accepts created_before; a receiver passes it only to an index that says so.
    takes_created_before = True

    def take(self, local_id: str, created_before=None):
        """Remove ``local_id`` and return it, even when it has already expired.

        A session under a key this process does not hold is deleted by compare-and-set on its
        version, as remove() does, and returned as {"local_id": local_id, "expires_at": None}: its identifiers
        cannot be read, so it owes no Remove Subject call. With created_before (seconds since
        the epoch), only a session tracked at or before it, compared to the second, and one
        under an unknown key raises KeyUnavailableError, since its age cannot be judged."""
        slot = self._cache.slot(local_id)
        for _ in range(_CAS_ATTEMPTS):
            body, version = self._cache._read_slot(slot)
            if body is None and version is not None:
                if created_before is not None:
                    raise KeyUnavailableError("a session is sealed under a key this process does not hold")
                if self._cache._cas(slot, version, None):
                    return {"local_id": local_id, "expires_at": None}
                continue
            if body is None:
                return None
            if created_before is not None and int(float(body.get("created_at") or 0)) > float(created_before):
                return None
            if self._cache._cas(slot, version, None):
                self._cache._unlist(slot, body.get("entry"))
                return _session(body.get("entry") or {})
        raise CacheContentionError("the session kept changing while it was being taken")

    def peek(self, local_id: str):
        """A copy of the tracked session, or None. Expiry is not checked, and nothing is removed."""
        body, _version = self._cache._read_slot(self._cache.slot(local_id))
        return None if body is None else _session(body.get("entry") or {})

    def contains(self, local_id: str | None) -> bool:
        """Whether ``local_id`` is tracked and has not expired. Does not remove a live one."""
        if local_id is None:
            return False
        return self._cache.get(local_id) is not None

    def drop_unreadable(self, local_id: str, raise_instead: bool = False):
        """Deletes the session only while it is under a key this process does not hold: True
        when it was, False when there is none, None when a readable session is there (the
        caller takes that one under its lock). With raise_instead, raises KeyUnavailableError
        rather than deleting."""
        slot = self._cache.slot(local_id)
        for _ in range(_CAS_ATTEMPTS):
            body, version = self._cache._read_slot(slot)
            if body is not None:
                return None
            if version is None:
                return False
            if raise_instead:
                raise KeyUnavailableError("a session is sealed under a key this process does not hold")
            if self._cache._cas(slot, version, None):
                return True
        raise CacheContentionError("the session kept changing while it was being removed")

    def find_strict(self, kind: str, value) -> list[str]:
        """The local ids listed under one name ("sub", "email", "sid"). When some listed session
        is under a key this process does not hold, KeyUnavailableError is raised after the rest
        are read, carrying .found (the local ids it could read) and .unreadable (a (slot,
        generation) pair for each it could not). A Shared Signals receiver looks up through this, so a SET ends the sessions
        it can read and retries the rest."""
        if kind == "email" and isinstance(value, str):
            value = value.lower()
        try:
            return self._find(kind, value, strict=True)
        except KeyUnavailableError as err:
            found = [str(entry["local_id"]) for entry in getattr(err, "found", []) if entry.get("local_id")]
            again = KeyUnavailableError(str(err))
            again.found = found
            again.unreadable = list(getattr(err, "unreadable", []))
            raise again from err

    def drop_unreadable_slots(self, listed) -> dict:
        """For the (slot, generation) pairs a strict look-up could not read: deletes each slot
        that still holds that sign-in (the same generation; a touch or a re-seal keeps it), by
        compare-and-set on its current version, read again when another write wins. A slot
        holding another generation is a newer sign-in and is kept. Returns {"dropped": n,
        "readable": [local ids that can be read now], "kept": n (newer sign-ins), "pending": n
        (slots that kept changing)}; a slot that is gone is in none of them. Its listings are
        dropped by the next look-up that finds them stale."""
        dropped, readable, kept, pending = 0, [], 0, 0
        for slot, expected in listed:
            for _ in range(_CAS_ATTEMPTS):
                body, version, generation = self._cache._read_slot_generation(slot)
                if body is None and version is None:
                    break
                if body is not None:
                    entry = body.get("entry") if isinstance(body.get("entry"), dict) else {}
                    if entry.get("local_id") and str(entry["local_id"]) not in readable:
                        readable.append(str(entry["local_id"]))
                    break
                if generation != expected:
                    kept += 1
                    break
                if self._cache._cas(slot, version, None):
                    dropped += 1
                    break
            else:
                pending += 1
        return {"dropped": dropped, "readable": readable, "kept": kept, "pending": pending}

    def _find(self, kind: str, value, strict: bool = False) -> list[str]:
        if not value:
            return []
        return [str(entry["local_id"]) for entry in self._cache.entries_by(kind, value, strict=strict)
                if entry.get("local_id")]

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
