# SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
# SPDX-License-Identifier: MIT
"""Remembers which assertions have been accepted, so none is accepted twice."""

from __future__ import annotations

import threading
from datetime import datetime, timezone

from saml2_sp.token_cache import slot_key


def replay_key(issuer: str, assertion_id: str) -> str:
    """What a replay cache records for an assertion: base64url(SHA-256(issuer, space, ID)).

    Stable across processes, so a shared replay cache still sees a second presentation.
    """
    return slot_key(None, f"{issuer} {assertion_id}")


def legacy_replay_key(issuer: str, assertion_id: str) -> str:
    """What releases before 0.2.0 recorded: the issuer, a space and the ID, unhashed."""
    return f"{issuer} {assertion_id}"


def check_and_record(cache, issuer: str, assertion_id: str, expires_at, legacy_replay_keys: bool = True) -> bool:
    """Whether the assertion was accepted before; records it (by replay_key) when it was not.

    With legacy_replay_keys (the default in this release), the key an earlier release recorded
    is checked too, so during a rolling upgrade over a shared replay cache an assertion an older
    node accepted is not accepted again by a newer one. The legacy key is read with the cache's
    seen(key) when it has one, and is then never written; a cache without seen() is asked with
    check_and_record, which records the legacy key as well. A later release turns the default
    off once no older node can be running.
    """
    if legacy_replay_keys:
        legacy = legacy_replay_key(issuer, assertion_id)
        seen = getattr(cache, "seen", None)
        if callable(seen):
            if seen(legacy):
                return True
        elif cache.check_and_record(legacy, expires_at):
            return True
    return bool(cache.check_and_record(replay_key(issuer, assertion_id), expires_at))


def _ms(when: datetime) -> int:
    if when.tzinfo is None:
        when = when.replace(tzinfo=timezone.utc)
    return int(when.timestamp() * 1000)


class MemoryReplayCache:
    """One process's memory, at most `max` live entries. A full cache refuses rather than forgetting.

    The service provider hands it replay_key(issuer, assertion ID), never the raw ID.
    """

    def __init__(self, max_entries: int = 10_000) -> None:
        self._entries: dict[str, int] = {}
        self._max = max_entries
        self._lock = threading.Lock()

    def seen(self, key: str) -> bool:
        """Whether key is recorded and live. Records nothing."""
        now = int(datetime.now(timezone.utc).timestamp() * 1000)
        with self._lock:
            until = self._entries.get(key)
            return until is not None and until > now

    def check_and_record(self, assertion_id: str, expires_at: datetime) -> bool:
        now = int(datetime.now(timezone.utc).timestamp() * 1000)
        with self._lock:
            until = self._entries.get(assertion_id)
            if until is not None and until > now:
                return True
            if len(self._entries) >= self._max:
                expired = [k for k, v in self._entries.items() if v <= now]
                for k in expired:
                    del self._entries[k]
                if len(self._entries) >= self._max:
                    raise RuntimeError(f"the replay cache holds {self._max} live assertions and cannot record another")
            self._entries[assertion_id] = _ms(expires_at)
            return False

    def __repr__(self) -> str:
        with self._lock:
            return f"MemoryReplayCache({len(self._entries)} entries)"

    __str__ = __repr__
