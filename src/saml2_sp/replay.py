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
