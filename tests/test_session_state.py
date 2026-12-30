# SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
# SPDX-License-Identifier: MIT
"""The session index and the replay cache: sealed entries, key providers, hashed slots,
lifetimes, compare-and-set, Shared Signals removal through a shared store, and redaction."""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import logging
import os
import subprocess
import sys
import threading
import time
from datetime import datetime, timedelta, timezone

import pytest

from saml2_sp import (
    DEFAULT_ENDING_EVENTS,
    DEFAULT_EVENTS_REQUESTED,
    EVENT,
    OPTIONAL_ENDING_EVENTS,
    MemorySessionIndex,
    SignalsReceiver,
)
from saml2_sp import token_cache
from saml2_sp.replay import MemoryReplayCache, replay_key
from saml2_sp.token_cache import (
    AAD_LABEL,
    CallbackCacheKeyProvider,
    MemoryRecordStore,
    RandomCacheKeyProvider,
    SealedCache,
    StaticCacheKeyProvider,
    harden_process,
    redact,
)

from test_ssf import _quiet, login, put_set, start_transmitter

KEY_1 = bytes(range(32))
KEY_2 = bytes(range(32, 64))
INDEX = bytes(range(64, 96))


def _static():
    return StaticCacheKeyProvider({"k1": KEY_1}, "k1", INDEX)


def _session(local_id, person="alice", sid="IDP-1", email=None, expires_at=None):
    return {"local_id": local_id, "person": f"urn:uuid:{person}", "email": email or f"{person}@example.com",
            "idp_session": sid, "expires_at": expires_at}


class _JsonStore:
    """An application store without compare_and_set, holding JSON text as Redis or SQL would."""

    def __init__(self):
        self.rows = {}
        self.lock = threading.Lock()

    def get(self, slot):
        with self.lock:
            raw = self.rows.get(slot)
        return json.loads(raw) if raw else None

    def set(self, slot, record):
        with self.lock:
            self.rows[slot] = json.dumps(record)

    def delete(self, slot):
        with self.lock:
            self.rows.pop(slot, None)


class _Clock:
    def __init__(self):
        self.now = 1_000_000.0

    def __call__(self):
        return self.now


def _b64(data):
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode()


# -- sealed entries and key providers --------------------------------------------------------


def test_the_default_index_is_sealed_and_holds_no_identifier():
    index = MemorySessionIndex()
    index.add(_session("L-1", email="Alice@Example.com"))
    store = index.cache.store
    dumped = json.dumps({slot: store.get(slot) for slot in store.slots()})
    for clear in ("L-1", "alice", "IDP-1", "example.com"):
        assert clear not in dumped
    record = store.get(index.cache.slot("L-1"))
    assert set(record) == {"v", "kid", "nonce", "ct", "version", "generation"} and record["v"] == 1
    assert index.contains("L-1") and index.by_person("urn:uuid:alice") == ["L-1"]
    assert index.by_email("ALICE@example.com") == ["L-1"] and index.by_idp_session("IDP-1") == ["L-1"]
    assert isinstance(index.cache._provider, RandomCacheKeyProvider)


def test_a_tampered_or_moved_envelope_is_no_session_and_is_deleted():
    store = MemoryRecordStore()
    index = MemorySessionIndex(store=store, cache_key_provider=_static())
    index.add(_session("L-1"))
    index.add(_session("L-2", person="bob", sid="IDP-2"))
    store.set(index.cache.slot("L-2"), store.get(index.cache.slot("L-1")))
    assert not index.contains("L-2") and store.get(index.cache.slot("L-2")) is None
    record = store.get(index.cache.slot("L-1"))
    ct = bytearray(base64.urlsafe_b64decode(record["ct"] + "=="))
    ct[-1] ^= 1
    record["ct"] = _b64(bytes(ct))
    store.set(index.cache.slot("L-1"), record)
    assert not index.contains("L-1") and store.get(index.cache.slot("L-1")) is None


def test_rotation_reads_by_kid_and_a_retired_key_is_a_miss_that_keeps_the_entry():
    store = MemoryRecordStore()
    MemorySessionIndex(store=store, cache_key_provider=_static()).add(_session("L-old"))
    rotated = MemorySessionIndex(store=store, cache_key_provider=StaticCacheKeyProvider({"k1": KEY_1, "k2": KEY_2}, "k2", INDEX))
    assert rotated.contains("L-old")
    rotated.add(_session("L-new"))
    assert store.get(rotated.cache.slot("L-new"))["kid"] == "k2"
    retired = MemorySessionIndex(store=store, cache_key_provider=StaticCacheKeyProvider({"k2": KEY_2}, "k2", INDEX))
    assert retired.contains("L-new") and not retired.contains("L-old")
    assert store.get(rotated.cache.slot("L-old")) is not None, "an unknown kid is a miss, not a deletion"
    assert rotated.contains("L-old"), "a process that still holds k1 reads it"


def test_a_callback_provider_for_a_kms():
    provider = CallbackCacheKeyProvider(lambda: ("kms-1", KEY_1), lambda kid: KEY_1 if kid == "kms-1" else None, INDEX)
    index = MemorySessionIndex(store=MemoryRecordStore(), cache_key_provider=provider)
    index.add(_session("L-1"))
    assert index.contains("L-1")


def test_an_application_store_without_a_provider_is_unencrypted_with_one_warning_per_process(caplog, monkeypatch):
    monkeypatch.setattr(token_cache, "_warned", set())
    store = _JsonStore()
    with caplog.at_level(logging.WARNING):
        index = MemorySessionIndex(store=store)
        MemorySessionIndex(store=_JsonStore())
    assert len([r for r in caplog.records if "cache_key_provider" in r.getMessage()]) == 1
    index.add(_session("L-1"))
    slot = index.cache.slot("L-1")
    assert slot == _b64(hashlib.sha256(b"L-1").digest())
    assert store.get(slot)["v"] == 0
    assert index.by_person("urn:uuid:alice") == ["L-1"]
    keyed = MemorySessionIndex(store=store, cache_key_provider=_static())
    assert not keyed.contains("L-1"), "a plaintext record is no session once a key is configured"


def test_slots_are_hmacs_of_the_local_id_and_the_identifiers():
    index = MemorySessionIndex(store=MemoryRecordStore(), cache_key_provider=_static())
    index.add(_session("L-1"))
    assert index.cache.slot("L-1") == _b64(hmac.new(INDEX, b"L-1", hashlib.sha256).digest())
    slots = set(index.cache.store.slots())
    for kind, value in (("sub", "urn:uuid:alice"), ("email", "alice@example.com"), ("sid", "IDP-1")):
        assert "i." + _b64(hmac.new(INDEX, f"{kind}\0{value}".encode(), hashlib.sha256).digest()) in slots


def test_the_default_path_works_with_every_option_off():
    index = MemorySessionIndex(idle_timeout_ms=0, absolute_lifetime_ms=0)
    index.add(_session("L-1"))
    assert index.contains("L-1")
    assert index.take("L-1")["person"] == "urn:uuid:alice"
    assert len(index.cache.store) == 0


# -- lifetimes --------------------------------------------------------------------------------


def test_idle_absolute_and_the_session_s_own_end_are_checked_at_read():
    clock = _Clock()
    index = MemorySessionIndex(store=MemoryRecordStore(), cache_key_provider=_static(), idle_timeout_ms=3_600_000,
                               absolute_lifetime_ms=10_800_000, clock=clock)
    index.add(_session("L-1"))
    clock.now += 3_000
    assert index.contains("L-1")
    clock.now += 3_601
    assert not index.contains("L-1")
    assert index.cache.store.slots() == []
    index.add(_session("L-2"))
    for _ in range(4):
        clock.now += 2_400
        assert index.contains("L-2")
    clock.now += 1_201
    assert not index.contains("L-2")
    ends = datetime.fromtimestamp(clock.now + 60, timezone.utc)
    index.add(_session("L-3", expires_at=ends))
    assert abs((index.take("L-3")["expires_at"] - ends).total_seconds()) < 0.002
    index.add(_session("L-4", expires_at=ends))
    clock.now += 61
    assert not index.contains("L-4") and index.by_person("urn:uuid:alice") == []


def test_take_returns_an_expired_session():
    index = MemorySessionIndex()
    index.add(_session("L-1", expires_at=datetime.now(timezone.utc) - timedelta(seconds=5)))
    assert index.take("L-1")["local_id"] == "L-1"


def test_the_bound_drops_the_oldest():
    index = MemorySessionIndex(max_entries=3)
    for local_id in "abcd":
        index.add(_session(local_id))
    assert not index.contains("a") and {"b", "c", "d"} == {x for x in "bcd" if index.contains(x)}
    index.add(_session("c"))  # a replacement takes no room
    assert index.contains("b")
    index.add(_session("e"))
    assert not index.contains("b") and {"c", "d", "e"} == {x for x in "cde" if index.contains(x)}
    assert len(index.cache) == 3


def test_the_bound_decrypts_nothing_to_find_the_oldest():
    index = MemorySessionIndex(max_entries=200)
    for n in range(200):
        index.add(_session(f"L-{n}", person=f"p{n}", sid=f"IDP-{n}"))
    provider = index.cache._provider
    opened = []
    real = provider.by_id
    provider.by_id = lambda kid: opened.append(kid) or real(kid)
    index.add(_session("L-new", person="new", sid="IDP-new"))
    assert len(opened) < 20, f"{len(opened)} decryptions for one insert"
    assert not index.contains("L-0") and index.contains("L-new") and index.contains("L-1")


# -- two processes over one store, Shared Signals ---------------------------------------------


def _shared():
    store = MemoryRecordStore()
    return store, MemorySessionIndex(store=store, cache_key_provider=_static()), MemorySessionIndex(store=store, cache_key_provider=_static())


def _seed(index):
    index.add(_session("alice-1", "alice", "IDP-A1"))
    index.add(_session("alice-2", "alice", "IDP-A2"))
    index.add(_session("bob-1", "bob", "IDP-B1"))


def _left(index):
    return {sid for sid in ("alice-1", "alice-2", "bob-1") if index.contains(sid)}


@pytest.fixture()
def receiver_over_shared_store():
    stub = start_transmitter()
    _store, here, there = _shared()
    ended = []
    receiver = SignalsReceiver(transmitter=stub.url, session_index=here, poll_interval_ms=60_000,
                               on_end_sessions=lambda ids, event=None: ended.append(sorted(ids)), log=_quiet())
    receiver.start()
    receiver.stop()
    yield stub, receiver, there, ended
    stub.close()


def _alice(stub):
    return {"format": "iss_sub", "iss": stub.url, "sub": "urn:uuid:alice"}


def test_session_revoked_naming_a_session_removes_it_for_every_process(receiver_over_shared_store):
    stub, receiver, there, ended = receiver_over_shared_store
    _seed(there)  # signed in on the other process
    put_set(stub, EVENT["session_revoked"], {"format": "complex", "user": _alice(stub), "session": {"format": "opaque", "id": "IDP-A1"}})
    receiver.poll_once()
    assert ended == [["alice-1"]] and _left(there) == {"alice-2", "bob-1"}


@pytest.mark.parametrize("event", ["session_revoked", "sessions_revoked", "account_disabled", "account_purged",
                                   "credential_compromise"])
def test_each_ending_event_removes_all_of_the_person_s_sessions_and_nothing_else(receiver_over_shared_store, event):
    stub, receiver, there, ended = receiver_over_shared_store
    _seed(there)
    put_set(stub, EVENT[event], _alice(stub))
    receiver.poll_once()
    assert ended == [["alice-1", "alice-2"]] and _left(there) == {"bob-1"}


@pytest.mark.parametrize("event", ["credential_change", "token_claims_change", "identifier_changed", "account_enabled",
                                   "assurance_level_change"])
def test_events_that_do_not_end_sessions_leave_every_entry(receiver_over_shared_store, event):
    stub, receiver, there, ended = receiver_over_shared_store
    _seed(there)
    put_set(stub, EVENT[event], _alice(stub))
    receiver.poll_once()
    assert ended == [] and _left(there) == {"alice-1", "alice-2", "bob-1"}


def test_an_email_subject_ends_that_email_s_sessions(receiver_over_shared_store):
    stub, receiver, there, ended = receiver_over_shared_store
    _seed(there)
    put_set(stub, EVENT["account_disabled"], {"format": "email", "email": "BOB@example.com"})
    receiver.poll_once()
    assert ended == [["bob-1"]] and _left(there) == {"alice-1", "alice-2"}


def test_two_indexes_over_one_store_under_barrier_started_writers():
    _store, one, two = _shared()
    indexes = [one, two]
    for round_number in range(20):
        barrier = threading.Barrier(16)
        errors = []

        def run(thread):
            barrier.wait()
            try:
                index = indexes[thread % 2]
                local_id = f"L-{thread % 4}"
                if thread % 3 == 0:
                    index.remove(local_id)
                else:
                    index.add(_session(local_id, sid=f"IDP-{thread % 4}"))
                    index.contains(local_id)
            except Exception as err:  # noqa: BLE001
                errors.append(err)

        threads = [threading.Thread(target=run, args=(i,)) for i in range(16)]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join(10)
        assert errors == []
        live = {f"L-{n}" for n in range(4) if one.contains(f"L-{n}")}
        assert set(two.by_person("urn:uuid:alice")) == live, f"round {round_number}"


def test_a_removal_racing_a_tracking_never_leaves_a_session_unlisted():
    _store, one, two = _shared()
    for round_number in range(200):
        barrier = threading.Barrier(2)

        def add():
            barrier.wait()
            one.add(_session("L-x"))

        def remove():
            barrier.wait()
            two.remove("L-x")

        threads = [threading.Thread(target=add), threading.Thread(target=remove)]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join(10)
        if one.contains("L-x"):
            assert two.by_person("urn:uuid:alice") == ["L-x"], f"round {round_number}"
        one.remove("L-x")


# -- the replay cache -------------------------------------------------------------------------


def test_the_replay_cache_records_a_hash_never_the_assertion_id():
    key = replay_key("https://idp.example", "_a1")
    assert key == _b64(hashlib.sha256(b"https://idp.example _a1").digest())
    assert "_a1" not in key
    cache = MemoryReplayCache()
    until = datetime.now(timezone.utc) + timedelta(minutes=5)
    assert cache.check_and_record(key, until) is False
    assert cache.check_and_record(key, until) is True
    assert "_a1" not in repr(cache)


# -- redaction and the hardening helper -------------------------------------------------------


def test_keys_and_entries_never_appear_in_repr_or_str():
    provider = _static()
    index = MemorySessionIndex(store=MemoryRecordStore(), cache_key_provider=provider)
    index.add(_session("L-1"))
    text = " ".join([repr(provider), str(provider), repr(RandomCacheKeyProvider()), repr(index), str(index.cache.store)])
    for secret in (KEY_1.hex(), _b64(KEY_1), _b64(INDEX), "L-1", "alice"):
        assert secret not in text
    shown = redact({"private_key_pem": "-----BEGIN PRIVATE KEY-----x", "ssf_client_key": "k", "entity_id": "sp"})
    assert shown == {"private_key_pem": "<redacted>", "ssf_client_key": "<redacted>", "entity_id": "sp"}


def test_the_aad_label_is_the_shared_one():
    assert AAD_LABEL == "iya-token-cache/v1"


def test_harden_process_is_opt_in_and_runs_in_a_child():
    assert callable(harden_process)
    code = "import json; from saml2_sp.token_cache import harden_process; print(json.dumps(harden_process()))"
    out = subprocess.run([sys.executable, "-c", code], capture_output=True, text=True, timeout=60, env=dict(os.environ))
    assert out.returncode == 0, out.stderr
    if sys.platform.startswith("linux"):
        assert json.loads(out.stdout.strip().splitlines()[-1])["rlimit_core"] is True


def test_the_idle_timeout_is_off_by_default_so_a_revocation_finds_an_unread_session():
    clock = _Clock()
    index = MemorySessionIndex(store=MemoryRecordStore(), cache_key_provider=_static(), clock=clock)
    index.add(_session("L-1"))
    clock.now += 2 * 86_400  # never read by the application for two days
    assert index.by_person("urn:uuid:alice") == ["L-1"]
    clock.now += 29 * 86_400  # the absolute lifetime (30 days) still applies
    assert index.by_person("urn:uuid:alice") == []


def test_the_defaults_request_and_end_on_what_they_did_before():
    assert EVENT["identifier_changed"] not in DEFAULT_EVENTS_REQUESTED
    for event in ("identifier_changed", "credential_change", "token_claims_change"):
        assert EVENT[event] not in DEFAULT_ENDING_EVENTS and EVENT[event] in OPTIONAL_ENDING_EVENTS


@pytest.mark.parametrize("event", ["credential_change", "token_claims_change", "identifier_changed"])
def test_ending_on_a_credential_claims_or_identifier_change_is_an_opt_in(event):
    stub = start_transmitter()
    try:
        _store, here, there = _shared()
        ended = []
        receiver = SignalsReceiver(transmitter=stub.url, session_index=here, poll_interval_ms=60_000,
                               end_on=[*DEFAULT_ENDING_EVENTS, *OPTIONAL_ENDING_EVENTS],
                               events_requested=[*DEFAULT_EVENTS_REQUESTED, EVENT["identifier_changed"]],
                               on_end_sessions=lambda ids, event=None: ended.append(sorted(ids)), log=_quiet())
        receiver.start()
        receiver.stop()
        _seed(there)
        put_set(stub, EVENT[event], _alice(stub))
        receiver.poll_once()
        assert ended == [["alice-1", "alice-2"]] and _left(there) == {"bob-1"}
    finally:
        stub.close()


# -- the review's fixes: provider errors, unknown kids, versions, locks, base64url -------------


def test_a_provider_error_is_raised_and_deletes_nothing():
    store = MemoryRecordStore()
    MemorySessionIndex(store=store, cache_key_provider=_static()).add(_session("L-1"))

    def down(_kid):
        raise ConnectionError("the KMS is unreachable")

    failing = MemorySessionIndex(store=store, cache_key_provider=CallbackCacheKeyProvider(lambda: ("k1", KEY_1), down, INDEX))
    with pytest.raises(ConnectionError):
        failing.contains("L-1")
    assert MemorySessionIndex(store=store, cache_key_provider=_static()).contains("L-1")


def test_an_unknown_kid_is_a_miss_and_a_removal_still_removes_it():
    store = MemoryRecordStore()
    MemorySessionIndex(store=store, cache_key_provider=_static()).add(_session("L-1"))
    other = MemorySessionIndex(store=store, cache_key_provider=StaticCacheKeyProvider({"k2": KEY_2}, "k2", INDEX))
    assert not other.contains("L-1") and store.get(other.cache.slot("L-1")) is not None
    with pytest.raises(token_cache.KeyUnavailableError):
        other.by_person("urn:uuid:alice")  # never read as "nobody"
    assert MemorySessionIndex(store=store, cache_key_provider=_static()).by_person("urn:uuid:alice") == ["L-1"]
    other.remove("L-1")
    assert store.get(other.cache.slot("L-1")) is None


def test_a_version_never_repeats_across_a_re_creation():
    cache = SealedCache(MemoryRecordStore(), key_provider=_static(), namespace="t")
    cache.set("s", {"n": 1})
    _entry, version = cache.read("s", touch=False)
    assert version not in (None, 1)
    cache.delete("s")
    cache.set("s", {"n": 2})  # signed in again under the same id
    assert cache.replace("s", version, {"n": 3}) is False
    assert cache.get("s")["n"] == 2


def test_get_check_set_is_locked_per_store_object():
    store = _JsonStore()
    assert SealedCache(store)._store_lock is SealedCache(store)._store_lock
    assert SealedCache(store)._store_lock is not SealedCache(_JsonStore())._store_lock


def test_base64url_is_strict():
    for bad in ("AA==", "A+B/", "A", "a b", "AA\n"):
        with pytest.raises(ValueError):
            token_cache._unb64u(bad)
    assert token_cache._unb64u("AAEC") == b"\x00\x01\x02"
    store = MemoryRecordStore()
    index = MemorySessionIndex(store=store, cache_key_provider=_static())
    index.add(_session("L-1"))
    record = store.get(index.cache.slot("L-1"))
    record["nonce"] = record["nonce"] + "="
    store.set(index.cache.slot("L-1"), record)
    assert not index.contains("L-1") and store.get(index.cache.slot("L-1")) is None


def test_indexes_over_one_memory_store_share_its_key():
    store = MemoryRecordStore()
    one, two = MemorySessionIndex(store=store), MemorySessionIndex(store=store)
    one.add(_session("L-1"))
    assert two.contains("L-1") and two.by_person("urn:uuid:alice") == ["L-1"]
    assert not MemorySessionIndex().contains("L-1")


def test_an_entry_is_listed_before_it_is_written():
    seen = []

    class _Watching(_JsonStore):
        def set(self, slot, record):
            if not slot.startswith("i."):
                listing = self.get("i." + _b64(hashlib.sha256(b"sub\0urn:uuid:alice").digest()))
                seen.append(listing is not None and slot in listing["body"]["slots"])
            super().set(slot, record)

    MemorySessionIndex(store=_Watching()).add(_session("L-1"))
    assert seen and all(seen)


# -- the second review: keys unavailable, replace order, versions, bounds -------------------


def test_an_index_under_an_unknown_key_is_never_overwritten_or_read_as_empty():
    store = MemoryRecordStore()
    old = MemorySessionIndex(store=store, cache_key_provider=_static())
    old.add(_session("L-a"))
    new_only = MemorySessionIndex(store=store, cache_key_provider=StaticCacheKeyProvider({"k2": KEY_2}, "k2", INDEX))
    with pytest.raises(token_cache.KeyUnavailableError):
        new_only.add(_session("L-b"))
    with pytest.raises(token_cache.KeyUnavailableError):
        new_only.by_person("urn:uuid:alice")
    assert store.get(new_only.cache.slot("L-b")) is None, "nothing is written when the listing cannot be read"
    assert old.by_person("urn:uuid:alice") == ["L-a"], "the other process's listing is intact"
    rolling = MemorySessionIndex(store=store, cache_key_provider=StaticCacheKeyProvider({"k1": KEY_1, "k2": KEY_2}, "k2", INDEX))
    rolling.add(_session("L-b"))
    assert sorted(rolling.by_person("urn:uuid:alice")) == ["L-a", "L-b"]


def test_replace_lists_the_new_names_before_it_writes():
    cache = SealedCache(MemoryRecordStore(), key_provider=_static(), namespace="t", index=lambda e: [("sub", e.get("p"))])
    cache.set("s", {"p": "x"})
    _entry, version = cache.read("s", touch=False)

    def fail(*_args, **_kwargs):
        raise ConnectionError("the store went away after the write")

    cache._unlist = fail
    with pytest.raises(ConnectionError):
        cache.replace("s", version, {"p": "y"})
    assert [entry["p"] for entry in cache.entries_by("sub", "y")] == ["y"], "the written entry is listed"


def test_versions_stay_below_two_to_the_fifty_two():
    cache = SealedCache(MemoryRecordStore(), key_provider=_static(), namespace="t")
    for n in range(50):
        cache.set(f"s{n}", {"n": n})
        assert 0 < cache.read(f"s{n}", touch=False)[1] < 2 ** 52


def test_base64url_must_be_the_one_encoding():
    assert token_cache._unb64u("AA") == b"\x00" and token_cache._unb64u("AAA") == b"\x00\x00"
    for stray in ("AB", "AAB"):  # the same bytes, with bits set that no encoder writes
        with pytest.raises(ValueError):
            token_cache._unb64u(stray)


def test_the_identity_keyed_lock_is_dropped_with_its_store():
    import gc

    class _Unhashable(_JsonStore):
        __hash__ = None

    store = _Unhashable()
    SealedCache(store)
    key = id(store)
    assert key in token_cache._store_locks_by_id
    del store
    gc.collect()
    assert key not in token_cache._store_locks_by_id


def test_a_write_that_keeps_losing_gives_up_after_a_small_bound():
    class _Losing(MemoryRecordStore):
        calls = 0

        def compare_and_set(self, slot, expected_version, record):
            type(self).calls += 1
            return False

    cache = SealedCache(_Losing(), key_provider=_static(), namespace="t")
    with pytest.raises(token_cache.CacheContentionError):
        cache.set("s", {"n": 1})
    assert _Losing.calls <= token_cache._CAS_ATTEMPTS <= 100


def test_the_bound_drops_an_ended_session_before_the_oldest():
    index = MemorySessionIndex(max_entries=3)
    index.add(_session("b"))
    index.add(_session("c"))
    index.add(_session("a", expires_at=datetime.now(timezone.utc) - timedelta(seconds=1)))
    index.add(_session("d"))
    assert index.contains("b") and index.contains("c") and index.contains("d")
    assert len(index.cache) == 3


def test_a_rolling_upgrade_over_a_shared_replay_cache_still_refuses_a_replay():
    from saml2_sp.replay import check_and_record

    class _WithSeen(MemoryReplayCache):
        def seen(self, key):  # a cache that can also be read without recording
            return False

    until = datetime.now(timezone.utc) + timedelta(minutes=5)
    shared = _WithSeen()
    assert shared.check_and_record("https://idp.example _old", until) is False  # an older node
    assert check_and_record(shared, "https://idp.example", "_old", until) is True
    assert check_and_record(shared, "https://idp.example", "_old", until, legacy_replay_keys=False) is False
    assert check_and_record(shared, "https://idp.example", "_new", until) is False
    assert shared.check_and_record("https://idp.example _new", until) is True, "an older node refuses it too"
    assert check_and_record(shared, "https://idp.example", "_new", until) is True


def test_an_older_node_and_a_newer_one_racing_on_an_app_replay_cache_accept_once():
    import threading as _threading

    from saml2_sp.replay import check_and_record

    class _AppCache:  # an application's own cache: check_and_record only, no seen()
        def __init__(self):
            self.keys = set()
            self.lock = _threading.Lock()

        def check_and_record(self, key, expires_at):
            with self.lock:
                if key in self.keys:
                    return True
                self.keys.add(key)
                return False

    until = datetime.now(timezone.utc) + timedelta(minutes=5)
    for round_number in range(200):
        cache = _AppCache()
        barrier = _threading.Barrier(2)
        results = {}
        assertion = f"_r{round_number}"

        def older():
            barrier.wait()
            results["older"] = cache.check_and_record(f"https://idp.example {assertion}", until)

        def newer():
            barrier.wait()
            results["newer"] = check_and_record(cache, "https://idp.example", assertion, until)

        threads = [_threading.Thread(target=older), _threading.Thread(target=newer)]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join()
        assert sorted(results.values()) == [False, True], results


def test_take_gives_up_after_a_small_bound():
    class _Flaky(MemoryRecordStore):
        losing = False

        def compare_and_set(self, slot, expected_version, record):
            if self.losing:
                return False
            return super().compare_and_set(slot, expected_version, record)

    store = _Flaky()
    index = MemorySessionIndex(store=store)
    index.add(_session("L-1"))
    store.losing = True
    with pytest.raises(token_cache.CacheContentionError):
        index.take("L-1")


@pytest.mark.parametrize("event", ["account_disabled", "credential_compromise", "sessions_revoked", "account_purged"])
def test_an_account_wide_event_naming_one_session_ends_every_session_of_the_user(receiver_over_shared_store, event):
    stub, receiver, there, ended = receiver_over_shared_store
    _seed(there)
    put_set(stub, EVENT[event], {"format": "complex", "user": _alice(stub), "session": {"format": "opaque", "id": "IDP-A1"}})
    receiver.poll_once()
    assert ended == [["alice-1", "alice-2"]] and _left(there) == {"bob-1"}


# -- the third review -------------------------------------------------------------------------


def _names_of(entry):
    return [("sub", entry.get("p"))]


def test_an_index_record_is_read_once_so_what_is_judged_is_what_is_used():
    class _Counting(token_cache.MemoryRecordStore):
        reads = {}

        def get(self, slot):
            type(self).reads[slot] = type(self).reads.get(slot, 0) + 1
            return super().get(slot)

    store = _Counting()
    cache = token_cache.SealedCache(store, key_provider=token_cache.StaticCacheKeyProvider({"k1": KEY_1}, "k1", INDEX),
                                    namespace="t", index=_names_of)
    cache.set("s", {"p": "x"})
    islot = token_cache.index_slot(cache._provider, "sub", "x")
    _Counting.reads.clear()
    cache.slots_for("sub", "x")
    assert _Counting.reads.get(islot) == 1


def test_removing_an_entry_whose_listing_is_under_an_unknown_key_succeeds():
    store = token_cache.MemoryRecordStore()
    old = token_cache.StaticCacheKeyProvider({"k1": KEY_1}, "k1", INDEX)
    both = token_cache.StaticCacheKeyProvider({"k1": KEY_1, "k2": KEY_2}, "k2", INDEX)
    new = token_cache.StaticCacheKeyProvider({"k2": KEY_2}, "k2", INDEX)
    a = token_cache.SealedCache(store, key_provider=old, namespace="t", index=_names_of)
    a.set("s", {"p": "x"})  # the entry and its listing under k1
    b = token_cache.SealedCache(store, key_provider=both, namespace="t", index=_names_of)
    _entry, version = b.read("s", touch=False)
    assert b.replace("s", version, {"p": "x", "n": 1})  # the entry now under k2, its listing still k1
    c = token_cache.SealedCache(store, key_provider=new, namespace="t", index=_names_of)
    c.delete("s")  # a sign-out during the rotation
    assert store.get(c.slot("s")) is None
    with pytest.raises(token_cache.KeyUnavailableError):
        c.set("t", {"p": "x"})  # an add still refuses


def test_an_entry_with_no_creation_time_is_covered_by_any_late_retry_and_is_never_stamped():
    store = token_cache.MemoryRecordStore()
    cache = token_cache.SealedCache(store, namespace="t", absolute_lifetime_ms=0, idle_timeout_ms=0)
    slot = cache.slot("s")
    # As a release before creation times were kept wrote it: no created_at.
    store.set(slot, {"v": 0, "version": 5, "body": {"version": 5, "last_used_at": 1.0, "entry": {"p": "x"}}})
    assert cache.read("s")[0] == {"p": "x"}  # read, and touched
    assert "created_at" not in store.get(slot)["body"], "a read never stamps a creation time"
    assert cache.delete_if_created_by("s", 0.0) is True
    assert store.get(slot) is None


def test_taking_a_session_under_an_unknown_key_removes_it_and_a_retry_raises():
    store = MemoryRecordStore()
    old = MemorySessionIndex(store=store, cache_key_provider=token_cache.StaticCacheKeyProvider({"k1": KEY_1}, "k1", INDEX))
    old.add(_session("L-u1"))
    old.add(_session("L-u2"))
    current = MemorySessionIndex(store=store, cache_key_provider=token_cache.StaticCacheKeyProvider({"k2": KEY_2}, "k2", INDEX))
    with pytest.raises(token_cache.KeyUnavailableError):
        current.take("L-u2", created_before=time.time())  # its age cannot be judged
    assert old.take("L-u2") is not None, "left for a process that holds the key"
    assert current.take("L-u1") == {"local_id": "L-u1", "expires_at": None}, "removed, with nothing to read"
    assert store.get(current.cache.slot("L-u1")) is None


def test_a_generation_names_one_sign_in_and_is_readable_without_the_key():
    store = token_cache.MemoryRecordStore()
    both = token_cache.StaticCacheKeyProvider({"k1": KEY_1, "k2": KEY_2}, "k1", INDEX)
    a = token_cache.SealedCache(store, key_provider=both, namespace="t")
    a.set("s", {"p": "x"})
    slot = a.slot("s")
    first = store.get(slot)["generation"]
    _entry, version = a.read("s", touch=False)
    assert a.replace("s", version, {"p": "y"})
    assert store.get(slot)["generation"] == first, "a write after it keeps it"
    rotated = token_cache.SealedCache(store, key_provider=token_cache.StaticCacheKeyProvider(
        {"k1": KEY_1, "k2": KEY_2}, "k2", INDEX), namespace="t")
    _entry, version = rotated.read("s", touch=False)
    assert rotated.replace("s", version, {"p": "y"}) and store.get(slot)["kid"] == "k2"
    assert store.get(slot)["generation"] == first, "and so does a re-seal under another key"
    blind = token_cache.SealedCache(store, key_provider=token_cache.StaticCacheKeyProvider({"k1": KEY_1}, "k1", INDEX),
                                    namespace="t")
    assert blind._read_slot_generation(slot)[0] is None and blind._read_slot_generation(slot)[2] == first
    a.set("s", {"p": "z"})
    assert store.get(slot)["generation"] != first, "a new sign-in has a new one"
    store.set(slot, dict(store.get(slot), generation=first))
    assert a.read("s")[0] is None, "a clear generation that is not the sealed one: the record is broken"



def test_a_record_without_a_clear_generation_opens_with_the_sealed_one():
    store = token_cache.MemoryRecordStore()
    cache = token_cache.SealedCache(store, key_provider=token_cache.StaticCacheKeyProvider({"k1": KEY_1}, "k1", INDEX),
                                    namespace="t")
    cache.set("s", {"p": "x"})
    slot = cache.slot("s")
    record = dict(store.get(slot))
    sealed = record.pop("generation")
    store.set(slot, record)
    body, _version, generation = cache._read_slot_generation(slot)
    assert body["entry"] == {"p": "x"} and generation == sealed
