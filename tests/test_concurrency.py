# SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
# SPDX-License-Identifier: MIT
"""The concurrency suite: one ServiceProvider, one SignalsReceiver and the
demo application shared by many request threads.

Threads start together on a barrier, the interpreter switches threads as
often as it can (sys.setswitchinterval), and each race runs for many rounds.
"""

from __future__ import annotations

import base64
import json
import sys
import threading
import time
import urllib.parse
from datetime import datetime, timedelta, timezone
from http.client import HTTPConnection
from http.server import ThreadingHTTPServer
from pathlib import Path

import pytest

from saml2_sp import EVENT, MemorySessionIndex, SamlError, ServiceProvider, SignalsReceiver
from saml2_sp.replay import MemoryReplayCache
from stub_idp import response_xml, signed_assertion
from test_sp import config, post
from test_ssf import _quiet, login, put_set, start_transmitter

ROOT = Path(__file__).resolve().parents[1]


@pytest.fixture(autouse=True)
def _switch_often():
    before = sys.getswitchinterval()
    sys.setswitchinterval(1e-6)
    yield
    sys.setswitchinterval(before)


def _race(fn, threads: int = 16):
    barrier = threading.Barrier(threads)
    out = [None] * threads
    errors: list = []

    def run(index):
        barrier.wait()
        try:
            out[index] = fn(index)
        except Exception as error:  # noqa: BLE001 - a test collects every failure
            errors.append(error)

    workers = [threading.Thread(target=run, args=(i,)) for i in range(threads)]
    for worker in workers:
        worker.start()
    for worker in workers:
        worker.join(30)
    assert not any(worker.is_alive() for worker in workers), "a raced thread did not finish"
    return out, errors


# -- one-time values -----------------------------------------------------------------


def test_concurrency_the_replay_cache_accepts_one_assertion_once():
    expires = datetime.now(timezone.utc) + timedelta(minutes=5)
    for _round in range(300):
        cache = MemoryReplayCache()
        out, errors = _race(lambda index: cache.check_and_record("_a1", expires))
        assert errors == []
        assert out.count(False) == 1


def test_concurrency_one_response_posted_by_many_threads_signs_in_once():
    sp = ServiceProvider.create(config())
    for _round in range(5):
        xml = response_xml({"in_response_to": "_r", "sign": True})
        out, errors = _race(lambda index: post(sp, xml, "_r"), 8)
        assert sum(1 for who in out if who is not None) == 1
        assert len(errors) == 7 and all(isinstance(error, SamlError) for error in errors)


# -- the session index ---------------------------------------------------------------


def test_concurrency_the_session_index_survives_lookups_over_expired_sessions():
    past = datetime.now(timezone.utc) - timedelta(seconds=1)
    for _round in range(50):
        index = MemorySessionIndex()
        for number in range(300):
            index.add({"local_id": f"s{number}", "person": f"p{number % 30}", "expires_at": past if number < 200 else None})

        def look(thread):
            if thread % 4 == 0:
                index.add({"local_id": f"new-{thread}", "person": "p1"})
                return None
            if thread % 4 == 1:
                return index.contains("s250")
            return index.by_person("p1")

        _out, errors = _race(look, 12)
        assert errors == []
        assert {f"new-{thread}" for thread in range(0, 12, 4)} <= set(index.by_person("p1"))


def test_concurrency_the_session_index_loses_no_entries_under_concurrent_adds_and_removes():
    index = MemorySessionIndex()

    def churn(thread):
        for number in range(200):
            index.add({"local_id": f"t{thread}-{number}", "person": f"p{thread}", "email": f"P{thread}@x.example"})
            if number % 2:
                assert index.take(f"t{thread}-{number}") is not None

    _out, errors = _race(churn, 8)
    assert errors == []
    for thread in range(8):
        assert len(index.by_person(f"p{thread}")) == 100
        assert len(index.by_email(f"p{thread}@x.example")) == 100


# -- Shared Signals ----------------------------------------------------------------------


def test_concurrency_a_session_revoked_for_one_person_ends_only_their_sessions():
    stub = start_transmitter()
    try:
        ended: list[str] = []
        receiver = SignalsReceiver(transmitter=stub.url, on_end_sessions=lambda ids, event=None: ended.extend(ids),
                                   poll_interval_ms=60_000, log=_quiet())
        receiver.start()
        receiver.stop()

        def sign_in(thread):
            person = "alice" if thread % 2 == 0 else "bob"
            receiver.track(f"L-{person}-{thread}", login(person, f"IDP-{person}-{thread}"))

        _out, errors = _race(sign_in, 8)
        assert errors == []
        put_set(stub, EVENT["session_revoked"], {"format": "iss_sub", "iss": stub.url, "sub": "urn:uuid:alice"})
        receiver.poll_once()
        assert sorted(ended) == sorted(f"L-alice-{thread}" for thread in range(0, 8, 2))
        for thread in range(8):
            person = "alice" if thread % 2 == 0 else "bob"
            assert receiver.session_index.contains(f"L-{person}-{thread}") is (person == "bob")
    finally:
        stub.close()


class _SlowLookups(MemorySessionIndex):
    """An index whose lookups pause after they have looked, widening the
    window between deciding no one else is signed in and acting on it."""

    def by_person(self, person):
        found = super().by_person(person)
        time.sleep(0.002)
        return found


def test_concurrency_tracking_and_untracking_one_person_queues_calls_in_the_index_order():
    receiver = SignalsReceiver(transmitter="https://ssf.example", on_end_sessions=lambda ids, event=None: None,
                               session_index=_SlowLookups(), log=_quiet())
    for round_number in range(20):
        with receiver._subject_lock:
            receiver._subject_calls.clear()
        receiver.track(f"L-old-{round_number}", login("alice", "IDP-old"))

        def one(thread):
            if thread == 0:
                receiver.untrack(f"L-old-{round_number}")
            else:
                time.sleep(0.0005)
                receiver.track(f"L-new-{round_number}", login("alice", "IDP-new"))

        _out, errors = _race(one, 2)
        assert errors == []
        alice = [add for add, kind, value in receiver._subject_calls if kind == "iss_sub"]
        assert alice[-1] is True, "alice is signed in and the last queued call removes her"
        receiver.untrack(f"L-new-{round_number}")
        alice = [add for add, kind, value in receiver._subject_calls if kind == "iss_sub"]
        assert alice[-1] is False


def test_concurrency_poll_once_racing_stop_leaves_no_timer():
    stub = start_transmitter()
    try:
        for _round in range(10):
            receiver = SignalsReceiver(transmitter=stub.url, on_end_sessions=lambda ids, event=None: None,
                                       poll_interval_ms=10, log=_quiet())
            receiver.start()

            def one(thread):
                if thread == 0:
                    receiver.stop()
                    return None
                return receiver.poll_once()

            _out, errors = _race(one, 6)
            assert errors == []
            time.sleep(0.05)
            assert receiver._timer is None or not receiver._timer.is_alive()
    finally:
        stub.close()


# -- the demo ----------------------------------------------------------------------------


@pytest.fixture()
def demo_server():
    sys.path.insert(0, str(ROOT))
    import demo.app as demo

    class Quiet(demo.Handler):
        def log_message(self, fmt, *args) -> None:
            return

    saved = (demo._sp, demo.receiver)
    demo._sp = ServiceProvider.create(config({"allowUnsolicited": True}))
    demo.receiver = None
    demo.sessions.clear()
    demo.account_sets.clear()
    server = ThreadingHTTPServer(("127.0.0.1", 0), Quiet)
    server.daemon_threads = True
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        yield demo, server.server_address[1]
    finally:
        server.shutdown()
        server.server_close()
        demo._sp, demo.receiver = saved
        demo.sessions.clear()
        demo.account_sets.clear()


def _post_acs(port: int, name: str, aset: str | None = None, pending: str | None = None, in_response_to: str | None = None):
    assertion = signed_assertion({"name_id": name, "in_response_to": in_response_to})["xml"]
    xml = response_xml({"assertion": assertion, "in_response_to": in_response_to})
    body = urllib.parse.urlencode({"SAMLResponse": base64.b64encode(xml.encode()).decode()})
    conn = HTTPConnection("127.0.0.1", port, timeout=10)
    headers = {"content-type": "application/x-www-form-urlencoded"}
    jar = []
    if aset:
        jar.append(f"saml2_sp_python_aset={aset}")
    if pending:
        jar.append(f"saml2_sp_python_pending={pending}")
    if jar:
        headers["cookie"] = "; ".join(jar)
    conn.request("POST", "/saml/acs", body=body, headers=headers)
    response = conn.getresponse()
    response.read()
    conn.close()
    kept = None
    for raw in response.headers.get_all("set-cookie") or []:
        pair = raw.split(";", 1)[0]
        if pair.startswith("saml2_sp_python_aset=") and pair != "saml2_sp_python_aset=":
            kept = pair[len("saml2_sp_python_aset="):]
    return response.status, kept


def _sign_in(port: int, name: str, aset: str | None = None) -> str:
    status, kept = _post_acs(port, name, aset)
    assert status == 303 and kept, status
    return kept


def _live(port: int, aset: str | None) -> dict:
    conn = HTTPConnection("127.0.0.1", port, timeout=10)
    conn.request("GET", "/live-status", headers={"cookie": f"saml2_sp_python_aset={aset}"} if aset else {})
    body = json.loads(conn.getresponse().read())
    conn.close()
    return body


def test_concurrency_several_people_use_the_demo_at_once_and_see_only_their_own_session(demo_server):
    demo, port = demo_server
    names = [f"person-{index}" for index in range(8)]
    sets, errors = _race(lambda index: _sign_in(port, names[index]), len(names))
    assert errors == []
    statuses, errors = _race(lambda index: _live(port, sets[index]), len(names))
    assert errors == []
    for index, status in enumerate(statuses):
        assert status["signedIn"] is True
        assert status["subject"] == names[index], "the live status showed another person's sign-in"
    anonymous = _live(port, None)
    assert anonymous["signedIn"] is False and anonymous["subject"] is None
    conn = HTTPConnection("127.0.0.1", port, timeout=10)
    conn.request("POST", "/logout", headers={"cookie": f"saml2_sp_python_aset={sets[0]}"})
    conn.getresponse().read()
    conn.close()
    assert _live(port, sets[0])["signedIn"] is False
    for index in range(1, len(names)):
        assert _live(port, sets[index])["subject"] == names[index]


def _consistent(demo) -> None:
    with demo._state_lock:
        for sid, session in demo.sessions.items():
            assert sid in demo.account_sets.get(session["set_id"], []), "a session's set does not list it"
        for set_id, members in demo.account_sets.items():
            assert all(demo.sessions[member]["set_id"] == set_id for member in members)


def test_concurrency_sign_ins_finishing_at_once_in_one_browser_keep_one_and_store_no_other(demo_server):
    demo, port = demo_server
    first = _sign_in(port, "base-person")
    out, errors = _race(lambda index: _post_acs(port, f"same-browser-{index}", first), 8)
    assert errors == []
    kept = [aset for status, aset in out if status == 303]
    assert len(kept) == 1, "more than one sign-in from the browser's one account set was kept"
    assert all(status == 400 and aset is None for status, aset in out if status != 303)
    _consistent(demo)
    assert len(demo.sessions) == 2, "a refused sign-in left a session behind"
    assert len(demo.account_sets[kept[0]]) == 2, "the kept sign-in lost the account already in the browser"
    # A later sign-in from the browser's new set is an ordinary sign-in again.
    assert _post_acs(port, "later-person", kept[0])[0] == 303


def test_concurrency_sign_ins_finishing_at_once_in_a_new_browser_keep_one_and_store_no_other(demo_server):
    demo, port = demo_server
    ids = [f"_r{index}" for index in range(6)]
    pending = demo.sealed({"ids": ids})
    out, errors = _race(lambda index: _post_acs(port, f"new-browser-{index}", None, pending, ids[index]), 6)
    assert errors == []
    kept = [aset for status, aset in out if status == 303]
    assert len(kept) == 1, "a brand-new browser kept more than one of its concurrent sign-ins"
    assert len(demo.sessions) == 1 and list(demo.account_sets) == kept, "a refused sign-in left a session behind"
    _consistent(demo)


def test_concurrency_a_stalled_event_stream_does_not_hold_up_tell(demo_server):
    demo, _port = demo_server

    class Stalled:
        def __init__(self):
            self.handler = None

    stream = demo.Stream(Stalled())
    demo._listen("sid-stalled", stream)
    began = time.monotonic()
    for number in range(demo.SSE_QUEUE + 10):
        demo.tell("sid-stalled", "signal", {"n": number}, number)
    assert time.monotonic() - began < 2, "tell() blocked on a browser"
    assert stream.closed.is_set(), "a stream that fell behind was not dropped"
    demo._unlisten("sid-stalled", stream)
    assert "sid-stalled" not in demo.listeners


def test_concurrency_event_streams_opening_and_closing_never_lose_a_listener(demo_server):
    demo, _port = demo_server

    class Nothing:
        handler = None

    for _round in range(50):
        keep = demo.Stream(Nothing())
        demo._listen("sid", keep)

        def churn(thread):
            mine = demo.Stream(Nothing())
            demo._listen("sid", mine)
            demo._unlisten("sid", mine)

        _out, errors = _race(churn, 8)
        assert errors == []
        assert keep in demo.listeners.get("sid", set()), "a closing stream removed a live one"
        demo._unlisten("sid", keep)
        assert "sid" not in demo.listeners
