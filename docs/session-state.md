---
title: Session state
---

# Session state

The service provider caches no tokens. The state it keeps is the Shared Signals receiver's **session index** (which of the application's sessions belong to which person, email address and identity-provider session) and the **replay cache** (which assertions were already accepted). How it keeps them is below.

## Defaults

Everything that needs nothing outside the process is on; everything that needs the application's own infrastructure is off until the application configures it.

| Feature | Default | Option |
|---|---|---|
| Session index entries sealed with AES-256-GCM | On, with a random key the built-in store makes and keeps (indexes over one store object share it) | `MemorySessionIndex(store=..., cache_key_provider=...)` for a store several processes share |
| Hashed slot keys | On: HMAC-SHA-256 with the provider's index key, SHA-256 with no provider | — |
| Replay cache records a hash of the issuer and assertion ID | On | — |
| Idle timeout | Off | `idle_timeout_ms` (milliseconds) |
| Absolute lifetime | 30 days | `absolute_lifetime_ms`, `0` turns it off |
| Ending sessions on `credential-change`, `token-claims-change` and `identifier-changed` | Off, as in earlier releases; each is handled when delivered | `end_on=[*DEFAULT_ENDING_EVENTS, *OPTIONAL_ENDING_EVENTS]`, and request `identifier-changed` with `events_requested=[*DEFAULT_EVENTS_REQUESTED, EVENT["identifier_changed"]]` |
| The session's own end (`SessionNotOnOrAfter`, or `expires_at`) | Checked at read, as before | — |
| Compare-and-set writes | On in the built-in store | `compare_and_set` on a store you supply |
| Removal on Shared Signals events | On once the application runs a `SignalsReceiver`; nothing changes without one | `end_on=` |
| Redaction | On | — |
| Core-dump hardening | Off | `saml2_sp.token_cache.harden_process()` |

## Sealed entries

Each tracked session is an envelope in a store of records:

```json
{"v": 1, "kid": "...", "nonce": "<12 random bytes, base64url>", "ct": "<ciphertext and tag, base64url>", "version": 3, "generation": 7}
```

AES-256-GCM comes from `cryptography` (`AESGCM`), with a fresh random nonce on every write. The additional authenticated data is the length-prefixed (4-byte big-endian length, then the bytes) UTF-8 of `iya-token-cache/v1`, the namespace (`saml2-sp/sessions`), the hashed slot key and `kid`: an envelope copied to another slot, namespace or key id does not open. An entry that does not open (tampering, a malformed envelope, a plaintext record while a key is configured) is no session: it is deleted, and `contains()` answers `False`. An entry sealed under a key id the provider does not know is a miss and is **kept**, so during a rolling key rotation a process that has not yet got the new key, or has already dropped the old one, loses nothing. `remove()`, `take()` and `untrack()` still delete it, by compare-and-set on its version, without reading it. A Shared Signals lookup that finds one listed still reads the rest, so a SET ends the sessions it can read and retries the rest: it is delivered again for them and, past the bound, refused, and a local retry then deletes each session it could not read, without reading it, and logs how many. A retry judges the sessions listed when the listing was first read for the event, and removes each only while it is still the same sign-in (its generation, below), by compare-and-set on its current version: a session listed later, or signed in again under the same slot, is kept, one that has become readable is judged like any other, and the retry stays on the list while the index listing cannot be read; when none could be read by the time the event passes the bound, the first retry that reads it takes that listing and judges it in the same run. When this process has stopped tracking the event (more than 10,000 at once), what it listed is unknown: the sessions it could not read are kept, which is logged once, and the retry waits until its deadline. `on_end_sessions` cannot be told the ids of those sessions, since they cannot be read. An error the key provider raises (a KMS that cannot be reached) is raised to the caller and deletes nothing.

Each entry's `version` starts at a random 63-bit number and goes up by one on every write, so a compare-and-set that holds the version of a session that was removed and tracked again under the same local id fails. A local id must still never be reused for another sign-in: it names the session in every index, retry and callback. Each entry also carries a `generation`, drawn afresh when a session is tracked and kept by every later write (a touch, a re-seal under another key), in clear beside the envelope and equal to the sealed copy when present (a record without it opens), so a process that cannot open an entry can still tell whether it is the sign-in it saw before. The base64url fields are decoded strictly: the URL-safe alphabet, no padding.

## Key providers and a shared store

By default the index lives in this process's memory (`MemoryRecordStore`) and is sealed with a `RandomCacheKeyProvider`: 32 random bytes held only in memory, never exported or logged.

To share the index between processes, so that a Shared Signals event one process receives ends the person's sessions in all of them, pass a store (`get(slot)`, `set(slot, record)`, `delete(slot)`, optionally `compare_and_set(slot, expected_version, record)`) and a key provider every process has:

```python
from saml2_sp import MemorySessionIndex, SignalsReceiver
from saml2_sp.token_cache import StaticCacheKeyProvider

keys = StaticCacheKeyProvider({"2026-12": key_bytes}, "2026-12", index_key=index_bytes)
index = MemorySessionIndex(store=RedisRecords(), cache_key_provider=keys)
receiver = SignalsReceiver(transmitter, on_end_sessions, session_index=index)
```

`CallbackCacheKeyProvider(current=..., by_id=..., index_key=...)` (or a subclass of `CacheKeyProvider`) fetches keys from a KMS or a secret manager; the library takes no KMS or store SDK as a dependency. To rotate, add the new key, make it current, and keep the old one until its entries have expired; keep `index_key` the same, since a new one changes every slot.

A store you supply with no provider keeps the entries unencrypted (`{"v": 0, ...}`) and the library logs one warning naming `cache_key_provider`. The warning is logged once per process. A store without `compare_and_set` gets get-check-set under a lock held per store object (every index over that store object in the process shares it), which is atomic within one process only.

## Hashed slot keys

The store never sees a local session id, a person, an email address or an identity-provider session. An entry's slot is `base64url(HMAC-SHA-256(index_key, local_id))`, or `base64url(SHA-256(local_id))` with no provider; the indexes by person (`sub`), email and IdP session (`sid`) are slots `i.` + `base64url(HMAC-SHA-256(index_key, kind + "\0" + value))` holding only the slots they list, sealed like any entry.

The replay cache is handed `replay_key(issuer, assertion_id)`, `base64url(SHA-256(issuer + " " + assertion_id))`, never the ID itself; it is the same in every process, so a shared replay cache still refuses a second presentation. **Upgrading changes what a replay cache records**: an assertion accepted by the previous release within its validity window is not recognized by the new one.

## Lifetimes

Each entry carries `created_at` and `last_used_at`, checked at every read beside the session's own end: an entry unused for longer than the idle timeout, older than the absolute lifetime, or past its `expires_at`, is deleted and read as no session.

**The idle timeout is off by default.** The receiver's lookups are not a use, so with an idle timeout an entry the application never reads would expire, and a later Shared Signals revocation could no longer find that session. Turn it on (`idle_timeout_ms`) only when the application reads the index on every request. The absolute lifetime (30 days) stays on.

`contains()` is a use; the receiver's lookups are not. There are no timers; `last_used_at` is written back at most once a minute by compare-and-set. `max_entries` (100 000) still bounds the built-in store at the insert: the oldest entry goes, found in constant time from the store's own creation order of slots (no identifier, nothing decrypted).

**A session without an end of its own** (no `SessionNotOnOrAfter`) is dropped from the index by the absolute lifetime after 30 days, and a Shared Signals event after that no longer finds it. Set `absolute_lifetime_ms` to the longest session the application keeps, or `0` to turn it off.

An entry is listed in its person, email and IdP-session indexes before it is written and again after, so a removal by person that runs while it is being tracked still finds it.

## Shared Signals

The receiver ends the sessions the event names and removes them from the index, through its store:

| Event | Ends |
|---|---|
| CAEP `session-revoked` | that IdP session when the subject names one, else every session of the person |
| RISC `sessions-revoked`, `account-disabled`, `account-purged`, `credential-compromise` | every session of the person (as before) |
| CAEP `credential-change`, `token-claims-change`, RISC `identifier-changed` | nothing, as before: handled when delivered, but not ending a session by default, and `identifier-changed` is not requested by default, so the defaults are those of earlier releases. Opt in with `end_on=[*DEFAULT_ENDING_EVENTS, *OPTIONAL_ENDING_EVENTS]`, and add `EVENT["identifier_changed"]` to `events_requested` |


## Rolling key rotation, contention, and upgrades

- **An index record under a key this process does not hold** raises `KeyUnavailableError` (from `saml2_sp.token_cache`): a look-up by person, email or provider session is never read as "nobody", and a write never overwrites a listing another process made. During a key rotation give every process every key still in use (the old ones by `kid`, the new one current) before any process writes with the new key.
- **A write that keeps losing its compare-and-set** gives up after a small bound and raises `CacheContentionError`, rather than making thousands of round trips to the store.
- **Versions** are integers below 2^52, so they stay exact in JSON, BSON and a signed 64-bit column.
- **An entry's listings** are written before the entry and again after it, on a new entry and on a replacement alike, so a failure part-way never leaves an entry that a revocation cannot find.
- **The replay cache during a rolling upgrade**: releases before 0.2.0 recorded `issuer + " " + assertion ID` unhashed. With `legacy_replay_keys=True` (the default in this release; `ServiceProvider(..., legacy_replay_keys=False)` turns it off) a new node also checks that key, so an assertion an older node accepted from a shared replay cache is not accepted again. The legacy key is checked and recorded with the cache's own `check_and_record`, as atomically as that is, so an older node also refuses an assertion a newer one accepted. Older nodes never check the hashed key, so upgrade in one direction only: drain the older nodes, or let their assertions' validity windows pass, before a downgrade or a mixed rollback.
- **An account-wide event naming one session** (a complex subject with `user` and `session`) ends every session of the user; only CAEP `session-revoked` is narrowed to the session it names. One whose subject names only a session ends every session of the people who own that session's sessions, and only the sessions under it when no owner is found.
- **A session an event ends that cannot be removed, or a lookup that fails** (a store or key service that is down, or contention) leaves the Security Event Token unacknowledged, so the transmitter delivers it again. When that has kept failing for `SESSION_REMOVAL_RETRY_SEC` (15 minutes) from the SET's first failure (`SignalsReceiver(..., session_removal_retry_sec=...)`), it is logged at error level with its `jti`, event type and cause, the SET is refused (`setErrs`), and the removal (or, for a lookup, the whole ending: lookup, removals and `on_end_sessions`) is kept on a local retry list in this process: at most 10,000 (the oldest is dropped, and logged), tried again at the start of every poll until it succeeds, for up to the index's absolute lifetime (30 days when that is off). A poll spends at most 100 entries or 2 seconds on the list and moves an entry that fails again to the back, so each gets its turn; when the budget runs out with entries still waiting, that is logged once, until a poll gets through the whole list again. The bound is kept per `jti` for as many SETs as the list holds, and a `jti` this process stopped tracking that fails again is past it. A SET whose `iat` is more than the bound (15 minutes) ago is past it too, however its `jti` is remembered.
- **A removal ends only what the SET can name**, at once or on a retry: it carries the SET's `iat` (or the time it arrived) and removes only sessions tracked at or before it, plus a clock tolerance of 60 seconds toward revocation (`SignalsReceiver(..., retry_clock_tolerance_sec=...)`). The transmitter's clock and this one can differ, and signing out a sign-in made within a minute of the event once more is the safer error. A later sign-in is kept. An entry whose creation time is unknown (written by an earlier release) counts as covered by any removal, so it is removed; a read never gives it a creation time.
- **The order when an event ends sessions**: the library's own removals run first, then `on_end_sessions`. A callback that throws is logged and the SET is still acknowledged. A SET that ends several sessions tells `on_end_sessions` of each one removed: when a later removal fails, the callback is told of those removed so far, and a session a local retry deals with is told of then, once: when it is removed or already gone, but not when a newer sign-in is kept. A retried ending passes the callback the SET's own `iat` and `txn`. A session whose removal is already retried on its own is left out of a retried ending of the same event, so it is reported once.
- **A session under a key this process does not hold**: a SET whose lookup finds one ends the sessions it can read first and goes through the bound and the local retry list for the rest (a retry taking such a session by id raises `KeyUnavailableError`). `untrack()` removes it without reading it (it owes no Remove Subject, since its identifiers cannot be read), and logs a key problem as a warning rather than failing the sign-out.
- **A SET whose `iat` is not a finite number** (Python's `json` reads `Infinity`, `-Infinity` and `NaN`) is refused as invalid.
- **The time a retry is limited to** is the earlier of the SET's `iat` and the time its first failure was seen, not its last delivery.
- **Remove Subject**: the look-ups it depends on are made before the session is removed, so a failure in one does not lose the call; after the removal the person's remaining sessions are checked again, so two processes ending a person's last two sessions at once still send it.
- **A replacement session index**: `peek(local_id)` is optional. With it, the look-ups come before the removal; without it, the session is removed first. An index that sets `takes_created_before = True` accepts `take(local_id, created_before=...)`, which local retries use; without it a retry takes the session whatever its age.

## Redaction

The resolved configuration's `repr` replaces every private key, secret and password; key providers, the index, its store and the replay cache print no key, no entry and no assertion ID. No log line or error message carries a key.

## Wiping memory

Python cannot wipe memory reliably: `bytes` and `str` are immutable, the interpreter may copy them, and they are freed when the garbage collector decides. `harden_process()` sets `RLIMIT_CORE` to 0 and, on Linux, `PR_SET_DUMPABLE` to 0, so a crash writes no core file holding keys; it changes the whole process, so the library never calls it, and the application decides.
