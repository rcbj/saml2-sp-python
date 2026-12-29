---
title: Session state
---

# Session state

The service provider caches no tokens. The state it keeps is the Shared Signals receiver's **session index** (which of the application's sessions belong to which person, email address and identity-provider session) and the **replay cache** (which assertions were already accepted). How it keeps them is below.

## Defaults

Everything that needs nothing outside the process is on; everything that needs the application's own infrastructure is off until the application configures it.

| Feature | Default | Option |
|---|---|---|
| Session index entries sealed with AES-256-GCM | On, with a random key made when the index is built | `MemorySessionIndex(store=..., cache_key_provider=...)` for a store several processes share |
| Hashed slot keys | On: HMAC-SHA-256 with the provider's index key, SHA-256 with no provider | — |
| Replay cache records a hash of the issuer and assertion ID | On | — |
| Idle timeout | Off | `idle_timeout_ms` (milliseconds) |
| Absolute lifetime | 30 days | `absolute_lifetime_ms`, `0` turns it off |
| Ending sessions on `credential-change` and `token-claims-change` | Off | `end_on=[*DEFAULT_ENDING_EVENTS, *CREDENTIAL_ENDING_EVENTS]` |
| The session's own end (`SessionNotOnOrAfter`, or `expires_at`) | Checked at read, as before | — |
| Compare-and-set writes | On in the built-in store | `compare_and_set` on a store you supply |
| Removal on Shared Signals events | On once the application runs a `SignalsReceiver`; nothing changes without one | `end_on=` |
| Redaction | On | — |
| Core-dump hardening | Off | `saml2_sp.token_cache.harden_process()` |

## Sealed entries

Each tracked session is an envelope in a store of records:

```json
{"v": 1, "kid": "...", "nonce": "<12 random bytes, base64url>", "ct": "<ciphertext and tag, base64url>", "version": 3}
```

AES-256-GCM comes from `cryptography` (`AESGCM`), with a fresh random nonce on every write. The additional authenticated data is the length-prefixed (4-byte big-endian length, then the bytes) UTF-8 of `iya-token-cache/v1`, the namespace (`saml2-sp/sessions`), the hashed slot key and `kid`: an envelope copied to another slot, namespace or key id does not open. An entry that does not open (a wrong or retired key, tampering, a plaintext record while a key is configured) is no session: it is deleted, and `contains()` answers `False`.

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

A store you supply with no provider keeps the entries unencrypted (`{"v": 0, ...}`) and the library logs one warning naming `cache_key_provider`. A store without `compare_and_set` gets get-check-set under a lock in the process, which is atomic within one process only.

## Hashed slot keys

The store never sees a local session id, a person, an email address or an identity-provider session. An entry's slot is `base64url(HMAC-SHA-256(index_key, local_id))`, or `base64url(SHA-256(local_id))` with no provider; the indexes by person (`sub`), email and IdP session (`sid`) are slots `i.` + `base64url(HMAC-SHA-256(index_key, kind + "\0" + value))` holding only the slots they list, sealed like any entry.

The replay cache is handed `replay_key(issuer, assertion_id)`, `base64url(SHA-256(issuer + " " + assertion_id))`, never the ID itself; it is the same in every process, so a shared replay cache still refuses a second presentation. **Upgrading changes what a replay cache records**: an assertion accepted by the previous release within its validity window is not recognized by the new one.

## Lifetimes

Each entry carries `created_at` and `last_used_at`, checked at every read beside the session's own end: an entry unused for longer than the idle timeout, older than the absolute lifetime, or past its `expires_at`, is deleted and read as no session.

**The idle timeout is off by default.** The receiver's lookups are not a use, so with an idle timeout an entry the application never reads would expire, and a later Shared Signals revocation could no longer find that session. Turn it on (`idle_timeout_ms`) only when the application reads the index on every request. The absolute lifetime (30 days) stays on.

`contains()` is a use; the receiver's lookups are not. There are no timers; `last_used_at` is written back at most once a minute by compare-and-set. `max_entries` (100 000) still bounds the built-in store at the insert: expired sessions go first, then the oldest.

## Shared Signals

The receiver ends the sessions the event names and removes them from the index, through its store:

| Event | Ends |
|---|---|
| CAEP `session-revoked` | that IdP session when the subject names one, else every session of the person |
| RISC `sessions-revoked`, `account-disabled`, `account-purged`, `credential-compromise` | every session of the person (as before) |
| RISC `identifier-changed` | every session of the person: they are indexed under the identifier that changed. New, and now requested by default |
| CAEP `credential-change`, `token-claims-change` | nothing, as before: the service provider caches no token or claim a new sign-in would replace. Opt in with `end_on=[*DEFAULT_ENDING_EVENTS, *CREDENTIAL_ENDING_EVENTS]` |

## Redaction

The resolved configuration's `repr` replaces every private key, secret and password; key providers, the index, its store and the replay cache print no key, no entry and no assertion ID. No log line or error message carries a key.

## Wiping memory

Python cannot wipe memory reliably: `bytes` and `str` are immutable, the interpreter may copy them, and they are freed when the garbage collector decides. `harden_process()` sets `RLIMIT_CORE` to 0 and, on Linux, `PR_SET_DUMPABLE` to 0, so a crash writes no core file holding keys; it changes the whole process, so the library never calls it, and the application decides.
