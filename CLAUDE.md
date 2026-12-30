# saml2-sp

Python service provider for SAML 2.0 Web Browser SSO, plus a Shared Signals poll receiver. MIT. `develop` and `main` are one commit. A pull request merged into `main` publishes the package to PyPI after the test workflow succeeds on that commit. A direct push does not. There is no API token: PyPI Trusted Publishing trades the workflow's GitHub OIDC token for a short-lived upload token, from the `pypi` environment, and PyPI holds the publisher for this repository and `publish.yml`. A release happens when the library's files changed since the last release's tag: `publish.yml` takes one patch above the highest published version, publishes it, and creates the matching tag and GitHub Release. A change to tests, the demo, or the docs releases nothing. To choose a version or start a new minor, raise `VERSION`; the version is stamped in CI and is not committed, so the manifests can trail what is published.

## Usage

`ServiceProvider.from_file("saml.json")`, then `login(relay_state=...)` and `acs(method, url, body, request_id=...)`. JSON keys match the Node configuration (`entityId`, `acsUrl`, `privateKey`, `certificate`, `idpMetadata`, bindings, `signals`, `ssf`, `pep`). Methods on the Python API are snake_case (`from_file`, `login`, `acs`, `resolve_config`, `read_config_file`, `post_form_html`, `decide`, `decide_session`). A `pep` section is off unless present. A missing `mode` is `local`. `http_status()` is 200 only for a Permit, else 403. The engine is `iya_pep`, imported, not vendored. [docs/remote-pep.md](docs/remote-pep.md).

`signals` omitted or `true` keeps the receiver available and is omitted from the resolved configuration. `false` does not start a receiver and does not require transmitter metadata, and the resolved configuration includes `signals: false`. A non-boolean raises `signals must be true or false`. The flag does not change the AuthnRequest: SAML does not send OAuth scopes.

Request bindings are `redirect` and `post`. Response bindings are `post`, `redirect`, and `artifact`. Artifact resolution is a signed SOAP `ArtifactResolve`. HTTP-Redirect query signatures take the same methods as XML signatures through the same `verify_xml_signature` (`QUERY_SIGNATURE_ALGORITHMS` is `SIGNATURE_ALGORITHMS`): key type bound to the method, RSA 2048 bits or more (README, [Signature algorithms](docs/algorithms.md#signature-algorithms); `tests/test_redirect_signature.py`). Success is `urn:oasis:names:tc:SAML:2.0:status:Success`. `saml2-sp generate-keys --alg` writes a signing key (RSA, EC, ML-DSA, SLH-DSA) and a self-signed certificate; `generate-encryption-keys` writes an ML-KEM, RSA or EC decryption key and a certificate the signing key issues.

Signature algorithms: README, [Signature algorithms](docs/algorithms.md#signature-algorithms), is the one list (every JWS `alg` and full XML SignatureMethod URI, certificate key types, the HTTP-Redirect `SigAlg` rule, runtime); keep it in step with `sigalgs.py` (`JWS_ALGS`, `XML_SIGNATURE_METHODS`) and `signature.py` (`QUERY_SIGNATURE_ALGORITHMS`). `tests/test_signature_algorithms.py` runs the iya-sts interop vectors in `tests/fixtures/sig-interop` and fails if a listed algorithm has no passing case. A Reference with no c14n Transform is canonicalized inclusively: do not "fix" rcbj/iya-sts#2692 (ECDSA assertions nested in a Response fail their digest) by assuming exclusive c14n.

Signing and encryption: the same section's "Signed by the library" tables (`spkeys.py`: `XML_SIGNING_METHODS`, the method from the key or `signatureAlgorithm`, rsa/ecdsa/ml-dsa/slh-dsa with iya-sts's digest pairing; `bindings.redirect_query`, `signature.sign_enveloped`, `artifact.resolve_artifact`; `signer.py` loads the keys) and the README's [Encryption algorithms](docs/algorithms.md#encryption-algorithms) section (`encryption.py`: RSA-OAEP with the digest and MGF1 read independently, ECDH-ES with ConcatKDF and kw-aes, ML-KEM with HKDF (`pqkem.py` for ML-KEM-512), AES-GCM, AES-CBC only with `allowCbcEncryption`, one `DECRYPT_FAILED` error; `encryptionKey`/`encryptionCertificate`; `metadata.encryption_methods` lists exactly what is accepted, and an EC encryption certificate is not published until rcbj/iya-sts#2710) are read from the code. Change them with it. `tests/test_outbound.py` signs with every method, decrypts the iya-sts vectors in `tests/fixtures/outbound/xmlenc`, and writes harness input with `OUTBOUND_ARTIFACTS=<dir>`.

## Session state

`docs/session-state.md` is the page; keep it in step with the code. `ssf/session_index.py`'s `MemorySessionIndex` is a `token_cache.SealedCache` (AES-256-GCM envelopes, AAD `iya-token-cache/v1` + namespace + slot + kid, HMAC slot keys, `sub`/`email`/`sid` indexes in the same store, the absolute lifetime (30 days; the idle timeout is off by default: the receiver's lookups are not a use, so an unread entry would expire before a revocation finds it) and the session's `expires_at` checked at read, compare-and-set writes) over a `MemoryRecordStore` with the store's own `RandomCacheKeyProvider` (`store.key_provider()`, so indexes over one store share it) by default; `_make_room` evicts by the store's creation order (`oldest_entry()`), never by decrypting; an unknown kid is a miss that keeps the entry, a provider error is raised, versions start at a random 63-bit generation; `store=` and `cache_key_provider=` share it between processes. `response.py` hands the replay cache `replay.replay_key(issuer, id)`, never the ID. `identifier-changed` is neither requested nor ending by default (backwards compatible); `OPTIONAL_ENDING_EVENTS` is the opt-in to end on `credential-change`, `token-claims-change` and `identifier-changed`; `credential-change` does not end a session (the live script requires that). `harden_process()` is opt-in, never called by the library.

## Tests

```bash
docker build --target test .
```

The `test` stage runs `pip install --no-cache-dir -r requirements-pep.txt ".[dev,pep]" && pytest` in `python:3.15-slim` (one fetch of iya-pep, not retried). GitHub Actions uses that image. Do not run pytest on the host. `iya-pep` is the optional `pep` extra. `pyproject.toml` names the lowest release that works (`iya-pep>=0.1.0`), and `requirements-pep.txt` pins the release the suite is tested with (`iya-pep==0.1.0`), by version from PyPI, never a git commit or a branch. Bump the pin there. `tests/test_pep_pin.py` holds both. A `pep` section without the package is refused at load. The demo image installs the same pin and does not run the suite.

Signatures and decryption are real. `src/saml2_sp/providers.py` is the one table choosing a provider per algorithm: `standard` is joserfc (JWS, `jose.py`), signxml (XML Signature, `xmldsig_standard.py`) and python-xmlsec (XML Encryption, `xmlenc_standard.py`); `iya` is our own code for what no released library supports (post-quantum and composite JWS through joserfc's `JWSAlgModel` registration, SLH-DSA XML in `xmldsig_iya.py`, ECDH-ES and ML-KEM key management in `encryption.py`). The policy (algorithm lists, key checks, refusals, messages) stays in `ssf/jws.py`, `signature.py`, `encryption.py`; flip a row only when its library release is out and the vectors pass through it (`tests/test_providers.py`, [Providers](docs/algorithms.md#providers)). The stub identity provider is in `tests/stub_idp.py`. The stub tests do not start iya-sts. `tests/test_pep.py` covers the SAML wiring, a stub PDP and `src/authzen/cases.json`; it imports `iya_pep` outright, so nothing skips. `tests/test_pep_pin.py` checks the pin. `python3 scripts/live_iya_sts.py` starts iya-sts: it runs the install script in a scratch copy of this checkout (writing the `idpCa` chain), then builds the demo image (which carries the chain), starts it with no CA mount, signs the demo in and checks credential-change and session-revoked on `GET /live-status`. `--pep` also checks central mode, `/attribute-protected` and `/orders/42`, a denied `attr1`, local mode, and a policy change on the signal stream. `scripts/live_authzen.py` (ports 18518 and 18618) and `scripts/live_ui.py` (ports 18519 and 18619) are the AuthZEN and browser checks. The nightly workflow runs the unit suite and `live_iya_sts.py` without `--pep` once every 24 hours. None of them binds port 3000, 8081 or 18481-18495; the live defaults are 18546 and 18646. `tests/test_trust_chain.py`: the install script writes the whole chain to `idpCa`'s path every run, and the library trusts an HTTPS IdP through that file.

## Layout

`src/saml2_sp/` library, `src/saml2_sp/ssf/` receiver, `src/saml2_sp/pep.py`, `src/authzen/`, `tests/`, `demo/app.py`, `docs/remote-pep.md`, `scripts/configure_iya_sts.py`, `scripts/trust_chain.py`, `scripts/live_iya_sts.py`, `scripts/live_authzen.py`, `scripts/live_ui.py`, `Dockerfile`, `docker-compose.yml`. The image name is `saml2-sp-python-demo`. Compose uses `network_mode: host`, service `saml-demo`, and `ENV PORT=3000` in the image. The health check is `http://127.0.0.1:${PORT}/healthz`.

## The iya-sts trust chain (`idpCa`)

`idpCa` in `demo/saml.json` names the iya-sts TLS listener CA trust chain the library trusts for the IdP metadata URL, artifact resolution and the Shared Signals transmitter. The default is `file:generated/idp-ca.pem`, relative to `demo/`. The value may also be a plain path, `env:<NAME>`, or the PEM itself. The library loads every certificate in it into the default trust store (`ssl` `load_verify_locations(cadata=...)`), so the whole chain works and OpenSSL ends the path at the self-signed Root.

`scripts/configure_iya_sts.py`, the install script, writes that file on every run (`scripts/trust_chain.py`, `save_trust_chain()`). It saves the whole chain iya-sts publishes at `GET /tls/server-certificate` (leaf, TLS Issuing CA, Intermediate, Root), or the chain from the TLS handshake when that path does not answer. It prints the path, the trust anchor's subject and its SHA-256 fingerprint. Compare the anchor with the Root CA on iya-sts's PKI page.

Scripts never print a secret: a generated test-user password goes to `demo/generated/<user>.password` (created 0600, `tests/test_password_file.py`) and only the path is printed; no trace line carries a URL or value derived from a password; secrets reach `docker run` as `-e NAME`; every `ssl.SSLContext` sets `minimum_version = TLSv1_2`.

The demo image build copies that file into the image at `/app/demo/generated/idp-ca.pem`, so the image trusts that iya-sts with no bind mount and no fetch. Run the install script before you build the image, and rebuild the image after running the install script against a different iya-sts. `.dockerignore` admits only that file from `demo/generated`: the SP key, certificate and metadata stay out of the image (compose still mounts `demo/generated` read-only for them). A build with no chain file yet (a fresh clone, CI) still succeeds; the image then has no `idpCa` file.

**Plain http (#13).** `send()` in `src/saml2_sp/backchannel.py` is the one place every fetch goes through (metadata URL, `ArtifactResolve`, SSF configuration, JWKS, stream and poll). It refuses plain `http://` to a host that is not loopback (`127.0.0.0/8`, `::1`, `localhost`, by `is_loopback_host()`) before any lookup or connection, keeping the fetch's `SamlError` code and naming only `http://host[:port]`; userinfo, whitespace and control characters are never loopback. urllib follows redirects, so `_CheckedRedirects` applies the same rule to each redirect target. No opt-out. `tests/test_plain_http.py` covers it; `http://0.0.0.0:<port>` reaches a 127.0.0.1 listener on Linux, so its tripwire listener proves no connection is opened.

The mechanism is `COPY demo demo` plus `.dockerignore`'s `demo/generated/*` and `!demo/generated/idp-ca.pem`. Do not replace it with a COPY that names the file or globs for it: when the file is absent, both BuildKit and the classic builder fail. A directory COPY of `demo/` (which always exists) succeeds in both. `python scripts/trust_chain.py --config demo/saml.json --idp <iya-sts URL>` refreshes the file by hand.

## Credentials

The README's [Credentials](README.md#credentials) section is the list. No value appears there.

### The application's own credentials

The SP key pair is RSA-3072, 1095 days, `saml2-sp generate-keys`, `demo/generated/sp.key` and `sp.crt`. The Shared Signals client certificate is EC P-256, issued by `issue-tls-client-certificate`, `ssf.clientKey` and `ssf.clientCertificate` (`demo/generated/ssf-client.key`, mode 0600, and `ssf-client.crt`). Without that pair the demo presents the SP key pair. The test user's password goes to `demo/generated/<user>.password` (0600). The demo session key HMACs the `aset` cookie and stays in memory.

### The embedded PEP's credentials

The service account is `pep-saml2-sp-python-demo` (`--pep-name`), no password, group `remote-peps`. The PEP key is EC P-256, `pep.assertionKey` → `demo/generated/pep-key.pem` (0600, out of the image). Its thumbprint must differ from `privateKey` and from `ssf.clientKey`.

### Install-time only

`ADMIN_API_CLIENT_SECRET` or `STS_ADMIN_API_CLIENT_SECRET` mints the management token. Defining `attr1` uses `admin:read admin:security` for that call. The one-time password that opens the issued SSF client key is not stored and not printed.

### Trust material

`idpCa` → `demo/generated/idp-ca.pem` is the listener CA chain and the PEP's default `tlsCa`. The transmitter JWKS verifies Security Event Tokens, including `pep-policies-changed`.

### Development and product iya-sts

The PEP's credential is a certified key and a DPoP-bound token in both. The receiver's realm-issued TLS client certificate is checked the same way.

## Demo

`docker compose up --build`. `GET /healthz` is `200` with body `ok`. Pages: sign-in, `/login` (redirect or POST form), `/saml/acs`, logout of one account or every account, metadata, and per-account Shared Signals events. With a `pep` section the signed-in page has a Policy enforcement tab and the demo protects `GET /attribute-protected` (`attr1` is `abc123`) and `/orders/<id>` (a sign-in with an `acr`; any other method is `write`). No sign-in is 401. After that the status is `http_status()`: 200 on a Permit, 403 on a Deny or any failure. The subject shown is the username, else the NameID. `GET /live-status` does not need an account id. It is JSON: `signedIn` is true when any local account session exists, plus `subject`, the receiver state, accepted events (`type` and `jti` only), and `pep` when the file has a `pep` section. `GET /pep-status` is the same status as JSON and is 401 without a sign-in. Loopback entityID and assertion-consumer URLs follow `PORT`. Other hosts stay as written. `PUBLIC_URL` or `--public-url` replaces the origin and keeps the path. The default `http://localhost:3000` is not an explicit public URL. `demo/saml.json` uses `file:` placeholders and omits `signals`. `scripts/configure_iya_sts.py --pep` writes the section. Do not commit `demo/generated/`. The live script and the nightly workflow never bind port 3000 or 8081.

## Signals

With an `ssf` block and without `"signals": false`, the demo starts one poll receiver. It presents `ssf.clientCertificate` and `ssf.clientKey` when both are set, and otherwise the service provider's certificate (mutual TLS). `scripts/configure_iya_sts.py` registers the SP metadata, pins AES-256-GCM / RSA-OAEP, turns on multiple accounts, and, unless signals are off, grants `ssf.manage` and asks the realm for that TLS client certificate. `--pep` adds the PEP's account, key, the catalogue row `subject.acr` → `urn:example:acr`, and the application's own policy. The container `PORT` wins over the shell `PORT` at registration. The receiver adds the application subject `{"format":"opaque","id":<application>}` at start and never removes it. Add and Remove Subject are on unless `ssf.addSubjects` is false.

## Notes another agent kept about this repository

On rcbj's workstation the Grok agent records what it learns about this repository outside the repository: topic files under `~/.grok/memory-v2/` (the iya-sts and id-proto-debugger workspaces hold most of the library and iya-pep notes) and the full text of its sessions in `~/.grok/sessions/session_search.sqlite` (table `session_docs`). Before deciding something was never recorded, search them: `grep -ril TERM ~/.grok/memory-v2/workspaces/*/topics ~/.grok/memory-v2/global/topics`. They may be out of date; check what they say against this repository.
