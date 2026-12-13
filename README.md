# saml2-sp

Server-side SAML 2.0 service provider for Python. It sends a signed `AuthnRequest` on HTTP-Redirect or HTTP-POST, accepts a `Response` on HTTP-POST, HTTP-Redirect, or HTTP-Artifact, verifies XML signatures, decrypts encrypted assertions, and can poll a Shared Signals transmitter for CAEP and RISC events.

License: MIT. `develop` and `main` are one commit. A pull request merged into `main` publishes the package to PyPI after the test workflow succeeds on that commit. A direct push does not. There is no API token: PyPI Trusted Publishing trades the workflow's GitHub OIDC token for a short-lived upload token, from the `pypi` environment, and PyPI holds the publisher for this repository and `publish.yml`. A release happens when the library's files changed since the last release's tag: `publish.yml` takes one patch above the highest published version, publishes it, and creates the matching tag and GitHub Release. A change to tests, the demo, or the docs releases nothing. To choose a version or start a new minor, raise `VERSION`; the version is stamped in CI and is not committed, so the manifests can trail what is published.

## Usage

```python
from saml2_sp import ServiceProvider

sp = ServiceProvider.from_file("saml.json")
request = sp.login(relay_state="/home")
# request.binding is "redirect" (a URL) or "post" (request.html, an auto-posting form)
who = sp.acs(method, url, body, request_id=request.id)
```

`saml.json` uses the same keys as the Node service provider: `entityId`, `acsUrl`, `privateKey`, `certificate`, `idpMetadata`, and the optional `requestBinding`, `responseBinding`, `idpCa`, `idpEntityId`, `nameIdFormat`, `clockSkewSeconds`, `wantAssertionsSigned`, `wantAssertionsEncrypted`, `allowUnsolicited`, and `signals`. A value may be PEM text, a file path, or an `env:` / `file:` placeholder. `signals` omitted or `true` leaves the Shared Signals receiver available. `false` turns it off and does not require transmitter metadata. Any other value is a configuration error: `signals must be true or false`. The resolved configuration omits `signals` when the receiver is on and includes `signals: false` when it is off. SAML does not send OAuth scopes, so the flag does not change the `AuthnRequest`.

```sh
docker compose build
docker run --rm --user "$(id -u):$(id -g)" \
  -v "$PWD/demo:/app/demo" \
  saml2-sp-python-demo \
  saml2-sp generate-keys --config demo/saml.json
docker run --rm --user "$(id -u):$(id -g)" \
  -v "$PWD/demo:/app/demo" \
  saml2-sp-python-demo \
  saml2-sp metadata --config demo/saml.json
```

## Shared Signals

```python
from saml2_sp import SignalsReceiver

receiver = SignalsReceiver(transmitter="https://idp.example", on_end_sessions=end)
receiver.track(local_id, login)
receiver.start()
```

The receiver discovers the transmitter, keeps one poll stream (`urn:ietf:rfc:8936`), and verifies each Security Event Token against the published JWKS. By default a session ends on `session-revoked`, `account-disabled`, `account-purged`, `credential-compromise`, and `sessions-revoked`.

## Signature algorithms

### Verified

`src/saml2_sp/sigalgs.py` verifies every signature iya-sts can put on what this library receives: the Security Event Tokens the Shared Signals receiver polls (`ssf/jws.py`, `verify_compact_jws`) and the XML Signature on a Response, an Assertion and an ArtifactResponse (`signature.py`, `verify_signed`). The algorithm is taken from the library's own list and must fit the key; it is never taken from the token alone.

| Algorithm | Kind | Verified on | Notes |
|---|---|---|---|
| `RS256` | JWS, RSASSA-PKCS1-v1_5 SHA-256 | Security Event Tokens | `RSA` key, 2048 bits or more |
| `RS384` | JWS, RSASSA-PKCS1-v1_5 SHA-384 | Security Event Tokens | `RSA` key, 2048 bits or more |
| `RS512` | JWS, RSASSA-PKCS1-v1_5 SHA-512 | Security Event Tokens | `RSA` key, 2048 bits or more |
| `PS256` | JWS, RSASSA-PSS SHA-256 | Security Event Tokens | `RSA` key, 2048 bits or more; salt = hash length |
| `PS384` | JWS, RSASSA-PSS SHA-384 | Security Event Tokens | `RSA` key, 2048 bits or more; salt = hash length |
| `PS512` | JWS, RSASSA-PSS SHA-512 | Security Event Tokens | `RSA` key, 2048 bits or more; salt = hash length |
| `ES256` | JWS, ECDSA P-256 SHA-256 | Security Event Tokens | `EC` key on `P-256`; signature `r \|\| s`, never DER |
| `ES384` | JWS, ECDSA P-384 SHA-384 | Security Event Tokens | `EC` key on `P-384`; `r \|\| s` |
| `ES512` | JWS, ECDSA P-521 SHA-512 | Security Event Tokens | `EC` key on `P-521`; `r \|\| s` |
| `ES256K` | JWS, ECDSA secp256k1 SHA-256 (RFC 8812) | Security Event Tokens | `EC` key on `secp256k1`; `r \|\| s` |
| `EdDSA` | JWS, EdDSA (RFC 8037) | Security Event Tokens | `OKP` key; its `crv` decides: Ed25519, or Ed448 with an empty context |
| `Ed25519` | JWS, EdDSA on Ed25519 (RFC 9864) | Security Event Tokens | `OKP` key with `crv` `Ed25519` only. iya-sts does not sign with this name; the test signs one locally |
| `ML-DSA-44` | JWS, ML-DSA (FIPS 204, RFC 9964) | Security Event Tokens | `AKP` key whose `alg` is `ML-DSA-44`; pure, empty context |
| `ML-DSA-65` | JWS, ML-DSA (FIPS 204, RFC 9964) | Security Event Tokens | `AKP` key, `alg` `ML-DSA-65`; pure, empty context |
| `ML-DSA-87` | JWS, ML-DSA (FIPS 204, RFC 9964) | Security Event Tokens | `AKP` key, `alg` `ML-DSA-87`; pure, empty context |
| `SLH-DSA-SHA2-128s` | JWS, SLH-DSA (FIPS 205) | Security Event Tokens | `AKP` key, `alg` `SLH-DSA-SHA2-128s`; pure, empty context |
| `SLH-DSA-SHAKE-128s` | JWS, SLH-DSA (FIPS 205) | Security Event Tokens | `AKP` key, `alg` `SLH-DSA-SHAKE-128s`; pure, empty context |
| `ML-DSA-44-ES256` | JWS, composite ML-DSA-44 + ECDSA P-256 | Security Event Tokens | `AKP` key; -07 and -03 encodings |
| `ML-DSA-65-ES256` | JWS, composite ML-DSA-65 + ECDSA P-256 | Security Event Tokens | `AKP` key; -07 and -03 encodings |
| `ML-DSA-65-ES384` | JWS, composite ML-DSA-65 + ECDSA P-384 | Security Event Tokens | `AKP` key; a -07 name; either ECDSA encoding is read |
| `ML-DSA-87-ES384` | JWS, composite ML-DSA-87 + ECDSA P-384 | Security Event Tokens | `AKP` key; -07 and -03 encodings |
| `ML-DSA-44-Ed25519` | JWS, composite ML-DSA-44 + Ed25519 | Security Event Tokens | `AKP` key |
| `ML-DSA-65-Ed25519` | JWS, composite ML-DSA-65 + Ed25519 | Security Event Tokens | `AKP` key; a -03 name |
| `ML-DSA-87-Ed448` | JWS, composite ML-DSA-87 + Ed448 | Security Event Tokens | `AKP` key; a -03 name; SHAKE256 pre-hash, 64 octets |
| `http://www.w3.org/2001/04/xmldsig-more#rsa-sha256` | XML Signature, RSA PKCS#1 v1.5 SHA-256 | Response, Assertion, ArtifactResponse | RSA certificate key, 2048 bits or more |
| `http://www.w3.org/2001/04/xmldsig-more#rsa-sha384` | XML Signature, RSA PKCS#1 v1.5 SHA-384 | Response, Assertion, ArtifactResponse | RSA, 2048 bits or more |
| `http://www.w3.org/2001/04/xmldsig-more#rsa-sha512` | XML Signature, RSA PKCS#1 v1.5 SHA-512 | Response, Assertion, ArtifactResponse | RSA, 2048 bits or more |
| `http://www.w3.org/2001/04/xmldsig-more#ecdsa-sha256` | XML Signature, ECDSA SHA-256 | Response, Assertion, ArtifactResponse | EC P-256, P-384 or P-521; raw `r \|\| s` (DER is also read). See rcbj/iya-sts#2692 below |
| `http://www.w3.org/2001/04/xmldsig-more#ecdsa-sha384` | XML Signature, ECDSA SHA-384 | Response, Assertion, ArtifactResponse | EC P-256, P-384 or P-521; raw `r \|\| s` (DER is also read). See rcbj/iya-sts#2692 below |
| `http://www.w3.org/2026/08/xmldsig-more#ml-dsa-44` | XML Signature, ML-DSA-44 | Response, Assertion, ArtifactResponse | ML-DSA-44 certificate key (RFC 9881); pure, empty context |
| `http://www.w3.org/2026/08/xmldsig-more#ml-dsa-65` | XML Signature, ML-DSA-65 | Response, Assertion, ArtifactResponse | ML-DSA-65 certificate key; pure, empty context |
| `http://www.w3.org/2026/08/xmldsig-more#ml-dsa-87` | XML Signature, ML-DSA-87 | Response, Assertion, ArtifactResponse | ML-DSA-87 certificate key; pure, empty context |
| `http://www.w3.org/2026/08/xmldsig-more#slh-dsa-sha2-128s` | XML Signature, SLH-DSA-SHA2-128s | Response, Assertion, ArtifactResponse | SLH-DSA-SHA2-128s certificate key (RFC 9909); pure, empty context |

- **Certificates.** XML signatures are checked with the identity provider's signing certificates from the configuration or metadata, never with the certificate in `KeyInfo` alone. Metadata accepts any certificate that parses; the key must then fit the SignatureMethod: RSA of 2048 bits or more, EC on P-256, P-384 or P-521 (any of the three with either ECDSA method), ML-DSA-44/65/87 (OIDs `2.16.840.1.101.3.4.3.17`–`.19`) or SLH-DSA-SHA2-128s (`2.16.840.1.101.3.4.3.20`), parameters absent. DigestMethod is SHA-256, SHA-384 or SHA-512.
- **HTTP-Redirect binding.** A `SAMLResponse` received on HTTP-Redirect has its query signature (`SigAlg`, over the raw `SAMLResponse=..&RelayState=..&SigAlg=..` octets) checked with the same method set and the same verifier as XML signatures (`QUERY_SIGNATURE_ALGORITHMS` is `SIGNATURE_ALGORITHMS`; every SignatureMethod URI in the table), against the identity provider's configured signing certificates only. The key type is bound to the method: `rsa-sha*` needs an RSA key of 2048 bits or more, `ecdsa-sha*` an EC key on P-256, P-384 or P-521 (raw `r || s`, DER also read), `ml-dsa-44/65/87` that exact ML-DSA key, `slh-dsa-sha2-128s` an SLH-DSA-SHA2-128s key. Any other `SigAlg` (including `rsa-sha1`) is refused. The XML signatures inside that Response are then checked as in the table. Everything the service provider signs uses `rsa-sha256` with its own RSA key: the HTTP-Redirect `AuthnRequest` query, and the enveloped signature on an HTTP-POST `AuthnRequest` and on the SOAP `ArtifactResolve` (exclusive c14n, SHA-256 digest).
- **Composites.** The draft-ietf-jose-pq-composite-sigs-07 and -03 encodings are both read (-07: `0x04` point and DER ECDSA; -03: `x || y` and `r || s`), and both halves must verify. `ML-DSA-65-Ed25519` and `ML-DSA-87-Ed448` are -03 names that -07 dropped. Registered names: `ML-DSA-44`, `ML-DSA-65`, `ML-DSA-87` (RFC 9964), `ES256K` (RFC 8812), `EdDSA` (RFC 8037), `Ed25519` (RFC 9864). The `SLH-DSA-*` JWS names and the seven composite names are draft names. The post-quantum XML URIs come from an individual draft, draft-eastlake-rfc9231bis-xmlsec-uris-11, and may change.
- **Keys.** A SET's key comes from the transmitter's JWKS: by `kid` when the header has one, `use` `sig` or absent, `alg` absent or equal. The key must fit the algorithm: `kty`, the EC curve, the OKP `crv`, the AKP `alg`. RSA under 2048 bits, or with an even exponent or one below 3, is refused.
- **Refused.** An unsigned SET, `alg` `none`, `HS256`/`HS384`/`HS512`, any name not in the table (including `Ed448`, `ESP256`, `ESP384`, `ESP512`), a `crit` header, and every SHA-1 XML method (`rsa-sha1`, `ecdsa-sha1`).
- **Canonicalization.** A Reference that lists no canonicalization Transform is canonicalized with inclusive Canonical XML 1.0, as XMLDSig section 4.4.3.2 says.
- **rcbj/iya-sts#2692.** iya-sts's ECDSA XML signatures list only the `enveloped-signature` Transform and omit exclusive c14n. Until #2692 is fixed, an ECDSA-signed assertion from iya-sts fails its digest once it is nested in a Response, because inclusive c14n then carries the Response's namespace declarations. An ECDSA-signed Response, which is the document root, verifies. This library follows XML Signature and does not work around it.
- **Runtime.** Python 3.11 or later (the Docker images use 3.15). RSA, ECDSA, EdDSA and ML-DSA are `cryptography` 50.0.2 or later (Apache-2.0 or BSD-3-Clause). SLH-DSA is `pqcrypto` 1.0.0 or later (Apache-2.0), because `cryptography` has no SLH-DSA. XML is `lxml` 6.1.3 or later (BSD-3-Clause).
- **Interop.** `tests/test_signature_algorithms.py` runs every vector in `tests/fixtures/sig-interop` (made by iya-sts's signer) through `verify_compact_jws` and `verify_signed`: every valid one verifies and every altered one is refused. `test_every_listed_jws_algorithm_has_a_passing_case` and `test_every_listed_xml_method_has_a_passing_vector` fail if an allowed algorithm has nothing that verifies.

### Signed by the library

The service provider signs with `privateKey`, which must be an RSA key matching `certificate` (`config.py`; no minimum size is enforced on it, and `saml2-sp generate-keys` makes 3072 bits). Every signature is RSA PKCS#1 v1.5 with SHA-256; nothing else is offered and there is no option to choose another.

| What is signed | Algorithms offered | Default | Key types / sizes | How it is chosen (config option) |
|---|---|---|---|---|
| `AuthnRequest` on HTTP-Redirect: the query signature (`bindings.redirect_query`) | `SigAlg` `http://www.w3.org/2001/04/xmldsig-more#rsa-sha256` only | Always signed | RSA (`privateKey`) | `requestBinding` `redirect`, or `login(request_binding="redirect")`. The signed octets are `SAMLRequest=…&RelayState=…&SigAlg=…` as sent; no XML signature is put in the deflated message |
| `AuthnRequest` on HTTP-POST: an enveloped XML Signature (`signature.sign_enveloped`) | SignatureMethod `http://www.w3.org/2001/04/xmldsig-more#rsa-sha256`; CanonicalizationMethod `http://www.w3.org/2001/10/xml-exc-c14n#`; one Reference `#<ID>` with Transforms `http://www.w3.org/2000/09/xmldsig#enveloped-signature` and `http://www.w3.org/2001/10/xml-exc-c14n#`; DigestMethod `http://www.w3.org/2001/04/xmlenc#sha256`; `KeyInfo` carries the `X509Certificate` | Always signed | RSA (`privateKey`) | `requestBinding` `post`, or `login(request_binding="post")`. The `ds:Signature` goes right after `saml:Issuer` |
| `ArtifactResolve` in the SOAP back-channel request (`artifact.resolve_artifact`) | As for the HTTP-POST `AuthnRequest` | Always signed | RSA (`privateKey`) | Used whenever a `SAMLart` arrives (`responseBinding` `artifact`) |
| The self-signed certificate written by `saml2-sp generate-keys` (`x509util.create_self_signed_key_pair`) | `sha256WithRSAEncryption` | — | A new RSA key, 3072 bits | CLI only |
| The TLS client handshake to the Shared Signals transmitter (mutual TLS) | Whatever Python's `ssl` (OpenSSL) negotiates for the key | — | `ssf.clientKey`: RSA or EC, PKCS#8 (the demo's is EC P-256); or else the SP key pair | `ssf.clientCertificate` and `ssf.clientKey` |

Not signed: the SP metadata (`metadata.write_sp_metadata`, which declares `AuthnRequestsSigned="true"`). The library has no Single Logout, so it makes no `LogoutRequest` or `LogoutResponse`. The optional embedded PEP (`pep` section, the `iya-pep` package) signs its own assertion and DPoP proofs with `pep.assertionKey`; that is `iya-pep`'s signing, and this library only refuses a PEP key that is `privateKey` or `ssf.clientKey`.

## Encryption algorithms

The library decrypts; it encrypts nothing. Decryption is `src/saml2_sp/encryption.py` (`decrypt_element`, `_unwrap_key`) with `privateKey` (RSA).

| What | Key management (key transport) | Content encryption | Refused | Config |
|---|---|---|---|---|
| `saml:EncryptedAssertion` in a `Response` (`response.py`; exactly one assertion, plain or encrypted, per `Response`) | `http://www.w3.org/2001/04/xmlenc#rsa-oaep-mgf1p` and `http://www.w3.org/2009/xmlenc11#rsa-oaep`, RSA-OAEP with the OAEP `ds:DigestMethod` `http://www.w3.org/2000/09/xmldsig#sha1` (the default when absent), `http://www.w3.org/2001/04/xmlenc#sha256`, `http://www.w3.org/2001/04/xmldsig-more#sha384` or `http://www.w3.org/2001/04/xmlenc#sha512`. For `xmlenc11#rsa-oaep` the `xenc11:MGF` is `http://www.w3.org/2009/xmlenc11#mgf1sha1` (default), `#mgf1sha256`, `#mgf1sha384` or `#mgf1sha512`; `rsa-oaep-mgf1p` always uses MGF1-SHA-1. The OAEP digest and the MGF1 hash must be the same. No OAEP label. The first `xenc:EncryptedKey` inside the element is used | `http://www.w3.org/2009/xmlenc11#aes128-gcm`, `#aes192-gcm`, `#aes256-gcm` (12-byte IV, 16-byte tag); `http://www.w3.org/2001/04/xmlenc#aes128-cbc`, `#aes192-cbc`, `#aes256-cbc` (16-byte IV, XML Encryption padding). The unwrapped key must be the cipher's length | RSA PKCS#1 v1.5 (`http://www.w3.org/2001/04/xmlenc#rsa-1_5`) and every other key transport; key agreement (ECDH-ES, DH) and AES key wrap (`kw-aes*`); an OAEP digest whose MGF1 hash differs (so `rsa-oaep-mgf1p` with a SHA-256 digest, and `xmlenc11#rsa-oaep` with a SHA-256 digest but no matching `MGF`, are refused); 3DES and every other content algorithm; an `EncryptedKey` reached only by `RetrievalMethod` or held elsewhere; a bare `xenc:EncryptedData` not wrapped in one of these three elements | `privateKey` and `certificate`. `wantAssertionsEncrypted` (default `false`) refuses an unencrypted assertion |
| `saml:EncryptedID` in the assertion's `Subject` (`response.py`) | As above | As above | As above | As above |
| `saml:EncryptedAttribute` in an `AttributeStatement` (`response.py`) | As above | As above | As above | As above |

**Encryption key in metadata.** `write_sp_metadata` publishes `certificate` twice, in `md:KeyDescriptor use="signing"` and `use="encryption"`; the encryption one lists `md:EncryptionMethod` `http://www.w3.org/2009/xmlenc11#aes256-gcm`, `http://www.w3.org/2009/xmlenc11#aes128-gcm`, `http://www.w3.org/2009/xmlenc11#rsa-oaep` and `http://www.w3.org/2001/04/xmlenc#rsa-oaep-mgf1p`, in that order. AES-CBC is accepted on receipt but not advertised.

TLS (metadata URL, artifact resolution, Shared Signals) is the platform's: Python's `ssl` module over OpenSSL.

**Other cryptography:** request and `ArtifactResolve` IDs are 20 random bytes (`os.urandom`); the artifact's `SourceID` is checked as SHA-1 of the IdP's entityID (SAML Bindings §3.6.4, an identifier, not a signature); the replay cache keys assertions by their `ID` (`replay.py`).

## Remote PEP

A `pep` section builds an embedded PEP from [`iya-pep`](https://github.com/rcbj/iya-pep-python) after the identity provider's metadata is read. The package is optional, the `pep` extra: `pip install "saml2-sp[pep]"` installs an `iya-pep` release from PyPI, and `-r requirements-pep.txt` pins the one this library is tested with (`iya-pep==0.1.0`). Without the package the library builds and works, and a `pep` section is refused at load with `pep is configured, and the iya-pep package is not installed` and how to install it. The section is off unless present. A missing `mode` is `local`. `http_status()` is 200 for a Permit and 403 for a Deny and for Unavailable. The subject's id is `SamlLogin.username()`, else the NameID. `decide_session` denies an untracked or expired session without asking the engine. The receiver asks the stream for `pep-policies-changed` when the PEP wants events, tells the PEP whether the stream is up, and adds the application as an opaque subject it never removes. [docs/remote-pep.md](docs/remote-pep.md) is the full guide.

```bash
docker compose build
docker run --rm --network host --user "$(id -u):$(id -g)" \
  -v "$PWD/demo:/app/demo" -e ADMIN_API_CLIENT_SECRET -e IYA_STS_URL \
  saml2-sp-python-demo python3 scripts/configure_iya_sts.py --pep local
docker compose up --build
```

`--pep` with no mode is `local`. `--pep central` switches the mode and keeps the account, the key (`demo/generated/pep-key.pem`, 0600) and the application's own policy. The realm root is not changed. `GET /orders/42` is allowed when the sign-in carried an AuthnContextClassRef. Any other method on that order is denied. `GET /attribute-protected` is allowed when the directory attribute `attr1` is `abc123`.

## Credentials

Every key, certificate and secret the demo and its install script use, with who makes each one, where it is kept, and what it proves. No value appears here. Paths under `demo/generated/` are relative to the checkout. That directory is never committed, and only `idp-ca.pem` from it goes into the demo image.

### The application's own credentials

| Credential | Type | Made or issued by | Where it lives | Used for | How iya-sts learns of it | Rotation |
|---|---|---|---|---|---|---|
| SP key pair | RSA-3072 key (the CLI default), self-signed certificate valid 1095 days, subject `CN=saml2-sp-python demo SP, O=saml2-sp` with the entityID as a subjectAltName URI (the CLI's default CN is `saml2-sp service provider`) | `saml2-sp generate-keys`, run by the install script inside the demo image | `privateKey` → `demo/generated/sp.key` (0600), `certificate` → `demo/generated/sp.crt` | Signing the AuthnRequest and the `ArtifactResolve`; decrypting the encrypted assertion (AES-256-GCM, the key wrapped with RSA-OAEP) | In the SP metadata the install script registers | `python scripts/configure_iya_sts.py --new-sp-keys` replaces the pair, registers the new metadata, and keeps the old certificate's fingerprint in `demo/generated/retired-sp-certificates.txt` so its trust anchor and stored copy are taken off iya-sts |
| Shared Signals client certificate | EC P-256 key and a certificate from the realm's TLS client Issuing CA, named `urn:sts:application:<entityID>` | iya-sts: `/admin-api/applications/issue-tls-client-certificate` (`keyAlg` `ec-p256`). The key comes back once, encrypted, and the script opens it with `openssl pkey -passin env:` | `ssf.clientKey` → `demo/generated/ssf-client.key` (0600, never printed), `ssf.clientCertificate` → `demo/generated/ssf-client.crt` | Mutual TLS for the receiver's calls to `/ssf/*` | iya-sts issued it and lists it on the application. Nothing is added to the process-wide client-certificate truststore | Kept while the application's page lists it valid. Otherwise the next run issues a new one |
| Fallback for Shared Signals | The SP key pair | — | — | Without `ssf.clientCertificate` and `ssf.clientKey`, the demo presents the SP key pair | The install script removes an anchor and stored copy an earlier run added | — |
| Test user's password | Password | `$SAML_DEMO_USER_PASSWORD`, or iya-sts generates one when the user is created | Generated: beside the key pair, `demo/generated/<user>.password` (created 0600). Only the path is printed | Signing in to the demo as `saml-demo-user` | iya-sts holds the user | Set `SAML_DEMO_USER_PASSWORD` and run the script again |
| Demo session key | Random bytes, or `$SESSION_SECRET` | The demo, at start | In memory | HMAC on the demo's `aset` cookie | iya-sts never sees it | A restart makes a new one, unless `SESSION_SECRET` is set |

### The embedded PEP's credentials

| Credential | Type | Made or issued by | Where it lives | Used for | Rotation |
|---|---|---|---|---|---|
| Service account `pep-saml2-sp-python-demo` (`--pep-name`) | A directory account with no password, owned by `admin-write`, in the group `remote-peps` | The install script (`/admin-api/users/create` when unknown; `/admin-api/groups/add-member`) | iya-sts | The PEP's identity. Its key is bound to it, and through it to the application (the entityID) | Delete it in iya-sts and run the script again |
| PEP key | EC P-256 key | `openssl genpkey` in the install script, only when the file is missing | `pep.assertionKey` → `demo/generated/pep-key.pem` (0600, never printed, kept out of the image) | The PEP's RFC 7523 self-assertion and each DPoP proof | Certified by `/admin-api/xacml/issue-pep-credential` when the key or the account is new. Otherwise `/admin-api/xacml/set-pep-application` binds the kept key. Delete the file and run the script again for a new key |

`ServiceProvider` refuses a PEP key whose JWK thumbprint equals `privateKey` or `ssf.clientKey`. `SignalsReceiver.start` refuses when the TLS client key it presents is that same key.

### Install-time only

| Credential | Type | Where it lives | Used for |
|---|---|---|---|
| Management client secret | `ADMIN_API_CLIENT_SECRET` or `STS_ADMIN_API_CLIENT_SECRET` | The environment, never a file this script writes | Minting the token for `/admin-api`. Defining `attr1` uses a separate token with `admin:read admin:security` for that call alone |
| One-time key password | Random, for the issued SSF client key and not stored | Passed to `openssl` through the environment | Opening the encrypted PKCS#8 once. It is never printed |

### Trust material

| Material | Where it lives | Used for |
|---|---|---|
| iya-sts listener CA chain | `idpCa` → `demo/generated/idp-ca.pem` (the one generated file the image copies in) | TLS to iya-sts for metadata, artifact resolution, Shared Signals and the PEP (`tlsCa` defaults to this PEM) |
| Transmitter JWKS | Fetched, not stored | Verifying Security Event Tokens, including `pep-policies-changed` |

### Development and product iya-sts

The PEP's credential is the same in both: a certified key and a DPoP-bound token. The receiver's realm-issued TLS client certificate is checked the same way. The install script's `--idp` is the realm URL (`https://host/realm/<id>` or the default realm).

## Thread safety

- **One `ServiceProvider` is shared by every request thread.** `login`, `acs`, `decide` and `decide_session` may be called from any number of threads at once. An assertion is accepted once even when several threads present it together (`MemoryReplayCache` checks and records in one step).
- **One `SignalsReceiver` is shared too.** `track` and `untrack` may be called from request threads while the poll thread ends sessions. The index change and the queued Add or Remove Subject are one step under one lock, so the last call queued for a person always matches whether they are still signed in.
- **A replacement replay cache or session index must be thread-safe.** It is called from request threads and the poll thread at once, and must make each method atomic, as the memory ones do.
- **The demo** keeps each browser's accounts under its own `aset` cookie, changes them under one lock, and never writes to a browser's event stream from the poll thread: each stream has a bounded queue and its own request thread, with a write timeout. Two sign-ins that finish at once in one browser cannot both be kept, because the browser keeps one cookie: the first is kept, and the other is refused and never stored.

## Tests

```bash
docker build --target test .
```

`tests/test_concurrency.py` is the concurrency suite: barrier-started threads over many rounds for the replay cache, the session index, Shared Signals ordering, and the demo with several browsers.

The suite runs in a container. The `test` stage installs the `pep` extra with `iya-pep` at the release `requirements-pep.txt` pins, before pytest, and the PEP tests import it outright, so none of them skips. That fetch is not retried. The demo image installs the same pin.

The tests sign, encrypt, and decrypt with `cryptography` and exclusive canonicalization from `lxml`. They include a stub identity provider, a stub transmitter, and a stub PDP for the embedded PEP. Those stub tests do not start iya-sts.

`python3 scripts/live_iya_sts.py` is the live half. It starts the latest main branch of iya-sts in memory mode with persistence and clustering off when `IYA_STS_URL` is unset, runs the install script in a scratch copy of this checkout (which registers the demo and writes the `idpCa` chain), then builds this demo image from it, checks the image carries the chain and no key, starts the demo with no CA mount, signs in, and requires a credential-change event and a session-revoked event on `GET /live-status`. The second event ends the local session. `--pep` (or `LIVE_PEP=1`) also checks central mode, both protected pages, a user whose `attr1` is not `abc123`, then the same pages with a local PEP, and a policy change carried by the signal stream. It uses two high ports (defaults 18546 and 18646, `LIVE_STS_PORT` and `LIVE_DEMO_PORT`) and never binds 3000, 8081 or 18481-18495. `python3 scripts/live_authzen.py` compares central and local against `src/authzen/cases.json` (ports 18518 and 18618). `python3 scripts/live_ui.py` signs in through a headless browser (ports 18519 and 18619). The nightly workflow runs the unit suite and `live_iya_sts.py` without `--pep` once every 24 hours.

## Layout

- `src/saml2_sp/` the library (`ServiceProvider`, metadata, bindings, signatures, encryption, the replay cache, `ssf/`, `pep.py`)
- `src/authzen/` the AuthZEN case table and the policies it decides
- `tests/` pytest, including the stub identity provider
- `demo/` the stdlib `http.server` application
- `docs/remote-pep.md` how to embed the PEP
- `scripts/configure_iya_sts.py` registers that demo with iya-sts and writes the listener CA trust chain to the file `idpCa` names. `--pep` adds the PEP. A password iya-sts generates for the test user is never printed: it goes to `demo/generated/<user>.password`, mode 0600, and only the path is printed
- `scripts/trust_chain.py` holds `save_trust_chain()` and refreshes that file
- `scripts/live_iya_sts.py` signs the demo in to iya-sts and checks `GET /live-status`. `--pep` checks both protected pages and a policy change
- `scripts/live_authzen.py` and `scripts/authzen_phase.py` compare central and local against the case table
- `scripts/live_ui.py` and `scripts/ui_browser.py` sign in through a headless browser
- `.github/workflows/nightly.yml` runs the unit suite and the live script once every 24 hours
- `Dockerfile` and `docker-compose.yml` run the demo (`network_mode: host`, `PORT` defaults to 3000)

## The iya-sts trust chain (`idpCa`)

`idpCa` in `demo/saml.json` names the iya-sts TLS listener CA trust chain the library trusts for the IdP metadata URL, artifact resolution and the Shared Signals transmitter. The default is `file:generated/idp-ca.pem`, relative to `demo/`. The value may also be a plain path, `env:<NAME>`, or the PEM itself. The library loads every certificate in it into the default trust store (`ssl` `load_verify_locations(cadata=...)`), so the whole chain works and OpenSSL ends the path at the self-signed Root.

`scripts/configure_iya_sts.py`, the install script, writes that file on every run (`scripts/trust_chain.py`, `save_trust_chain()`). It saves the whole chain iya-sts publishes at `GET /tls/server-certificate` (leaf, TLS Issuing CA, Intermediate, Root), or the chain from the TLS handshake when that path does not answer. It prints the path, the trust anchor's subject and its SHA-256 fingerprint. Compare the anchor with the Root CA on iya-sts's PKI page.

The demo image build copies that file into the image at `/app/demo/generated/idp-ca.pem`, so the image trusts that iya-sts with no bind mount and no fetch. Run the install script before you build the image, and rebuild the image after running the install script against a different iya-sts. `.dockerignore` admits only that file from `demo/generated`: the SP key, certificate and metadata stay out of the image (compose still mounts `demo/generated` read-only for them). A build with no chain file yet (a fresh clone, CI) still succeeds; the image then has no `idpCa` file.

**Plain http (#13).** Identity-provider metadata from a URL, artifact resolution and every Shared Signals transmitter call (configuration, JWKS, stream and poll) use https. A plain `http://` URL is refused before any connection unless its host is loopback (`127.0.0.0/8`, `::1`, `localhost`), because metadata carries the signing keys, an `ArtifactResolve` returns the assertion, and Shared Signals carry SETs and the bearer token. A redirect to such a URL is refused the same way. A URL with userinfo is never loopback. The `SamlError` keeps the fetch's code (`metadata`, `artifact`, `ssf`) and names the scheme and host only. There is no opt-out. The service provider's own entityID and ACS URL may stay http; they are never fetched.

The mechanism is `COPY demo demo` plus `.dockerignore`'s `demo/generated/*` and `!demo/generated/idp-ca.pem`. Do not replace it with a COPY that names the file or globs for it: when the file is absent, both BuildKit and the classic builder fail. A directory COPY of `demo/` (which always exists) succeeds in both. `python scripts/trust_chain.py --config demo/saml.json --idp <iya-sts URL>` refreshes the file by hand.

## Demo

```bash
docker compose up --build
```

`PORT` defaults to 3000. `GET /healthz` returns `200` and the body `ok` even when the identity provider metadata is not on disk yet. The home page offers sign-in. `/login` answers a signed AuthnRequest (redirect, or a POST form). `/saml/acs` is the assertion consumer. `/saml/metadata` is this service provider's metadata. With a `pep` section, `GET /attribute-protected` and `/orders/<id>` are decided by the PEP: 401 signed out, then 200 on a Permit and 403 on a Deny or any failure. The signed-in page shows the username. It has three tabs: **Identity**, **CAEP & RISC events** (**Request verification event**), and, when the file has a `pep` section, **Policy enforcement** (four panes: Decisions, Cached policy, The PEP, and Control plane). `GET /live-status` does not need an account id. It is JSON: `signedIn` (true when any local account session exists), `subject` (the username, else the NameID), the receiver state, the Shared Signals events this process has accepted (`type` and `jti` only), and `pep` when the file has a `pep` section. A loopback `entityId` and assertion consumer URL follow `PORT`. Any other host stays as written. `PUBLIC_URL` or `--public-url` replaces the origin and keeps the path; the default `http://localhost:3000` is not treated as an explicit public URL. The live script never binds port 3000 or 8081.

`demo/saml.json` points at `file:` paths under `demo/generated/` and does not contain a key. Generate the key pair and, against a running iya-sts, register the application with:

```bash
python scripts/configure_iya_sts.py --pep
```

The container's `PORT` wins over the shell's `PORT` when that script chooses the entityID and assertion consumer URL. The shipped demo leaves `signals` unset, so the receiver stays on when `ssf.transmitter` is set. `--pep` writes the `pep` section. Rebuild the image after that, and mount `demo/generated` so the PEP key and the Shared Signals client key stay out of the image.
