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

`saml.json` uses the same keys as the Node service provider: `entityId`, `acsUrl`, `privateKey`, `certificate`, `idpMetadata`, and the optional `requestBinding`, `responseBinding`, `idpCa`, `idpEntityId`, `nameIdFormat`, `clockSkewSeconds`, `wantAssertionsSigned`, `wantAssertionsEncrypted`, `allowUnsolicited`, `signals`, and the key options `signatureAlgorithm`, `encryptionKey`, `encryptionCertificate` and `allowCbcEncryption` ([Signed by the library](#signed-by-the-library), [Encryption algorithms](#encryption-algorithms)). A value may be PEM text, a file path, or an `env:` / `file:` placeholder. `signals` omitted or `true` leaves the Shared Signals receiver available. `false` turns it off and does not require transmitter metadata. Any other value is a configuration error: `signals must be true or false`. The resolved configuration omits `signals` when the receiver is on and includes `signals: false` when it is off. SAML does not send OAuth scopes, so the flag does not change the `AuthnRequest`.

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

The service provider signs with `privateKey`, a PKCS#8 key matching `certificate`, loaded and checked in `spkeys.load_signing_key`. The SignatureMethod follows the key; `signatureAlgorithm` names another one the same key can make. Every signature goes through `spkeys.SigningKey.sign`.

| `signatureAlgorithm` | SignatureMethod URI | DigestMethod URI | Key (`privateKey`) | SignatureValue |
|---|---|---|---|---|
| `rsa-sha256` (default for RSA) | `http://www.w3.org/2001/04/xmldsig-more#rsa-sha256` | `http://www.w3.org/2001/04/xmlenc#sha256` | RSA, at least 2048 bits (a product iya-sts wants 3072: `saml.xmlSignatureMinRsaBits`; `generate-keys` makes 3072) | RSASSA-PKCS1-v1_5 |
| `rsa-sha384` | `http://www.w3.org/2001/04/xmldsig-more#rsa-sha384` | `http://www.w3.org/2001/04/xmldsig-more#sha384` | RSA | as above |
| `rsa-sha512` | `http://www.w3.org/2001/04/xmldsig-more#rsa-sha512` | `http://www.w3.org/2001/04/xmlenc#sha512` | RSA | as above |
| `ecdsa-sha256` (default for P-256) | `http://www.w3.org/2001/04/xmldsig-more#ecdsa-sha256` | `http://www.w3.org/2001/04/xmlenc#sha256` | EC P-256 | raw `r \|\| s` (XML Signature 1.1) |
| `ecdsa-sha384` (default for P-384) | `http://www.w3.org/2001/04/xmldsig-more#ecdsa-sha384` | `http://www.w3.org/2001/04/xmldsig-more#sha384` | EC P-384 | raw `r \|\| s` |
| `ecdsa-sha512` (default for P-521) | `http://www.w3.org/2001/04/xmldsig-more#ecdsa-sha512` | `http://www.w3.org/2001/04/xmlenc#sha512` | EC P-521 | raw `r \|\| s` |
| `ml-dsa-44`, `ml-dsa-65`, `ml-dsa-87` (default for the key) | `http://www.w3.org/2026/08/xmldsig-more#ml-dsa-44`, `#ml-dsa-65`, `#ml-dsa-87` | SHA-256, SHA-384, SHA-512 (as above) | ML-DSA (RFC 9881 PKCS#8: seed only, or seed and expanded key as OpenSSL 3.5 writes) | pure, empty context: 2420, 3309, 4627 octets |
| `slh-dsa-sha2-128s` (default for the key) | `http://www.w3.org/2026/08/xmldsig-more#slh-dsa-sha2-128s` | `http://www.w3.org/2001/04/xmlenc#sha256` | SLH-DSA-SHA2-128s (RFC 9909 PKCS#8) | pure, empty context: 7856 octets |
| `slh-dsa-shake-128s` (default for the key) | `http://www.w3.org/2026/08/xmldsig-more#slh-dsa-shake-128s` | `http://www.w3.org/2001/04/xmlenc#sha256` | SLH-DSA-SHAKE-128s (RFC 9909 PKCS#8) | pure, empty context: 7856 octets |

The post-quantum URIs are draft-eastlake-rfc9231bis-xmlsec-uris-11's; the digests are the pairing iya-sts uses. Refused as `privateKey`: RSA under 2048 bits, EC curves other than P-256/384/521 (secp256k1 included), Ed25519/Ed448 (iya-sts accepts `eddsa-ed25519`, but no library in this family signs it), X25519/X448, and the composite ML-DSA keys (XML Signature has no composite method). A `signatureAlgorithm` the key cannot make is refused at load (`signatureAlgorithm ecdsa-sha256 does not fit privateKey: …`). `ecdsa-sha512` and `slh-dsa-shake-128s` are signed but not accepted from the identity provider: iya-sts signs neither, and [Verified](#verified) lists what this library accepts.

| What is signed | How | Config |
|---|---|---|
| `AuthnRequest` on HTTP-Redirect: the query signature (`bindings.redirect_query`) | `SigAlg` = the method above; the signed octets are `SAMLRequest=…&RelayState=…&SigAlg=…` as sent; no XML signature in the deflated message | `requestBinding` `redirect`, or `login(request_binding="redirect")` |
| `AuthnRequest` on HTTP-POST: an enveloped XML Signature (`signature.sign_enveloped`) | SignatureMethod and DigestMethod above; CanonicalizationMethod `http://www.w3.org/2001/10/xml-exc-c14n#`; one Reference `#<ID>` with Transforms `http://www.w3.org/2000/09/xmldsig#enveloped-signature` and `http://www.w3.org/2001/10/xml-exc-c14n#`; `KeyInfo` carries the `X509Certificate`; the `ds:Signature` goes right after `saml:Issuer` | `requestBinding` `post`, or `login(request_binding="post")` |
| `ArtifactResolve` in the SOAP back-channel request (`artifact.resolve_artifact`) | As for the HTTP-POST `AuthnRequest` | Used whenever a `SAMLart` arrives (`responseBinding` `artifact`) |
| The certificates `saml2-sp generate-keys` and `generate-encryption-keys` write (`x509util`) | Self-signed with the new signing key (`sha256WithRSAEncryption`, `ecdsa-with-SHA256/384/512`, ML-DSA or SLH-DSA); an encryption certificate is issued by the signing certificate and signed with its key | CLI `--alg` |
| The TLS client handshake to the Shared Signals transmitter (mutual TLS) | Whatever Python's `ssl` (OpenSSL) negotiates for the key | `ssf.clientCertificate` and `ssf.clientKey` (RSA or EC), or else the SP key pair. With an ML-DSA or SLH-DSA `privateKey`, give `ssf.clientCertificate` and `ssf.clientKey` |

`tests/test_outbound.py` signs an AuthnRequest on both bindings with every method above and an ArtifactResolve, and verifies each with the library's own verifier (`sigalgs.verify_xml_signature`); it fails if a method has no case. With `OUTBOUND_ARTIFACTS=<dir>` it writes them as input for iya-sts's harness (`sig-interop-vectors/outbound/tools/sts-verify.mjs`), which accepts all 26 in development and product mode.

Not signed: the SP metadata (`metadata.write_sp_metadata`, which declares `AuthnRequestsSigned="true"`). The library has no Single Logout, so it makes no `LogoutRequest` or `LogoutResponse`. The optional embedded PEP (`pep` section, the `iya-pep` package) signs its own assertion and DPoP proofs with `pep.assertionKey`; that is `iya-pep`'s signing, and this library only refuses a PEP key that is `privateKey` or `ssf.clientKey`. That comparison needs the key's JWK thumbprint, which `iya-pep` 0.1.0 computes for RSA, EC and Ed25519 keys only, so an ML-DSA or SLH-DSA `privateKey` with a `pep` section is refused (fail closed).

## Encryption algorithms

The library decrypts; it encrypts nothing. Decryption is `src/saml2_sp/encryption.py` (`decrypt_element`) with the decryption key: `encryptionKey` and `encryptionCertificate` when given (RSA, EC or ML-KEM), else `privateKey` when it is RSA or EC. An ML-DSA or SLH-DSA `privateKey` cannot decrypt; without an `encryptionKey` an encrypted assertion is refused (`this service provider has no decryption key …`).

| What | Key management | Content encryption | Refused | Config |
|---|---|---|---|---|
| `saml:EncryptedAssertion` in a `Response` (exactly one assertion, plain or encrypted, per `Response`), `saml:EncryptedID` in the `Subject`, `saml:EncryptedAttribute` in an `AttributeStatement` (`response.py`) | **RSA** (2048 bits or more): `http://www.w3.org/2009/xmlenc11#rsa-oaep` and `http://www.w3.org/2001/04/xmlenc#rsa-oaep-mgf1p`. The OAEP `ds:DigestMethod` (`http://www.w3.org/2000/09/xmldsig#sha1`, the default when absent, `http://www.w3.org/2001/04/xmlenc#sha256`, `http://www.w3.org/2001/04/xmldsig-more#sha384`, `http://www.w3.org/2001/04/xmlenc#sha512`) and the MGF1 hash (`xenc11:MGF` `http://www.w3.org/2009/xmlenc11#mgf1sha1` (default), `#mgf1sha256`, `#mgf1sha384`, `#mgf1sha512`; always SHA-1 for `rsa-oaep-mgf1p`) are read independently. No OAEP label. **EC** P-256/384/521: `http://www.w3.org/2009/xmlenc11#ECDH-ES` (`xenc:AgreementMethod` in the `EncryptedKey`'s `KeyInfo`, the originator's `dsig11:ECKeyValue` on the key's curve) with `http://www.w3.org/2009/xmlenc11#ConcatKDF` (DigestMethod SHA-256/384/512; `AlgorithmID`, `PartyUInfo`, `PartyVInfo` whole octets) and `http://www.w3.org/2001/04/xmlenc#kw-aes128`, `#kw-aes192`, `#kw-aes256`. **ML-KEM**-512/768/1024 (RFC 9935 certificate): `http://www.w3.org/2026/08/xmldsig-more#ml-kem-512`, `#ml-kem-768`, `#ml-kem-1024` with `xenc11:KeyDerivationMethod` `http://www.w3.org/2021/04/xmldsig-more#hkdf`, `HKDFParams` PRF `http://www.w3.org/2001/04/xmldsig-more#hmac-sha256` (or `-sha384`, `-sha512`), `Info` as sent, `Salt` as sent or absent, `KeyLength` the cipher's; the CipherValue is the ML-KEM ciphertext and the HKDF output is the content key (OUTBOUND_SPEC section 10; draft-eastlake-rfc9231bis-xmlsec-uris). The first `xenc:EncryptedKey` inside the element is used | `http://www.w3.org/2009/xmlenc11#aes128-gcm`, `#aes192-gcm`, `#aes256-gcm` (12-byte IV, 16-byte tag). `http://www.w3.org/2001/04/xmlenc#aes128-cbc`, `#aes192-cbc`, `#aes256-cbc` only with `allowCbcEncryption` (unauthenticated; off by default); their padding is XML Encryption's: only the last octet (1 to 16) is read | RSA PKCS#1 v1.5 (`http://www.w3.org/2001/04/xmlenc#rsa-1_5`) and every other key transport; DH, ECDH on another curve, X25519; a key management that does not fit the key (`… needs an RSA key; this service provider's key is ML-KEM-768`); an HKDF `KeyLength` that is not the cipher's; AES-CBC without `allowCbcEncryption`; 3DES and every other content algorithm; an `EncryptedKey` reached only by `RetrievalMethod` or held elsewhere; a bare `xenc:EncryptedData` not wrapped in one of these three elements | `encryptionKey`, `encryptionCertificate` (both or neither), `allowCbcEncryption` (default `false`). `wantAssertionsEncrypted` (default `false`) refuses an unencrypted assertion |

Every cryptographic failure (a wrong key, an altered key or ciphertext, a GCM tag, CBC padding, a content key of the wrong length, text that is not UTF-8) is the one error `the encrypted element cannot be decrypted with this service provider's key`, so no failure tells a padding error from a wrong key. `tests/test_outbound.py` decrypts every iya-sts vector in `tests/fixtures/outbound/xmlenc` (ML-KEM-512/768/1024, RSA `rsa-oaep` and `rsa-oaep-mgf1p`, EC P-256), fails them with a wrong key and with altered values, and reads ML-KEM, ECDH-ES and RSA assertions through the ACS.

**Encryption key in metadata.** `write_sp_metadata` publishes `certificate` in `md:KeyDescriptor use="signing"`, and the decryption key's certificate in `use="encryption"` with exactly the `md:EncryptionMethod`s accepted for it (`metadata.encryption_methods`): the GCM ciphers (and the CBC ones when `allowCbcEncryption` is on), then the key management URIs for its type. iya-sts encrypts to that certificate by its key type and ignores the listed methods. An **EC** encryption certificate is not published: iya-sts refuses SP metadata with an EC encryption key ([rcbj/iya-sts#2710](https://github.com/rcbj/iya-sts/issues/2710)); register it on iya-sts as the SP's `samlEncryptionCertificate` instead, which iya-sts uses with ECDH-ES. With an ML-DSA or SLH-DSA `privateKey` and no `encryptionKey` there is no encryption `KeyDescriptor`.

**Making the keys.** `saml2-sp generate-keys --alg <alg>` makes the signing key and its self-signed certificate (`rsa`, `ec-p256`, `ec-p384`, `ec-p521`, `ml-dsa-44`, `ml-dsa-65`, `ml-dsa-87`, `slh-dsa-sha2-128s`, `slh-dsa-shake-128s`). `saml2-sp generate-encryption-keys --config saml.json --alg ml-kem-768` makes the decryption key (`ml-kem-512`, `ml-kem-768`, `ml-kem-1024`, `rsa`, `ec-p256`, `ec-p384`, `ec-p521`) and a certificate for it (keyUsage `keyEncipherment`) issued and signed by the signing certificate's key, written where `encryptionKey` and `encryptionCertificate` point. The ML-KEM key is written as RFC 9935 PKCS#8 (seed only). OpenSSL 3.5 makes the same pair (an ML-KEM key cannot sign a request, so the certificate is made from its public key): `openssl genpkey -algorithm ML-KEM-768 -out enc.key`, `openssl pkey -in enc.key -pubout -out enc.pub`, then `openssl x509 -new -subj "/CN=sp encryption" -force_pubkey enc.pub -CA sp.crt -CAkey sp.key -days 1095 -extfile ext.cnf -out enc.crt` with `ext.cnf` holding `keyUsage=critical,keyEncipherment` (OpenSSL's seed-and-expanded PKCS#8 is read too).

**Runtime:** RSA-OAEP, ECDH, AES-GCM, AES-CBC, AES Key Wrap, ConcatKDF, HKDF and ML-KEM-768/1024 are the `cryptography` package's (50 or later); ML-KEM-512 decapsulation is `pqcrypto`'s, from the expanded key `pqkem.mlkem_expand` derives from the 64-octet seed (FIPS 203, checked against the certificate's public key). TLS (metadata URL, artifact resolution, Shared Signals) is the platform's: Python's `ssl` module over OpenSSL.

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
