# Outbound test material

`xmlenc/` is a copy of `sig-interop-vectors/outbound/xmlenc`: SAML `EncryptedAssertion`s iya-sts
made for an SP whose encryption certificate is ML-KEM-512/768/1024, RSA or EC P-256, with the
recipient's TEST private key and the plaintext. `openssl/` holds an ML-DSA-65 signing pair and an
ML-KEM-768 encryption pair made with OpenSSL 3.5 (the README's commands). Every key here is a
test key and protects nothing.
