# SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
# SPDX-License-Identifier: MIT
"""saml2-sp's command line: a key pair, and this service provider's metadata."""

from __future__ import annotations

import json
import os
import sys

from saml2_sp.config import resolve_config
from saml2_sp.service_provider import ServiceProvider
from saml2_sp.x509util import (ENCRYPTION_KEY_ALGS, SIGNING_KEY_ALGS, SP_ORGANIZATION, create_encryption_key_pair,
                               create_signing_key_pair, load_certificate)

USAGE = """Usage:
  saml2-sp generate-keys --config <saml.json> [--alg <alg>] [--cn <name>] [--entity-id <url>] [--days <n>] [--bits <n>] [--force]
  saml2-sp generate-keys --key <file> --cert <file> [--alg <alg>] [--cn <name>] [--entity-id <url>] [--days <n>] [--bits <n>] [--force]
      A new signing key and a self-signed certificate, written where the configuration's privateKey
      and certificate point (or to --key and --cert). --alg is rsa (default; --bits, default 3072),
      ec-p256, ec-p384, ec-p521, ml-dsa-44, ml-dsa-65, ml-dsa-87, slh-dsa-sha2-128s or
      slh-dsa-shake-128s. Refuses to replace existing files without --force.
      The subject is CN=<--cn, default 'saml2-sp service provider'>, O=saml2-sp, and the entityID
      (--entity-id, else the configuration's entityId) as a subjectAltName URI: never a bare host.

  saml2-sp generate-encryption-keys --config <saml.json> [--alg <alg>] [--days <n>] [--force]
  saml2-sp generate-encryption-keys --signing-key <file> --signing-cert <file> --key <file> --cert <file> [--alg <alg>] ...
      A new decryption key and a certificate for it (keyUsage keyEncipherment) issued by the signing
      certificate and key, written where encryptionKey and encryptionCertificate point (or --key and
      --cert). --alg is ml-kem-768 (default), ml-kem-512, ml-kem-1024, rsa, ec-p256, ec-p384 or
      ec-p521. An EC encryption key is not published in metadata (rcbj/iya-sts#2710).

  saml2-sp metadata --config <saml.json> [--out <file>] [--entity-id <url>] [--acs-url <url>]
      This service provider's SAML metadata, from the configuration and its certificate. Written to
      --out, or to standard output. --entity-id and --acs-url replace the file's values for this run.
      The ssf block is not read: the metadata carries the SAML key pair only."""


def parse_args(argv: list[str]) -> tuple[str | None, dict]:
    command = argv[0] if argv else None
    rest = argv[1:]
    args: dict = {}
    index = 0
    while index < len(rest):
        item = rest[index]
        if not item.startswith("--"):
            raise SystemExit(f"unexpected argument {item}\n\n{USAGE}")
        key = item[2:]
        if key in ("force", "help"):
            args[key] = True
        else:
            if index + 1 >= len(rest) or rest[index + 1].startswith("--"):
                raise SystemExit(f"--{key} needs a value\n\n{USAGE}")
            args[key] = rest[index + 1]
            index += 1
        index += 1
    return command, args


def _str(value) -> str | None:
    return value if isinstance(value, str) else None


def key_paths(args: dict) -> dict:
    config_path = _str(args.get("config"))
    key = _str(args.get("key"))
    cert = _str(args.get("cert"))
    common_name = _str(args.get("cn"))
    entity_id = _str(args.get("entity-id"))
    if config_path:
        with open(config_path, encoding="utf-8") as handle:
            raw = json.load(handle)
        base = os.path.dirname(os.path.abspath(config_path))

        def at(path: str | None, what: str) -> str:
            if not path or "-----BEGIN " in path:
                raise SystemExit(f"{config_path}'s {what} must be a file path for generate-keys to write to")
            value = path[5:] if path.startswith("file:") else path
            if value.startswith("env:"):
                raise SystemExit(f"{config_path}'s {what} must be a file path for generate-keys to write to")
            return value if os.path.isabs(value) else os.path.abspath(os.path.join(base, value))

        names = ("encryptionKey", "encryptionCertificate") if args.get("_encryption") else ("privateKey", "certificate")
        key = key or at(raw.get(names[0]), names[0])
        cert = cert or at(raw.get(names[1]), names[1])
        if args.get("_encryption"):
            args.setdefault("signing-key", at(raw.get("privateKey"), "privateKey"))
            args.setdefault("signing-cert", at(raw.get("certificate"), "certificate"))
        if not entity_id and isinstance(raw.get("entityId"), str):
            entity_id = raw["entityId"]
    if not key or not cert:
        raise SystemExit(f"generate-keys needs --config, or --key and --cert\n\n{USAGE}")
    return {"key": os.path.abspath(key), "cert": os.path.abspath(cert),
            "common_name": common_name or "saml2-sp service provider", "entity_id": entity_id or None}


def _write(path: str, text: str, mode: int) -> None:
    os.makedirs(os.path.dirname(path), exist_ok=True)
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, mode)
    with os.fdopen(fd, "w", encoding="utf-8") as handle:
        handle.write(text)


def main(argv: list[str] | None = None) -> None:
    command, args = parse_args(list(sys.argv[1:] if argv is None else argv))
    if not command or args.get("help") or command == "help":
        print(USAGE)
        return
    if command in ("generate-keys", "generate-encryption-keys"):
        encryption = command == "generate-encryption-keys"
        if encryption:
            args["_encryption"] = True
        paths = key_paths(args)
        if not args.get("force") and (os.path.exists(paths["key"]) or os.path.exists(paths["cert"])):
            which = paths["key"] if os.path.exists(paths["key"]) else paths["cert"]
            raise SystemExit(f"{which} already exists; pass --force to replace the key pair.\n"
                             "Replacing it means giving the identity provider the new metadata before the next sign-in.")
        days = int(args["days"]) if _str(args.get("days")) else None
        bits = int(args["bits"]) if _str(args.get("bits")) else None
        if days is not None and days <= 0:
            raise SystemExit("--days must be a positive whole number")
        if bits is not None and bits not in (2048, 3072, 4096):
            raise SystemExit("--bits must be 2048, 3072 or 4096")
        alg = _str(args.get("alg")) or ("ml-kem-768" if encryption else "rsa")
        try:
            if encryption:
                if alg not in ENCRYPTION_KEY_ALGS:
                    raise SystemExit(f"--alg must be one of {', '.join(ENCRYPTION_KEY_ALGS)}")
                if not _str(args.get("signing-key")) or not _str(args.get("signing-cert")):
                    raise SystemExit(f"generate-encryption-keys needs --config, or --signing-key and --signing-cert\n\n{USAGE}")
                with open(args["signing-key"], encoding="utf-8") as handle:
                    signing_key = handle.read()
                with open(args["signing-cert"], encoding="utf-8") as handle:
                    signing_cert = load_certificate(handle.read())
                common = _str(args.get("cn")) or "saml2-sp service provider encryption"
                pair = create_encryption_key_pair(alg, common, signing_key, signing_cert, days or 1095,
                                                  SP_ORGANIZATION, paths["entity_id"])
                paths["common_name"] = common
            else:
                if alg not in SIGNING_KEY_ALGS:
                    raise SystemExit(f"--alg must be one of {', '.join(SIGNING_KEY_ALGS)}")
                pair = create_signing_key_pair(alg, paths["common_name"], days or 1095, SP_ORGANIZATION,
                                               paths["entity_id"], bits or 3072)
        except ValueError as err:
            raise SystemExit(str(err)) from err
        _write(paths["key"], pair.private_key_pem, 0o600)
        _write(paths["cert"], pair.certificate_pem, 0o644)
        print(f"Wrote the private key  {paths['key']} (mode 600, {alg})")
        print(f"Wrote the certificate  {paths['cert']}")
        print(f"  subject   CN={paths['common_name']}, O={SP_ORGANIZATION}")
        if paths["entity_id"]:
            print(f"  URI SAN   {paths['entity_id']}")
        print(f"  valid to  {pair.valid_to}")
        print(f"  sha256    {pair.fingerprint256}")
        return
    if command == "metadata":
        config_path = _str(args.get("config"))
        if not config_path:
            raise SystemExit(f"metadata needs --config\n\n{USAGE}")
        with open(config_path, encoding="utf-8") as handle:
            raw = json.load(handle)
        raw.pop("idpCa", None)
        # The metadata carries the SAML key pair only. The receiver's own TLS
        # client identity (ssf.clientCertificate / ssf.clientKey) is not needed,
        # and may not exist yet: the install script writes the metadata before
        # the realm issues it.
        raw.pop("ssf", None)
        if _str(args.get("entity-id")):
            raw["entityId"] = args["entity-id"]
        if _str(args.get("acs-url")):
            raw["acsUrl"] = args["acs-url"]
        xml = ServiceProvider(resolve_config(raw, os.path.dirname(os.path.abspath(config_path))), None).metadata()
        target = _str(args.get("out"))
        if target:
            os.makedirs(os.path.dirname(os.path.abspath(target)) or ".", exist_ok=True)
            with open(target, "w", encoding="utf-8") as handle:
                handle.write(xml)
            print(f"Wrote the service provider metadata to {os.path.abspath(target)}")
        else:
            sys.stdout.write(xml)
        return
    raise SystemExit(f"unknown command {command}\n\n{USAGE}")


if __name__ == "__main__":
    try:
        main()
    except SystemExit as err:
        if err.code not in (None, 0):
            sys.stderr.write(f"{err.code if isinstance(err.code, str) else err}\n")
            raise SystemExit(1) from err
        raise
