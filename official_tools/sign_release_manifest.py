#!/usr/bin/env python3
# Copyright (c) 2026 POPOPX (popopx.chat)
# SPDX-License-Identifier: AGPL-3.0-only
"""Build, sign and verify ``release-manifest.json`` — the official signing side.

    python3 official_tools/sign_release_manifest.py keygen --out release-signing.key
    python3 official_tools/sign_release_manifest.py build \\
        --version 1.3.0 --tag v1.3.0 --commit-sha <40hex> \\
        --artifact dist/popopx-service-suite-1.3.0.tar.gz \\
        --url https://github.com/<repo>/releases/download/v1.3.0/<file> \\
        --out release-manifest.json
    python3 official_tools/sign_release_manifest.py sign \\
        --key-file release-signing.key --manifest release-manifest.json
    python3 official_tools/sign_release_manifest.py verify \\
        --manifest release-manifest.json --signature release-manifest.json.sig \\
        --public-key <base64>
    python3 official_tools/sign_release_manifest.py self-test

The manifest is signed as the file's raw bytes (detached ``.sig``), so rewriting
even one byte means re-signing — that is the property the updater relies on.
The private key never exists in this repository: ``keygen`` prints the public
key to embed in ``gateway/updater/manifest.py`` (or publish for a mirror), and
the private half is stored as the ``POPOPX_RELEASE_SIGNING_KEY`` repository
secret. ``sign`` accepts that secret's text either as a file or via
``--key-stdin``.

Exit status: 0 success, 1 refusal or verification failure, 2 usage errors.
"""

from __future__ import annotations

import argparse
import base64
import binascii
import hashlib
import json
import os
import sys
import time
from pathlib import Path
from typing import List, Optional, Tuple

REPO_ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO_ROOT / "gateway"))

from commerce import ed25519  # noqa: E402
from updater.manifest import (  # noqa: E402
    MANIFEST_FORMAT,
    PRODUCT,
    MANIFEST_FILENAME,
    SIGNATURE_SUFFIX,
    decode_signature,
    load_public_key,
    validate_manifest,
    verify_manifest,
)


def _decode_secret(text: str) -> bytes:
    """A 32-byte Ed25519 seed from (URL-safe) base64 or hex text."""
    candidate = "".join(str(text or "").split())
    if not candidate:
        raise ValueError("the private key is empty")
    readings = []
    padded = candidate + "=" * (-len(candidate) % 4)
    for reader in (
        lambda: base64.b64decode(padded, validate=True),
        lambda: base64.b64decode(padded, altchars=b"-_", validate=True),
        lambda: bytes.fromhex(candidate),
    ):
        try:
            readings.append(reader())
        except (binascii.Error, ValueError):
            continue
    for decoded in readings:
        if len(decoded) == 32:
            return decoded
    raise ValueError("the private key must decode to exactly 32 bytes")


def _read_key_file(path: Path) -> bytes:
    return _decode_secret(path.read_text(encoding="utf-8"))


def _public_text(public: bytes) -> str:
    return ed25519.b64encode(public)


def _build_manifest(args: argparse.Namespace) -> bytes:
    artifact = Path(args.artifact)
    if not artifact.is_file():
        raise ValueError("artifact %s does not exist" % artifact)
    payload = artifact.read_bytes()
    if args.min_schema_version == "auto":
        from app.database import SCHEMA_VERSION  # noqa: WPS433 — deliberate late import

        min_schema = int(SCHEMA_VERSION)
    else:
        min_schema = int(args.min_schema_version)
    document = {
        "format": MANIFEST_FORMAT,
        "product": PRODUCT,
        "version": args.version,
        "tag": args.tag,
        "commit_sha": args.commit_sha,
        "min_schema_version": min_schema,
        "security_patch": bool(args.security_patch),
        "published_at": args.published_at,
        "artifacts": [{
            "platform": args.platform,
            "url": args.url,
            "sha256": hashlib.sha256(payload).hexdigest(),
            "size": len(payload),
        }],
    }
    raw = (json.dumps(document, indent=2, ensure_ascii=False) + "\n").encode("utf-8")
    validate_manifest(json.loads(raw.decode("utf-8")))  # refuse to sign garbage
    return raw


def _cmd_keygen(args: argparse.Namespace) -> int:
    secret = os.urandom(32)
    public = ed25519.public_key(secret)
    out = Path(args.out)
    if out.exists():
        sys.stderr.write("refusing to overwrite %s — move it away first\n" % out)
        return 1
    fd = os.open(str(out), os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
    try:
        os.write(fd, (ed25519.b64encode(secret) + "\n").encode("ascii"))
    finally:
        os.close(fd)
    sys.stdout.write("private key : %s (mode 0600; store as the POPOPX_RELEASE_SIGNING_KEY secret)\n" % out)
    sys.stdout.write("public key  : %s\n" % _public_text(public))
    sys.stdout.write("fingerprint : %s\n" % hashlib.sha256(public).hexdigest())
    return 0


def _cmd_build(args: argparse.Namespace) -> int:
    raw = _build_manifest(args)
    Path(args.out).write_bytes(raw)
    manifest = validate_manifest(json.loads(raw.decode("utf-8")))
    sys.stdout.write("manifest written: %s (%d bytes)\n" % (args.out, len(raw)))
    sys.stdout.write("version %s · tag %s · security_patch=%s · min_schema=%d\n"
                     % (manifest.version, manifest.tag,
                        "true" if manifest.security_patch else "false",
                        manifest.min_schema_version))
    for item in manifest.artifacts:
        sys.stdout.write("artifact %s %d bytes sha256=%s\n"
                         % (item.platform, item.size, item.sha256))
    return 0


def _cmd_sign(args: argparse.Namespace) -> int:
    secret = (_decode_secret(sys.stdin.read()) if args.key_stdin
              else _read_key_file(Path(args.key_file)))
    raw = Path(args.manifest).read_bytes()
    validate_manifest(json.loads(raw.decode("utf-8")))
    signature = ed25519.sign(secret, raw)
    signature_path = Path(args.signature) if args.signature \
        else Path(args.manifest + SIGNATURE_SUFFIX)
    signature_path.write_text(ed25519.b64encode(signature) + "\n", encoding="ascii")
    sys.stdout.write("signature written: %s (key fingerprint %s)\n"
                     % (signature_path, hashlib.sha256(ed25519.public_key(secret)).hexdigest()))
    return 0


def _cmd_verify(args: argparse.Namespace) -> int:
    raw = Path(args.manifest).read_bytes()
    signature = decode_signature(Path(args.signature).read_bytes())
    public = load_public_key(args.public_key or "")
    manifest = verify_manifest(raw, signature, public)
    sys.stdout.write("signature verified (key fingerprint %s)\n"
                     % hashlib.sha256(public).hexdigest())
    sys.stdout.write("version %s · tag %s · commit %s · security_patch=%s · min_schema=%d\n"
                     % (manifest.version, manifest.tag, manifest.commit_sha,
                        "true" if manifest.security_patch else "false",
                        manifest.min_schema_version))
    for item in manifest.artifacts:
        sys.stdout.write("artifact %s %d bytes sha256=%s\n"
                         % (item.platform, item.size, item.sha256))
    return 0


def _cmd_self_test(_args: argparse.Namespace) -> int:
    checks = 0

    def check(name: str, condition: bool) -> None:
        nonlocal checks
        if not condition:
            raise AssertionError("sign_release_manifest self-test failed: %s" % name)
        checks += 1

    import tempfile

    secret = hashlib.sha256(b"release-manifest-self-test").digest()
    public = ed25519.public_key(secret)
    with tempfile.TemporaryDirectory(prefix="release-manifest-") as tmp:
        tmp_path = Path(tmp)
        artifact = tmp_path / "payload.tar.gz"
        artifact.write_bytes(b"payload bytes")
        args = argparse.Namespace(
            version="1.2.3", tag="v1.2.3", commit_sha="0" * 40,
            security_patch=True, published_at="2026-12-12T00:00:00Z",
            min_schema_version="auto", platform="any",
            artifact=str(artifact), url="https://example.test/payload.tar.gz",
            out=str(tmp_path / MANIFEST_FILENAME))
        raw = _build_manifest(args)
        manifest = validate_manifest(json.loads(raw.decode("utf-8")))
        check("the_built_manifest_carries_the_artifact_digest",
              manifest.artifacts[0].sha256 == hashlib.sha256(b"payload bytes").hexdigest())
        signature = ed25519.sign(secret, raw)
        verified = verify_manifest(raw, signature, public)
        check("a_signed_manifest_verifies", verified.version == "1.2.3")
        other = ed25519.public_key(hashlib.sha256(b"other-key").digest())
        try:
            verify_manifest(raw, signature, other)
            raise AssertionError("sign_release_manifest self-test failed: a forged key verified")
        except ValueError:
            checks += 1
        try:
            verify_manifest(raw + b" ", signature, public)
            raise AssertionError("sign_release_manifest self-test failed: a rewritten manifest verified")
        except ValueError:
            checks += 1
    check("the_secret_decoder_reads_urlsafe_base64",
          _decode_secret(ed25519.b64encode(secret)) == secret)
    check("the_secret_decoder_reads_hex", _decode_secret(secret.hex()) == secret)
    sys.stdout.write("sign_release_manifest: %d checks passed\n" % checks)
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="sign_release_manifest.py",
        description="Build, sign and verify the release manifest the updater consumes.",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    keygen = sub.add_parser("keygen", help="generate a signing key (private stays offline)")
    keygen.add_argument("--out", default="release-signing.key")
    keygen.set_defaults(func=_cmd_keygen)

    build = sub.add_parser("build", help="write an unsigned release-manifest.json")
    build.add_argument("--version", required=True, help="MAJOR.MINOR.PATCH")
    build.add_argument("--tag", required=True)
    build.add_argument("--commit-sha", required=True)
    build.add_argument("--published-at", default=None,
                       help="UTC timestamp (default: now)")
    build.add_argument("--security-patch", action="store_true")
    build.add_argument("--min-schema-version", default="auto",
                       help="database schema floor; 'auto' reads SCHEMA_VERSION")
    build.add_argument("--artifact", required=True, help="local artifact file")
    build.add_argument("--url", required=True, help="its public download URL")
    build.add_argument("--platform", default="any")
    build.add_argument("--out", default=MANIFEST_FILENAME)
    build.set_defaults(func=_cmd_build)

    sign = sub.add_parser("sign", help="write the detached .sig for a manifest")
    sign.add_argument("--key-file", default="release-signing.key")
    sign.add_argument("--key-stdin", action="store_true",
                      help="read the key text from stdin (CI secret)")
    sign.add_argument("--manifest", default=MANIFEST_FILENAME)
    sign.add_argument("--signature", default=None,
                      help="signature path (default: <manifest>.sig)")
    sign.set_defaults(func=_cmd_sign)

    verify = sub.add_parser("verify", help="verify a manifest against a public key")
    verify.add_argument("--manifest", default=MANIFEST_FILENAME)
    verify.add_argument("--signature", default=MANIFEST_FILENAME + SIGNATURE_SUFFIX)
    verify.add_argument("--public-key", default=None,
                        help="verifying key (default: the built-in official key)")
    verify.set_defaults(func=_cmd_verify)

    test = sub.add_parser("self-test", help="offline roundtrip, forgery and tamper checks")
    test.set_defaults(func=_cmd_self_test)
    return parser


def main(argv: Optional[List[str]] = None) -> int:
    args = build_parser().parse_args(argv)
    if getattr(args, "published_at", "missing") is None:
        args.published_at = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
    try:
        return int(args.func(args))
    except ValueError as exc:
        sys.stderr.write("refused: %s\n" % exc)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
