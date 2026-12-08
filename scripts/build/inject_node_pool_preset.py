#!/usr/bin/env python3
# Copyright (c) 2026 POPOPX (popopx.chat)
# SPDX-License-Identifier: AGPL-3.0-only
"""Build-time injector for the compiled node-pool preset.

The public build ships ``PRESET_BLOB`` in ``gateway/app/node_pool_preset.py``
with an ``example.invalid`` placeholder only. A private build replaces that
literal with a blob produced here:

    python3 scripts/build/inject_node_pool_preset.py \
        --smp 'smp://<PUBLIC_KEY>=@relay.example.com' \
        --xftp 'xftp://<PUBLIC_KEY>=@files.example.com:5224' > blob.txt

    python3 scripts/build/inject_node_pool_preset.py --smp ... --format python

With no arguments the script re-emits the public placeholder blob, so the
committed default stays reproducible. Values are validated and normalised by
``app.node_pool.parse_pool``/``encode_preset`` — the same parser the gateway
uses at boot — so an injected blob can never carry a pool the runtime refuses.

The blob is XOR+base64 packaging, not encryption: anyone holding the binary can
decode it. Never put credentials that are not already public in a preset; node
basic-auth in the URI grammar is not a secret store.

Exit codes: 0 = success, 1 = invalid input, 2 = usage error.  The blob goes to
stdout only; warnings and errors go to stderr so pipes stay clean.
"""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(REPO_ROOT / "gateway"))

from app.node_pool import NodePoolError  # noqa: E402
from app.node_pool_preset import PRESET_BLOB, PRESET_VERSION, decode_preset, encode_preset  # noqa: E402

#: The public default: both protocols, no usable host. Kept as literals so a
#: rebuild reproduces the committed PRESET_BLOB byte for byte.
DEFAULT_SMP = "smp://AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA@example.invalid"
DEFAULT_XFTP = "xftp://AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA@example.invalid"


def render_python(blob: str) -> str:
    return 'PRESET_BLOB = (\n    "%s"\n)\n' % blob


def _self_test() -> int:
    checks = []

    def check(name: str, condition: bool) -> None:
        checks.append((name, bool(condition)))

    check("the_public_default_round_trips", encode_preset(DEFAULT_SMP, DEFAULT_XFTP) == PRESET_BLOB)
    default = decode_preset(PRESET_BLOB)
    check("the_public_default_is_a_placeholder", default.placeholder and not default.usable)
    check("the_public_default_names_no_relay", "smp://" not in PRESET_BLOB and "example.invalid" not in PRESET_BLOB)

    key = "B" * 43
    smp = "smp://%s@relay1.example.com" % key
    xftp = "xftp://%s@files.example.com:5224" % key
    blob = encode_preset(smp, xftp)
    decoded = decode_preset(blob)
    check("an_injected_preset_decodes", decoded.error == "" and decoded.version == PRESET_VERSION)
    check("an_injected_preset_is_usable", decoded.usable and not decoded.placeholder)
    check("an_injected_preset_round_trips", decoded.smp == smp and decoded.xftp == xftp)
    check("the_blob_hides_the_hosts", "smp://" not in blob and "relay1.example.com" not in blob)
    check("the_python_rendering_wraps_the_blob", render_python(blob).startswith('PRESET_BLOB = (\n    "'))

    try:
        encode_preset(None, None)
        check("an_empty_preset_is_refused", False)
    except NodePoolError:
        check("an_empty_preset_is_refused", True)

    try:
        encode_preset("smp://nope", None)
        check("an_invalid_pool_is_refused", False)
    except NodePoolError:
        check("an_invalid_pool_is_refused", True)

    failed = [name for name, ok in checks if not ok]
    if failed:
        for name in failed:
            print("FAIL: %s" % name, file=sys.stderr)
        return 1
    print("self-test: %d checks passed" % len(checks))
    return 0


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(
        description="Encode a validated node-pool preset blob for a private build."
    )
    parser.add_argument("--smp", help="space-separated smp:// servers (default: the public placeholder)")
    parser.add_argument("--xftp", help="space-separated xftp:// servers (default: the public placeholder)")
    parser.add_argument(
        "--format",
        choices=("blob", "python"),
        default="blob",
        help="blob prints the base64 text; python prints a PRESET_BLOB assignment",
    )
    parser.add_argument("--out", help="write the output to this file instead of stdout")
    parser.add_argument("--self-test", action="store_true", help="check the encoder against fixtures")
    args = parser.parse_args(argv)

    if args.self_test:
        return _self_test()

    smp = args.smp if args.smp is not None else DEFAULT_SMP
    xftp = args.xftp if args.xftp is not None else DEFAULT_XFTP
    try:
        blob = encode_preset(smp or None, xftp or None)
    except NodePoolError as exc:
        print("refused: %s" % exc, file=sys.stderr)
        return 1

    decoded = decode_preset(blob)
    if decoded.error:
        print("refused: the encoder produced a blob the runtime would reject: %s" % decoded.error, file=sys.stderr)
        return 1
    if decoded.placeholder:
        print(
            "note: this blob is a placeholder (example.invalid) — usable network defaults require "
            "--smp/--xftp pointing at real relays",
            file=sys.stderr,
        )

    output = render_python(blob) if args.format == "python" else blob + "\n"
    if args.out:
        Path(args.out).write_text(output, encoding="utf-8")
        print("wrote %s (%d bytes)" % (args.out, len(output)), file=sys.stderr)
    else:
        sys.stdout.write(output)
    return 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except KeyboardInterrupt:
        sys.exit(130)
