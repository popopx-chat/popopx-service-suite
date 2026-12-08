#!/usr/bin/env python3
# Copyright (c) 2026 POPOPX (popopx.chat)
# SPDX-License-Identifier: AGPL-3.0-only
"""Compare a pip-audit JSON report against the recorded advisory baseline.

The gate fails only on advisories that are *new* relative to
``scripts/ci/advisory-baseline-<python>.json``. Entries present in both the baseline and
the live report are the explicitly accepted state of the dependency tier and
pass; baseline entries that no longer appear are reported as fixed so the
baseline can be tightened in the same change that fixes them.

Matching is by package name plus any identifier (pip-audit ``id`` or its
``aliases``), so a primary-ID switch from PYSEC- to GHSA- between runs does
not turn an accepted advisory into a phantom new one.

The audit target is the gateway's runtime dependency closure only. ``pip``,
``setuptools`` and ``wheel`` live in the venv as install tooling, are never
shipped to a merchant server, and their advisories would otherwise track the
runner image rather than this repository, so they are excluded by name.

Modes:
  --audit JSON --baseline JSON              compare and classify (exit 1 on new)
  --audit JSON --write JSON --tier-label X  write a baseline from the audit
                                            (for repo maintenance when the
                                            accepted state changes); the label
                                            names the target interpreter, e.g.
                                            "3.9" or "3.11", never a fixed tier
"""

from __future__ import annotations

import argparse
import datetime
import json
import sys

TOOLING = {"pip", "setuptools", "wheel"}


def fail(message: str) -> "NoReturn":  # type: ignore[name-defined]
    print("::error::%s" % message)
    sys.exit(2)


def load_audit(path: str) -> dict:
    try:
        with open(path, "r", encoding="utf-8") as handle:
            audit = json.load(handle)
    except (OSError, ValueError) as exc:
        fail("cannot read pip-audit report %s: %s" % (path, exc))
    raw = audit.get("dependencies")
    if not isinstance(raw, list) or not raw:
        # A report with no dependency list at all is a broken audit, not a
        # clean bill of health; a legitimately advisory-free closure still
        # lists every installed distribution.
        fail("pip-audit report %s has no dependencies list; treating as a broken audit" % path)
    findings = {}
    for dep in raw:
        name = str(dep.get("name") or "").lower()
        if not name or name in TOOLING:
            continue
        vulns = dep.get("vulns") or []
        if not vulns:
            continue
        entries = []
        for vuln in vulns:
            identifier = str(vuln.get("id") or "")
            if not identifier:
                fail("pip-audit entry for %s has no id; refusing to guess" % name)
            entries.append({
                "id": identifier,
                "aliases": sorted(str(alias) for alias in vuln.get("aliases") or []),
                "fixes": sorted(str(fix) for fix in vuln.get("fix_versions") or []),
            })
        findings[name] = {
            "version": str(dep.get("version") or ""),
            "advisories": entries,
        }
    return findings


def load_baseline(path: str) -> dict:
    try:
        with open(path, "r", encoding="utf-8") as handle:
            baseline = json.load(handle)
    except (OSError, ValueError) as exc:
        fail("cannot read baseline %s: %s" % (path, exc))
    packages = baseline.get("packages")
    if not isinstance(packages, dict):
        fail("baseline %s has no packages map" % path)
    # An empty map is the legitimate state of an advisory-clean tier: every
    # advisory-free pip-audit report compares to it and only NEW fails.
    return packages


def identifiers(entry: dict) -> "set[str]":
    return {entry["id"]} | set(entry.get("aliases") or [])


def package_identifier_set(entries: list) -> "set[str]":
    known = set()
    for entry in entries:
        known |= identifiers(entry)
    return known


def describe(pkg: str, version: str, entry: dict) -> str:
    alias = " ".join(a for a in entry.get("aliases") or [] if a.startswith(("CVE-", "GHSA-")))
    fixes = ",".join(entry.get("fixes") or []) or "none"
    parts = ["  %s %s %s" % (pkg, version, entry["id"])]
    if alias:
        parts.append("[%s]" % alias)
    parts.append("fix %s" % fixes)
    return " ".join(parts)


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--audit", required=True, help="pip-audit report (JSON)")
    parser.add_argument("--baseline", help="recorded baseline (JSON) to compare against")
    parser.add_argument("--write", help="write the audit as a baseline to this path")
    parser.add_argument("--tier-label", default="",
                        help="target interpreter of the audit (e.g. 3.9, 3.11); "
                             "required with --write")
    parser.add_argument("--generated-from", default="", help="free-form provenance for --write")
    args = parser.parse_args()

    if args.write and not args.tier_label:
        fail("--write requires --tier-label naming the target interpreter "
             "(for example --tier-label 3.11)")

    findings = load_audit(args.audit)

    if args.write:
        baseline = {
            "generated_from": args.generated_from,
            "generated_at": datetime.datetime.now(datetime.timezone.utc).strftime(
                "%Y-%m-%dT%H:%M:%SZ"),
            "note": (
                "Accepted advisory state for the Python %s dependency tier. "
                "A matching live report passes; only new advisories fail the gate. "
                "Regenerate with scripts/ci/advisory_check.py --write "
                "--tier-label %s together with the change that alters this state."
                % (args.tier_label, args.tier_label)
            ),
            "packages": findings,
        }
        with open(args.write, "w", encoding="utf-8") as handle:
            json.dump(baseline, handle, indent=2, sort_keys=True)
            handle.write("\n")
        print("baseline written to %s (%d packages, %d advisories)" % (
            args.write, len(findings),
            sum(len(item["advisories"]) for item in findings.values())))
        return 0

    if not args.baseline:
        fail("either --baseline or --write is required")
    baseline = load_baseline(args.baseline)

    existing, new = [], []
    for pkg in sorted(findings):
        current = findings[pkg]
        known = package_identifier_set((baseline.get(pkg) or {}).get("advisories") or [])
        for entry in current["advisories"]:
            target = existing if identifiers(entry) & known else new
            target.append((pkg, current["version"], entry))

    fixed = []
    for pkg in sorted(baseline):
        current_known = package_identifier_set(
            (findings.get(pkg) or {}).get("advisories") or [])
        for entry in (baseline[pkg] or {}).get("advisories") or []:
            if not (identifiers(entry).intersection(current_known)):
                fixed.append((pkg, str((baseline[pkg] or {}).get("version") or ""), entry))

    print("accepted advisories still present: %d" % len(existing))
    for pkg, version, entry in existing:
        print(describe(pkg, version, entry))
    print("fixed since baseline (tighten the baseline when merging): %d" % len(fixed))
    for pkg, version, entry in fixed:
        print(describe(pkg, version, entry))
    print("NEW advisories (the gate blocks until they are assessed): %d" % len(new))
    for pkg, version, entry in new:
        print(describe(pkg, version, entry))

    if new:
        print("::error::%d new advisories not present in the accepted baseline" % len(new))
        return 1
    print("no new advisories; accepted state unchanged")
    return 0


if __name__ == "__main__":
    sys.exit(main())
