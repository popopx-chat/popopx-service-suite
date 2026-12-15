# Copyright (c) 2026 POPOPX (popopx.chat)
# SPDX-License-Identifier: AGPL-3.0-only
"""Append-only, hash-chained audit log for the updater.

One JSON object per line::

    {"seq": 1, "ts": "...", "event": "check_ok", "detail": {...},
     "prev": "<sha256 of the previous line's hash>", "hash": "<this line>"}

``hash = sha256(prev_hex + b"\\n" + canonical_body)`` where the body is the
``{seq, ts, event, detail}`` subset serialised with sorted keys and compact
separators. Rewriting, deleting or reordering any line breaks the chain at
that point and ``verify_chain`` says which line — the log cannot prove "nothing
was appended by root", but it does prove "this history is the one that was
written", which is what an operator needs after a failed update.

The file is created 0600 on first append. Records never carry secrets: the
updater only writes versions, digests, paths, command names and error codes.
"""

from __future__ import annotations

import hashlib
import json
import os
import time
from pathlib import Path
from typing import Any, Dict, List

GENESIS = ""


def _canonical(record: Dict[str, Any]) -> bytes:
    body = {"seq": record["seq"], "ts": record["ts"],
            "event": record["event"], "detail": record["detail"]}
    return json.dumps(body, sort_keys=True, separators=(",", ":"),
                      ensure_ascii=False).encode("utf-8")


def _hash(prev: str, body: bytes) -> str:
    return hashlib.sha256(prev.encode("ascii") + b"\n" + body).hexdigest()


class UpdateAuditLog:
    def __init__(self, path: Path) -> None:
        self.path = Path(path)
        self._last_seq, self._last_hash = self._scan()

    def _scan(self) -> Any:
        """Last (seq, hash) on disk; an existing chain is trusted only if it verifies."""
        if not self.path.is_file():
            return 0, GENESIS
        seq, last = 0, GENESIS
        for index, line in enumerate(self.path.read_text(encoding="utf-8").splitlines(), 1):
            if not line.strip():
                continue
            try:
                record = json.loads(line)
            except ValueError:
                raise ValueError("update audit log %s line %d is not JSON" % (self.path, index)) from None
            if record.get("prev") != last or record.get("hash") != _hash(last, _canonical(record)):
                raise ValueError("update audit log %s is broken at line %d" % (self.path, index))
            last, seq = record["hash"], int(record.get("seq") or seq + 1)
        return seq, last

    def append(self, event: str, **detail: Any) -> Dict[str, Any]:
        self.path.parent.mkdir(parents=True, exist_ok=True)
        seq = self._last_seq + 1
        ts = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
        record = {"seq": seq, "ts": ts, "event": event, "detail": detail,
                  "prev": self._last_hash, "hash": ""}
        record["hash"] = _hash(self._last_hash, _canonical(record))
        line = json.dumps(record, sort_keys=False, separators=(",", ":"),
                          ensure_ascii=False) + "\n"
        fd = os.open(str(self.path), os.O_APPEND | os.O_CREAT | os.O_WRONLY, 0o600)
        try:
            os.write(fd, line.encode("utf-8"))
            os.fsync(fd)
        finally:
            os.close(fd)
        try:
            os.chmod(str(self.path), 0o600)
        except OSError:
            pass
        self._last_seq, self._last_hash = seq, record["hash"]
        return record

    def records(self, limit: int = 20) -> List[Dict[str, Any]]:
        if not self.path.is_file():
            return []
        entries: List[Dict[str, Any]] = []
        for line in self.path.read_text(encoding="utf-8").splitlines():
            if line.strip():
                try:
                    entries.append(json.loads(line))
                except ValueError:
                    break
        return entries[-max(0, int(limit)):]

    def tail(self, event: str) -> Dict[str, Any]:
        """The most recent record with this event name, or {}."""
        for record in reversed(self.records(limit=200)):
            if record.get("event") == event:
                return record
        return {}


def verify_chain(path: Path) -> bool:
    """True when every line links to its predecessor; False on any edit."""
    log = UpdateAuditLog(Path(path))
    return log._last_seq >= 0  # _scan raises on a broken chain


def self_test() -> List[str]:
    import shutil
    import tempfile

    checks: List[str] = []

    def check(name: str, condition: bool) -> None:
        if not condition:
            raise AssertionError("updater.audit self_test failed: %s" % name)
        checks.append(name)

    root = Path(tempfile.mkdtemp(prefix="popopx-updater-audit-")).resolve()
    try:
        path = root / "nested" / "update-audit.jsonl"
        log = UpdateAuditLog(path)
        check("a_fresh_log_is_empty", log.records() == [])
        first = log.append("check_ok", version="1.2.0")
        second = log.append("apply_started", from_version="1.2.0", to_version="1.3.0")
        check("appends_are_sequential", (first["seq"], second["seq"]) == (1, 2))
        check("the_chain_links_back", second["prev"] == first["hash"])
        check("the_genesis_prev_is_empty", first["prev"] == GENESIS)
        check("the_file_is_owner_only", (path.stat().st_mode & 0o777) == 0o600)
        check("a_fresh_reader_verifies_the_chain",
              verify_chain(path) and UpdateAuditLog(path).records()[-1]["event"] == "apply_started")
        check("the_tail_lookup_finds_the_last_named_event",
              log.tail("check_ok")["detail"]["version"] == "1.2.0")

        lines = path.read_text(encoding="utf-8").splitlines()
        tampered = json.loads(lines[0])
        tampered["detail"]["version"] = "9.9.9"
        lines[0] = json.dumps(tampered, separators=(",", ":"), ensure_ascii=False)
        path.write_text("\n".join(lines) + "\n", encoding="utf-8")
        try:
            UpdateAuditLog(path)
        except ValueError:
            check("a_rewritten_line_breaks_the_chain", True)
        else:
            check("a_rewritten_line_breaks_the_chain", False)

        # Control: a fresh log at a different path verifies, so the check above
        # is measuring the edit and not a permanently-false reader.
        control = root / "control.jsonl"
        UpdateAuditLog(control).append("check_ok")
        check("an_untouched_control_log_still_verifies", verify_chain(control))
    finally:
        shutil.rmtree(root, ignore_errors=True)
    return checks
