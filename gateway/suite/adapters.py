# Copyright (c) 2026 POPOPX (popopx.chat)
# SPDX-License-Identifier: AGPL-3.0-only
"""Independent external adapters (S1) and their bounded supervisor (S9).

The gateway core works with none of the three optional adapters (``chat``,
``bot_studio``, ``mac_node``). Each adapter row is its own island: enabling,
breaking or revoking one says nothing about the others and nothing about the
core. ``health_snapshot()`` reports core health as a constant and never as a
fold over adapter rows — an optional module being offline is information
about that module, not a verdict on the gateway.

Failures are retried with bounded exponential backoff rather than a fixed
poll: ``base_backoff_ms * 2**(failure_count - 1)`` capped at
``max_backoff_ms``. A probe of an offline laptop adapter therefore costs one
request per minute at worst instead of one every three seconds forever.
Health degrades before it disconnects (``degraded`` below three consecutive
failures, ``disconnected`` at three or more), so one flaky probe is not
reported as an outage.

``revoked`` is terminal. An operator who revokes an adapter records intent;
only ``disabled`` may be re-enabled, and ``enable()`` resets the counters
because the operator is explicitly saying "try again from a clean slate".
"""

import urllib.request
from typing import Any, Callable, Dict, List, Optional

from app.database import Database, now_ms
from suite.errors import SuiteError

__all__ = ["AdapterSupervisor", "ADAPTER_IDS"]

ADAPTER_IDS = ("chat", "bot_studio", "mac_node")

_PROBE_TIMEOUT_S = 5.0
_DEGRADED_AFTER = 3
_ERROR_LIMIT = 200


def _urllib_probe(endpoint: str, timeout: float = _PROBE_TIMEOUT_S) -> bool:
    """Default prober: one GET, healthy on a 2xx/3xx answer.

    Only reached outside the self-test; every run of
    ``suite.adapters.self_test()`` injects a fake prober so the test never
    touches the network. ``urlopen`` raises on 4xx/5xx, which ``probe()``
    records as a failure with the exception text.
    """
    request = urllib.request.Request(endpoint, method="GET")
    with urllib.request.urlopen(request, timeout=timeout) as response:
        status = response.getcode()
        return status is not None and 200 <= int(status) < 400


class AdapterSupervisor:
    """Status, health and retry bookkeeping for the three optional adapters."""

    def __init__(self, db: Database, *, clock: Callable[[], int] = now_ms,
                 prober: Optional[Callable[..., bool]] = None,
                 base_backoff_ms: int = 3000, max_backoff_ms: int = 60000) -> None:
        self.db = db
        self.clock = clock
        self.prober = prober if prober is not None else _urllib_probe
        self.base_backoff_ms = int(base_backoff_ms)
        self.max_backoff_ms = int(max_backoff_ms)

    # ── rows ────────────────────────────────────────────────────────────────

    def ensure_defaults(self) -> List[Dict[str, Any]]:
        """Materialise the three fixed rows as ``disabled``/``unknown``.

        ``INSERT OR IGNORE``: calling this on every boot is the point, and a
        second call must never reset an adapter an operator configured.
        """
        ts = self.clock()
        with self.db.transaction() as conn:
            for adapter_id in ADAPTER_IDS:
                conn.execute(
                    "INSERT OR IGNORE INTO suite_adapters (adapter_id, endpoint, status,"
                    " health_status, failure_count, next_retry_ms, last_ok_ms, last_error,"
                    " updated_at_ms) VALUES (?, '', 'disabled', 'unknown', 0, 0, NULL, '', ?)",
                    (adapter_id, ts),
                )
        return self.rows()

    def rows(self) -> List[Dict[str, Any]]:
        return [dict(row) for row in self.db.query(
            "SELECT * FROM suite_adapters ORDER BY adapter_id"
        )]

    def get(self, adapter_id: str) -> Dict[str, Any]:
        row = self.db.query_one(
            "SELECT * FROM suite_adapters WHERE adapter_id = ?", (str(adapter_id or ""),)
        )
        if row is None:
            raise SuiteError(404, "adapter_unknown", "adapter %r is not known" % adapter_id)
        return dict(row)

    # ── lifecycle ───────────────────────────────────────────────────────────

    def enable(self, adapter_id: str) -> Dict[str, Any]:
        current = self.get(adapter_id)
        if current["status"] == "revoked":
            raise SuiteError(
                409, "adapter_revoked",
                "adapter %r is revoked and cannot be enabled again" % adapter_id,
            )
        ts = self.clock()
        with self.db.transaction() as conn:
            conn.execute(
                "UPDATE suite_adapters SET status = 'enabled', health_status = 'unknown',"
                " failure_count = 0, next_retry_ms = 0, last_error = '', updated_at_ms = ?"
                " WHERE adapter_id = ?",
                (ts, current["adapter_id"]),
            )
        return self.get(adapter_id)

    def disable(self, adapter_id: str) -> Dict[str, Any]:
        current = self.get(adapter_id)
        if current["status"] == "revoked":
            # Revoked is terminal: disabling must not make the row look
            # milder than the operator's decision. Idempotent read.
            return current
        ts = self.clock()
        with self.db.transaction() as conn:
            conn.execute(
                "UPDATE suite_adapters SET status = 'disabled', next_retry_ms = 0,"
                " updated_at_ms = ? WHERE adapter_id = ?",
                (ts, current["adapter_id"]),
            )
        return self.get(adapter_id)

    def revoke(self, adapter_id: str) -> Dict[str, Any]:
        current = self.get(adapter_id)
        if current["status"] == "revoked":
            return current
        ts = self.clock()
        with self.db.transaction() as conn:
            conn.execute(
                "UPDATE suite_adapters SET status = 'revoked', next_retry_ms = 0,"
                " updated_at_ms = ? WHERE adapter_id = ?",
                (ts, current["adapter_id"]),
            )
        return self.get(adapter_id)

    # ── health and retry ────────────────────────────────────────────────────

    def record_result(self, adapter_id: str, ok: bool, error: str = "") -> Dict[str, Any]:
        """Record one observation: a success clears the backoff, a failure deepens it."""
        current = self.get(adapter_id)
        ts = self.clock()
        if ok:
            with self.db.transaction() as conn:
                conn.execute(
                    "UPDATE suite_adapters SET failure_count = 0, health_status = 'healthy',"
                    " last_ok_ms = ?, last_error = '', next_retry_ms = 0, updated_at_ms = ?"
                    " WHERE adapter_id = ?",
                    (ts, ts, current["adapter_id"]),
                )
            return self.get(adapter_id)
        failures = int(current["failure_count"]) + 1
        delay = min(self.max_backoff_ms, self.base_backoff_ms * (2 ** (failures - 1)))
        health = "degraded" if failures < _DEGRADED_AFTER else "disconnected"
        with self.db.transaction() as conn:
            conn.execute(
                "UPDATE suite_adapters SET failure_count = ?, health_status = ?,"
                " next_retry_ms = ?, last_error = ?, updated_at_ms = ? WHERE adapter_id = ?",
                (failures, health, ts + delay, str(error or "")[:_ERROR_LIMIT],
                 ts, current["adapter_id"]),
            )
        return self.get(adapter_id)

    def probe_due(self, adapter_id: str) -> bool:
        row = self.get(adapter_id)
        return row["status"] == "enabled" and self.clock() >= int(row["next_retry_ms"])

    def probe(self, adapter_id: str) -> Dict[str, Any]:
        """Run one health probe now, respecting only the "is enabled" gate.

        ``probe_due()`` is the scheduler's question; ``probe()`` is the
        actuator's, and it does not silently skip a probe the scheduler asked
        for. An adapter with no endpoint fails honestly as ``no_endpoint``
        instead of dialling nothing.
        """
        row = self.get(adapter_id)
        if row["status"] != "enabled":
            raise SuiteError(
                409, "adapter_not_enabled",
                "adapter %r is %s; only an enabled adapter is probed"
                % (adapter_id, row["status"]),
            )
        endpoint = str(row["endpoint"] or "").strip()
        if not endpoint:
            return self.record_result(adapter_id, False, error="no_endpoint")
        try:
            ok = bool(self.prober(endpoint, timeout=_PROBE_TIMEOUT_S))
        except Exception as exc:  # a prober that raises is a failed probe
            return self.record_result(
                adapter_id, False, error=str(exc) or exc.__class__.__name__
            )
        return self.record_result(adapter_id, ok, error="" if ok else "probe_failed")

    # ── reporting ───────────────────────────────────────────────────────────

    def health_snapshot(self) -> Dict[str, Any]:
        """Core health is a constant; adapters are reported beside it, never folded in."""
        adapters: Dict[str, Any] = {}
        for row in self.rows():
            adapters[row["adapter_id"]] = {
                "status": row["status"],
                "health_status": row["health_status"],
                "failure_count": int(row["failure_count"]),
                "next_retry_ms": int(row["next_retry_ms"]),
                "last_ok_ms": row["last_ok_ms"],
            }
        return {"core": "healthy", "adapters": adapters}


# ───────────────────────────── self-test ─────────────────────────────


def self_test() -> List[str]:
    """Adapters 2.0: independent rows, terminal revocation, bounded backoff."""
    import tempfile
    from pathlib import Path

    checks: List[str] = []

    def check(name: str, condition: bool) -> None:
        if not condition:
            raise AssertionError("adapters self_test failed: %s" % name)
        checks.append(name)

    def refuses(name: str, code: str, call: Callable[[], Any]) -> None:
        try:
            call()
        except SuiteError as exc:
            if exc.code != code:
                raise AssertionError(
                    "adapters self_test failed: %s (got %s, wanted %s)"
                    % (name, exc.code, code)
                ) from None
            checks.append(name)
            return
        raise AssertionError("adapters self_test failed: %s did not raise" % name)

    with tempfile.TemporaryDirectory(prefix="popopx-suite-adapters-") as tmp:
        db = Database(Path(tmp) / "adapters.db")
        clock = [1_800_000_000_000]
        calls: List[Any] = []
        behavior = {"ok": True}

        def fake_prober(endpoint: str, timeout: float = 0.0) -> bool:
            calls.append((endpoint, timeout))
            return behavior["ok"]

        supervisor = AdapterSupervisor(
            db, clock=lambda: clock[0], prober=fake_prober,
            base_backoff_ms=3000, max_backoff_ms=60000,
        )
        try:
            first = supervisor.ensure_defaults()
            check("adapters.ensure_defaults_inserts_three",
                  [row["adapter_id"] for row in first]
                  == ["bot_studio", "chat", "mac_node"])
            supervisor.ensure_defaults()
            check("adapters.ensure_defaults_is_idempotent", len(supervisor.rows()) == 3)
            check("adapters.defaults_are_disabled_unknown",
                  all(row["status"] == "disabled" and row["health_status"] == "unknown"
                      and int(row["failure_count"]) == 0 for row in supervisor.rows()))

            # A failure while disabled still records; enable() must reset it.
            supervisor.record_result("chat", False, "warmup")
            chat = supervisor.enable("chat")
            check("adapters.enable_sets_enabled", chat["status"] == "enabled")
            check("adapters.enable_resets_state",
                  int(chat["failure_count"]) == 0 and chat["health_status"] == "unknown"
                  and int(chat["next_retry_ms"]) == 0 and chat["last_error"] == "")

            supervisor.enable("bot_studio")
            supervisor.enable("mac_node")
            touched = supervisor.disable("mac_node")
            bot = supervisor.get("bot_studio")
            check("adapters.disable_is_independent",
                  touched["status"] == "disabled" and bot["status"] == "enabled")
            check("adapters.mutations_stamp_updated_at",
                  int(touched["updated_at_ms"]) == clock[0])

            expected = (3000, 6000, 12000, 24000, 48000, 60000)
            for index, delay in enumerate(expected):
                error = "x" * 300 if index == 1 else "boom-%d" % index
                row = supervisor.record_result("chat", False, error)
                check("adapters.backoff_%d_ms" % delay,
                      int(row["next_retry_ms"]) - clock[0] == delay)
                if index == 0:
                    check("adapters.degraded_below_three",
                          row["health_status"] == "degraded")
                if index == 1:
                    check("adapters.last_error_trimmed", len(row["last_error"]) == 200)
                if index == 2:
                    check("adapters.disconnected_at_three",
                          row["health_status"] == "disconnected")

            check("adapters.probe_due_waits_for_retry",
                  supervisor.probe_due("chat") is False)
            clock[0] += 60_000
            check("adapters.probe_due_after_retry_time",
                  supervisor.probe_due("chat") is True)

            recovered = supervisor.record_result("chat", True)
            check("adapters.ok_resets_health",
                  recovered["health_status"] == "healthy"
                  and int(recovered["failure_count"]) == 0
                  and int(recovered["next_retry_ms"]) == 0)
            check("adapters.ok_records_last_ok",
                  int(recovered["last_ok_ms"]) == clock[0])

            empty = supervisor.probe("chat")
            check("adapters.empty_endpoint_fails_honestly",
                  empty["last_error"] == "no_endpoint"
                  and int(empty["failure_count"]) == 1
                  and empty["health_status"] == "degraded")

            db.execute(
                "UPDATE suite_adapters SET endpoint = ? WHERE adapter_id = 'chat'",
                ("https://adapter.example/health",),
            )
            behavior["ok"] = True
            healthy = supervisor.probe("chat")
            check("adapters.fake_prober_success_is_healthy",
                  healthy["health_status"] == "healthy"
                  and int(healthy["failure_count"]) == 0 and calls)
            check("adapters.probe_timeout_is_five_seconds",
                  calls[-1] == ("https://adapter.example/health", 5.0))

            behavior["ok"] = False
            degraded = supervisor.probe("chat")
            check("adapters.fake_prober_failure_degrades",
                  degraded["health_status"] == "degraded"
                  and degraded["last_error"] == "probe_failed")

            revoked = supervisor.revoke("mac_node")
            check("adapters.revoke_marks_revoked", revoked["status"] == "revoked")
            refuses("adapters.revoked_cannot_enable", "adapter_revoked",
                    lambda: supervisor.enable("mac_node"))
            check("adapters.revoke_is_terminal",
                  supervisor.disable("mac_node")["status"] == "revoked")
            refuses("adapters.unknown_get_is_404", "adapter_unknown",
                    lambda: supervisor.get("nope"))
            refuses("adapters.unknown_enable_is_404", "adapter_unknown",
                    lambda: supervisor.enable("nope"))

            supervisor.disable("bot_studio")
            supervisor.disable("chat")
            snapshot = supervisor.health_snapshot()
            check("adapters.snapshot_core_always_healthy", snapshot["core"] == "healthy")
            check("adapters.snapshot_lists_three_adapters",
                  set(snapshot["adapters"]) == set(ADAPTER_IDS)
                  and all(set(entry) == {"status", "health_status", "failure_count",
                                         "next_retry_ms", "last_ok_ms"}
                          for entry in snapshot["adapters"].values()))

            supervisor.ensure_defaults()
            check("adapters.ensure_defaults_preserves_state",
                  supervisor.get("mac_node")["status"] == "revoked"
                  and supervisor.get("chat")["status"] == "disabled")
        finally:
            db.close()

    return checks
