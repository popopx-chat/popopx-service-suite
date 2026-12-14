# Copyright (c) 2026 POPOPX (popopx.chat)
# SPDX-License-Identifier: AGPL-3.0-only
"""Keyword auto-reply — the CLI bot's first line of defense.

A follower types 商城 / 预约 / 订单 (or whatever the merchant configured) and
gets an answer without anyone watching the console. Two rule shapes:

* ``business_target`` (``store``/``booking``/``orders``) — answered with the
  customer's own signed business cards. The card payload is built one layer
  up (the gateway owns the business suite); this module only decides *which*
  rule fires.
* ``reply_text`` — a plain chat sentence, sent as-is.

Matching is deliberately small and predictable: exact matches win over
contained matches, then priority, then rule id — no scoring, no fuzzy
substring surprises. The table is replaced atomically from the console, and
disabling is a column so a rule survives the toggle.

The welcome line is not a rule: ``gateway.welcome_text`` already exists and
fires on accept; :meth:`AutoReplyService.seed_defaults` seeds a default only
when nothing was ever configured, so an operator who set their own welcome
never has it overwritten.
"""

from __future__ import annotations

import json
import secrets
from typing import Any, Callable, Dict, List, Optional

from app.database import Database, now_ms

__all__ = [
    "AUTO_REPLY_ENABLED_SETTING",
    "MAX_KEYWORD_CHARS",
    "MAX_KEYWORDS",
    "MAX_REPLY_CHARS",
    "MAX_RULES",
    "AutoReplyService",
    "DEFAULT_WELCOME_TEXT",
    "UNBOUND_GUIDANCE_TEXT",
    "self_test",
]

AUTO_REPLY_ENABLED_SETTING = "gateway.auto_reply_enabled"

MAX_RULES = 30
MAX_KEYWORDS = 10
MAX_KEYWORD_CHARS = 40
MAX_REPLY_CHARS = 1000

BUSINESS_TARGETS = ("", "store", "booking", "orders")

DEFAULT_WELCOME_TEXT = "欢迎光临！回复「商城」「预约」「订单」查看服务，或直接留言，我们会尽快回复。"

#: What a business keyword answers when the follower never redeemed a
#: merchant's connect card (or the connection was revoked): the one sentence
#: that tells them how to get the real answer, without leaking anything.
UNBOUND_GUIDANCE_TEXT = "你还没有连接商家服务。请扫描商家提供的连接二维码，或点击商家发送的连接卡片完成连接后再试。"


class AutoReplyError(ValueError):
    def __init__(self, code: str, message: str) -> None:
        super().__init__(message)
        self.code = code


class AutoReplyService:
    def __init__(self, db: Database, *, clock: Callable[[], int] = now_ms) -> None:
        self.db = db
        self.clock = clock

    # ── the switch ──────────────────────────────────────────────────────────

    def enabled(self) -> bool:
        stored = self.db.get_setting(AUTO_REPLY_ENABLED_SETTING)
        if stored is None:
            return True  # out-of-the-box behavior; documented and console-toggleable
        return bool(stored)

    def set_enabled(self, value: bool) -> bool:
        self.db.set_setting(AUTO_REPLY_ENABLED_SETTING, bool(value))
        return self.enabled()

    # ── rules ───────────────────────────────────────────────────────────────

    def rules(self) -> List[Dict[str, Any]]:
        rows = self.db.query(
            "SELECT * FROM auto_reply_rules ORDER BY priority, rule_id")
        return [self._rule(row) for row in rows]

    def replace(self, rules: Any) -> List[Dict[str, Any]]:
        """Validate and atomically swap the rule table (console PUT)."""
        if not isinstance(rules, list) or len(rules) > MAX_RULES:
            raise AutoReplyError("invalid_rules", "rules must be a list of at most %d" % MAX_RULES)
        normalized: List[Dict[str, Any]] = []
        for index, raw in enumerate(rules):
            if not isinstance(raw, dict):
                raise AutoReplyError("invalid_rules", "rule #%d is not an object" % (index + 1))
            keywords = raw.get("keywords")
            if not isinstance(keywords, list) or not keywords:
                raise AutoReplyError("invalid_rules", "rule #%d needs a non-empty keywords list" % (index + 1))
            cleaned: List[str] = []
            for keyword in keywords[:MAX_KEYWORDS]:
                text = str(keyword or "").strip()
                if not text or len(text) > MAX_KEYWORD_CHARS:
                    raise AutoReplyError(
                        "invalid_rules",
                        "rule #%d has a keyword outside 1..%d characters" % (index + 1, MAX_KEYWORD_CHARS))
                cleaned.append(text)
            mode = str(raw.get("match_mode") or "exact")
            if mode not in ("exact", "contains"):
                raise AutoReplyError("invalid_rules", "rule #%d match_mode must be exact or contains" % (index + 1))
            target = str(raw.get("business_target") or "")
            if target not in BUSINESS_TARGETS:
                raise AutoReplyError("invalid_rules", "rule #%d business_target is not one of %s"
                                     % (index + 1, "/".join(t for t in BUSINESS_TARGETS if t)))
            reply = str(raw.get("reply_text") or "").strip()
            if len(reply) > MAX_REPLY_CHARS:
                raise AutoReplyError("invalid_rules", "rule #%d reply_text exceeds %d characters"
                                     % (index + 1, MAX_REPLY_CHARS))
            if not target and not reply:
                raise AutoReplyError("invalid_rules", "rule #%d has neither a business_target nor a reply_text"
                                     % (index + 1))
            try:
                priority = int(raw.get("priority", 100))
            except (TypeError, ValueError):
                raise AutoReplyError("invalid_rules", "rule #%d priority is not an integer" % (index + 1))
            normalized.append({
                "rule_id": str(raw.get("rule_id") or ("ar_" + secrets.token_hex(6))),
                "priority": priority,
                "match_mode": mode,
                "keywords": cleaned,
                "reply_text": reply,
                "business_target": target,
                "enabled": bool(raw.get("enabled", True)),
            })
        ts = self.clock()
        with self.db.transaction() as conn:
            conn.execute("DELETE FROM auto_reply_rules")
            for rule in normalized:
                conn.execute(
                    "INSERT INTO auto_reply_rules (rule_id, priority, match_mode,"
                    " keywords_json, reply_text, business_target, enabled,"
                    " created_at_ms, updated_at_ms) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
                    (rule["rule_id"], rule["priority"], rule["match_mode"],
                     json.dumps(rule["keywords"], ensure_ascii=False),
                     rule["reply_text"], rule["business_target"],
                     1 if rule["enabled"] else 0, ts, ts),
                )
        return self.rules()

    def seed_defaults(self) -> int:
        """Insert the out-of-the-box rules once; never touch existing rows."""
        if self.db.scalar("SELECT COUNT(*) FROM auto_reply_rules", default=0):
            return 0
        defaults = [
            {"keywords": ["商城", "商品", "店铺", "买东西"], "business_target": "store", "priority": 10},
            {"keywords": ["预约"], "business_target": "booking", "priority": 11},
            {"keywords": ["订单", "我的订单"], "business_target": "orders", "priority": 12},
            {"keywords": ["帮助", "help", "菜单"],
             "reply_text": DEFAULT_WELCOME_TEXT, "priority": 50},
        ]
        self.replace(defaults)
        return len(defaults)

    # ── matching ────────────────────────────────────────────────────────────

    def match(self, text: str) -> Optional[Dict[str, Any]]:
        if not self.enabled():
            return None
        needle = str(text or "").strip()
        if not needle:
            return None
        rules = [rule for rule in self.rules() if rule["enabled"]]
        for mode in ("exact", "contains"):
            for rule in rules:
                if rule["match_mode"] != mode:
                    continue
                for keyword in rule["keywords"]:
                    if (needle == keyword) if mode == "exact" else (keyword in needle):
                        return rule
        return None

    @staticmethod
    def _rule(row: Any) -> Dict[str, Any]:
        try:
            keywords = json.loads(row["keywords_json"] or "[]")
        except ValueError:
            keywords = []
        return {
            "rule_id": str(row["rule_id"]),
            "priority": int(row["priority"]),
            "match_mode": str(row["match_mode"]),
            "keywords": [str(k) for k in keywords if isinstance(k, str)],
            "reply_text": str(row["reply_text"]),
            "business_target": str(row["business_target"]),
            "enabled": bool(row["enabled"]),
        }


# ────────────────────────────────── self-test ───────────────────────────────


def self_test() -> List[str]:
    import tempfile
    from pathlib import Path

    checks: List[str] = []

    def check(name: str, condition: bool) -> None:
        if not condition:
            raise AssertionError(name)
        checks.append(name)

    def refuses(name: str, call: Callable[[], Any]) -> None:
        try:
            call()
        except AutoReplyError:
            checks.append(name)
            return
        raise AssertionError(name + " did not raise")

    with tempfile.TemporaryDirectory() as tmp:
        db = Database(Path(tmp) / "auto-reply.db")
        service = AutoReplyService(db, clock=lambda: 1_700_000_000_000)

        checks.append("nothing_matches_before_any_rule_exists")
        assert service.match("商城") is None

        seeded = service.seed_defaults()
        check("first_boot_seeds_the_business_menu_rules", seeded == 4)
        assert service.seed_defaults() == 0

        rule = service.match("商城")
        check("a_seeded_keyword_answers_with_the_store_target",
              rule is not None and rule["business_target"] == "store")
        assert service.match(" 订单 ")["business_target"] == "orders"

        checks.append("the_toggle_disables_matching_without_deleting_rules")
        service.set_enabled(False)
        assert service.match("商城") is None and len(service.rules()) == 4
        service.set_enabled(True)
        assert service.match("商城") is not None

        checks.append("exact_beats_contains_and_priority_breaks_ties")
        service.replace([
            {"keywords": ["vip"], "reply_text": "Hi VIP", "match_mode": "contains", "priority": 1},
            {"keywords": ["vip"], "reply_text": "Exact VIP", "match_mode": "exact", "priority": 99},
            {"keywords": ["vip"], "reply_text": "Second contains", "match_mode": "contains", "priority": 2},
        ])
        assert service.match("vip")["reply_text"] == "Exact VIP"
        assert service.match("我是vip客户")["reply_text"] == "Hi VIP"

        checks.append("a_disabled_rule_is_skipped")
        service.replace([
            {"keywords": ["x"], "reply_text": "off", "enabled": False},
            {"keywords": ["x"], "reply_text": "on", "priority": 5},
        ])
        assert service.match("x")["reply_text"] == "on"

        refuses("an_empty_rule_list_entry_is_refused", lambda: service.replace([{}]))
        refuses("a_rule_with_no_answer_is_refused",
                lambda: service.replace([{"keywords": ["a"]}]))
        refuses("an_unknown_business_target_is_refused",
                lambda: service.replace([{"keywords": ["a"], "business_target": "erp"}]))
        refuses("a_non_list_payload_is_refused", lambda: service.replace({"keywords": ["a"]}))
        refuses("an_over_long_keyword_is_refused",
                lambda: service.replace([{"keywords": ["x" * (MAX_KEYWORD_CHARS + 1)], "reply_text": "a"}]))

        checks.append("the_default_welcome_mentions_the_three_commands")
        assert all(word in DEFAULT_WELCOME_TEXT for word in ("商城", "预约", "订单"))

    return checks
