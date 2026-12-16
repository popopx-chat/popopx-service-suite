# Copyright (c) 2026 POPOPX (popopx.chat)
# SPDX-License-Identifier: AGPL-3.0-only
"""SQLite persistence for the POPOPX service-account gateway.

Why SQLite and not a client/server database: this suite is meant to run on the
operator's own box, next to their own node, and the property that makes it worth
running there is that nothing leaves that box. A database that needs a
server is a second place secrets live and a second thing to secure. SQLite in
WAL mode handles the write rate of a service account — one writer at a time,
which is exactly the throughput of a single gateway process — with no
credentials to rotate.

Three decisions in here are load-bearing rather than stylistic:

1. **One connection per thread, created lazily.** FastAPI runs synchronous
   path operations on a threadpool, and a `sqlite3` connection is not safe to
   share across threads. :meth:`Database.connection` keeps a thread-local
   handle. The bridge, which lives on the event-loop thread, gets its own.
2. **``BEGIN IMMEDIATE`` for anything that reads-then-writes.** Balance
   mutation, voucher redemption and vote counting are all
   ``SELECT ... ; UPDATE`` pairs. Under the default deferred mode two such
   transactions can both read the old balance and one of them wins silently,
   which in a billing ledger is a customer who spent credits twice.
   :meth:`Database.transaction` takes the write lock up front and pays the
   serialisation cost deliberately.
3. **Foreign keys are on, and cascade is explicit.** ``PRAGMA foreign_keys``
   is off by default in SQLite, so the constraint that keeps a card from
   outliving its follower has to be switched on per connection — a per-
   connection setting, not a persistent one, so it belongs next to the connect
   call and not in the schema.

Nothing in this module knows what a compute credit is. Business rules live in
``billing_service.py``; this file owns the shape of the store and the safety of
the transaction.
"""

import os
import sqlite3
import threading
import time
from contextlib import contextmanager
from pathlib import Path
from typing import Any, Dict, Iterator, List, Optional, Sequence, Tuple

__all__ = ["Database", "now_ms", "SCHEMA_VERSION"]

#: Bumped when `_DDL` changes in a way an existing deployment must be told
#: about. Recorded in ``PRAGMA user_version``; see :meth:`Database._bootstrap`.
#: v2 widened the ``callbacks.status`` CHECK: the router writes `unmatched` (a
#: payload no handler claimed) and `error` (a handler that raised), and v1
#: rejected both, so those UPDATEs failed and the row stayed at `received`.
#: v3 gave ``catalog_services`` its review lifecycle: the old CHECK only knew
#: `active`/`removed`, so `draft`, `pending_review`, `approved`, `published`,
#: `rejected` and `suspended` were unrepresentable. `active` rows are migrated
#: to `published`, which is the same statement the old status made to a reader.
#: v4 added ``outbox.claimed_at_ms``: a row is moved to `in_flight` when the
#: drain claims it, and without a claim timestamp an `in_flight` row left by a
#: crashed process could never be told apart from one being worked on, so it
#: stayed orphaned forever. A v3 file gets the column added in place.
#: v6 adds ``runtime_config``: the sealed rows the admin console writes for
#: connector, alert and node-pool settings, plus a value-free audit trail. The
#: table is additive; no existing row is rewritten.
#: v7 adds the PAP v1 scheduler tables: ``pap_agents`` (the capability
#: registry), ``pap_tasks`` (one row per dispatched envelope) and
#: ``pap_replays`` (accepted nonces). All additive; no existing row changes.
#: v8 adds agent identity (``organizations``, ``agent_credentials``,
#: ``agent_grants``, ``agent_credential_audit``), the pull queue
#: (``pap_leases`` plus a ``leased`` state in ``pap_tasks``) and signed compute
#: approvals (``compute_approvals``). ``pap_agents`` gains transport, org,
#: display name and status columns; existing rows read as push/active.
#: v13 adds ``biz_customer_consents.revoked_reason``: a customer self-service
#: disconnect records on the consent row itself why it was revoked. Additive;
#: rows revoked before v13 read as ''.
#: v15 widens ``store_payment_config.provider`` to admit the zero-server
#: ``direct_address`` provider and adds the three plaintext fields it needs
#: (receiving address, network label, static instructions). The singleton row
#: is copied verbatim; a sealed webhook secret on any provider survives.
#: v17 adds the self-hosted crypto gateway: the provider CHECK admits
#: ``selfhosted_crypto`` plus the safe intranet base URL, vault-sealed access and
#: callback keys, enabled assets, neutral status cache and local sweep policy on
#: the singleton row, and two additive tables for per-order channels and
#: sanitized webhook audit rows.
#: v18 adds per-coin receiving wallets and the sealed payout credential used to
#: transfer settled funds into the merchant's own wallet automatically.
SCHEMA_VERSION = 18


#: One source of truth for the catalog table: the fresh schema and the v2→v3
#: rebuild must agree byte for byte, or a migrated file and a new file would
#: accept different statuses.
_CATALOG_SERVICES_V3_DDL = """
-- The open service catalog: one row per service_id, soft-deleted so the usage
-- ledger never points at a service that vanished from the directory.
-- `manifest_json` is the canonical manifest the signature (if any) covered.
-- `status` is the review lifecycle (`draft` → `pending_review` → `approved` →
-- `published`, plus `rejected`/`suspended`/`removed`); `status_reason` carries
-- the operator's rejection or suspension note and is cleared when the row is
-- published again. Both columns are operator metadata, never caller data.
CREATE TABLE IF NOT EXISTS catalog_services (
    service_id          TEXT PRIMARY KEY,
    schema              TEXT NOT NULL,
    name                TEXT NOT NULL,
    description         TEXT NOT NULL DEFAULT '',
    category            TEXT NOT NULL,
    capabilities_json   TEXT NOT NULL DEFAULT '[]',
    pricing             TEXT NOT NULL,
    price_per_call_cp   INTEGER,
    api_version         TEXT NOT NULL,
    endpoint            TEXT NOT NULL DEFAULT '',
    public_key          TEXT NOT NULL DEFAULT '',
    key_algorithm       TEXT NOT NULL DEFAULT '',
    manifest_json       TEXT NOT NULL,
    manifest_hash       TEXT NOT NULL,
    signature           TEXT NOT NULL DEFAULT '',
    quota_calls         INTEGER,
    quota_window_ms     INTEGER NOT NULL,
    status              TEXT NOT NULL DEFAULT 'published'
                        CHECK (status IN ('draft','pending_review','approved',
                                          'published','rejected','suspended','removed')),
    status_reason       TEXT NOT NULL DEFAULT '',
    created_at_ms       INTEGER NOT NULL,
    updated_at_ms       INTEGER NOT NULL
);
"""


def now_ms() -> int:
    """Epoch milliseconds.

    Every timestamp on the eco wire — ``ut``, ``et``, ``expiresAtMs`` — is
    milliseconds since the Unix epoch as an integer, because that is what the
    iOS codec decodes (`PopopxEcoCodec`, and `PopopxServiceCard.updatedAtMs`
    as `Int64`). Storing seconds anywhere would mean a conversion at every
    boundary, and a conversion is where an off-by-1000 lives.
    """
    return int(time.time() * 1000)


_DDL = """
-- ───────────────────────── deployment / identity ─────────────────────────
-- One row. Records the node-side identity this suite operates, so a restart
-- does not mint a second service account and orphan every follower.
CREATE TABLE IF NOT EXISTS service_identity (
    id                  INTEGER PRIMARY KEY CHECK (id = 1),
    node_user_id        INTEGER,
    address             TEXT,
    service_id          TEXT NOT NULL,
    display_name        TEXT NOT NULL,
    full_name           TEXT,
    auto_accept         INTEGER NOT NULL DEFAULT 1,
    created_at_ms       INTEGER NOT NULL,
    updated_at_ms       INTEGER NOT NULL
);

-- ───────────────────────── followers (contacts) ──────────────────────────
-- `contact_id` is the node's own row id for this contact: the value a send is
-- addressed to (`/_send @<contactId>`), which is why it is the primary key
-- rather than anything we mint. It is *local to this node*, so a merchant who
-- migrates their node database must re-pair — recorded here so the constraint
-- is visible instead of discovered.
CREATE TABLE IF NOT EXISTS contacts (
    contact_id          INTEGER PRIMARY KEY,
    pairwise_uid        TEXT,
    local_display_name  TEXT,
    display_name        TEXT,
    full_name           TEXT,
    first_seen_ms       INTEGER NOT NULL,
    last_seen_ms        INTEGER NOT NULL,
    blocked             INTEGER NOT NULL DEFAULT 0,
    tags                TEXT
);

-- The server half of the pairwise identity. The client indexes its copy by
-- local contact id and has no idea what ours is, so this table is the only
-- place `pairwise_uid` -> contact exists anywhere in the system.
-- `secret_hex` is 1..32 bytes of hex: the client's decoder rejects odd length,
-- non-hex characters and anything over 64 characters, and `PopopxEcoHex.decode`
-- refuses rather than truncating, so a longer secret is not "a strong one", it
-- is a frame the phone will silently drop.
CREATE TABLE IF NOT EXISTS eco_sessions (
    pairwise_uid        TEXT PRIMARY KEY,
    contact_id          INTEGER NOT NULL UNIQUE REFERENCES contacts(contact_id) ON DELETE CASCADE,
    service_id          TEXT NOT NULL,
    secret_hex          TEXT NOT NULL,
    created_at_ms       INTEGER NOT NULL,
    rotated_at_ms       INTEGER,
    revoked             INTEGER NOT NULL DEFAULT 0,
    UNIQUE (contact_id, secret_hex)
);
CREATE INDEX IF NOT EXISTS idx_eco_sessions_contact ON eco_sessions(contact_id, revoked);

-- ───────────────────────── menus ─────────────────────────────────────────
-- The menu is per service account, not per follower, so it is one row keyed by
-- `service_id`. `rev` is monotonic: `PopopxEcoMenu.revision` is the field the
-- client uses to drop an older frame instead of blinking the menu backwards.
CREATE TABLE IF NOT EXISTS menus (
    service_id          TEXT NOT NULL,
    rev                 INTEGER NOT NULL,
    payload_json        TEXT NOT NULL,
    updated_at_ms       INTEGER NOT NULL,
    last_delivered_ms   INTEGER,
    PRIMARY KEY (service_id, rev)
);

-- ───────────────────────── cards ─────────────────────────────────────────
-- `card_id` is minted here and is stable across updates, because the client
-- mutates the rendered bubble by looking this value up. The unique constraint
-- is what makes "in-place update, no second bubble" an enforced property
-- instead of a hope.
CREATE TABLE IF NOT EXISTS cards (
    card_id             TEXT PRIMARY KEY,
    service_id          TEXT NOT NULL,
    contact_id          INTEGER REFERENCES contacts(contact_id) ON DELETE SET NULL,
    style               TEXT NOT NULL CHECK (style IN ('standard','receipt','security')),
    title               TEXT NOT NULL,
    body                TEXT,
    fields_json         TEXT NOT NULL DEFAULT '[]',
    progress_json       TEXT,
    actions_json        TEXT NOT NULL DEFAULT '[]',
    updated_at_ms       INTEGER NOT NULL,
    expires_at_ms       INTEGER,
    state               TEXT NOT NULL DEFAULT 'created',
    -- Server-side seal. The iOS card renderer holds no signature field, so
    -- this verifies nothing on the phone; it is the audit trail that proves
    -- which key minted this card and when. See crypto_service.sign_card_payload
    -- for why shipping it as `sig` in the frame would be a lie.
    sig_hex             TEXT,
    sig_ts              INTEGER,
    topic               TEXT,
    created_at_ms       INTEGER NOT NULL,
    delivered_at_ms     INTEGER
);
CREATE INDEX IF NOT EXISTS idx_cards_contact ON cards(contact_id, updated_at_ms DESC);
CREATE INDEX IF NOT EXISTS idx_cards_topic ON cards(topic, state);

-- One row per button press, so a replayed `::CB::` cannot pay twice and an
-- operator can answer "who clicked this, when, and did it settle".
CREATE TABLE IF NOT EXISTS card_actions (
    id                  INTEGER PRIMARY KEY AUTOINCREMENT,
    card_id             TEXT NOT NULL REFERENCES cards(card_id) ON DELETE CASCADE,
    action_id           TEXT NOT NULL,
    contact_id          INTEGER NOT NULL REFERENCES contacts(contact_id) ON DELETE CASCADE,
    kind                TEXT NOT NULL,
    payload             TEXT,
    amount              INTEGER,
    -- The client's `:paid_<id>` suffix carries its local ledger row id, not a
    -- chain hash. Naming the column after what actually arrives is the
    -- difference between a dedupe key and a decorative string.
    paid_ref            TEXT,
    state               TEXT NOT NULL DEFAULT 'pending'
                        CHECK (state IN ('pending','paid','confirmed','failed','expired')),
    created_at_ms       INTEGER NOT NULL,
    settled_at_ms       INTEGER,
    UNIQUE (card_id, action_id, contact_id)
);
CREATE INDEX IF NOT EXISTS idx_card_actions_state ON card_actions(state, created_at_ms DESC);

-- ───────────────────────── zero-knowledge channels ───────────────────────
-- The gateway is the channel *issuer*: it holds the Ed25519 identity key pair
-- and every epoch key. That is not a leak of channel content — content is
-- encrypted by the publisher with the epoch key and the relay never sees a
-- plaintext — it is the property a rotation manager must have to hand out the
-- next key at all.
CREATE TABLE IF NOT EXISTS channels (
    channel_id          TEXT PRIMARY KEY,
    relay               TEXT NOT NULL,
    title               TEXT,
    identity_pub_b64url TEXT NOT NULL,
    identity_sec_b64url TEXT NOT NULL,
    current_epoch       INTEGER NOT NULL DEFAULT 1,
    node_group_id       INTEGER,
    created_at_ms       INTEGER NOT NULL,
    rotated_at_ms       INTEGER,
    -- 1 once the `#key=&pub=` fragment has been handed out; the fragment is
    -- what makes the channel unreadable to the relay, so re-minting it after a
    -- member joined would silently lock that member out.
    uri_published       INTEGER NOT NULL DEFAULT 0
);

CREATE TABLE IF NOT EXISTS channel_epochs (
    channel_id          TEXT NOT NULL REFERENCES channels(channel_id) ON DELETE CASCADE,
    epoch               INTEGER NOT NULL,
    key_b64url          TEXT NOT NULL,
    created_at_ms       INTEGER NOT NULL,
    expires_at_ms       INTEGER,
    revoked             INTEGER NOT NULL DEFAULT 0,
    sealed_under_epoch  INTEGER,
    delivered_ms        INTEGER,
    PRIMARY KEY (channel_id, epoch)
);

-- Membership is what a paid channel is: a grant of a specific epoch to a
-- specific contact, with the payment reference that bought it.
CREATE TABLE IF NOT EXISTS channel_members (
    channel_id          TEXT NOT NULL REFERENCES channels(channel_id) ON DELETE CASCADE,
    contact_id          INTEGER NOT NULL REFERENCES contacts(contact_id) ON DELETE CASCADE,
    epoch               INTEGER NOT NULL,
    paid_ref            TEXT,
    credits_spent       INTEGER,
    granted_at_ms       INTEGER NOT NULL,
    expires_at_ms       INTEGER,
    status              TEXT NOT NULL DEFAULT 'active'
                        CHECK (status IN ('active','expired','revoked','pending_payment')),
    PRIMARY KEY (channel_id, contact_id)
);
CREATE INDEX IF NOT EXISTS idx_channel_members_status ON channel_members(status, expires_at_ms);

-- ───────────────────────── POPX-CP vouchers ──────────────────────────────
-- A code is `POPX-CP-1.<payload>.<signature>`: signed public data, not a
-- secret, which is why it is stored in the clear and matched on `voucher_id`
-- at redemption. Storing only a hash would be the right call for a password
-- and wrong here — verification needs the signed bytes themselves.
CREATE TABLE IF NOT EXISTS vouchers (
    voucher_id          TEXT PRIMARY KEY,
    code                TEXT NOT NULL UNIQUE,
    plan                TEXT NOT NULL,
    credits             INTEGER NOT NULL CHECK (credits > 0),
    issued_at_ms        INTEGER NOT NULL,
    expires_at_ms       INTEGER,
    issuer_key_id       TEXT,
    signature_b64       TEXT NOT NULL,
    status              TEXT NOT NULL DEFAULT 'issued'
                        CHECK (status IN ('issued','redeemed','revoked','expired')),
    redeemed_at_ms      INTEGER,
    redeemed_by         TEXT,
    note                TEXT
);
CREATE INDEX IF NOT EXISTS idx_vouchers_status ON vouchers(status, expires_at_ms);

-- ───────────────────────── billing ───────────────────────────────────────
-- The lifecycle POPX-CP hangs on: ONLINE (the default, usable immediately),
-- DRAFT (only when POPOPX_BILLING_REQUIRE_VOUCHER=1, or a row written by an older
-- database: no voucher yet, plugins fused), SUSPENDED (balance exhausted or
-- operator halt).
CREATE TABLE IF NOT EXISTS billing_account (
    id                  INTEGER PRIMARY KEY CHECK (id = 1),
    status              TEXT NOT NULL DEFAULT 'ONLINE'
                        CHECK (status IN ('DRAFT','ONLINE','SUSPENDED')),
    balance             INTEGER NOT NULL DEFAULT 0 CHECK (balance >= 0),
    lifetime_granted    INTEGER NOT NULL DEFAULT 0,
    lifetime_spent      INTEGER NOT NULL DEFAULT 0,
    suspended_reason    TEXT,
    updated_at_ms       INTEGER NOT NULL
);

-- Append-only. Nothing here updates or deletes: an accounting record that can
-- be edited is not an accounting record. `idempotency_key` is what lets a
-- retried plugin call charge once, and its UNIQUE constraint is the whole
-- mechanism — a check-then-insert would race two workers into a double charge.
CREATE TABLE IF NOT EXISTS billing_ledger (
    id                  INTEGER PRIMARY KEY AUTOINCREMENT,
    ts_ms               INTEGER NOT NULL,
    kind                TEXT NOT NULL CHECK (kind IN ('grant','consume','refund','reversal')),
    amount              INTEGER NOT NULL,
    balance_after       INTEGER NOT NULL,
    ref                 TEXT,
    subject             TEXT,
    idempotency_key     TEXT UNIQUE,
    meta_json           TEXT
);
CREATE INDEX IF NOT EXISTS idx_billing_ledger_ts ON billing_ledger(ts_ms DESC);
CREATE INDEX IF NOT EXISTS idx_billing_ledger_ref ON billing_ledger(ref);

-- ───────────────────────── upstream callbacks ────────────────────────────
-- Every silent `::CB::`, `::REF::`, `::SSO_SCAN::` and `::popopx_sys::` line
-- the gateway intercepts, before any handler touches it. This is the forensic
-- record for "the phone says it paid": the handler can be rewritten, the
-- inbound evidence cannot.
CREATE TABLE IF NOT EXISTS callbacks (
    id                  INTEGER PRIMARY KEY AUTOINCREMENT,
    ts_ms               INTEGER NOT NULL,
    contact_id          INTEGER REFERENCES contacts(contact_id) ON DELETE SET NULL,
    kind                TEXT NOT NULL,
    marker              TEXT NOT NULL,
    payload             TEXT,
    paid_ref            TEXT,
    raw                 TEXT NOT NULL,
    status              TEXT NOT NULL DEFAULT 'received'
                        CHECK (status IN ('received','handled','ignored','failed','duplicate','unmatched','error')),
    handler             TEXT,
    error               TEXT,
    dedupe_key          TEXT UNIQUE,
    meta_json           TEXT
);
CREATE INDEX IF NOT EXISTS idx_callbacks_kind ON callbacks(kind, ts_ms DESC);

-- Article conversion counts from `::REF::<article_id>` — a tally per article
-- and per contact, so one follower reloading an article 200 times is 200 rows
-- and one number that can be defended.
CREATE TABLE IF NOT EXISTS article_refs (
    id                  INTEGER PRIMARY KEY AUTOINCREMENT,
    article_id          TEXT NOT NULL,
    contact_id          INTEGER REFERENCES contacts(contact_id) ON DELETE CASCADE,
    ts_ms               INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_article_refs_article ON article_refs(article_id, ts_ms);

-- ───────────────────────── privacy SSO ───────────────────────────────────
CREATE TABLE IF NOT EXISTS sso_sessions (
    session_id          TEXT PRIMARY KEY,
    state               TEXT NOT NULL DEFAULT 'pending'
                        CHECK (state IN ('pending','scanned','approved','denied','expired','consumed')),
    rp_uri              TEXT,
    rp_name             TEXT,
    scope               TEXT,
    nonce               TEXT,
    card_id             TEXT,
    contact_id          INTEGER REFERENCES contacts(contact_id) ON DELETE SET NULL,
    pairwise_uid        TEXT,
    created_at_ms       INTEGER NOT NULL,
    scanned_at_ms       INTEGER,
    confirmed_at_ms     INTEGER,
    expires_at_ms       INTEGER NOT NULL,
    token_hash          TEXT
);
CREATE INDEX IF NOT EXISTS idx_sso_state ON sso_sessions(state, expires_at_ms);

-- ───────────────────────── polls ─────────────────────────────────────────
CREATE TABLE IF NOT EXISTS polls (
    poll_id             TEXT PRIMARY KEY,
    question            TEXT NOT NULL,
    options_json        TEXT NOT NULL,
    card_id             TEXT,
    mode                TEXT NOT NULL DEFAULT 'anonymous'
                        CHECK (mode IN ('anonymous','identified')),
    multi               INTEGER NOT NULL DEFAULT 0,
    ends_at_ms          INTEGER,
    created_at_ms       INTEGER NOT NULL,
    closed              INTEGER NOT NULL DEFAULT 0
);

-- `UNIQUE (poll_id, contact_id)` *is* the anti-double-vote rule. A count query
-- plus an insert would let two simultaneous taps both pass the count.
CREATE TABLE IF NOT EXISTS poll_votes (
    id                  INTEGER PRIMARY KEY AUTOINCREMENT,
    poll_id             TEXT NOT NULL REFERENCES polls(poll_id) ON DELETE CASCADE,
    contact_id          INTEGER NOT NULL REFERENCES contacts(contact_id) ON DELETE CASCADE,
    choice_index        INTEGER NOT NULL,
    ts_ms               INTEGER NOT NULL,
    UNIQUE (poll_id, contact_id)
);

-- ───────────────────────── alert ops ─────────────────────────────────────
CREATE TABLE IF NOT EXISTS alerts (
    alert_id            TEXT PRIMARY KEY,
    fingerprint         TEXT UNIQUE,
    severity            TEXT NOT NULL,
    status              TEXT NOT NULL DEFAULT 'firing'
                        CHECK (status IN ('firing','acknowledged','resolved')),
    title               TEXT NOT NULL,
    summary             TEXT,
    labels_json         TEXT,
    card_id             TEXT,
    source              TEXT,
    firing_at_ms        INTEGER NOT NULL,
    ack_at_ms           INTEGER,
    ack_by_contact_id   INTEGER REFERENCES contacts(contact_id) ON DELETE SET NULL,
    resolved_at_ms      INTEGER
);
CREATE INDEX IF NOT EXISTS idx_alerts_status ON alerts(status, firing_at_ms DESC);

-- ───────────────────────── web3 bridge ───────────────────────────────────
CREATE TABLE IF NOT EXISTS web3_watch (
    id                  INTEGER PRIMARY KEY AUTOINCREMENT,
    chain               TEXT NOT NULL CHECK (chain IN ('evm','solana')),
    address             TEXT NOT NULL,
    label               TEXT,
    channel_id          TEXT REFERENCES channels(channel_id) ON DELETE SET NULL,
    min_delta           TEXT,
    active              INTEGER NOT NULL DEFAULT 1,
    last_block          INTEGER,
    created_at_ms       INTEGER NOT NULL,
    UNIQUE (chain, address)
);

CREATE TABLE IF NOT EXISTS web3_events (
    id                  INTEGER PRIMARY KEY AUTOINCREMENT,
    chain               TEXT NOT NULL,
    address             TEXT NOT NULL,
    tx_hash             TEXT NOT NULL,
    log_index           INTEGER,
    direction           TEXT,
    asset               TEXT,
    amount              TEXT,
    block_number        INTEGER,
    observed_at_ms      INTEGER NOT NULL,
    notified            INTEGER NOT NULL DEFAULT 0,
    UNIQUE (chain, tx_hash, log_index)
);

-- A whitelist row is a key grant promise: this address gets this channel's
-- rotation. `granted_epoch` records that it was honoured, which is what makes
-- a re-run of the poller idempotent instead of a second key drop.
CREATE TABLE IF NOT EXISTS web3_whitelist (
    chain               TEXT NOT NULL CHECK (chain IN ('evm','solana')),
    address             TEXT NOT NULL,
    channel_id          TEXT NOT NULL REFERENCES channels(channel_id) ON DELETE CASCADE,
    tag                 TEXT,
    granted_epoch       INTEGER,
    granted_at_ms       INTEGER,
    created_at_ms       INTEGER NOT NULL,
    PRIMARY KEY (chain, address, channel_id)
);

-- ───────────────────────── AI agent ──────────────────────────────────────
-- Conversation memory only, per pairwise uid. No name, no phone, no graph:
-- the plugin's whole selling point is that a chat with the bot does not build
-- a profile of the person.
CREATE TABLE IF NOT EXISTS ai_messages (
    id                  INTEGER PRIMARY KEY AUTOINCREMENT,
    pairwise_uid        TEXT NOT NULL,
    contact_id          INTEGER REFERENCES contacts(contact_id) ON DELETE CASCADE,
    role                TEXT NOT NULL CHECK (role IN ('system','user','assistant')),
    content             TEXT NOT NULL,
    credits_charged     INTEGER NOT NULL DEFAULT 0,
    ts_ms               INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_ai_messages_uid ON ai_messages(pairwise_uid, id);

-- ───────────────────────── outbound reliability ──────────────────────────
-- The node's WebSocket is loopback, unauthenticated and can be restarted
-- independently of this process. A card that was rendered by an operator but
-- died in a socket write is the worst failure mode of a notification product,
-- so every frame is committed here first and only marked `sent` once the node
-- answers `newChatItems`.
CREATE TABLE IF NOT EXISTS outbox (
    id                  INTEGER PRIMARY KEY AUTOINCREMENT,
    ts_ms               INTEGER NOT NULL,
    contact_id          INTEGER REFERENCES contacts(contact_id) ON DELETE CASCADE,
    frame_kind          TEXT NOT NULL,
    card_id             TEXT,
    body                TEXT NOT NULL,
    status              TEXT NOT NULL DEFAULT 'queued'
                        CHECK (status IN ('queued','in_flight','sent','failed','abandoned')),
    attempts            INTEGER NOT NULL DEFAULT 0,
    last_error          TEXT,
    corr_id             TEXT,
    credits_charged     INTEGER NOT NULL DEFAULT 0,
    claimed_at_ms       INTEGER,
    sent_at_ms          INTEGER
);
CREATE INDEX IF NOT EXISTS idx_outbox_status ON outbox(status, id);

-- ───────────────────────── operator settings ─────────────────────────────
-- Anything the console can toggle at runtime, as JSON. A key/value table
-- rather than one column per knob so a plugin can store its own settings
-- without a migration.
-- Runtime configuration written from the admin console. `sealed` is always an
-- `rc1:` AES-256-GCM envelope; plaintext is never stored here. `meta_json`
-- carries counts and masked fingerprints only (never a secret or a node URI).
CREATE TABLE IF NOT EXISTS runtime_config (
    scope               TEXT NOT NULL,
    name                TEXT NOT NULL,
    sealed              TEXT NOT NULL,
    meta_json           TEXT NOT NULL DEFAULT '{}',
    updated_at_ms       INTEGER NOT NULL,
    updated_by          TEXT NOT NULL DEFAULT '',
    PRIMARY KEY (scope, name)
);

-- One row per admin mutation or node-pool apply. `detail_json` may carry a
-- state name, counts and masked fingerprints, never a value or URI.
CREATE TABLE IF NOT EXISTS runtime_config_audit (
    id                  INTEGER PRIMARY KEY AUTOINCREMENT,
    ts_ms               INTEGER NOT NULL,
    actor               TEXT NOT NULL,
    action              TEXT NOT NULL,
    scope               TEXT NOT NULL,
    name                TEXT NOT NULL,
    detail_json         TEXT NOT NULL DEFAULT '{}'
);

CREATE INDEX IF NOT EXISTS idx_runtime_config_audit_ts
    ON runtime_config_audit(ts_ms DESC);

CREATE TABLE IF NOT EXISTS settings (
    key                 TEXT PRIMARY KEY,
    value_json          TEXT NOT NULL,
    updated_at_ms       INTEGER NOT NULL
);

-- ───────────────────────── connector audit ───────────────────────────────
-- One narrow row per webhook/DAV operation. There is deliberately no URL, body,
-- contact text, token or exception-message column: the reason lives in `outcome`
-- as a stable code, so an audit dump cannot become a second copy of the data it
-- is meant to protect.
CREATE TABLE IF NOT EXISTS connector_audit (
    id                  INTEGER PRIMARY KEY AUTOINCREMENT,
    ts_ms               INTEGER NOT NULL,
    connector           TEXT NOT NULL,
    direction           TEXT NOT NULL CHECK (direction IN ('inbound','outbound')),
    action              TEXT NOT NULL,
    source              TEXT NOT NULL,
    scope               TEXT,
    status_code         INTEGER,
    outcome             TEXT NOT NULL,
    latency_ms          INTEGER
);
CREATE INDEX IF NOT EXISTS idx_connector_audit_connector ON connector_audit(connector, id DESC);

-- ───────────────────────── invite-link audit ──────────────────────────────
-- One row per *generation* of an opaque invite link. The full ciphertext is a
-- bearer token: anyone holding it can join, so this table deliberately has no
-- column for it and no column for the raw relay URI. `code_prefix` is the
-- first ten Base64URL characters (a correlation handle, not a credential) and
-- `created_at_ms` is the generation time. The link itself is cached in
-- `settings` under the subject it was minted for.
CREATE TABLE IF NOT EXISTS invite_link_audit (
    id                  INTEGER PRIMARY KEY AUTOINCREMENT,
    created_at_ms       INTEGER NOT NULL,
    kind                TEXT NOT NULL CHECK (kind IN ('service_account','channel')),
    subject_id          TEXT NOT NULL,
    code_prefix         TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_invite_link_audit_subject
    ON invite_link_audit(kind, subject_id, id DESC);

-- ───────────────────────── workflow webhook bridge ──────────────────────
-- A subscription is an operator-created destination. `secret` is the HMAC key
-- the receiver verifies; it is never returned by a GET. `scopes` is a JSON array
-- checked on every event, not a display hint.
CREATE TABLE IF NOT EXISTS workflow_subscriptions (
    id                  TEXT PRIMARY KEY,
    label               TEXT NOT NULL,
    url                 TEXT NOT NULL,
    secret              TEXT NOT NULL,
    scopes              TEXT NOT NULL,
    allow_private       INTEGER NOT NULL DEFAULT 0,
    active              INTEGER NOT NULL DEFAULT 1,
    created_at_ms       INTEGER NOT NULL,
    updated_at_ms       INTEGER NOT NULL,
    last_attempt_ms     INTEGER,
    last_success_ms     INTEGER,
    last_error          TEXT,
    failures            INTEGER NOT NULL DEFAULT 0,
    next_attempt_ms     INTEGER
);

-- The delivery queue has to retain the event body until the receiver accepts it,
-- which is why the body is bounded at the source and the row is pruned after 30
-- days. `UNIQUE (subscription_id, event_id)` makes a replayed inbound event
-- idempotent. `status` is one of pending/delivered/abandoned; there is no
-- 'failed' terminal state because the next attempt is always scheduled.
CREATE TABLE IF NOT EXISTS workflow_deliveries (
    id                  INTEGER PRIMARY KEY AUTOINCREMENT,
    subscription_id     TEXT NOT NULL REFERENCES workflow_subscriptions(id) ON DELETE CASCADE,
    event_id            TEXT NOT NULL,
    event_type          TEXT NOT NULL,
    payload_json        TEXT NOT NULL,
    status              TEXT NOT NULL DEFAULT 'pending'
                        CHECK (status IN ('pending','delivered','abandoned')),
    attempts            INTEGER NOT NULL DEFAULT 0,
    next_attempt_ms     INTEGER NOT NULL,
    last_status_code    INTEGER,
    last_error          TEXT,
    created_at_ms       INTEGER NOT NULL,
    delivered_at_ms     INTEGER,
    UNIQUE (subscription_id, event_id)
);
CREATE INDEX IF NOT EXISTS idx_workflow_deliveries_due
    ON workflow_deliveries(status, next_attempt_ms);

-- Inbound credentials: `token_hash` is SHA-256 hex, `token_prefix` is the only
-- part the console redisplay shows. Revocation is a column, not a delete, so an
-- old audit row still has something to point at.
CREATE TABLE IF NOT EXISTS workflow_tokens (
    id                  TEXT PRIMARY KEY,
    label               TEXT NOT NULL,
    token_hash          TEXT NOT NULL UNIQUE,
    token_prefix        TEXT NOT NULL,
    scopes              TEXT NOT NULL,
    created_at_ms       INTEGER NOT NULL,
    expires_at_ms       INTEGER,
    revoked             INTEGER NOT NULL DEFAULT 0,
    revoked_at_ms       INTEGER,
    last_used_at_ms     INTEGER
);

-- The approval row is the audit trail of a human decision, so a failed delivery
-- leaves a row with status='failed' rather than deleting it. `action_json` is
-- returned to the workflow engine only after the recipient decides; the gateway
-- never executes it.
CREATE TABLE IF NOT EXISTS workflow_approvals (
    id                  TEXT PRIMARY KEY,
    token_id            TEXT NOT NULL,
    contact_id          INTEGER NOT NULL REFERENCES contacts(contact_id) ON DELETE CASCADE,
    title               TEXT NOT NULL,
    summary             TEXT NOT NULL,
    action_json         TEXT,
    status              TEXT NOT NULL DEFAULT 'pending'
                        CHECK (status IN ('pending','approved','rejected','expired','failed','cancelled')),
    card_id             TEXT,
    created_at_ms       INTEGER NOT NULL,
    expires_at_ms       INTEGER NOT NULL,
    decided_at_ms       INTEGER,
    decision_source     TEXT
);

-- Trigger idempotency: a request_id is honoured once per token for seven days.
-- The cached response is the same JSON the caller received, so a retry cannot
-- create a second card.
CREATE TABLE IF NOT EXISTS workflow_triggers (
    request_key         TEXT PRIMARY KEY,
    token_id            TEXT NOT NULL,
    response_json       TEXT NOT NULL,
    status_code         INTEGER NOT NULL,
    created_at_ms       INTEGER NOT NULL
);

-- ───────────────────────── DAV endpoints ────────────────────────────────
-- One row per connector. `password` is a DAV app password, never a user's
-- primary password; the console returns only `password_set`. `field_allowlist`
-- is the CardDAV allowlist JSON; CalDAV leaves it empty because it never returns
-- an event field.
CREATE TABLE IF NOT EXISTS dav_endpoints (
    connector           TEXT PRIMARY KEY CHECK (connector IN ('carddav','caldav')),
    url                 TEXT NOT NULL,
    username            TEXT NOT NULL DEFAULT '',
    password            TEXT NOT NULL DEFAULT '',
    allow_private       INTEGER NOT NULL DEFAULT 0,
    field_allowlist     TEXT NOT NULL DEFAULT '',
    updated_at_ms       INTEGER NOT NULL,
    last_probe_ms       INTEGER,
    last_probe_status   INTEGER,
    last_probe_error    TEXT
);

-- ───────────────────────── scoped admin tokens ──────────────────────────
-- The root `POPOPX_ADMIN_TOKEN` is never stored; these are the fine-grained
-- tokens an operator mints for a dashboard or a script. Only the SHA-256 of the
-- token is kept, so a database copy cannot be replayed against the gateway.
-- `scopes` is a JSON array of `core:<resource>:ro|rw`, `plugin:<id>:ro|rw`, `*`.
CREATE TABLE IF NOT EXISTS admin_tokens (
    id                  TEXT PRIMARY KEY,
    label               TEXT NOT NULL DEFAULT '',
    token_prefix        TEXT NOT NULL,
    token_hash          TEXT NOT NULL UNIQUE,
    scopes              TEXT NOT NULL DEFAULT '[]',
    revoked             INTEGER NOT NULL DEFAULT 0,
    expires_at_ms       INTEGER,
    created_at_ms       INTEGER NOT NULL,
    last_used_at_ms     INTEGER
);

-- Every scoped-token decision worth reviewing: mint, revoke, refusal. The path
-- is stored without query string; no header, body or token ever lands here.
CREATE TABLE IF NOT EXISTS admin_token_audit (
    id                  INTEGER PRIMARY KEY AUTOINCREMENT,
    token_id            TEXT,
    action              TEXT NOT NULL,
    path                TEXT NOT NULL DEFAULT '',
    outcome             TEXT NOT NULL,
    status_code         INTEGER,
    created_at_ms       INTEGER NOT NULL
);

-- ────────────────────────── per-service scoped tokens ─────────────────────
-- A service credential is minted for one merchant/plugin and carries closed
-- scope names (`catalog:read`, …) instead of the admin grammar. Only the
-- SHA-256 of the `pxs_` plaintext is stored; the hash column is UNIQUE so a
-- replayed plaintext is impossible by construction, not by a code path.
CREATE TABLE IF NOT EXISTS service_tokens (
    id                  TEXT PRIMARY KEY,
    label               TEXT NOT NULL DEFAULT '',
    service_id          TEXT NOT NULL,
    token_prefix        TEXT NOT NULL,
    token_hash          TEXT NOT NULL UNIQUE,
    scopes              TEXT NOT NULL DEFAULT '[]',
    allowed_plugins     TEXT NOT NULL DEFAULT '[]',
    revoked             INTEGER NOT NULL DEFAULT 0,
    expires_at_ms       INTEGER,
    created_at_ms       INTEGER NOT NULL,
    last_used_at_ms     INTEGER
);

CREATE INDEX IF NOT EXISTS service_tokens_by_service
    ON service_tokens (service_id, created_at_ms DESC);

-- Every ACL decision, anonymous by construction: which token (an id, never the
-- secret), which service it belongs to, the target service/plugin, the action,
-- allow/deny and when. There is no column for a path, query string, header or
-- body — the caller's request cannot be reconstructed from this table.
CREATE TABLE IF NOT EXISTS service_token_audit (
    id                  INTEGER PRIMARY KEY AUTOINCREMENT,
    token_id            TEXT,
    service_id          TEXT NOT NULL DEFAULT '',
    target              TEXT NOT NULL DEFAULT '',
    action              TEXT NOT NULL,
    outcome             TEXT NOT NULL,
    reason              TEXT NOT NULL DEFAULT '',
    created_at_ms       INTEGER NOT NULL
);

-- ───────────────────────── Slack / Discord bridge ───────────────────────
-- One row per workspace webhook. `secret` is the per-workspace HMAC signing
-- secret, sealed by the vault when POPOPX_VAULT_KEY is set. No message text is
-- ever stored: the audit table below records only the action and outcome.
CREATE TABLE IF NOT EXISTS slack_discord_workspaces (
    id                  TEXT PRIMARY KEY,
    label               TEXT NOT NULL DEFAULT '',
    platform            TEXT NOT NULL CHECK (platform IN ('slack','discord')),
    webhook_url         TEXT NOT NULL,
    secret              TEXT NOT NULL DEFAULT '',
    allow_private       INTEGER NOT NULL DEFAULT 0,
    active              INTEGER NOT NULL DEFAULT 1,
    created_at_ms       INTEGER NOT NULL,
    updated_at_ms       INTEGER NOT NULL,
    last_delivery_ms    INTEGER,
    last_status_code    INTEGER,
    last_error          TEXT
);

CREATE TABLE IF NOT EXISTS slack_discord_audit (
    id                  INTEGER PRIMARY KEY AUTOINCREMENT,
    workspace_id        TEXT NOT NULL,
    action              TEXT NOT NULL,
    outcome             TEXT NOT NULL,
    status_code         INTEGER,
    created_at_ms       INTEGER NOT NULL
);

-- ───────────────────────── Data lifecycle ───────────────────────────────
-- Operator overrides of the three built-in retention modes. Built-ins are
-- virtual constants in `app.data_lifecycle.policy`; a row here exists only when
-- somebody changed a description/ttl, so reading the policy list never writes.
CREATE TABLE IF NOT EXISTS data_lifecycle_policies (
    policy_id           TEXT PRIMARY KEY,
    mode                TEXT NOT NULL CHECK (mode IN ('zero_retention','ephemeral','user_owned')),
    temporary_ttl_seconds INTEGER,
    created_at_ms       INTEGER NOT NULL,
    updated_at_ms       INTEGER NOT NULL
);

-- Task index for the two persistent modes. A zero_retention task never gets a
-- row here — that absence is the guarantee, so the status column cannot even
-- express "zero retention".
CREATE TABLE IF NOT EXISTS data_lifecycle_tasks (
    task_id             TEXT PRIMARY KEY,
    policy_id           TEXT NOT NULL,
    mode                TEXT NOT NULL CHECK (mode IN ('ephemeral','user_owned')),
    workspace_id        TEXT,
    principal           TEXT NOT NULL DEFAULT '',
    tool                TEXT NOT NULL DEFAULT '',
    status              TEXT NOT NULL DEFAULT 'admitted',
    payload_bytes       INTEGER NOT NULL DEFAULT 0,
    created_at_ms       INTEGER NOT NULL,
    expires_at_ms       INTEGER,
    erased_at_ms        INTEGER
);

CREATE INDEX IF NOT EXISTS data_lifecycle_tasks_expiry
    ON data_lifecycle_tasks (expires_at_ms);

-- Short-lived state for ephemeral tasks: agent context and attachment pointers
-- that the sweeper deletes. `state_json` is an opaque envelope; it is erased
-- with the task row on expiry or on an explicit erase request.
CREATE TABLE IF NOT EXISTS data_lifecycle_ephemeral (
    task_id             TEXT PRIMARY KEY,
    workspace_id        TEXT,
    state_json          TEXT NOT NULL DEFAULT '',
    attachment_path     TEXT,
    created_at_ms       INTEGER NOT NULL,
    expires_at_ms       INTEGER
);

CREATE INDEX IF NOT EXISTS data_lifecycle_ephemeral_expiry
    ON data_lifecycle_ephemeral (expires_at_ms);

-- Metadata-only audit: task id, principal, tool, mode, action, status code,
-- timestamp. No column can hold a message body, file content or key.
CREATE TABLE IF NOT EXISTS data_lifecycle_audit (
    id                  INTEGER PRIMARY KEY AUTOINCREMENT,
    task_id             TEXT,
    principal           TEXT NOT NULL DEFAULT '',
    tool                TEXT NOT NULL DEFAULT '',
    mode                TEXT NOT NULL DEFAULT '',
    action              TEXT NOT NULL,
    status_code         INTEGER,
    created_at_ms       INTEGER NOT NULL
);

-- ───────────────────────── Compute registry ─────────────────────────────
-- One row per machine the operator admitted to the fleet. Registration is an
-- operator action; a heartbeat updates the row but can never create one.
CREATE TABLE IF NOT EXISTS compute_nodes (
    node_id             TEXT PRIMARY KEY,
    kind                TEXT NOT NULL CHECK (kind IN ('personal_node','dedicated_worker')),
    label               TEXT NOT NULL DEFAULT '',
    capabilities        TEXT NOT NULL DEFAULT '{}',
    max_concurrent      INTEGER NOT NULL DEFAULT 1,
    status              TEXT NOT NULL DEFAULT 'ready',
    last_heartbeat_ms   INTEGER,
    created_at_ms       INTEGER NOT NULL,
    updated_at_ms       INTEGER NOT NULL
);

-- Live allocations. A row with status 'active' is a task currently allowed to
-- run on a node; cleanup deletes by workspace so "no copies left" is one query.
CREATE TABLE IF NOT EXISTS compute_allocations (
    allocation_id       TEXT PRIMARY KEY,
    workspace_id        TEXT NOT NULL,
    node_id             TEXT NOT NULL,
    policy_id           TEXT NOT NULL,
    mode                TEXT NOT NULL,
    capabilities        TEXT NOT NULL DEFAULT '[]',
    approval_id         TEXT NOT NULL DEFAULT '',
    status              TEXT NOT NULL DEFAULT 'active',
    created_at_ms       INTEGER NOT NULL,
    released_at_ms      INTEGER
);

CREATE INDEX IF NOT EXISTS compute_allocations_workspace
    ON compute_allocations (workspace_id, status);

CREATE INDEX IF NOT EXISTS compute_allocations_node
    ON compute_allocations (node_id, status);

-- Every registration, heartbeat, allocation decision and cleanup. Refusals
-- carry a named reason; no request body is ever copied here.
CREATE TABLE IF NOT EXISTS compute_audit (
    id                  INTEGER PRIMARY KEY AUTOINCREMENT,
    node_id             TEXT,
    workspace_id        TEXT,
    action              TEXT NOT NULL,
    outcome             TEXT NOT NULL,
    reason              TEXT NOT NULL DEFAULT '',
    status_code         INTEGER,
    principal           TEXT NOT NULL DEFAULT '',
    created_at_ms       INTEGER NOT NULL
);

""" + _CATALOG_SERVICES_V3_DDL + """
CREATE INDEX IF NOT EXISTS catalog_services_browse
    ON catalog_services (status, category, pricing);

-- The anonymous usage ledger. Five columns, on purpose: which service, which
-- window, which status, how many, when last written. There is nowhere to put
-- a caller, a queue address or a request body, and `record_from_body` refuses
-- such fields by name instead of silently dropping them.
CREATE TABLE IF NOT EXISTS usage_meter (
    service_id          TEXT NOT NULL,
    window_start_ms     INTEGER NOT NULL,
    status_code         INTEGER NOT NULL,
    calls               INTEGER NOT NULL DEFAULT 0,
    updated_at_ms       INTEGER NOT NULL,
    PRIMARY KEY (service_id, window_start_ms, status_code)
);

-- ───────────────────────── payment gateway (POPX-CP) ─────────────────────
-- One row per hosted-checkout intent. The card number, holder name and any
-- billing address never reach this file: the merchant gateway keeps them, and
-- the webhook handler extracts only the money fields below. `order_id` links a
-- checkout to a commerce order for reconciliation; `event_id` is the one webhook
-- event that paid this session.
CREATE TABLE IF NOT EXISTS payment_sessions (
    session_id          TEXT PRIMARY KEY,
    service_id          TEXT NOT NULL,
    amount_cents        INTEGER NOT NULL CHECK (amount_cents > 0),
    currency            TEXT NOT NULL,
    credits             INTEGER NOT NULL DEFAULT 0 CHECK (credits >= 0),
    plan                TEXT NOT NULL DEFAULT '',
    checkout_url        TEXT NOT NULL DEFAULT '',
    contact_id          INTEGER,
    status              TEXT NOT NULL DEFAULT 'pending'
                        CHECK (status IN ('pending','paid','failed','refunded','expired')),
    order_id            TEXT NOT NULL DEFAULT '',
    event_id            TEXT NOT NULL DEFAULT '',
    refunded_cents      INTEGER NOT NULL DEFAULT 0 CHECK (refunded_cents >= 0),
    credits_revoked     INTEGER NOT NULL DEFAULT 0 CHECK (credits_revoked >= 0),
    created_at_ms       INTEGER NOT NULL,
    expires_at_ms       INTEGER NOT NULL,
    paid_at_ms          INTEGER
);
CREATE INDEX IF NOT EXISTS payment_sessions_browse
    ON payment_sessions (service_id, status, created_at_ms DESC);

-- The idempotency ledger for inbound payment webhooks. The primary key is the
-- provider's event id, so a replay of the same signed event cannot grant a
-- second time even if the billing idempotency key were lost.
CREATE TABLE IF NOT EXISTS payment_events (
    event_id            TEXT PRIMARY KEY,
    provider            TEXT NOT NULL,
    kind                TEXT NOT NULL,
    session_id          TEXT NOT NULL DEFAULT '',
    amount_cents        INTEGER NOT NULL DEFAULT 0,
    currency            TEXT NOT NULL DEFAULT '',
    credits             INTEGER NOT NULL DEFAULT 0,
    outcome             TEXT NOT NULL,
    received_at_ms      INTEGER NOT NULL
);

-- Refund receipts. `credits_requested` is the proportional claw-back the
-- arithmetic asked for; `credits_revoked` is what the balance could actually
-- give back. The difference is kept as two numbers rather than one because a
-- merchant who already spent the credits is owed a smaller deduction, and an
-- operator reading an invoice needs to see both.
CREATE TABLE IF NOT EXISTS payment_refunds (
    refund_id           TEXT PRIMARY KEY,
    session_id          TEXT NOT NULL,
    amount_cents        INTEGER NOT NULL CHECK (amount_cents > 0),
    credits_requested   INTEGER NOT NULL DEFAULT 0 CHECK (credits_requested >= 0),
    credits_revoked     INTEGER NOT NULL DEFAULT 0 CHECK (credits_revoked >= 0),
    reason_code         TEXT NOT NULL DEFAULT '',
    status              TEXT NOT NULL DEFAULT 'applied',
    created_at_ms       INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS payment_refunds_browse
    ON payment_refunds (session_id, created_at_ms DESC);

-- A paid checkout with a plan activates one subscription row. No card data,
-- no customer identity: the plan name and the session that paid for it.
CREATE TABLE IF NOT EXISTS payment_subscriptions (
    subscription_id     TEXT PRIMARY KEY,
    session_id          TEXT NOT NULL,
    plan                TEXT NOT NULL,
    status              TEXT NOT NULL CHECK (status IN ('active','cancelled')),
    activated_at_ms     INTEGER NOT NULL,
    updated_at_ms       INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS payment_subscriptions_plan
    ON payment_subscriptions (plan, status);

-- ───────────────────────── commerce SKU / order ──────────────────────────
CREATE TABLE IF NOT EXISTS commerce_skus (
    sku_id              TEXT PRIMARY KEY,
    name                TEXT NOT NULL,
    price_cents         INTEGER NOT NULL CHECK (price_cents >= 0),
    currency            TEXT NOT NULL,
    stock_status        TEXT NOT NULL DEFAULT 'in_stock'
                        CHECK (stock_status IN ('in_stock','preorder','out_of_stock','discontinued')),
    active              INTEGER NOT NULL DEFAULT 1,
    updated_at_ms       INTEGER NOT NULL
);

-- `external_ref` is the merchant's own order id (Shopify/WooCommerce); the
-- webhook resolves through it. `contact_id` is the gateway's opaque local id,
-- never a name, phone number or address.
CREATE TABLE IF NOT EXISTS commerce_orders (
    order_id            TEXT PRIMARY KEY,
    sku_id              TEXT NOT NULL,
    quantity            INTEGER NOT NULL CHECK (quantity > 0),
    amount_cents        INTEGER NOT NULL CHECK (amount_cents >= 0),
    currency            TEXT NOT NULL,
    status              TEXT NOT NULL DEFAULT 'pending_payment'
                        CHECK (status IN ('pending_payment','paid','fulfilled','refunded','cancelled')),
    external_ref        TEXT NOT NULL DEFAULT '',
    payment_session_id  TEXT NOT NULL DEFAULT '',
    approval_task_id    TEXT NOT NULL DEFAULT '',
    approval_state      TEXT NOT NULL DEFAULT 'pending'
                        CHECK (approval_state IN ('pending','confirmed','denied')),
    contact_id          INTEGER,
    created_at_ms       INTEGER NOT NULL,
    updated_at_ms       INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS commerce_orders_browse
    ON commerce_orders (status, updated_at_ms DESC);
CREATE INDEX IF NOT EXISTS commerce_orders_external
    ON commerce_orders (external_ref);

CREATE TABLE IF NOT EXISTS commerce_order_events (
    id                  INTEGER PRIMARY KEY AUTOINCREMENT,
    order_id            TEXT NOT NULL,
    from_status         TEXT NOT NULL,
    to_status           TEXT NOT NULL,
    source              TEXT NOT NULL,
    note_code           TEXT NOT NULL DEFAULT '',
    created_at_ms       INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS commerce_order_events_order
    ON commerce_order_events (order_id, id);

-- Webhook idempotency. A duplicate delivery id is acknowledged, not applied.
CREATE TABLE IF NOT EXISTS commerce_events (
    event_id            TEXT PRIMARY KEY,
    provider            TEXT NOT NULL,
    order_ref           TEXT NOT NULL DEFAULT '',
    status              TEXT NOT NULL DEFAULT '',
    outcome             TEXT NOT NULL,
    received_at_ms      INTEGER NOT NULL
);

-- ───────────────────────── docs / sheets sync ────────────────────────────
-- Receiver endpoints and their signing secrets. Both are sealed with the
-- operator vault when POPOPX_VAULT_KEY is set, exactly like the Slack bridge;
-- the list route returns neither value, only an id and a fingerprint.
CREATE TABLE IF NOT EXISTS docs_receivers (
    receiver_id         TEXT PRIMARY KEY,
    kind                TEXT NOT NULL CHECK (kind IN ('google_sheets','notion','generic')),
    url_sealed          TEXT NOT NULL,
    secret_sealed       TEXT NOT NULL,
    active              INTEGER NOT NULL DEFAULT 1,
    created_at_ms       INTEGER NOT NULL,
    updated_at_ms       INTEGER NOT NULL
);

-- Counts only: how many scrubbed entries crossed the boundary and whether the
-- peer accepted them. The entries themselves are never written anywhere.
CREATE TABLE IF NOT EXISTS docs_sync_log (
    id                  INTEGER PRIMARY KEY AUTOINCREMENT,
    receiver_id         TEXT NOT NULL,
    direction           TEXT NOT NULL CHECK (direction IN ('push','pull')),
    entry_count         INTEGER NOT NULL DEFAULT 0,
    status              TEXT NOT NULL,
    created_at_ms       INTEGER NOT NULL
);

-- H5 auth V2 one-shot nonces (schema v5). The primary key *is* the replay
-- guard: a second INSERT of the same nonce fails and the caller answers
-- `nonce: replay`. Rows older than the 1-hour retention are pruned on each
-- successful consume, so the table is bounded by traffic, not by time.
CREATE TABLE IF NOT EXISTS h5_auth_nonces (
    nonce               TEXT PRIMARY KEY,
    pairwise_uid        TEXT NOT NULL,
    created_at_ms       INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_h5_auth_nonces_created
    ON h5_auth_nonces (created_at_ms);

-- ───────────────────────── PAP v1 scheduler ──────────────────────────────
-- One row per registered agent. `capabilities_json` is the closed list the
-- agent published; the endpoint is where signed envelopes are POSTed. Health
-- is derived from `last_heartbeat_ms`, never stored. `consecutive_failures`
-- is the delivery circuit: it opens at the threshold and is reset by a
-- success or a fresh registration (a heartbeat is evidence of recovery).
CREATE TABLE IF NOT EXISTS pap_agents (
    agent_id            TEXT PRIMARY KEY,
    product             TEXT NOT NULL
                        CHECK (product IN ('bot-studio','service-suite','mac-node','client')),
    public_key          TEXT NOT NULL,
    capabilities_json   TEXT NOT NULL,
    endpoint            TEXT NOT NULL,
    transport           TEXT NOT NULL DEFAULT 'push'
                        CHECK (transport IN ('push','pull')),
    org_id              TEXT NOT NULL DEFAULT '',
    display_name        TEXT NOT NULL DEFAULT '',
    status              TEXT NOT NULL DEFAULT 'active'
                        CHECK (status IN ('active','disabled')),
    consecutive_failures INTEGER NOT NULL DEFAULT 0,
    last_heartbeat_ms   INTEGER NOT NULL,
    last_failure_ms     INTEGER,
    registered_at_ms    INTEGER NOT NULL,
    updated_at_ms       INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS pap_agents_product ON pap_agents(product);

-- One row per accepted dispatch, keyed by the envelope's `task_id`. The full
-- signed envelope is kept (`envelope_json`) so a retry can be compared, but
-- the GET response never returns it: only metadata, the result and a delivery
-- error summary leave the scheduler. `status` is the task lifecycle:
-- queued → dispatched → succeeded/failed, with leased (a pull agent took the
-- task under a lease), delivery_failed (retryable by a fresh envelope, bounded
-- by MAX_TASK_ATTEMPTS) and timed_out (the envelope's own expires_at passed)
-- as the failure states.
CREATE TABLE IF NOT EXISTS pap_tasks (
    task_id             TEXT PRIMARY KEY,
    source_product      TEXT NOT NULL,
    source_agent_id     TEXT NOT NULL,
    target_capability   TEXT NOT NULL,
    target_agent_id     TEXT NOT NULL DEFAULT '',
    status              TEXT NOT NULL DEFAULT 'queued'
                        CHECK (status IN ('queued','leased','dispatched','succeeded',
                                          'failed','timed_out','delivery_failed')),
    request_sha256      TEXT NOT NULL,
    envelope_json       TEXT NOT NULL,
    result_json         TEXT,
    error_json          TEXT,
    attempts            INTEGER NOT NULL DEFAULT 0,
    issued_at_ms        INTEGER NOT NULL,
    expires_at_ms       INTEGER NOT NULL,
    dispatched_at_ms    INTEGER,
    completed_at_ms     INTEGER,
    updated_at_ms       INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS pap_tasks_target ON pap_tasks(target_agent_id, status);
CREATE INDEX IF NOT EXISTS pap_tasks_browse ON pap_tasks(status, updated_at_ms DESC);

-- Accepted nonces, one per (signing agent, nonce). The composite primary key
-- *is* the replay guard: a second INSERT of the same nonce fails, and the
-- envelope hash stored here decides "identical bytes = idempotent" versus
-- "different envelope = replayed_nonce". Rows are pruned past retention.
CREATE TABLE IF NOT EXISTS pap_replays (
    source_agent_id     TEXT NOT NULL,
    nonce               TEXT NOT NULL,
    task_id             TEXT NOT NULL,
    envelope_sha256     TEXT NOT NULL,
    seen_at_ms          INTEGER NOT NULL,
    expires_at_ms       INTEGER NOT NULL,
    PRIMARY KEY (source_agent_id, nonce)
);
CREATE INDEX IF NOT EXISTS pap_replays_expiry ON pap_replays(expires_at_ms);

-- ───────────────────────── agent identity (v8) ───────────────────────────
-- The organisation an agent belongs to. The suite never becomes a user
-- identity server: this row is a tenant label for grants and ledger scoping,
-- not an account a person logs into.
CREATE TABLE IF NOT EXISTS organizations (
    org_id              TEXT PRIMARY KEY,
    display_name        TEXT NOT NULL,
    status              TEXT NOT NULL DEFAULT 'active'
                        CHECK (status IN ('active','suspended')),
    created_at_ms       INTEGER NOT NULL,
    updated_at_ms       INTEGER NOT NULL
);

-- One token per agent client. Only the SHA-256 hash and a short display
-- prefix are stored, exactly like `pxa_`/`pxs_` credentials. `scopes_json`
-- holds the closed `pap:*` vocabulary; revoking flips `status` and keeps the
-- row so the audit trail still names the credential.
CREATE TABLE IF NOT EXISTS agent_credentials (
    credential_id       TEXT PRIMARY KEY,
    agent_id            TEXT NOT NULL,
    org_id              TEXT NOT NULL DEFAULT '',
    token_hash          TEXT NOT NULL UNIQUE,
    token_prefix        TEXT NOT NULL,
    label               TEXT NOT NULL DEFAULT '',
    scopes_json         TEXT NOT NULL,
    status              TEXT NOT NULL DEFAULT 'active'
                        CHECK (status IN ('active','revoked')),
    created_at_ms       INTEGER NOT NULL,
    last_used_ms        INTEGER,
    revoked_at_ms       INTEGER
);
CREATE INDEX IF NOT EXISTS agent_credentials_agent ON agent_credentials(agent_id);

-- The capability allowlist an operator grants an agent. Registration states
-- what an agent can do; a grant states what the organisation permits it to be
-- asked. Dispatch routing does not consult grants (the signed envelope already
-- names the capability); a deployment that needs hard allowlisting reads this
-- table from the lease and dispatch handlers it adds.
CREATE TABLE IF NOT EXISTS agent_grants (
    grant_id            INTEGER PRIMARY KEY AUTOINCREMENT,
    agent_id            TEXT NOT NULL,
    capability          TEXT NOT NULL,
    granted_by          TEXT NOT NULL DEFAULT '',
    created_at_ms       INTEGER NOT NULL,
    UNIQUE (agent_id, capability)
);

-- Credential lifecycle decisions. No token material is stored here.
CREATE TABLE IF NOT EXISTS agent_credential_audit (
    id                  INTEGER PRIMARY KEY AUTOINCREMENT,
    ts_ms               INTEGER NOT NULL,
    credential_id       TEXT NOT NULL,
    agent_id            TEXT NOT NULL,
    action              TEXT NOT NULL,
    actor               TEXT NOT NULL DEFAULT '',
    detail_json         TEXT NOT NULL DEFAULT '{}'
);
CREATE INDEX IF NOT EXISTS agent_credential_audit_ts
    ON agent_credential_audit(ts_ms DESC);

-- The pull queue's leases. One row per task: leasing again replaces the lease
-- id, so an acknowledgement of a superseded lease is refused by value rather
-- than by a timestamp guess. Expiry is derived from `expires_at_ms`; a lease
-- left behind by a crashed agent is reclaimed lazily on the next lease,
-- acknowledgement or task read.
CREATE TABLE IF NOT EXISTS pap_leases (
    task_id             TEXT PRIMARY KEY,
    lease_id            TEXT NOT NULL,
    agent_id            TEXT NOT NULL,
    status              TEXT NOT NULL DEFAULT 'active'
                        CHECK (status IN ('active','acked','expired')),
    leased_at_ms        INTEGER NOT NULL,
    expires_at_ms       INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS pap_leases_agent ON pap_leases(agent_id, status);

-- Signed compute approvals. The row is the single-use record; the token is an
-- HMAC over this row's terms, so "approved: true" cannot stand in for it.
CREATE TABLE IF NOT EXISTS compute_approvals (
    approval_id         TEXT PRIMARY KEY,
    task_id             TEXT NOT NULL,
    capability          TEXT NOT NULL,
    workspace_id        TEXT NOT NULL,
    node_id             TEXT NOT NULL DEFAULT '',
    org_id              TEXT NOT NULL DEFAULT '',
    status              TEXT NOT NULL DEFAULT 'pending'
                        CHECK (status IN ('pending','consumed','revoked')),
    issued_at_ms        INTEGER NOT NULL,
    expires_at_ms       INTEGER NOT NULL,
    created_by          TEXT NOT NULL DEFAULT '',
    consumed_at_ms      INTEGER,
    consumed_by         TEXT NOT NULL DEFAULT ''
);
CREATE INDEX IF NOT EXISTS compute_approvals_status
    ON compute_approvals(status, expires_at_ms);

-- ── v9: self-hosted independent store node ─────────────────────────────────
-- One merchant, one instance, one database: the store tables below describe
-- *this* node's own store only. There is no tenant column and no consumer
-- table anywhere; a buyer is an opaque `pairwise_uid` string supplied by the
-- caller and checked against the row it was quoted for.

-- The merchant identity. The private key is sealed through the vault
-- (`vault2:` when a key is configured); the public half signs manifests,
-- quote snapshots, and every order-submission verification reads it back.
CREATE TABLE IF NOT EXISTS store_identity (
    id                  INTEGER PRIMARY KEY CHECK (id = 1),
    key_id              TEXT NOT NULL UNIQUE,
    public_key          TEXT NOT NULL,
    private_key_sealed  TEXT NOT NULL,
    created_at_ms       INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS store_profile (
    id                  INTEGER PRIMARY KEY CHECK (id = 1),
    store_id            TEXT NOT NULL UNIQUE,
    name                TEXT NOT NULL,
    description         TEXT NOT NULL DEFAULT '',
    logo_url            TEXT NOT NULL DEFAULT '',
    public_base_url     TEXT NOT NULL,
    currency            TEXT NOT NULL,
    fulfillment_methods TEXT NOT NULL DEFAULT 'digital',
    payment_methods     TEXT NOT NULL DEFAULT 'sandbox',
    status              TEXT NOT NULL DEFAULT 'draft'
                        CHECK (status IN ('draft','open','closed')),
    updated_at_ms       INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS store_products (
    product_id          TEXT PRIMARY KEY,
    sku                 TEXT NOT NULL UNIQUE,
    name                TEXT NOT NULL,
    description         TEXT NOT NULL DEFAULT '',
    price_minor         INTEGER NOT NULL CHECK (price_minor >= 0),
    currency            TEXT NOT NULL,
    kind                TEXT NOT NULL DEFAULT 'digital'
                        CHECK (kind IN ('digital','physical','booking','gift_card')),
    status              TEXT NOT NULL DEFAULT 'active'
                        CHECK (status IN ('active','archived')),
    metadata_json       TEXT NOT NULL DEFAULT '{}',
    created_at_ms       INTEGER NOT NULL,
    updated_at_ms       INTEGER NOT NULL
);

-- `reserved <= on_hand` is the anti-oversell invariant at the storage layer:
-- a reservation that would push it over is a constraint violation, not a
-- number a later report has to notice.
CREATE TABLE IF NOT EXISTS store_inventory (
    product_id          TEXT PRIMARY KEY REFERENCES store_products(product_id) ON DELETE CASCADE,
    on_hand             INTEGER NOT NULL DEFAULT 0 CHECK (on_hand >= 0),
    reserved            INTEGER NOT NULL DEFAULT 0 CHECK (reserved >= 0 AND reserved <= on_hand),
    updated_at_ms       INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS store_inventory_movements (
    movement_id         INTEGER PRIMARY KEY AUTOINCREMENT,
    product_id          TEXT NOT NULL,
    delta               INTEGER NOT NULL,
    reason              TEXT NOT NULL CHECK (reason IN ('stock','reserve','release','capture')),
    order_id            TEXT NOT NULL DEFAULT '',
    on_hand_after       INTEGER NOT NULL,
    reserved_after      INTEGER NOT NULL,
    created_at_ms       INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS store_inventory_movements_product
    ON store_inventory_movements(product_id, movement_id);

-- An immutable signed snapshot: `payload_b64` is the exact canonical JSON
-- that was signed, and order submission must echo those bytes back. Equality
-- with the stored column is the anti-tamper check; re-serialising a decoded
-- dict would accept a payload whose bytes changed but whose fields did not.
CREATE TABLE IF NOT EXISTS store_quotes (
    quote_id            TEXT PRIMARY KEY,
    store_id            TEXT NOT NULL,
    pairwise_uid        TEXT NOT NULL,
    sku                 TEXT NOT NULL,
    product_id          TEXT NOT NULL,
    quantity            INTEGER NOT NULL CHECK (quantity > 0),
    unit_price_minor    INTEGER NOT NULL CHECK (unit_price_minor >= 0),
    total_minor         INTEGER NOT NULL CHECK (total_minor >= 0),
    currency            TEXT NOT NULL,
    payment_method      TEXT NOT NULL,
    fulfillment         TEXT NOT NULL
                        CHECK (fulfillment IN ('digital','physical','booking','gift_card')),
    status              TEXT NOT NULL DEFAULT 'open'
                        CHECK (status IN ('open','consumed','expired')),
    payload_b64         TEXT NOT NULL,
    signature_b64       TEXT NOT NULL,
    approval_hash       TEXT NOT NULL,
    issued_at_ms        INTEGER NOT NULL,
    expires_at_ms       INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS store_quotes_expiry ON store_quotes(status, expires_at_ms);

CREATE TABLE IF NOT EXISTS store_orders (
    order_id            TEXT PRIMARY KEY,
    quote_id            TEXT NOT NULL UNIQUE REFERENCES store_quotes(quote_id),
    store_id            TEXT NOT NULL,
    pairwise_uid        TEXT NOT NULL,
    sku                 TEXT NOT NULL,
    product_id          TEXT NOT NULL,
    quantity            INTEGER NOT NULL CHECK (quantity > 0),
    unit_price_minor    INTEGER NOT NULL CHECK (unit_price_minor >= 0),
    total_minor         INTEGER NOT NULL CHECK (total_minor >= 0),
    currency            TEXT NOT NULL,
    payment_method      TEXT NOT NULL,
    fulfillment         TEXT NOT NULL
                        CHECK (fulfillment IN ('digital','physical','booking','gift_card')),
    status              TEXT NOT NULL DEFAULT 'pending_approval'
                        CHECK (status IN ('pending_approval','authorized','paid',
                                          'executing','fulfilled','refunded','cancelled')),
    payment_ref         TEXT NOT NULL DEFAULT '',
    delivery_sha256     TEXT NOT NULL DEFAULT '',
    delivery_state      TEXT NOT NULL DEFAULT 'pending'
                        CHECK (delivery_state IN ('pending','ready','delivered','address_pending')),
    delivery_sealed     TEXT NOT NULL DEFAULT '',
    address_sealed      TEXT NOT NULL DEFAULT '',
    address_revealed    INTEGER NOT NULL DEFAULT 0 CHECK (address_revealed IN (0,1)),
    created_at_ms       INTEGER NOT NULL,
    updated_at_ms       INTEGER NOT NULL,
    paid_at_ms          INTEGER,
    fulfilled_at_ms     INTEGER,
    refunded_at_ms      INTEGER,
    cancelled_at_ms     INTEGER
);
CREATE INDEX IF NOT EXISTS store_orders_pairwise
    ON store_orders(pairwise_uid, created_at_ms DESC);
CREATE INDEX IF NOT EXISTS store_orders_status ON store_orders(status, updated_at_ms DESC);

CREATE TABLE IF NOT EXISTS store_order_events (
    event_id            INTEGER PRIMARY KEY AUTOINCREMENT,
    order_id            TEXT NOT NULL,
    from_status         TEXT NOT NULL,
    to_status           TEXT NOT NULL,
    detail              TEXT NOT NULL DEFAULT '',
    created_at_ms       INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS store_order_events_order ON store_order_events(order_id, event_id);

-- The reversal record. One refund per order: the UNIQUE on order_id is what
-- makes a second refund attempt answer the first record instead of writing a
-- second reversal.
CREATE TABLE IF NOT EXISTS store_refunds (
    refund_id           TEXT PRIMARY KEY,
    order_id            TEXT NOT NULL UNIQUE,
    amount_minor        INTEGER NOT NULL,
    currency            TEXT NOT NULL,
    reason              TEXT NOT NULL DEFAULT '',
    ledger_txn_id       TEXT NOT NULL DEFAULT '',
    created_at_ms       INTEGER NOT NULL
);

-- The merchant's payment provider settings, sealed through the vault. The
-- provider is named in the clear because the console must render it; the
-- secret never leaves the box.
CREATE TABLE IF NOT EXISTS store_payment_config (
    id                  INTEGER PRIMARY KEY CHECK (id = 1),
    provider            TEXT NOT NULL DEFAULT 'sandbox'
                        CHECK (provider IN ('sandbox','btcpay','webhook','direct_address','selfhosted_crypto')),
    endpoint_url        TEXT NOT NULL DEFAULT '',
    webhook_secret_sealed TEXT NOT NULL DEFAULT '',
    direct_address      TEXT NOT NULL DEFAULT '',
    direct_network      TEXT NOT NULL DEFAULT '',
    direct_instructions TEXT NOT NULL DEFAULT '',
    btcpay_store_id     TEXT NOT NULL DEFAULT '',
    btcpay_api_key_sealed TEXT NOT NULL DEFAULT '',
    btcpay_xpub         TEXT NOT NULL DEFAULT '',
    btcpay_webhook_id   TEXT NOT NULL DEFAULT '',
    btcpay_public_url   TEXT NOT NULL DEFAULT '',
    gateway_base_url    TEXT NOT NULL DEFAULT '',
    gateway_api_key_sealed TEXT NOT NULL DEFAULT '',
    gateway_webhook_secret_sealed TEXT NOT NULL DEFAULT '',
    enabled_assets_json TEXT NOT NULL DEFAULT '',
    gateway_status_json TEXT NOT NULL DEFAULT '{}',
    gateway_checked_at_ms INTEGER NOT NULL DEFAULT 0,
    gateway_sweep_json  TEXT NOT NULL DEFAULT '{}',
    gateway_wallets_json TEXT NOT NULL DEFAULT '{}',
    gateway_payout_secret_sealed TEXT NOT NULL DEFAULT '',
    updated_at_ms       INTEGER NOT NULL
);

-- One row per enabled asset invoice created for an order on the self-hosted
-- crypto gateway. Addresses and exact crypto amounts are per order and per
-- asset; the suite-hosted checkout page reads these rows and never stores or
-- exposes the gateway's own URL.
CREATE TABLE IF NOT EXISTS store_crypto_channels (
    channel_id          TEXT PRIMARY KEY,
    order_id            TEXT NOT NULL REFERENCES store_orders(order_id),
    asset               TEXT NOT NULL,
    crypto              TEXT NOT NULL,
    network             TEXT NOT NULL,
    address             TEXT NOT NULL,
    payment_uri         TEXT NOT NULL,
    amount_crypto       TEXT NOT NULL,
    amount_fiat         TEXT NOT NULL,
    currency            TEXT NOT NULL,
    external_id         TEXT NOT NULL UNIQUE,
    status              TEXT NOT NULL DEFAULT 'pending'
                        CHECK (status IN ('pending','paid','expired','cancelled')),
    paid_amount_crypto  TEXT NOT NULL DEFAULT '',
    paid_txid           TEXT NOT NULL DEFAULT '',
    expires_at_ms       INTEGER NOT NULL,
    created_at_ms       INTEGER NOT NULL,
    paid_at_ms          INTEGER,
    UNIQUE (order_id, asset)
);
CREATE INDEX IF NOT EXISTS store_crypto_channels_order
    ON store_crypto_channels(order_id, created_at_ms);

-- Webhook decisions record only a sanitized reason code and opaque ids: no
-- keys, signatures, raw bodies or provider tracebacks ever reach this table.
CREATE TABLE IF NOT EXISTS store_crypto_webhook_audit (
    id                  INTEGER PRIMARY KEY AUTOINCREMENT,
    ts_ms               INTEGER NOT NULL,
    order_id            TEXT NOT NULL DEFAULT '',
    external_id         TEXT NOT NULL DEFAULT '',
    asset               TEXT NOT NULL DEFAULT '',
    reason              TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS store_crypto_webhook_audit_ts
    ON store_crypto_webhook_audit(ts_ms DESC);

-- The federation directory: only public signed manifest summaries from other
-- self-hosted instances. `public_key` is pinned on first ingest and a later
-- manifest claiming the same store_id under a different key is refused —
-- first registration owns the id.
CREATE TABLE IF NOT EXISTS directory_stores (
    store_id            TEXT PRIMARY KEY,
    key_id              TEXT NOT NULL,
    public_key          TEXT NOT NULL,
    name                TEXT NOT NULL,
    description         TEXT NOT NULL DEFAULT '',
    public_base_url     TEXT NOT NULL,
    currency            TEXT NOT NULL,
    product_count       INTEGER NOT NULL DEFAULT 0,
    manifest_b64        TEXT NOT NULL,
    signature_b64       TEXT NOT NULL,
    manifest_sha256     TEXT NOT NULL,
    updated_at_ms       INTEGER NOT NULL
);

-- No plaintext audit: a tool name, the caller's opaque uid, and an outcome.
CREATE TABLE IF NOT EXISTS store_mcp_audit (
    audit_id            INTEGER PRIMARY KEY AUTOINCREMENT,
    tool                TEXT NOT NULL,
    pairwise_uid        TEXT NOT NULL DEFAULT '',
    ok                  INTEGER NOT NULL CHECK (ok IN (0,1)),
    error_code          TEXT NOT NULL DEFAULT '',
    created_at_ms       INTEGER NOT NULL
);

-- ── v10: booking slots, bearer gift cards, notifications, check-in ───────
-- A booking product owns one schedule; its slots are derived from the weekly
-- windows. A hold is the atomic capacity reservation: `held` while its quote
-- is open, `confirmed` once an order owns it, `expired` when the hold clock
-- passes (lazily recycled by the engine), `released` when the slot is given
-- up. Capacity is always checked under `BEGIN IMMEDIATE`, so two buyers can
-- never both win the last seat.
CREATE TABLE IF NOT EXISTS store_booking_schedules (
    product_id          TEXT PRIMARY KEY REFERENCES store_products(product_id) ON DELETE CASCADE,
    timezone            TEXT NOT NULL DEFAULT 'UTC',
    weekly_json         TEXT NOT NULL DEFAULT '[]',
    duration_minutes    INTEGER NOT NULL CHECK (duration_minutes > 0),
    buffer_minutes      INTEGER NOT NULL DEFAULT 0 CHECK (buffer_minutes >= 0),
    capacity            INTEGER NOT NULL DEFAULT 1 CHECK (capacity > 0),
    cancel_cutoff_minutes INTEGER NOT NULL DEFAULT 0 CHECK (cancel_cutoff_minutes >= 0),
    updated_at_ms       INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS store_booking_holds (
    hold_id             TEXT PRIMARY KEY,
    quote_id            TEXT NOT NULL DEFAULT '',
    order_id            TEXT NOT NULL DEFAULT '',
    product_id          TEXT NOT NULL,
    slot_id             TEXT NOT NULL,
    start_at_ms         INTEGER NOT NULL,
    end_at_ms           INTEGER NOT NULL,
    quantity            INTEGER NOT NULL CHECK (quantity > 0),
    status              TEXT NOT NULL DEFAULT 'held'
                        CHECK (status IN ('held','confirmed','released','expired')),
    expires_at_ms       INTEGER NOT NULL,
    created_at_ms       INTEGER NOT NULL,
    updated_at_ms       INTEGER NOT NULL
);
CREATE UNIQUE INDEX IF NOT EXISTS store_booking_holds_quote
    ON store_booking_holds(quote_id) WHERE quote_id != '';
CREATE INDEX IF NOT EXISTS store_booking_holds_slot
    ON store_booking_holds(product_id, start_at_ms, status);
CREATE INDEX IF NOT EXISTS store_booking_holds_order
    ON store_booking_holds(order_id);
CREATE INDEX IF NOT EXISTS store_booking_holds_expiry
    ON store_booking_holds(status, expires_at_ms);

-- A bearer gift card is single-merchant store credit: the card row is the
-- spendable promise, its balance is mirrored in the ledger wallet
-- `giftcard:<card_id>`, and every movement is recorded in both. Only the
-- SHA-256 of the claim secret is stored; the plaintext leaves the box once,
-- inside the order's sealed one-shot delivery. `signature_b64` is the
-- merchant's Ed25519 signature over the card record, so a holder can prove
-- the card is authentic without calling the node.
CREATE TABLE IF NOT EXISTS store_gift_cards (
    card_id             TEXT PRIMARY KEY,
    store_id            TEXT NOT NULL,
    order_id            TEXT NOT NULL DEFAULT '',
    denomination_minor  INTEGER NOT NULL CHECK (denomination_minor > 0),
    initial_minor       INTEGER NOT NULL CHECK (initial_minor > 0),
    balance_minor       INTEGER NOT NULL CHECK (balance_minor >= 0),
    currency            TEXT NOT NULL,
    status              TEXT NOT NULL DEFAULT 'issued'
                        CHECK (status IN ('issued','claimed','partially_redeemed',
                                          'depleted','expired','revoked')),
    claim_hash          TEXT NOT NULL DEFAULT '',
    holder_uid          TEXT NOT NULL DEFAULT '',
    signature_b64       TEXT NOT NULL DEFAULT '',
    issued_at_ms        INTEGER NOT NULL,
    claimed_at_ms       INTEGER,
    expires_at_ms       INTEGER NOT NULL,
    updated_at_ms       INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS store_gift_cards_holder
    ON store_gift_cards(holder_uid, issued_at_ms DESC);
CREATE INDEX IF NOT EXISTS store_gift_cards_order ON store_gift_cards(order_id);

CREATE TABLE IF NOT EXISTS store_gift_card_movements (
    movement_id         INTEGER PRIMARY KEY AUTOINCREMENT,
    card_id             TEXT NOT NULL,
    order_id            TEXT NOT NULL DEFAULT '',
    kind                TEXT NOT NULL CHECK (kind IN ('issue','redeem','refund')),
    amount_minor        INTEGER NOT NULL CHECK (amount_minor > 0),
    balance_after_minor INTEGER NOT NULL CHECK (balance_after_minor >= 0),
    ledger_txn_id       TEXT NOT NULL DEFAULT '',
    created_at_ms       INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS store_gift_card_movements_card
    ON store_gift_card_movements(card_id, movement_id);

-- The anonymous notification outbox: one row per event, pulled by the
-- caller's own pairwise_uid, delivered exactly once (the payload is wiped on
-- read). No phone number, address or email exists anywhere in this table.
CREATE TABLE IF NOT EXISTS store_notifications (
    notification_id     TEXT PRIMARY KEY,
    pairwise_uid        TEXT NOT NULL,
    kind                TEXT NOT NULL,
    order_id            TEXT NOT NULL DEFAULT '',
    payload_json        TEXT NOT NULL DEFAULT '{}',
    status              TEXT NOT NULL DEFAULT 'pending'
                        CHECK (status IN ('pending','delivered')),
    created_at_ms       INTEGER NOT NULL,
    delivered_at_ms     INTEGER
);
CREATE INDEX IF NOT EXISTS store_notifications_uid
    ON store_notifications(pairwise_uid, status, created_at_ms);

-- One-time check-in credentials: only the hash is stored, and consuming one
-- is the merchant's side of "the appointment actually happened".
CREATE TABLE IF NOT EXISTS store_checkin_tokens (
    token_hash          TEXT PRIMARY KEY,
    order_id            TEXT NOT NULL,
    expires_at_ms       INTEGER NOT NULL,
    consumed_at_ms      INTEGER,
    created_at_ms       INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS store_checkin_tokens_order
    ON store_checkin_tokens(order_id);

-- ── v11: Service Suite 2.0 — identity, registry, subscriptions, entitlements ──
-- Six identity subjects, kept in separate tables on purpose: a `pairwise_uid`
-- (user) never fills a service slot, an operator is not a client, a session is
-- not a credential, and an entitlement is a right, not an identity. Money-like
-- fields are INTEGER minor units throughout; quotas are integers; nothing in
-- this block is a currency.

CREATE TABLE IF NOT EXISTS suite_service_identities (
    service_id          TEXT PRIMARY KEY,
    issuer_id           TEXT NOT NULL,
    operator_id         TEXT NOT NULL DEFAULT '',
    service_name        TEXT NOT NULL,
    service_version     TEXT NOT NULL DEFAULT '1.0.0',
    trust_level         TEXT NOT NULL DEFAULT 'self_hosted'
                        CHECK (trust_level IN ('official','self_hosted','community','third_party')),
    lifecycle_state     TEXT NOT NULL DEFAULT 'draft'
                        CHECK (lifecycle_state IN ('draft','active','suspended','revoked','retired')),
    endpoint            TEXT NOT NULL DEFAULT '',
    capabilities_json   TEXT NOT NULL DEFAULT '[]',
    protocol_versions_json TEXT NOT NULL DEFAULT '[]',
    public_key          TEXT NOT NULL DEFAULT '',
    key_version         INTEGER NOT NULL DEFAULT 1 CHECK (key_version >= 1),
    issued_at_ms        INTEGER NOT NULL,
    expires_at_ms       INTEGER,
    updated_at_ms       INTEGER NOT NULL
);

-- Key history: rotation keeps the old key usable inside an explicit overlap
-- window (`retiring` + valid_until_ms) and revocation cuts it immediately.
CREATE TABLE IF NOT EXISTS suite_identity_keys (
    service_id          TEXT NOT NULL,
    key_version         INTEGER NOT NULL CHECK (key_version >= 1),
    public_key          TEXT NOT NULL,
    status              TEXT NOT NULL DEFAULT 'active'
                        CHECK (status IN ('active','retiring','revoked')),
    valid_from_ms       INTEGER NOT NULL,
    valid_until_ms      INTEGER,
    revoked_at_ms       INTEGER,
    reason              TEXT NOT NULL DEFAULT '',
    created_at_ms       INTEGER NOT NULL,
    PRIMARY KEY (service_id, key_version)
);

CREATE TABLE IF NOT EXISTS suite_operators (
    operator_id         TEXT PRIMARY KEY,
    display_name        TEXT NOT NULL,
    public_key          TEXT NOT NULL DEFAULT '',
    status              TEXT NOT NULL DEFAULT 'active'
                        CHECK (status IN ('active','suspended','revoked')),
    created_at_ms       INTEGER NOT NULL,
    updated_at_ms       INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS suite_clients (
    client_id           TEXT PRIMARY KEY,
    operator_id         TEXT NOT NULL DEFAULT '',
    display_name        TEXT NOT NULL,
    public_key          TEXT NOT NULL DEFAULT '',
    status              TEXT NOT NULL DEFAULT 'active'
                        CHECK (status IN ('active','suspended','revoked')),
    created_at_ms       INTEGER NOT NULL,
    updated_at_ms       INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS suite_sessions (
    session_id          TEXT PRIMARY KEY,
    client_id           TEXT NOT NULL,
    service_id          TEXT NOT NULL DEFAULT '',
    granted_scopes_json TEXT NOT NULL DEFAULT '[]',
    issued_at_ms        INTEGER NOT NULL,
    expires_at_ms       INTEGER NOT NULL,
    status              TEXT NOT NULL DEFAULT 'active'
                        CHECK (status IN ('active','revoked','expired')),
    revoked_at_ms       INTEGER
);
CREATE INDEX IF NOT EXISTS suite_sessions_client
    ON suite_sessions(client_id, issued_at_ms DESC);

-- One audit stream for every subject kind: rotation, revocation, migration,
-- grant. `detail_json` holds the before/after without secrets.
CREATE TABLE IF NOT EXISTS suite_identity_events (
    event_id            TEXT PRIMARY KEY,
    subject_kind        TEXT NOT NULL
                        CHECK (subject_kind IN ('user','service','operator','client','session','entitlement')),
    subject_id          TEXT NOT NULL,
    action              TEXT NOT NULL,
    detail_json         TEXT NOT NULL DEFAULT '{}',
    created_at_ms       INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS suite_identity_events_subject
    ON suite_identity_events(subject_kind, subject_id, created_at_ms DESC);

-- ServicePackage 2.0. `status` is the review/publication lifecycle; the
-- runtime truth lives in `health_status` and is updated by probes only — a
-- `published` row with `health_status='unknown'` is exactly what it says.
CREATE TABLE IF NOT EXISTS suite_packages (
    package_id          TEXT PRIMARY KEY,
    service_id          TEXT NOT NULL,
    version             TEXT NOT NULL,
    manifest_hash       TEXT NOT NULL,
    package_json        TEXT NOT NULL,
    signature           TEXT NOT NULL DEFAULT '',
    status              TEXT NOT NULL DEFAULT 'draft'
                        CHECK (status IN ('draft','pending_review','approved','published',
                                          'suspended','deprecated','retired')),
    health_status       TEXT NOT NULL DEFAULT 'unknown'
                        CHECK (health_status IN ('unknown','healthy','degraded','unhealthy')),
    last_health_at_ms   INTEGER,
    review_note         TEXT NOT NULL DEFAULT '',
    created_at_ms       INTEGER NOT NULL,
    updated_at_ms       INTEGER NOT NULL,
    UNIQUE (service_id, version)
);
CREATE INDEX IF NOT EXISTS suite_packages_status
    ON suite_packages(status, service_id);

-- The publication pointer per service: rollback moves it, history stays.
CREATE TABLE IF NOT EXISTS suite_registry (
    service_id          TEXT PRIMARY KEY,
    current_package_id  TEXT NOT NULL,
    updated_at_ms       INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS suite_package_events (
    event_id            TEXT PRIMARY KEY,
    package_id          TEXT NOT NULL,
    from_status         TEXT NOT NULL DEFAULT '',
    to_status           TEXT NOT NULL,
    note                TEXT NOT NULL DEFAULT '',
    created_at_ms       INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS suite_package_events_pkg
    ON suite_package_events(package_id, created_at_ms DESC);

CREATE TABLE IF NOT EXISTS suite_plans (
    plan_id             TEXT PRIMARY KEY,
    service_id          TEXT NOT NULL,
    name                TEXT NOT NULL,
    kind                TEXT NOT NULL
                        CHECK (kind IN ('free','trial','monthly','annual','usage_based',
                                        'prepaid','enterprise','custom')),
    price_minor         INTEGER NOT NULL DEFAULT 0 CHECK (price_minor >= 0),
    currency            TEXT NOT NULL DEFAULT 'POPX-CP',
    period_days         INTEGER NOT NULL DEFAULT 0 CHECK (period_days >= 0),
    quota_json          TEXT NOT NULL DEFAULT '{}',
    status              TEXT NOT NULL DEFAULT 'active'
                        CHECK (status IN ('active','retired')),
    created_at_ms       INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS suite_subscriptions (
    subscription_id     TEXT PRIMARY KEY,
    plan_id             TEXT NOT NULL,
    service_id          TEXT NOT NULL,
    subject_id          TEXT NOT NULL,
    state               TEXT NOT NULL DEFAULT 'pending'
                        CHECK (state IN ('pending','active','past_due','grace_period',
                                         'suspended','cancelled','expired')),
    current_period_start_ms INTEGER NOT NULL DEFAULT 0,
    current_period_end_ms   INTEGER NOT NULL DEFAULT 0,
    state_deadline_ms   INTEGER,
    payment_ref         TEXT NOT NULL DEFAULT '',
    idempotency_key     TEXT UNIQUE,
    created_at_ms       INTEGER NOT NULL,
    updated_at_ms       INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS suite_subscriptions_subject
    ON suite_subscriptions(subject_id, service_id);

-- Payment webhook events are the idempotency ledger for state transitions:
-- event_id is UNIQUE, so a replayed callback answers the first transition.
CREATE TABLE IF NOT EXISTS suite_subscription_events (
    event_id            TEXT PRIMARY KEY,
    subscription_id     TEXT NOT NULL,
    kind                TEXT NOT NULL,
    from_state          TEXT NOT NULL DEFAULT '',
    to_state            TEXT NOT NULL DEFAULT '',
    detail_json         TEXT NOT NULL DEFAULT '{}',
    created_at_ms       INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS suite_subscription_events_sub
    ON suite_subscription_events(subscription_id, created_at_ms DESC);

-- Entitlements are rights, not balances: quota_total/quota_used are integer
-- counters; `signature` is a detached signature over the canonical body, so a
-- stored row can be verified offline without trusting this database.
CREATE TABLE IF NOT EXISTS suite_entitlements (
    entitlement_id      TEXT PRIMARY KEY,
    subject_id          TEXT NOT NULL,
    issuer_id           TEXT NOT NULL,
    service_id          TEXT NOT NULL,
    capability_id       TEXT NOT NULL,
    scope               TEXT NOT NULL DEFAULT '*',
    quota_total         INTEGER NOT NULL DEFAULT 0 CHECK (quota_total >= 0),
    quota_used          INTEGER NOT NULL DEFAULT 0 CHECK (quota_used >= 0),
    valid_from_ms       INTEGER NOT NULL,
    expires_at_ms       INTEGER,
    status              TEXT NOT NULL DEFAULT 'active'
                        CHECK (status IN ('active','suspended','revoked','expired','superseded')),
    source              TEXT NOT NULL DEFAULT 'operator_grant'
                        CHECK (source IN ('subscription','operator_grant',
                                          'offline_credential','delegation')),
    source_ref          TEXT NOT NULL DEFAULT '',
    delegation_json     TEXT NOT NULL DEFAULT '{}',
    signature           TEXT NOT NULL DEFAULT '',
    created_at_ms       INTEGER NOT NULL,
    updated_at_ms       INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS suite_entitlements_subject
    ON suite_entitlements(subject_id, service_id, status);

-- Server-side meter prices: the caller reports a quantity, never an amount.
CREATE TABLE IF NOT EXISTS suite_meter_prices (
    service_id          TEXT NOT NULL,
    meter               TEXT NOT NULL
                        CHECK (meter IN ('requests','tokens','compute_ms','storage_mb','media')),
    unit_price_minor    INTEGER NOT NULL CHECK (unit_price_minor >= 0),
    currency            TEXT NOT NULL DEFAULT 'POPX-CP',
    updated_at_ms       INTEGER NOT NULL,
    PRIMARY KEY (service_id, meter)
);

CREATE TABLE IF NOT EXISTS suite_usage_events (
    event_id            TEXT PRIMARY KEY,
    idempotency_key     TEXT NOT NULL UNIQUE,
    service_id          TEXT NOT NULL,
    subject_id          TEXT NOT NULL,
    entitlement_id      TEXT NOT NULL DEFAULT '',
    meter               TEXT NOT NULL
                        CHECK (meter IN ('requests','tokens','compute_ms','storage_mb','media')),
    quantity            INTEGER NOT NULL CHECK (quantity > 0),
    unit_price_minor    INTEGER NOT NULL CHECK (unit_price_minor >= 0),
    amount_minor        INTEGER NOT NULL CHECK (amount_minor >= 0),
    currency            TEXT NOT NULL DEFAULT 'POPX-CP',
    occurred_at_ms      INTEGER NOT NULL,
    received_at_ms      INTEGER NOT NULL,
    reservation_id      TEXT NOT NULL DEFAULT '',
    detail_json         TEXT NOT NULL DEFAULT '{}'
);
CREATE INDEX IF NOT EXISTS suite_usage_events_service
    ON suite_usage_events(service_id, occurred_at_ms);

CREATE TABLE IF NOT EXISTS suite_usage_reservations (
    reservation_id      TEXT PRIMARY KEY,
    subject_id          TEXT NOT NULL,
    service_id          TEXT NOT NULL,
    meter               TEXT NOT NULL,
    amount_minor        INTEGER NOT NULL CHECK (amount_minor > 0),
    currency            TEXT NOT NULL DEFAULT 'POPX-CP',
    wallet_id           TEXT NOT NULL DEFAULT '',
    status              TEXT NOT NULL DEFAULT 'reserved'
                        CHECK (status IN ('reserved','captured','released','refunded')),
    created_at_ms       INTEGER NOT NULL,
    updated_at_ms       INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS suite_usage_reservations_subject
    ON suite_usage_reservations(subject_id, status);

CREATE TABLE IF NOT EXISTS suite_settlement_runs (
    run_id              TEXT PRIMARY KEY,
    period_start_ms     INTEGER NOT NULL,
    period_end_ms       INTEGER NOT NULL,
    currency            TEXT NOT NULL,
    platform_fee_bps    INTEGER NOT NULL DEFAULT 0 CHECK (platform_fee_bps >= 0),
    totals_json         TEXT NOT NULL,
    created_at_ms       INTEGER NOT NULL
);

-- Layered channel key management (identity -> session -> epoch). Only
-- fingerprints are stored; the derived keys live in the caller's process.
-- This table tracks epochs and revocation — it never carries message bytes,
-- and the shipped `popopx.channel.enc.v1` envelope is unchanged.
CREATE TABLE IF NOT EXISTS suite_channel_epochs (
    channel_id          TEXT NOT NULL,
    epoch               INTEGER NOT NULL CHECK (epoch >= 1),
    session_id          TEXT NOT NULL DEFAULT '',
    identity_fingerprint TEXT NOT NULL,
    session_fingerprint TEXT NOT NULL,
    epoch_fingerprint   TEXT NOT NULL,
    status              TEXT NOT NULL DEFAULT 'active'
                        CHECK (status IN ('active','retired','revoked')),
    created_at_ms       INTEGER NOT NULL,
    retired_at_ms       INTEGER,
    PRIMARY KEY (channel_id, epoch)
);

CREATE TABLE IF NOT EXISTS suite_channel_sessions (
    channel_session_id  TEXT PRIMARY KEY,
    channel_kind        TEXT NOT NULL
                        CHECK (channel_kind IN ('user_service','service_service','private')),
    initiator_id        TEXT NOT NULL,
    responder_id        TEXT NOT NULL,
    channel_id          TEXT NOT NULL,
    epoch               INTEGER NOT NULL DEFAULT 1,
    state               TEXT NOT NULL DEFAULT 'active'
                        CHECK (state IN ('active','closed','revoked','expired')),
    issued_at_ms        INTEGER NOT NULL,
    expires_at_ms       INTEGER
);
CREATE INDEX IF NOT EXISTS suite_channel_sessions_channel
    ON suite_channel_sessions(channel_id, state);

-- The three optional external adapters. Each row is independent: enabling or
-- breaking one says nothing about the others or about the core gateway.
CREATE TABLE IF NOT EXISTS suite_adapters (
    adapter_id          TEXT PRIMARY KEY
                        CHECK (adapter_id IN ('chat','bot_studio','mac_node')),
    endpoint            TEXT NOT NULL DEFAULT '',
    status              TEXT NOT NULL DEFAULT 'disabled'
                        CHECK (status IN ('enabled','disabled','revoked')),
    health_status       TEXT NOT NULL DEFAULT 'unknown'
                        CHECK (health_status IN ('unknown','healthy','degraded','disconnected')),
    failure_count       INTEGER NOT NULL DEFAULT 0 CHECK (failure_count >= 0),
    next_retry_ms       INTEGER NOT NULL DEFAULT 0,
    last_ok_ms          INTEGER,
    last_error          TEXT NOT NULL DEFAULT '',
    updated_at_ms       INTEGER NOT NULL
);

-- SignedServiceCredential issuance registry; verification is stateless once
-- the signature checks out, but revocation must be immediate, so every issued
-- credential keeps a row that verification consults.
CREATE TABLE IF NOT EXISTS suite_service_credentials (
    credential_id       TEXT PRIMARY KEY,
    client_id           TEXT NOT NULL,
    service_id          TEXT NOT NULL,
    capability_id       TEXT NOT NULL,
    scope               TEXT NOT NULL DEFAULT '*',
    audience            TEXT NOT NULL,
    quota               INTEGER NOT NULL DEFAULT 0 CHECK (quota >= 0),
    issued_at_ms        INTEGER NOT NULL,
    expires_at_ms       INTEGER NOT NULL,
    signature           TEXT NOT NULL,
    status              TEXT NOT NULL DEFAULT 'active'
                        CHECK (status IN ('active','revoked')),
    revoked_at_ms       INTEGER
);
CREATE INDEX IF NOT EXISTS suite_service_credentials_service
    ON suite_service_credentials(service_id, status);

-- ── v9: the double-entry platform ledger (POPX-CP, integer minor units) ───
-- `ledger_wallets` is the only balance; every change is a transaction whose
-- two entries balance, and the transaction row is chained to the previous
-- one by hash. The append-only triggers below make "correct the history"
-- impossible by UPDATE or DELETE — a correction is a new transaction.
CREATE TABLE IF NOT EXISTS ledger_wallets (
    wallet_id           TEXT PRIMARY KEY,
    owner               TEXT NOT NULL,
    currency            TEXT NOT NULL,
    available_minor     INTEGER NOT NULL DEFAULT 0 CHECK (available_minor >= 0),
    reserved_minor      INTEGER NOT NULL DEFAULT 0 CHECK (reserved_minor >= 0),
    created_at_ms       INTEGER NOT NULL,
    updated_at_ms       INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS ledger_transactions (
    txn_id              TEXT PRIMARY KEY,
    wallet_id           TEXT NOT NULL,
    kind                TEXT NOT NULL
                        CHECK (kind IN ('grant','reserve','capture','release','refund',
                                        'gift_card_issue','gift_card_redeem','gift_card_refund',
                                        'usage_reserve','usage_capture','usage_release','usage_refund')),
    idempotency_key     TEXT NOT NULL UNIQUE,
    amount_minor        INTEGER NOT NULL CHECK (amount_minor > 0),
    currency            TEXT NOT NULL,
    order_id            TEXT NOT NULL DEFAULT '',
    prev_hash           TEXT NOT NULL,
    entry_hash          TEXT NOT NULL,
    detail_json         TEXT NOT NULL DEFAULT '{}',
    created_at_ms       INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS ledger_transactions_wallet
    ON ledger_transactions(wallet_id, created_at_ms DESC);

CREATE TABLE IF NOT EXISTS ledger_entries (
    entry_id            INTEGER PRIMARY KEY AUTOINCREMENT,
    txn_id              TEXT NOT NULL REFERENCES ledger_transactions(txn_id),
    account             TEXT NOT NULL,
    direction           TEXT NOT NULL CHECK (direction IN ('debit','credit')),
    amount_minor        INTEGER NOT NULL CHECK (amount_minor > 0),
    currency            TEXT NOT NULL,
    created_at_ms       INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS ledger_entries_txn ON ledger_entries(txn_id);

CREATE TABLE IF NOT EXISTS ledger_pricing_snapshots (
    snapshot_id         TEXT PRIMARY KEY,
    sku                 TEXT NOT NULL DEFAULT '',
    order_id            TEXT NOT NULL DEFAULT '',
    unit_price_minor    INTEGER NOT NULL,
    quantity            INTEGER NOT NULL,
    total_minor         INTEGER NOT NULL,
    currency            TEXT NOT NULL,
    captured_at_ms      INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS ledger_refund_records (
    refund_id           TEXT PRIMARY KEY,
    txn_id              TEXT NOT NULL,
    order_id            TEXT NOT NULL,
    amount_minor        INTEGER NOT NULL,
    currency            TEXT NOT NULL,
    created_at_ms       INTEGER NOT NULL
);
CREATE UNIQUE INDEX IF NOT EXISTS ledger_refund_records_order
    ON ledger_refund_records(order_id);

CREATE TRIGGER IF NOT EXISTS ledger_transactions_no_update
BEFORE UPDATE ON ledger_transactions
BEGIN
    SELECT RAISE(ABORT, 'ledger_transactions is append-only');
END;
CREATE TRIGGER IF NOT EXISTS ledger_transactions_no_delete
BEFORE DELETE ON ledger_transactions
BEGIN
    SELECT RAISE(ABORT, 'ledger_transactions is append-only');
END;
CREATE TRIGGER IF NOT EXISTS ledger_entries_no_update
BEFORE UPDATE ON ledger_entries
BEGIN
    SELECT RAISE(ABORT, 'ledger_entries is append-only');
END;
CREATE TRIGGER IF NOT EXISTS ledger_entries_no_delete
BEFORE DELETE ON ledger_entries
BEGIN
    SELECT RAISE(ABORT, 'ledger_entries is append-only');
END;
CREATE TRIGGER IF NOT EXISTS ledger_refund_records_no_update
BEFORE UPDATE ON ledger_refund_records
BEGIN
    SELECT RAISE(ABORT, 'ledger_refund_records is append-only');
END;
CREATE TRIGGER IF NOT EXISTS ledger_refund_records_no_delete
BEFORE DELETE ON ledger_refund_records
BEGIN
    SELECT RAISE(ABORT, 'ledger_refund_records is append-only');
END;

-- ── Business Commerce & Workflow (schema v12) ──────────────────────────────
-- One merchant row per storefront; `service_id` is the public identity the
-- connection URI names. Customers never get a row: every customer-facing fact
-- hangs off an opaque pairwise_connection_id.
CREATE TABLE IF NOT EXISTS biz_merchants (
    merchant_id         TEXT PRIMARY KEY,
    service_id          TEXT NOT NULL UNIQUE,
    display_name        TEXT NOT NULL,
    description         TEXT NOT NULL DEFAULT '',
    industry            TEXT NOT NULL,
    routing_mode        TEXT NOT NULL DEFAULT 'bot_first'
                        CHECK (routing_mode IN ('bot_first','human_only','hybrid')),
    availability        TEXT NOT NULL DEFAULT 'online'
                        CHECK (availability IN ('online','offline')),
    onboarding_state    TEXT NOT NULL DEFAULT 'draft'
                        CHECK (onboarding_state IN ('draft','ready')),
    certification_status TEXT NOT NULL DEFAULT 'self_declared'
                        CHECK (certification_status IN ('self_declared','verified')),
    service_public_key  TEXT NOT NULL DEFAULT '',
    welcome_message     TEXT NOT NULL DEFAULT '',
    erp_webhook_url     TEXT NOT NULL DEFAULT '',
    erp_key_id          TEXT NOT NULL DEFAULT '',
    erp_enabled         INTEGER NOT NULL DEFAULT 0,
    metadata_json       TEXT NOT NULL DEFAULT '{}',
    created_at_ms       INTEGER NOT NULL,
    updated_at_ms       INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS biz_merchants_industry ON biz_merchants(industry);

CREATE TABLE IF NOT EXISTS biz_connection_tokens (
    token_id            TEXT PRIMARY KEY,
    merchant_id         TEXT NOT NULL REFERENCES biz_merchants(merchant_id) ON DELETE CASCADE,
    token_hash          TEXT NOT NULL UNIQUE,
    token_prefix        TEXT NOT NULL,
    kind                TEXT NOT NULL DEFAULT 'channel'
                        CHECK (kind IN ('channel','session')),
    pairwise_connection_id TEXT NOT NULL DEFAULT '',
    scopes_json         TEXT NOT NULL DEFAULT '[]',
    state               TEXT NOT NULL DEFAULT 'active' CHECK (state IN ('active','revoked')),
    created_at_ms       INTEGER NOT NULL,
    revoked_at_ms       INTEGER
);
CREATE INDEX IF NOT EXISTS biz_connection_tokens_merchant
    ON biz_connection_tokens(merchant_id, state);
CREATE INDEX IF NOT EXISTS biz_connection_tokens_pair
    ON biz_connection_tokens(pairwise_connection_id, state);

CREATE TABLE IF NOT EXISTS biz_catalog_items (
    item_id             TEXT PRIMARY KEY,
    merchant_id         TEXT NOT NULL REFERENCES biz_merchants(merchant_id) ON DELETE CASCADE,
    external_item_id    TEXT NOT NULL,
    title               TEXT NOT NULL,
    description         TEXT NOT NULL DEFAULT '',
    fulfillment_type    TEXT NOT NULL
                        CHECK (fulfillment_type IN ('physical_goods','local_service','digital_entitlement','ai_compute')),
    price_minor         INTEGER NOT NULL DEFAULT 0,
    currency            TEXT NOT NULL DEFAULT 'CNY',
    credit_unit         TEXT NOT NULL DEFAULT '',
    inventory           INTEGER NOT NULL DEFAULT 0,
    sku                 TEXT NOT NULL DEFAULT '',
    listing_state       TEXT NOT NULL DEFAULT 'listed'
                        CHECK (listing_state IN ('listed','unlisted','archived')),
    metadata_json       TEXT NOT NULL DEFAULT '{}',
    created_at_ms       INTEGER NOT NULL,
    updated_at_ms       INTEGER NOT NULL,
    UNIQUE (merchant_id, external_item_id)
);
CREATE INDEX IF NOT EXISTS biz_catalog_items_merchant
    ON biz_catalog_items(merchant_id, listing_state);

-- Video channel items (schema v16). A video is a listed content item owned by
-- one merchant; `required_item_id` optionally gates playback on a
-- digital_entitlement catalog line (paid video). `media_ref_sealed` holds the
-- encrypted media access reference (vault) or a one-way opaque token.
CREATE TABLE IF NOT EXISTS biz_video_items (
    video_id            TEXT PRIMARY KEY,
    merchant_id         TEXT NOT NULL REFERENCES biz_merchants(merchant_id) ON DELETE CASCADE,
    external_video_id   TEXT NOT NULL,
    title               TEXT NOT NULL,
    description         TEXT NOT NULL DEFAULT '',
    cover_url           TEXT NOT NULL DEFAULT '',
    duration_ms         INTEGER NOT NULL DEFAULT 0,
    media_ref_sealed    TEXT NOT NULL DEFAULT '',
    required_item_id    TEXT NOT NULL DEFAULT '',
    listing_state       TEXT NOT NULL DEFAULT 'listed'
                        CHECK (listing_state IN ('draft','listed','unlisted','archived')),
    metadata_json       TEXT NOT NULL DEFAULT '{}',
    created_at_ms       INTEGER NOT NULL,
    updated_at_ms       INTEGER NOT NULL,
    published_at_ms     INTEGER NOT NULL DEFAULT 0,
    UNIQUE (merchant_id, external_video_id)
);
CREATE INDEX IF NOT EXISTS biz_video_items_merchant
    ON biz_video_items(merchant_id, listing_state);

CREATE TABLE IF NOT EXISTS biz_carts (
    cart_id             TEXT PRIMARY KEY,
    merchant_id         TEXT NOT NULL REFERENCES biz_merchants(merchant_id) ON DELETE CASCADE,
    pairwise_connection_id TEXT NOT NULL,
    items_json          TEXT NOT NULL DEFAULT '[]',
    status              TEXT NOT NULL DEFAULT 'open'
                        CHECK (status IN ('open','ordered','abandoned')),
    created_at_ms       INTEGER NOT NULL,
    updated_at_ms       INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS biz_carts_pair
    ON biz_carts(pairwise_connection_id, merchant_id);

CREATE TABLE IF NOT EXISTS biz_orders (
    order_id            TEXT PRIMARY KEY,
    merchant_id         TEXT NOT NULL REFERENCES biz_merchants(merchant_id) ON DELETE CASCADE,
    pairwise_connection_id TEXT NOT NULL,
    cart_id             TEXT NOT NULL DEFAULT '',
    external_order_id   TEXT NOT NULL DEFAULT '',
    state               TEXT NOT NULL DEFAULT 'draft'
                        CHECK (state IN ('draft','pending_confirmation','confirmed','processing','fulfilled','completed','cancelled','refund_requested','refunded')),
    items_json          TEXT NOT NULL DEFAULT '[]',
    total_minor         INTEGER NOT NULL DEFAULT 0,
    currency            TEXT NOT NULL DEFAULT 'CNY',
    delivery_address_sealed TEXT NOT NULL DEFAULT '',
    consent_id          TEXT NOT NULL DEFAULT '',
    erp_synced          INTEGER NOT NULL DEFAULT 0,
    metadata_json       TEXT NOT NULL DEFAULT '{}',
    created_at_ms       INTEGER NOT NULL,
    updated_at_ms       INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS biz_orders_pair
    ON biz_orders(pairwise_connection_id, state);
CREATE INDEX IF NOT EXISTS biz_orders_merchant
    ON biz_orders(merchant_id, created_at_ms DESC);
CREATE UNIQUE INDEX IF NOT EXISTS biz_orders_external
    ON biz_orders(merchant_id, external_order_id) WHERE external_order_id <> '';

CREATE TABLE IF NOT EXISTS biz_order_events (
    event_pk            INTEGER PRIMARY KEY AUTOINCREMENT,
    order_id            TEXT NOT NULL REFERENCES biz_orders(order_id) ON DELETE CASCADE,
    from_state          TEXT NOT NULL,
    to_state            TEXT NOT NULL,
    actor               TEXT NOT NULL DEFAULT 'merchant',
    detail_json         TEXT NOT NULL DEFAULT '{}',
    ts_ms               INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS biz_booking_slots (
    slot_id             TEXT PRIMARY KEY,
    merchant_id         TEXT NOT NULL REFERENCES biz_merchants(merchant_id) ON DELETE CASCADE,
    item_id             TEXT NOT NULL DEFAULT '',
    starts_at_ms        INTEGER NOT NULL,
    ends_at_ms          INTEGER NOT NULL,
    capacity            INTEGER NOT NULL DEFAULT 1,
    booked              INTEGER NOT NULL DEFAULT 0,
    state               TEXT NOT NULL DEFAULT 'open'
                        CHECK (state IN ('open','full','cancelled')),
    metadata_json       TEXT NOT NULL DEFAULT '{}',
    created_at_ms       INTEGER NOT NULL,
    updated_at_ms       INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS biz_booking_slots_window
    ON biz_booking_slots(merchant_id, starts_at_ms);

CREATE TABLE IF NOT EXISTS biz_workflows (
    workflow_id         TEXT PRIMARY KEY,
    merchant_id         TEXT NOT NULL REFERENCES biz_merchants(merchant_id) ON DELETE CASCADE,
    pairwise_connection_id TEXT NOT NULL,
    kind                TEXT NOT NULL
                        CHECK (kind IN ('booking','quote','approval','file_submission')),
    state               TEXT NOT NULL
                        CHECK (state IN ('open','pending','approved','rejected','expired','cancelled','completed')),
    subject_id          TEXT NOT NULL DEFAULT '',
    detail_json         TEXT NOT NULL DEFAULT '{}',
    attachments_json    TEXT NOT NULL DEFAULT '[]',
    receipt_signature   TEXT NOT NULL DEFAULT '',
    expires_at_ms       INTEGER,
    created_at_ms       INTEGER NOT NULL,
    updated_at_ms       INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS biz_workflows_pair
    ON biz_workflows(pairwise_connection_id, kind);

CREATE TABLE IF NOT EXISTS biz_after_sales (
    ticket_id           TEXT PRIMARY KEY,
    merchant_id         TEXT NOT NULL REFERENCES biz_merchants(merchant_id) ON DELETE CASCADE,
    pairwise_connection_id TEXT NOT NULL,
    order_id            TEXT NOT NULL DEFAULT '',
    kind                TEXT NOT NULL
                        CHECK (kind IN ('refund','exchange','repair','dispute')),
    state               TEXT NOT NULL DEFAULT 'open'
                        CHECK (state IN ('open','approved','rejected','resolved','cancelled')),
    reason              TEXT NOT NULL DEFAULT '',
    resolution_json     TEXT NOT NULL DEFAULT '{}',
    created_at_ms       INTEGER NOT NULL,
    updated_at_ms       INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS biz_after_sales_pair
    ON biz_after_sales(pairwise_connection_id, state);

CREATE TABLE IF NOT EXISTS biz_customer_consents (
    consent_id          TEXT PRIMARY KEY,
    merchant_id         TEXT NOT NULL REFERENCES biz_merchants(merchant_id) ON DELETE CASCADE,
    pairwise_connection_id TEXT NOT NULL,
    scopes_json         TEXT NOT NULL DEFAULT '[]',
    refs_json           TEXT NOT NULL DEFAULT '{}',
    status              TEXT NOT NULL DEFAULT 'active'
                        CHECK (status IN ('active','revoked')),
    created_at_ms       INTEGER NOT NULL,
    revoked_at_ms       INTEGER,
    revoked_reason      TEXT NOT NULL DEFAULT ''
);
CREATE INDEX IF NOT EXISTS biz_customer_consents_pair
    ON biz_customer_consents(pairwise_connection_id, status);
CREATE INDEX IF NOT EXISTS biz_customer_consents_merchant
    ON biz_customer_consents(merchant_id, pairwise_connection_id, status);

CREATE TABLE IF NOT EXISTS biz_webhook_deliveries (
    delivery_id         TEXT PRIMARY KEY,
    merchant_id         TEXT NOT NULL REFERENCES biz_merchants(merchant_id) ON DELETE CASCADE,
    direction           TEXT NOT NULL CHECK (direction IN ('outbound','inbound')),
    event_type          TEXT NOT NULL,
    event_id            TEXT NOT NULL,
    payload_json        TEXT NOT NULL DEFAULT '{}',
    signature           TEXT NOT NULL DEFAULT '',
    status              TEXT NOT NULL DEFAULT 'pending'
                        CHECK (status IN ('pending','delivering','delivered','failed','dead_letter','received','rejected')),
    attempts            INTEGER NOT NULL DEFAULT 0,
    next_attempt_ms     INTEGER,
    last_error          TEXT NOT NULL DEFAULT '',
    created_at_ms       INTEGER NOT NULL,
    updated_at_ms       INTEGER NOT NULL,
    UNIQUE (merchant_id, direction, event_id)
);
CREATE INDEX IF NOT EXISTS biz_webhook_deliveries_due
    ON biz_webhook_deliveries(status, next_attempt_ms);

CREATE TABLE IF NOT EXISTS biz_audit (
    audit_id            INTEGER PRIMARY KEY AUTOINCREMENT,
    ts_ms               INTEGER NOT NULL,
    merchant_id         TEXT NOT NULL,
    subject_kind        TEXT NOT NULL,
    subject_id          TEXT NOT NULL,
    action              TEXT NOT NULL,
    detail_json         TEXT NOT NULL DEFAULT '{}'
);
CREATE INDEX IF NOT EXISTS biz_audit_merchant
    ON biz_audit(merchant_id, audit_id DESC);

CREATE TABLE IF NOT EXISTS biz_kb_docs (
    doc_id              TEXT PRIMARY KEY,
    merchant_id         TEXT NOT NULL REFERENCES biz_merchants(merchant_id) ON DELETE CASCADE,
    title               TEXT NOT NULL,
    body                TEXT NOT NULL,
    digest              TEXT NOT NULL,
    created_at_ms       INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS biz_kb_docs_merchant ON biz_kb_docs(merchant_id);

CREATE TABLE IF NOT EXISTS biz_ai_tasks (
    task_id             TEXT PRIMARY KEY,
    merchant_id         TEXT NOT NULL REFERENCES biz_merchants(merchant_id) ON DELETE CASCADE,
    pairwise_connection_id TEXT NOT NULL,
    adapter_id          TEXT NOT NULL DEFAULT 'bot_studio',
    kind                TEXT NOT NULL DEFAULT 'support_reply',
    prompt              TEXT NOT NULL DEFAULT '',
    state               TEXT NOT NULL DEFAULT 'proposed'
                        CHECK (state IN ('proposed','approved','dispatched','completed','failed','cancelled')),
    approval_token_hash TEXT NOT NULL DEFAULT '',
    progress_json       TEXT NOT NULL DEFAULT '{}',
    result_json         TEXT NOT NULL DEFAULT '{}',
    created_at_ms       INTEGER NOT NULL,
    updated_at_ms       INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS biz_ai_tasks_merchant ON biz_ai_tasks(merchant_id, state);

CREATE TRIGGER IF NOT EXISTS biz_audit_no_update
BEFORE UPDATE ON biz_audit
BEGIN
    SELECT RAISE(ABORT, 'biz_audit is append-only');
END;
CREATE TRIGGER IF NOT EXISTS biz_audit_no_delete
BEFORE DELETE ON biz_audit
BEGIN
    SELECT RAISE(ABORT, 'biz_audit is append-only');
END;

-- ───────────────── chat node: pushes, broadcast, auto-reply (schema v14) ──
-- A business connection is created by redeeming a `bct_` channel token, and
-- nothing in that handshake names the chat contact who did the redeeming. A
-- connect card sent to a follower is minted *per contact* here, so the
-- follow-up chat pushes (order paid, booking reminder, redemption) have a
-- real chat window to land in instead of an anonymous pairwise id.
CREATE TABLE IF NOT EXISTS biz_connect_contacts (
    token_id            TEXT PRIMARY KEY,
    merchant_id         TEXT NOT NULL,
    contact_id          INTEGER NOT NULL,
    created_at_ms       INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS biz_contact_bindings (
    pairwise_connection_id TEXT PRIMARY KEY,
    merchant_id         TEXT NOT NULL,
    contact_id          INTEGER NOT NULL,
    created_at_ms       INTEGER NOT NULL,
    revoked_at_ms       INTEGER
);
CREATE INDEX IF NOT EXISTS biz_contact_bindings_contact
    ON biz_contact_bindings(contact_id, revoked_at_ms);
CREATE INDEX IF NOT EXISTS biz_contact_bindings_merchant
    ON biz_contact_bindings(merchant_id, revoked_at_ms);

-- One row per push attempted, keyed by the event that caused it. The primary
-- key is the dedupe guard: a retried business hook, a gateway restart and the
-- booking-reminder sweep can all see the same transition, and the follower
-- must be told once.
CREATE TABLE IF NOT EXISTS notify_events (
    event_key           TEXT PRIMARY KEY,
    kind                TEXT NOT NULL,
    merchant_id         TEXT NOT NULL DEFAULT '',
    subject_id          TEXT NOT NULL DEFAULT '',
    contact_id          INTEGER,
    status              TEXT NOT NULL DEFAULT 'recorded'
                        CHECK (status IN ('recorded','sent','queued','failed','skipped')),
    detail_json         TEXT NOT NULL DEFAULT '{}',
    created_at_ms       INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS notify_events_contact
    ON notify_events(contact_id, created_at_ms DESC);

-- Broadcast campaigns. `pacing_anchor_ms`/`pacing_sent` are the rate smoother:
-- at time t the campaign may have released floor((t-anchor)*rate/60000)+1
-- messages, so a bulk notice goes out evenly instead of as a burst and the
-- pacing survives a restart because it is persisted, not held in memory.
CREATE TABLE IF NOT EXISTS broadcast_campaigns (
    campaign_id         TEXT PRIMARY KEY,
    title               TEXT NOT NULL,
    body_text           TEXT NOT NULL,
    audience_tags_json  TEXT NOT NULL DEFAULT '[]',
    rate_per_minute     INTEGER NOT NULL DEFAULT 30
                        CHECK (rate_per_minute BETWEEN 1 AND 600),
    status              TEXT NOT NULL DEFAULT 'running'
                        CHECK (status IN ('draft','running','paused','done','cancelled')),
    pacing_anchor_ms    INTEGER NOT NULL,
    pacing_sent         INTEGER NOT NULL DEFAULT 0,
    total               INTEGER NOT NULL DEFAULT 0,
    merchant_id         TEXT NOT NULL DEFAULT '',
    card_json           TEXT NOT NULL DEFAULT '',
    created_at_ms       INTEGER NOT NULL,
    updated_at_ms       INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS broadcast_deliveries (
    campaign_id         TEXT NOT NULL,
    contact_id          INTEGER NOT NULL,
    status              TEXT NOT NULL DEFAULT 'queued'
                        CHECK (status IN ('queued','sent','failed','skipped')),
    error               TEXT NOT NULL DEFAULT '',
    ts_ms               INTEGER NOT NULL,
    PRIMARY KEY (campaign_id, contact_id)
);
CREATE INDEX IF NOT EXISTS broadcast_deliveries_queue
    ON broadcast_deliveries(campaign_id, status, contact_id);

-- Keyword auto-reply rules. `business_target` rows answer 商城/预约/订单 with
-- the customer's own signed business cards; plain rows send `reply_text`.
-- Disabled rules stay stored so the console toggle is not a delete.
CREATE TABLE IF NOT EXISTS auto_reply_rules (
    rule_id             TEXT PRIMARY KEY,
    priority            INTEGER NOT NULL DEFAULT 100,
    match_mode          TEXT NOT NULL DEFAULT 'exact'
                        CHECK (match_mode IN ('exact','contains')),
    keywords_json       TEXT NOT NULL,
    reply_text          TEXT NOT NULL DEFAULT '',
    business_target     TEXT NOT NULL DEFAULT ''
                        CHECK (business_target IN ('','store','booking','orders')),
    enabled             INTEGER NOT NULL DEFAULT 1 CHECK (enabled IN (0,1)),
    created_at_ms       INTEGER NOT NULL,
    updated_at_ms       INTEGER NOT NULL
);
"""

# The v2 shape of `callbacks`, rebuilt by `Database._migrate`; the column list
# must stay identical to the copy in `_DDL` (a self-test upgrades a real v1 file
# and then writes the verdicts v1 rejected, so a drift between the two fails).
_CALLBACKS_V2_DDL = """
CREATE TABLE IF NOT EXISTS callbacks (
    id                  INTEGER PRIMARY KEY AUTOINCREMENT,
    ts_ms               INTEGER NOT NULL,
    contact_id          INTEGER REFERENCES contacts(contact_id) ON DELETE SET NULL,
    kind                TEXT NOT NULL,
    marker              TEXT NOT NULL,
    payload             TEXT,
    paid_ref            TEXT,
    raw                 TEXT NOT NULL,
    status              TEXT NOT NULL DEFAULT 'received'
                        CHECK (status IN ('received','handled','ignored','failed','duplicate','unmatched','error')),
    handler             TEXT,
    error               TEXT,
    dedupe_key          TEXT UNIQUE,
    meta_json           TEXT
);
"""


def _backup_before_migration(source: Path, version: int, timeout_seconds: float = 10.0) -> Path:
    """A verified copy of ``source`` as it stands right before an upgrade.

    SQLite's online backup API is used rather than ``shutil.copy``: the file is
    in WAL mode, and a byte copy of the main file alone can miss committed
    pages still in the ``-wal`` file. The destination is created 0600 up front
    (it holds the same secrets as the database), then ``PRAGMA integrity_check``
    must return ``ok`` or the copy is removed and the upgrade is refused.
    """
    stamp = time.strftime("%Y%m%dT%H%M%SZ", time.gmtime())
    destination = source.with_name("%s.pre-migration-v%d-%s.bak" % (source.name, version, stamp))
    try:
        fd = os.open(str(destination), os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
        os.close(fd)
    except FileExistsError:
        # A same-second retry must not clobber the first backup.
        destination = destination.with_name(destination.name[:-4] + "-%d.bak" % os.getpid())
        fd = os.open(str(destination), os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
        os.close(fd)
    src = sqlite3.connect(str(source), timeout=timeout_seconds)
    try:
        dst = sqlite3.connect(str(destination), timeout=timeout_seconds)
        try:
            src.backup(dst)
            result = dst.execute("PRAGMA integrity_check").fetchone()
            if result is None or result[0] != "ok":
                raise RuntimeError(
                    "pre-migration backup %s failed PRAGMA integrity_check (%r); "
                    "refusing to upgrade %s" % (destination, result[0] if result else None, source)
                )
        finally:
            dst.close()
    except BaseException:
        try:
            destination.unlink()
        except OSError:
            pass
        raise
    finally:
        src.close()
    os.chmod(destination, 0o600)
    return destination


class Database:
    """Thread-safe handle on the gateway's SQLite file."""

    def __init__(self, path: Path, timeout_seconds: float = 10.0) -> None:
        self.path = Path(path)
        self.timeout_seconds = timeout_seconds
        self._local = threading.local()
        self._bootstrap_lock = threading.Lock()
        self._bootstrapped = False

    # ── connection management ───────────────────────────────────────────────

    def connection(self) -> sqlite3.Connection:
        """This thread's connection, opened on first use.

        ``check_same_thread`` is left at its default ``True`` on purpose: the
        thread-local dict already guarantees one handle per thread, and turning
        the check off would mean a genuine cross-thread misuse becomes a
        corrupt-transaction bug instead of the loud exception that names it.
        """
        existing = getattr(self._local, "conn", None)
        if existing is not None:
            return existing

        self.path.parent.mkdir(parents=True, exist_ok=True)
        fresh = not self.path.exists()
        conn = sqlite3.connect(str(self.path), timeout=self.timeout_seconds, isolation_level=None)
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA journal_mode=WAL")
        # Per-connection, not persisted: without this the FK clauses in the
        # schema are comments.
        conn.execute("PRAGMA foreign_keys=ON")
        conn.execute("PRAGMA busy_timeout=%d" % int(self.timeout_seconds * 1000))
        # NORMAL rather than FULL: WAL+NORMAL survives a process crash and only
        # risks the last commit on a *power* loss. A service account that fsyncs
        # every ledger row spends most of its wall clock in the kernel, and the
        # rows it would lose on a hard reset are the ones in the last second —
        # which the outbox table already re-delivers from.
        conn.execute("PRAGMA synchronous=NORMAL")
        conn.execute("PRAGMA temp_store=MEMORY")

        if fresh:
            # The file holds pairwise session secrets and channel private keys.
            # SQLite creates it 0644 under a permissive umask, and on a shared
            # merchant host that is every other account on the box.
            try:
                os.chmod(self.path, 0o600)
            except OSError:
                pass

        self._local.conn = conn
        self._ensure_bootstrapped(conn)
        return conn

    def close(self) -> None:
        conn = getattr(self._local, "conn", None)
        if conn is not None:
            conn.close()
            self._local.conn = None

    def close_all(self) -> None:
        """Close only *this* thread's handle; other threads own theirs."""
        self.close()

    # ── schema ──────────────────────────────────────────────────────────────

    def _ensure_bootstrapped(self, conn: sqlite3.Connection) -> None:
        if self._bootstrapped:
            return
        with self._bootstrap_lock:
            if self._bootstrapped:
                return
            # Read the version before any DDL runs, and take the backup before
            # anything writes: `_migrate` rebuilds tables in place, so the only
            # honest copy of the pre-upgrade file is the one made here. The
            # backup is fail-closed (a missing or corrupt copy aborts the
            # upgrade) and lands next to the database at mode 0600.
            version = int(conn.execute("PRAGMA user_version").fetchone()[0])
            if 0 < version < SCHEMA_VERSION:
                _backup_before_migration(self.path, version, self.timeout_seconds)
            # `executescript` implicitly COMMITs the transaction it is handed
            # before running the script, so a BEGIN around it is not protection
            # but a bug: the COMMIT afterwards fails with "no transaction is
            # active" and the rollback in the except branch fails too, hiding
            # the real error. The DDL is therefore run on its own (every
            # statement is CREATE IF NOT EXISTS, so partial application is not
            # a state that needs rolling back) and only the version bookkeeping
            # gets a transaction.
            conn.executescript(_DDL)
            version = int(conn.execute("PRAGMA user_version").fetchone()[0])
            if version == 0:
                conn.execute("BEGIN IMMEDIATE")
                conn.execute("PRAGMA user_version=%d" % SCHEMA_VERSION)
                conn.execute("COMMIT")
            elif version < SCHEMA_VERSION:
                self._migrate(conn, version)
            elif version > SCHEMA_VERSION:
                # A newer gateway already touched this file. Refusing is the
                # only honest answer: rolling the schema backwards would drop
                # columns the other process is still writing.
                raise RuntimeError(
                    "%s was written by a newer gateway (schema v%d > v%d); refusing to open it"
                    % (self.path, version, SCHEMA_VERSION)
                )
            self._bootstrapped = True

    def _migrate(self, conn: sqlite3.Connection, from_version: int) -> None:
        """Bring an older file up to `SCHEMA_VERSION`, one transaction per step.

        SQLite cannot alter a CHECK constraint, so each step rebuilds the table
        whose vocabulary widened; ids and the local counters survive, and the
        index is recreated because renaming the table took the old one with it
        (index names are global in SQLite).
        """
        if from_version < 2:
            conn.execute("BEGIN IMMEDIATE")
            try:
                conn.execute("DROP INDEX IF EXISTS idx_callbacks_kind")
                conn.execute("ALTER TABLE callbacks RENAME TO callbacks_v1")
                conn.execute(_CALLBACKS_V2_DDL)
                conn.execute(
                    "INSERT INTO callbacks (id, ts_ms, contact_id, kind, marker, payload, paid_ref, raw, status, handler, error, dedupe_key, meta_json)"
                    " SELECT id, ts_ms, contact_id, kind, marker, payload, paid_ref, raw, status, handler, error, dedupe_key, meta_json FROM callbacks_v1"
                )
                conn.execute("DROP TABLE callbacks_v1")
                conn.execute("CREATE INDEX IF NOT EXISTS idx_callbacks_kind ON callbacks(kind, ts_ms DESC)")
                conn.execute("PRAGMA user_version=2")
                conn.execute("COMMIT")
            except Exception:
                conn.execute("ROLLBACK")
                raise

        if from_version < 3:
            conn.execute("BEGIN IMMEDIATE")
            try:
                # A v1 file is pre-catalog, so `executescript(_DDL)` above already
                # created the v3 shape and there is nothing to rebuild. A v2 file
                # has the old CHECK ('active','removed') and no `status_reason`,
                # and SQLite cannot widen a CHECK in place.
                row = conn.execute(
                    "SELECT sql FROM sqlite_master WHERE type='table' AND name='catalog_services'"
                ).fetchone()
                if row is not None and "status_reason" not in (row[0] or ""):
                    conn.execute("DROP INDEX IF EXISTS catalog_services_browse")
                    conn.execute("ALTER TABLE catalog_services RENAME TO catalog_services_v2")
                    conn.execute(_CATALOG_SERVICES_V3_DDL)
                    conn.execute(
                        "INSERT INTO catalog_services (service_id, schema, name, description,"
                        " category, capabilities_json, pricing, price_per_call_cp, api_version,"
                        " endpoint, public_key, key_algorithm, manifest_json, manifest_hash,"
                        " signature, quota_calls, quota_window_ms, status, status_reason,"
                        " created_at_ms, updated_at_ms)"
                        " SELECT service_id, schema, name, description, category,"
                        " capabilities_json, pricing, price_per_call_cp, api_version,"
                        " endpoint, public_key, key_algorithm, manifest_json, manifest_hash,"
                        " signature, quota_calls, quota_window_ms,"
                        " CASE status WHEN 'active' THEN 'published' ELSE status END, '',"
                        " created_at_ms, updated_at_ms"
                        " FROM catalog_services_v2"
                    )
                    conn.execute("DROP TABLE catalog_services_v2")
                    conn.execute(
                        "CREATE INDEX IF NOT EXISTS catalog_services_browse"
                        " ON catalog_services (status, category, pricing)"
                    )
                # Bookmark THIS step, not the latest one: if the v4 ALTER below
                # fails, a restart must re-enter at v4 and not believe the file
                # already has `claimed_at_ms`.
                conn.execute("PRAGMA user_version=3")
                conn.execute("COMMIT")
            except Exception:
                conn.execute("ROLLBACK")
                raise

        if from_version < 4:
            conn.execute("BEGIN IMMEDIATE")
            try:
                columns = {
                    str(row[1])
                    for row in conn.execute("PRAGMA table_info(outbox)").fetchall()
                }
                if "claimed_at_ms" not in columns:
                    conn.execute("ALTER TABLE outbox ADD COLUMN claimed_at_ms INTEGER")
                conn.execute("PRAGMA user_version=4")
                conn.execute("COMMIT")
            except Exception:
                conn.execute("ROLLBACK")
                raise

        if from_version < 5:
            conn.execute("BEGIN IMMEDIATE")
            try:
                # `executescript(_DDL)` already created the v5 table and its
                # index; the step exists so the bookmark is honest and a file
                # that only reached v4 is measured as upgraded, not current.
                conn.execute(
                    "CREATE TABLE IF NOT EXISTS h5_auth_nonces ("
                    " nonce TEXT PRIMARY KEY,"
                    " pairwise_uid TEXT NOT NULL,"
                    " created_at_ms INTEGER NOT NULL)"
                )
                conn.execute(
                    "CREATE INDEX IF NOT EXISTS idx_h5_auth_nonces_created"
                    " ON h5_auth_nonces (created_at_ms)"
                )
                conn.execute("PRAGMA user_version=5")
                conn.execute("COMMIT")
            except Exception:
                conn.execute("ROLLBACK")
                raise

        if from_version < 6:
            conn.execute("BEGIN IMMEDIATE")
            try:
                # `executescript(_DDL)` created the v6 tables; this step is the
                # honest bookmark for a file that only reached v5.
                conn.execute(
                    "CREATE TABLE IF NOT EXISTS runtime_config ("
                    " scope TEXT NOT NULL,"
                    " name TEXT NOT NULL,"
                    " sealed TEXT NOT NULL,"
                    " meta_json TEXT NOT NULL DEFAULT '{}',"
                    " updated_at_ms INTEGER NOT NULL,"
                    " updated_by TEXT NOT NULL DEFAULT '',"
                    " PRIMARY KEY (scope, name))"
                )
                conn.execute(
                    "CREATE TABLE IF NOT EXISTS runtime_config_audit ("
                    " id INTEGER PRIMARY KEY AUTOINCREMENT,"
                    " ts_ms INTEGER NOT NULL,"
                    " actor TEXT NOT NULL,"
                    " action TEXT NOT NULL,"
                    " scope TEXT NOT NULL,"
                    " name TEXT NOT NULL,"
                    " detail_json TEXT NOT NULL DEFAULT '{}')"
                )
                conn.execute(
                    "CREATE INDEX IF NOT EXISTS idx_runtime_config_audit_ts"
                    " ON runtime_config_audit(ts_ms DESC)"
                )
                conn.execute("PRAGMA user_version=6")
                conn.execute("COMMIT")
            except Exception:
                conn.execute("ROLLBACK")
                raise

        if from_version < 7:
            conn.execute("BEGIN IMMEDIATE")
            try:
                # `executescript(_DDL)` already created the v7 tables; this
                # step is the honest bookmark for a file that only reached v6.
                conn.execute(
                    "CREATE TABLE IF NOT EXISTS pap_agents ("
                    " agent_id TEXT PRIMARY KEY,"
                    " product TEXT NOT NULL"
                    "  CHECK (product IN ('bot-studio','service-suite','mac-node','client')),"
                    " public_key TEXT NOT NULL,"
                    " capabilities_json TEXT NOT NULL,"
                    " endpoint TEXT NOT NULL,"
                    " consecutive_failures INTEGER NOT NULL DEFAULT 0,"
                    " last_heartbeat_ms INTEGER NOT NULL,"
                    " last_failure_ms INTEGER,"
                    " registered_at_ms INTEGER NOT NULL,"
                    " updated_at_ms INTEGER NOT NULL)"
                )
                conn.execute(
                    "CREATE TABLE IF NOT EXISTS pap_tasks ("
                    " task_id TEXT PRIMARY KEY,"
                    " source_product TEXT NOT NULL,"
                    " source_agent_id TEXT NOT NULL,"
                    " target_capability TEXT NOT NULL,"
                    " target_agent_id TEXT NOT NULL DEFAULT '',"
                    " status TEXT NOT NULL DEFAULT 'queued'"
                    "  CHECK (status IN ('queued','dispatched','succeeded','failed',"
                    "                    'timed_out','delivery_failed')),"
                    " request_sha256 TEXT NOT NULL,"
                    " envelope_json TEXT NOT NULL,"
                    " result_json TEXT,"
                    " error_json TEXT,"
                    " attempts INTEGER NOT NULL DEFAULT 0,"
                    " issued_at_ms INTEGER NOT NULL,"
                    " expires_at_ms INTEGER NOT NULL,"
                    " dispatched_at_ms INTEGER,"
                    " completed_at_ms INTEGER,"
                    " updated_at_ms INTEGER NOT NULL)"
                )
                conn.execute(
                    "CREATE TABLE IF NOT EXISTS pap_replays ("
                    " source_agent_id TEXT NOT NULL,"
                    " nonce TEXT NOT NULL,"
                    " task_id TEXT NOT NULL,"
                    " envelope_sha256 TEXT NOT NULL,"
                    " seen_at_ms INTEGER NOT NULL,"
                    " expires_at_ms INTEGER NOT NULL,"
                    " PRIMARY KEY (source_agent_id, nonce))"
                )
                conn.execute("CREATE INDEX IF NOT EXISTS pap_agents_product ON pap_agents(product)")
                conn.execute(
                    "CREATE INDEX IF NOT EXISTS pap_tasks_target ON pap_tasks(target_agent_id, status)"
                )
                conn.execute(
                    "CREATE INDEX IF NOT EXISTS pap_tasks_browse"
                    " ON pap_tasks(status, updated_at_ms DESC)"
                )
                conn.execute(
                    "CREATE INDEX IF NOT EXISTS pap_replays_expiry ON pap_replays(expires_at_ms)"
                )
                conn.execute("PRAGMA user_version=7")
                conn.execute("COMMIT")
            except Exception:
                conn.execute("ROLLBACK")
                raise

        if from_version < 8:
            conn.execute("BEGIN IMMEDIATE")
            try:
                # `executescript(_DDL)` already created the v8 tables; the
                # columns on `pap_agents` need ALTER because the table exists,
                # and `pap_tasks` needs a rebuild because SQLite cannot widen a
                # CHECK constraint in place. The rebuild copies every row and
                # recreates the indexes the DROP took with it.
                columns = {
                    str(row[1])
                    for row in conn.execute("PRAGMA table_info(pap_agents)").fetchall()
                }
                for name, ddl in (
                    ("transport",
                     "ALTER TABLE pap_agents ADD COLUMN transport TEXT NOT NULL DEFAULT 'push'"
                     " CHECK (transport IN ('push','pull'))"),
                    ("org_id",
                     "ALTER TABLE pap_agents ADD COLUMN org_id TEXT NOT NULL DEFAULT ''"),
                    ("display_name",
                     "ALTER TABLE pap_agents ADD COLUMN display_name TEXT NOT NULL DEFAULT ''"),
                    ("status",
                     "ALTER TABLE pap_agents ADD COLUMN status TEXT NOT NULL DEFAULT 'active'"
                     " CHECK (status IN ('active','disabled'))"),
                ):
                    if name not in columns:
                        conn.execute(ddl)
                task_sql = conn.execute(
                    "SELECT sql FROM sqlite_master WHERE type = 'table' AND name = 'pap_tasks'"
                ).fetchone()
                if task_sql is None:
                    raise RuntimeError("pap_tasks is missing; cannot apply schema v8")
                if "'leased'" not in str(task_sql[0] or ""):
                    conn.execute(
                        "CREATE TABLE pap_tasks_v8 ("
                        " task_id TEXT PRIMARY KEY,"
                        " source_product TEXT NOT NULL,"
                        " source_agent_id TEXT NOT NULL,"
                        " target_capability TEXT NOT NULL,"
                        " target_agent_id TEXT NOT NULL DEFAULT '',"
                        " status TEXT NOT NULL DEFAULT 'queued'"
                        "  CHECK (status IN ('queued','leased','dispatched','succeeded',"
                        "                    'failed','timed_out','delivery_failed')),"
                        " request_sha256 TEXT NOT NULL,"
                        " envelope_json TEXT NOT NULL,"
                        " result_json TEXT,"
                        " error_json TEXT,"
                        " attempts INTEGER NOT NULL DEFAULT 0,"
                        " issued_at_ms INTEGER NOT NULL,"
                        " expires_at_ms INTEGER NOT NULL,"
                        " dispatched_at_ms INTEGER,"
                        " completed_at_ms INTEGER,"
                        " updated_at_ms INTEGER NOT NULL)"
                    )
                    conn.execute(
                        "INSERT INTO pap_tasks_v8 (task_id, source_product, source_agent_id,"
                        " target_capability, target_agent_id, status, request_sha256,"
                        " envelope_json, result_json, error_json, attempts, issued_at_ms,"
                        " expires_at_ms, dispatched_at_ms, completed_at_ms, updated_at_ms)"
                        " SELECT task_id, source_product, source_agent_id, target_capability,"
                        " target_agent_id, status, request_sha256, envelope_json, result_json,"
                        " error_json, attempts, issued_at_ms, expires_at_ms, dispatched_at_ms,"
                        " completed_at_ms, updated_at_ms FROM pap_tasks"
                    )
                    conn.execute("DROP TABLE pap_tasks")
                    conn.execute("ALTER TABLE pap_tasks_v8 RENAME TO pap_tasks")
                    conn.execute(
                        "CREATE INDEX IF NOT EXISTS pap_tasks_target"
                        " ON pap_tasks(target_agent_id, status)"
                    )
                    conn.execute(
                        "CREATE INDEX IF NOT EXISTS pap_tasks_browse"
                        " ON pap_tasks(status, updated_at_ms DESC)"
                    )
                conn.execute(
                    "CREATE TABLE IF NOT EXISTS organizations ("
                    " org_id TEXT PRIMARY KEY,"
                    " display_name TEXT NOT NULL,"
                    " status TEXT NOT NULL DEFAULT 'active'"
                    "  CHECK (status IN ('active','suspended')),"
                    " created_at_ms INTEGER NOT NULL,"
                    " updated_at_ms INTEGER NOT NULL)"
                )
                conn.execute(
                    "CREATE TABLE IF NOT EXISTS agent_credentials ("
                    " credential_id TEXT PRIMARY KEY,"
                    " agent_id TEXT NOT NULL,"
                    " org_id TEXT NOT NULL DEFAULT '',"
                    " token_hash TEXT NOT NULL UNIQUE,"
                    " token_prefix TEXT NOT NULL,"
                    " label TEXT NOT NULL DEFAULT '',"
                    " scopes_json TEXT NOT NULL,"
                    " status TEXT NOT NULL DEFAULT 'active'"
                    "  CHECK (status IN ('active','revoked')),"
                    " created_at_ms INTEGER NOT NULL,"
                    " last_used_ms INTEGER,"
                    " revoked_at_ms INTEGER)"
                )
                conn.execute(
                    "CREATE INDEX IF NOT EXISTS agent_credentials_agent"
                    " ON agent_credentials(agent_id)"
                )
                conn.execute(
                    "CREATE TABLE IF NOT EXISTS agent_grants ("
                    " grant_id INTEGER PRIMARY KEY AUTOINCREMENT,"
                    " agent_id TEXT NOT NULL,"
                    " capability TEXT NOT NULL,"
                    " granted_by TEXT NOT NULL DEFAULT '',"
                    " created_at_ms INTEGER NOT NULL,"
                    " UNIQUE (agent_id, capability))"
                )
                conn.execute(
                    "CREATE TABLE IF NOT EXISTS agent_credential_audit ("
                    " id INTEGER PRIMARY KEY AUTOINCREMENT,"
                    " ts_ms INTEGER NOT NULL,"
                    " credential_id TEXT NOT NULL,"
                    " agent_id TEXT NOT NULL,"
                    " action TEXT NOT NULL,"
                    " actor TEXT NOT NULL DEFAULT '',"
                    " detail_json TEXT NOT NULL DEFAULT '{}')"
                )
                conn.execute(
                    "CREATE INDEX IF NOT EXISTS agent_credential_audit_ts"
                    " ON agent_credential_audit(ts_ms DESC)"
                )
                conn.execute(
                    "CREATE TABLE IF NOT EXISTS pap_leases ("
                    " task_id TEXT PRIMARY KEY,"
                    " lease_id TEXT NOT NULL,"
                    " agent_id TEXT NOT NULL,"
                    " status TEXT NOT NULL DEFAULT 'active'"
                    "  CHECK (status IN ('active','acked','expired')),"
                    " leased_at_ms INTEGER NOT NULL,"
                    " expires_at_ms INTEGER NOT NULL)"
                )
                conn.execute(
                    "CREATE INDEX IF NOT EXISTS pap_leases_agent"
                    " ON pap_leases(agent_id, status)"
                )
                conn.execute(
                    "CREATE TABLE IF NOT EXISTS compute_approvals ("
                    " approval_id TEXT PRIMARY KEY,"
                    " task_id TEXT NOT NULL,"
                    " capability TEXT NOT NULL,"
                    " workspace_id TEXT NOT NULL,"
                    " node_id TEXT NOT NULL DEFAULT '',"
                    " org_id TEXT NOT NULL DEFAULT '',"
                    " status TEXT NOT NULL DEFAULT 'pending'"
                    "  CHECK (status IN ('pending','consumed','revoked')),"
                    " issued_at_ms INTEGER NOT NULL,"
                    " expires_at_ms INTEGER NOT NULL,"
                    " created_by TEXT NOT NULL DEFAULT '',"
                    " consumed_at_ms INTEGER,"
                    " consumed_by TEXT NOT NULL DEFAULT '')"
                )
                conn.execute(
                    "CREATE INDEX IF NOT EXISTS compute_approvals_status"
                    " ON compute_approvals(status, expires_at_ms)"
                )
                conn.execute("PRAGMA user_version=8")
                conn.execute("COMMIT")
            except Exception:
                conn.execute("ROLLBACK")
                raise

        if from_version < 9:
            conn.execute("BEGIN IMMEDIATE")
            try:
                # Every v9 object is a new table, index or trigger that
                # `executescript(_DDL)` has already created (all CREATE IF NOT
                # EXISTS), so this step records the bookmark and nothing else.
                conn.execute("PRAGMA user_version=9")
                conn.execute("COMMIT")
            except Exception:
                conn.execute("ROLLBACK")
                raise

        if from_version < 10:
            # Four CHECK vocabularies widened (product kinds, quote and order
            # fulfilment, ledger kinds), and SQLite cannot alter a CHECK in
            # place. Each affected table is rebuilt with the new shape under a
            # `_v10` name, copied row-for-row, dropped and renamed back, using
            # SQLite's documented table-rebuild procedure: enforcement is off
            # *outside* the transaction (the pragma is a no-op mid-txn), so the
            # DROP of `store_products` cannot fire its ON DELETE CASCADE into
            # `store_inventory` and the same holds for the other referencing
            # tables. `foreign_key_check` re-verifies the copied rows before
            # COMMIT, and enforcement returns in the `finally` either way.
            # Ledger hashes are computed over column values only, so the chain
            # survives a rebuild untouched.
            conn.execute("PRAGMA foreign_keys=OFF")
            try:
                conn.execute("BEGIN IMMEDIATE")
                try:
                    def _needs_rebuild(name: str, marker: str) -> bool:
                        row = conn.execute(
                            "SELECT sql FROM sqlite_master WHERE type = 'table' AND name = ?",
                            (name,),
                        ).fetchone()
                        return row is not None and marker not in str(row[0] or "")

                    if _needs_rebuild("store_products", "'booking'"):
                        conn.execute(
                            "CREATE TABLE store_products_v10 ("
                            " product_id TEXT PRIMARY KEY,"
                            " sku TEXT NOT NULL UNIQUE,"
                            " name TEXT NOT NULL,"
                            " description TEXT NOT NULL DEFAULT '',"
                            " price_minor INTEGER NOT NULL CHECK (price_minor >= 0),"
                            " currency TEXT NOT NULL,"
                            " kind TEXT NOT NULL DEFAULT 'digital'"
                            "  CHECK (kind IN ('digital','physical','booking','gift_card')),"
                            " status TEXT NOT NULL DEFAULT 'active'"
                            "  CHECK (status IN ('active','archived')),"
                            " metadata_json TEXT NOT NULL DEFAULT '{}',"
                            " created_at_ms INTEGER NOT NULL,"
                            " updated_at_ms INTEGER NOT NULL)"
                        )
                        conn.execute(
                            "INSERT INTO store_products_v10 SELECT product_id, sku, name,"
                            " description, price_minor, currency, kind, status, metadata_json,"
                            " created_at_ms, updated_at_ms FROM store_products"
                        )
                        conn.execute("DROP TABLE store_products")
                        conn.execute(
                            "ALTER TABLE store_products_v10 RENAME TO store_products"
                        )

                    if _needs_rebuild("store_quotes", "'booking'"):
                        conn.execute(
                            "CREATE TABLE store_quotes_v10 ("
                            " quote_id TEXT PRIMARY KEY,"
                            " store_id TEXT NOT NULL,"
                            " pairwise_uid TEXT NOT NULL,"
                            " sku TEXT NOT NULL,"
                            " product_id TEXT NOT NULL,"
                            " quantity INTEGER NOT NULL CHECK (quantity > 0),"
                            " unit_price_minor INTEGER NOT NULL CHECK (unit_price_minor >= 0),"
                            " total_minor INTEGER NOT NULL CHECK (total_minor >= 0),"
                            " currency TEXT NOT NULL,"
                            " payment_method TEXT NOT NULL,"
                            " fulfillment TEXT NOT NULL"
                            "  CHECK (fulfillment IN ('digital','physical','booking','gift_card')),"
                            " status TEXT NOT NULL DEFAULT 'open'"
                            "  CHECK (status IN ('open','consumed','expired')),"
                            " payload_b64 TEXT NOT NULL,"
                            " signature_b64 TEXT NOT NULL,"
                            " approval_hash TEXT NOT NULL,"
                            " issued_at_ms INTEGER NOT NULL,"
                            " expires_at_ms INTEGER NOT NULL)"
                        )
                        conn.execute(
                            "INSERT INTO store_quotes_v10 SELECT quote_id, store_id,"
                            " pairwise_uid, sku, product_id, quantity, unit_price_minor,"
                            " total_minor, currency, payment_method, fulfillment, status,"
                            " payload_b64, signature_b64, approval_hash, issued_at_ms,"
                            " expires_at_ms FROM store_quotes"
                        )
                        conn.execute("DROP TABLE store_quotes")
                        conn.execute("ALTER TABLE store_quotes_v10 RENAME TO store_quotes")
                        conn.execute(
                            "CREATE INDEX IF NOT EXISTS store_quotes_expiry"
                            " ON store_quotes(status, expires_at_ms)"
                        )

                    if _needs_rebuild("store_orders", "'booking'"):
                        conn.execute(
                            "CREATE TABLE store_orders_v10 ("
                            " order_id TEXT PRIMARY KEY,"
                            " quote_id TEXT NOT NULL UNIQUE REFERENCES store_quotes(quote_id),"
                            " store_id TEXT NOT NULL,"
                            " pairwise_uid TEXT NOT NULL,"
                            " sku TEXT NOT NULL,"
                            " product_id TEXT NOT NULL,"
                            " quantity INTEGER NOT NULL CHECK (quantity > 0),"
                            " unit_price_minor INTEGER NOT NULL CHECK (unit_price_minor >= 0),"
                            " total_minor INTEGER NOT NULL CHECK (total_minor >= 0),"
                            " currency TEXT NOT NULL,"
                            " payment_method TEXT NOT NULL,"
                            " fulfillment TEXT NOT NULL"
                            "  CHECK (fulfillment IN ('digital','physical','booking','gift_card')),"
                            " status TEXT NOT NULL DEFAULT 'pending_approval'"
                            "  CHECK (status IN ('pending_approval','authorized','paid',"
                            "                    'executing','fulfilled','refunded','cancelled')),"
                            " payment_ref TEXT NOT NULL DEFAULT '',"
                            " delivery_sha256 TEXT NOT NULL DEFAULT '',"
                            " delivery_state TEXT NOT NULL DEFAULT 'pending'"
                            "  CHECK (delivery_state IN ('pending','ready','delivered','address_pending')),"
                            " delivery_sealed TEXT NOT NULL DEFAULT '',"
                            " address_sealed TEXT NOT NULL DEFAULT '',"
                            " address_revealed INTEGER NOT NULL DEFAULT 0"
                            "  CHECK (address_revealed IN (0,1)),"
                            " created_at_ms INTEGER NOT NULL,"
                            " updated_at_ms INTEGER NOT NULL,"
                            " paid_at_ms INTEGER,"
                            " fulfilled_at_ms INTEGER,"
                            " refunded_at_ms INTEGER,"
                            " cancelled_at_ms INTEGER)"
                        )
                        conn.execute(
                            "INSERT INTO store_orders_v10 SELECT order_id, quote_id, store_id,"
                            " pairwise_uid, sku, product_id, quantity, unit_price_minor,"
                            " total_minor, currency, payment_method, fulfillment, status,"
                            " payment_ref, delivery_sha256, delivery_state, delivery_sealed,"
                            " address_sealed, address_revealed, created_at_ms, updated_at_ms,"
                            " paid_at_ms, fulfilled_at_ms, refunded_at_ms, cancelled_at_ms"
                            " FROM store_orders"
                        )
                        conn.execute("DROP TABLE store_orders")
                        conn.execute("ALTER TABLE store_orders_v10 RENAME TO store_orders")
                        conn.execute(
                            "CREATE INDEX IF NOT EXISTS store_orders_pairwise"
                            " ON store_orders(pairwise_uid, created_at_ms DESC)"
                        )
                        conn.execute(
                            "CREATE INDEX IF NOT EXISTS store_orders_status"
                            " ON store_orders(status, updated_at_ms DESC)"
                        )

                    if _needs_rebuild("ledger_transactions", "'gift_card_issue'"):
                        conn.execute(
                            "CREATE TABLE ledger_transactions_v10 ("
                            " txn_id TEXT PRIMARY KEY,"
                            " wallet_id TEXT NOT NULL,"
                            " kind TEXT NOT NULL"
                            "  CHECK (kind IN ('grant','reserve','capture','release','refund',"
                            "                  'gift_card_issue','gift_card_redeem','gift_card_refund')),"
                            " idempotency_key TEXT NOT NULL UNIQUE,"
                            " amount_minor INTEGER NOT NULL CHECK (amount_minor > 0),"
                            " currency TEXT NOT NULL,"
                            " order_id TEXT NOT NULL DEFAULT '',"
                            " prev_hash TEXT NOT NULL,"
                            " entry_hash TEXT NOT NULL,"
                            " detail_json TEXT NOT NULL DEFAULT '{}',"
                            " created_at_ms INTEGER NOT NULL)"
                        )
                        conn.execute(
                            "INSERT INTO ledger_transactions_v10 SELECT txn_id, wallet_id,"
                            " kind, idempotency_key, amount_minor, currency, order_id,"
                            " prev_hash, entry_hash, detail_json, created_at_ms"
                            " FROM ledger_transactions"
                        )
                        conn.execute("DROP TABLE ledger_transactions")
                        conn.execute(
                            "ALTER TABLE ledger_transactions_v10 RENAME TO ledger_transactions"
                        )
                        conn.execute(
                            "CREATE INDEX IF NOT EXISTS ledger_transactions_wallet"
                            " ON ledger_transactions(wallet_id, created_at_ms DESC)"
                        )
                        # Dropping the table dropped its append-only triggers;
                        # recreate them so "correct the history" stays impossible.
                        conn.execute(
                            "CREATE TRIGGER IF NOT EXISTS ledger_transactions_no_update"
                            " BEFORE UPDATE ON ledger_transactions"
                            " BEGIN SELECT RAISE(ABORT, 'ledger_transactions is append-only'); END"
                        )
                        conn.execute(
                            "CREATE TRIGGER IF NOT EXISTS ledger_transactions_no_delete"
                            " BEFORE DELETE ON ledger_transactions"
                            " BEGIN SELECT RAISE(ABORT, 'ledger_transactions is append-only'); END"
                        )

                    violations = conn.execute("PRAGMA foreign_key_check").fetchall()
                    if violations:
                        raise RuntimeError(
                            "schema v10 migration left %d foreign key violation(s)"
                            % len(violations)
                        )
                    conn.execute("PRAGMA user_version=10")
                    conn.execute("COMMIT")
                except Exception:
                    conn.execute("ROLLBACK")
                    raise
            finally:
                conn.execute("PRAGMA foreign_keys=ON")

        if from_version < 11:
            # Every v11 object is a new `CREATE IF NOT EXISTS` table that
            # `executescript(_DDL)` already created; the only in-place change is
            # the ledger kind CHECK, which grows by the four metering kinds.
            # A v10 file was rebuilt with the gift-card vocabulary, so the
            # marker below tells "already widened" from "needs widening"; a
            # fresh file matches `_DDL` and skips the rebuild entirely.
            conn.execute("PRAGMA foreign_keys=OFF")
            try:
                conn.execute("BEGIN IMMEDIATE")
                try:
                    row = conn.execute(
                        "SELECT sql FROM sqlite_master WHERE type = 'table'"
                        " AND name = 'ledger_transactions'"
                    ).fetchone()
                    ledger_sql = (row[0] or "") if row is not None else ""
                    if "'usage_reserve'" not in ledger_sql:
                        conn.execute(
                            "CREATE TABLE ledger_transactions_v11 ("
                            " txn_id TEXT PRIMARY KEY,"
                            " wallet_id TEXT NOT NULL,"
                            " kind TEXT NOT NULL"
                            "  CHECK (kind IN ('grant','reserve','capture','release','refund',"
                            "                  'gift_card_issue','gift_card_redeem','gift_card_refund',"
                            "                  'usage_reserve','usage_capture','usage_release',"
                            "                  'usage_refund')),"
                            " idempotency_key TEXT NOT NULL UNIQUE,"
                            " amount_minor INTEGER NOT NULL CHECK (amount_minor > 0),"
                            " currency TEXT NOT NULL,"
                            " order_id TEXT NOT NULL DEFAULT '',"
                            " prev_hash TEXT NOT NULL,"
                            " entry_hash TEXT NOT NULL,"
                            " detail_json TEXT NOT NULL DEFAULT '{}',"
                            " created_at_ms INTEGER NOT NULL)"
                        )
                        conn.execute(
                            "INSERT INTO ledger_transactions_v11 SELECT txn_id, wallet_id,"
                            " kind, idempotency_key, amount_minor, currency, order_id,"
                            " prev_hash, entry_hash, detail_json, created_at_ms"
                            " FROM ledger_transactions"
                        )
                        conn.execute("DROP TABLE ledger_transactions")
                        conn.execute(
                            "ALTER TABLE ledger_transactions_v11 RENAME TO ledger_transactions"
                        )
                        conn.execute(
                            "CREATE INDEX IF NOT EXISTS ledger_transactions_wallet"
                            " ON ledger_transactions(wallet_id, created_at_ms DESC)"
                        )
                        conn.execute(
                            "CREATE TRIGGER IF NOT EXISTS ledger_transactions_no_update"
                            " BEFORE UPDATE ON ledger_transactions"
                            " BEGIN SELECT RAISE(ABORT, 'ledger_transactions is append-only'); END"
                        )
                        conn.execute(
                            "CREATE TRIGGER IF NOT EXISTS ledger_transactions_no_delete"
                            " BEFORE DELETE ON ledger_transactions"
                            " BEGIN SELECT RAISE(ABORT, 'ledger_transactions is append-only'); END"
                        )

                    violations = conn.execute("PRAGMA foreign_key_check").fetchall()
                    if violations:
                        raise RuntimeError(
                            "schema v11 migration left %d foreign key violation(s)"
                            % len(violations)
                        )
                    conn.execute("PRAGMA user_version=11")
                    conn.execute("COMMIT")
                except Exception:
                    conn.execute("ROLLBACK")
                    raise
            finally:
                conn.execute("PRAGMA foreign_keys=ON")

        if from_version < 12:
            # v12 is additive: `executescript(_DDL)` above already created the
            # `biz_*` tables and triggers, so the step verifies the upgrade
            # left every existing reference intact and records the version.
            conn.execute("BEGIN IMMEDIATE")
            try:
                violations = conn.execute("PRAGMA foreign_key_check").fetchall()
                if violations:
                    raise RuntimeError(
                        "schema v12 migration left %d foreign key violation(s)"
                        % len(violations)
                    )
                conn.execute("PRAGMA user_version=12")
                conn.execute("COMMIT")
            except Exception:
                conn.execute("ROLLBACK")
                raise

        if from_version < 13:
            # v13 is one additive column: ``executescript(_DDL)`` above already
            # created it on a table this bootstrap made, while a v12 file still
            # has the old shape. ADD COLUMN with a constant default rewrites no
            # row, so the rebuild dance the CHECK-widening steps need is not
            # needed here.
            conn.execute("BEGIN IMMEDIATE")
            try:
                columns = {
                    str(row[1])
                    for row in conn.execute("PRAGMA table_info(biz_customer_consents)").fetchall()
                }
                if "revoked_reason" not in columns:
                    conn.execute(
                        "ALTER TABLE biz_customer_consents"
                        " ADD COLUMN revoked_reason TEXT NOT NULL DEFAULT ''"
                    )
                conn.execute("PRAGMA user_version=13")
                conn.execute("COMMIT")
            except Exception:
                conn.execute("ROLLBACK")
                raise

        if from_version < 14:
            # v14 is additive tables only (chat-node pushes, broadcast, keyword
            # auto-reply). The `executescript(_DDL)` above already created them
            # on every path — CREATE IF NOT EXISTS is the migration — so the
            # step only records the version bump.
            conn.execute("BEGIN IMMEDIATE")
            try:
                conn.execute("PRAGMA user_version=14")
                conn.execute("COMMIT")
            except Exception:
                conn.execute("ROLLBACK")
                raise

        if from_version < 15:
            # v15 widens `store_payment_config.provider` to admit
            # `direct_address`, adds its three plaintext fields and the public
            # BTCPay store binding (store id, sealed API key, watch-only xpub,
            # webhook id and base URL). The CHECK cannot be altered in place, so
            # the singleton row is copied into a rebuilt table; the column list
            # is read first so a partially-migrated dev file keeps its values.
            # A fresh file matches `_DDL` and skips the rebuild.
            conn.execute("PRAGMA foreign_keys=OFF")
            try:
                conn.execute("BEGIN IMMEDIATE")
                try:
                    row = conn.execute(
                        "SELECT sql FROM sqlite_master WHERE type = 'table'"
                        " AND name = 'store_payment_config'"
                    ).fetchone()
                    table_sql = (row[0] or "") if row is not None else ""
                    v15_columns = (
                        "id", "provider", "endpoint_url", "webhook_secret_sealed",
                        "direct_address", "direct_network", "direct_instructions",
                        "btcpay_store_id", "btcpay_api_key_sealed", "btcpay_xpub",
                        "btcpay_webhook_id", "btcpay_public_url", "updated_at_ms",
                    )
                    present = set()
                    if row is not None:
                        present = {
                            str(info[1])
                            for info in conn.execute(
                                "PRAGMA table_info(store_payment_config)"
                            ).fetchall()
                        }
                    if (
                        "'direct_address'" not in table_sql
                        or "btcpay_store_id" not in present
                        or "btcpay_api_key_sealed" not in present
                    ):
                        conn.execute(
                            "CREATE TABLE store_payment_config_v15 ("
                            " id INTEGER PRIMARY KEY CHECK (id = 1),"
                            " provider TEXT NOT NULL DEFAULT 'sandbox'"
                            "  CHECK (provider IN ('sandbox','btcpay','webhook','direct_address')),"
                            " endpoint_url TEXT NOT NULL DEFAULT '',"
                            " webhook_secret_sealed TEXT NOT NULL DEFAULT '',"
                            " direct_address TEXT NOT NULL DEFAULT '',"
                            " direct_network TEXT NOT NULL DEFAULT '',"
                            " direct_instructions TEXT NOT NULL DEFAULT '',"
                            " btcpay_store_id TEXT NOT NULL DEFAULT '',"
                            " btcpay_api_key_sealed TEXT NOT NULL DEFAULT '',"
                            " btcpay_xpub TEXT NOT NULL DEFAULT '',"
                            " btcpay_webhook_id TEXT NOT NULL DEFAULT '',"
                            " btcpay_public_url TEXT NOT NULL DEFAULT '',"
                            " updated_at_ms INTEGER NOT NULL)"
                        )
                        if present:
                            copy_cols = [name for name in v15_columns if name in present]
                            conn.execute(
                                "INSERT INTO store_payment_config_v15 (%s)"
                                " SELECT %s FROM store_payment_config"
                                % (", ".join(copy_cols), ", ".join(copy_cols))
                            )
                        conn.execute("DROP TABLE store_payment_config")
                        conn.execute(
                            "ALTER TABLE store_payment_config_v15 RENAME TO store_payment_config"
                        )

                    violations = conn.execute("PRAGMA foreign_key_check").fetchall()
                    if violations:
                        raise RuntimeError(
                            "schema v15 migration left %d foreign key violation(s)"
                            % len(violations)
                        )
                    conn.execute("PRAGMA user_version=15")
                    conn.execute("COMMIT")
                except Exception:
                    conn.execute("ROLLBACK")
                    raise
            finally:
                conn.execute("PRAGMA foreign_keys=ON")

        if from_version < 16:
            # v16 is additive: `biz_video_items` comes from `executescript(_DDL)`,
            # and `broadcast_campaigns` gains `merchant_id`/`card_json` for the
            # optional signed-card second frame of a broadcast. SQLite ADD COLUMN
            # with a constant default rewrites no row, so an existing campaign
            # keeps its text-only shape.
            conn.execute("BEGIN IMMEDIATE")
            try:
                columns = {
                    str(row[1])
                    for row in conn.execute("PRAGMA table_info(broadcast_campaigns)").fetchall()
                }
                if "merchant_id" not in columns:
                    conn.execute(
                        "ALTER TABLE broadcast_campaigns"
                        " ADD COLUMN merchant_id TEXT NOT NULL DEFAULT ''"
                    )
                if "card_json" not in columns:
                    conn.execute(
                        "ALTER TABLE broadcast_campaigns"
                        " ADD COLUMN card_json TEXT NOT NULL DEFAULT ''"
                    )
                violations = conn.execute("PRAGMA foreign_key_check").fetchall()
                if violations:
                    raise RuntimeError(
                        "schema v16 migration left %d foreign key violation(s)"
                        % len(violations)
                    )
                conn.execute("PRAGMA user_version=16")
                conn.execute("COMMIT")
            except Exception:
                conn.execute("ROLLBACK")
                raise

        if from_version < 17:
            # v17 widens `store_payment_config.provider` to admit
            # `selfhosted_crypto` and adds the gateway's safe base URL, sealed
            # credentials, enabled assets, neutral status cache and local sweep
            # policy. The new channel/audit tables already came from
            # `executescript(_DDL)`. Rebuild the singleton table so the widened
            # CHECK lives in the file; copy whichever old columns exist.
            conn.execute("PRAGMA foreign_keys=OFF")
            try:
                conn.execute("BEGIN IMMEDIATE")
                try:
                    row = conn.execute(
                        "SELECT sql FROM sqlite_master WHERE type = 'table'"
                        " AND name = 'store_payment_config'"
                    ).fetchone()
                    table_sql = (row[0] or "") if row is not None else ""
                    v17_columns = (
                        "id", "provider", "endpoint_url", "webhook_secret_sealed",
                        "direct_address", "direct_network", "direct_instructions",
                        "btcpay_store_id", "btcpay_api_key_sealed", "btcpay_xpub",
                        "btcpay_webhook_id", "btcpay_public_url", "gateway_base_url",
                        "gateway_api_key_sealed", "gateway_webhook_secret_sealed",
                        "enabled_assets_json", "gateway_status_json",
                        "gateway_checked_at_ms", "gateway_sweep_json",
                        "gateway_wallets_json", "gateway_payout_secret_sealed",
                        "updated_at_ms",
                    )
                    present = set()
                    if row is not None:
                        present = {
                            str(info[1])
                            for info in conn.execute(
                                "PRAGMA table_info(store_payment_config)"
                            ).fetchall()
                        }
                    if (
                        "'selfhosted_crypto'" not in table_sql
                        or "gateway_base_url" not in present
                        or "gateway_webhook_secret_sealed" not in present
                        or "gateway_sweep_json" not in present
                    ):
                        conn.execute(
                            "CREATE TABLE store_payment_config_v17 ("
                            " id INTEGER PRIMARY KEY CHECK (id = 1),"
                            " provider TEXT NOT NULL DEFAULT 'sandbox'"
                            "  CHECK (provider IN ('sandbox','btcpay','webhook','direct_address','selfhosted_crypto')),"
                            " endpoint_url TEXT NOT NULL DEFAULT '',"
                            " webhook_secret_sealed TEXT NOT NULL DEFAULT '',"
                            " direct_address TEXT NOT NULL DEFAULT '',"
                            " direct_network TEXT NOT NULL DEFAULT '',"
                            " direct_instructions TEXT NOT NULL DEFAULT '',"
                            " btcpay_store_id TEXT NOT NULL DEFAULT '',"
                            " btcpay_api_key_sealed TEXT NOT NULL DEFAULT '',"
                            " btcpay_xpub TEXT NOT NULL DEFAULT '',"
                            " btcpay_webhook_id TEXT NOT NULL DEFAULT '',"
                            " btcpay_public_url TEXT NOT NULL DEFAULT '',"
                            " gateway_base_url TEXT NOT NULL DEFAULT '',"
                            " gateway_api_key_sealed TEXT NOT NULL DEFAULT '',"
                            " gateway_webhook_secret_sealed TEXT NOT NULL DEFAULT '',"
                            " enabled_assets_json TEXT NOT NULL DEFAULT '',"
                            " gateway_status_json TEXT NOT NULL DEFAULT '{}',"
                            " gateway_checked_at_ms INTEGER NOT NULL DEFAULT 0,"
                            " gateway_sweep_json TEXT NOT NULL DEFAULT '{}',"
                            " gateway_wallets_json TEXT NOT NULL DEFAULT '{}',"
                            " gateway_payout_secret_sealed TEXT NOT NULL DEFAULT '',"
                            " updated_at_ms INTEGER NOT NULL)"
                        )
                        if present:
                            copy_cols = [name for name in v17_columns if name in present]
                            conn.execute(
                                "INSERT INTO store_payment_config_v17 (%s)"
                                " SELECT %s FROM store_payment_config"
                                % (", ".join(copy_cols), ", ".join(copy_cols))
                            )
                        conn.execute("DROP TABLE store_payment_config")
                        conn.execute(
                            "ALTER TABLE store_payment_config_v17 RENAME TO store_payment_config"
                        )
                    violations = conn.execute("PRAGMA foreign_key_check").fetchall()
                    if violations:
                        raise RuntimeError(
                            "schema v17 migration left %d foreign key violation(s)"
                            % len(violations)
                        )
                    conn.execute("PRAGMA user_version=17")
                    conn.execute("COMMIT")
                except Exception:
                    conn.execute("ROLLBACK")
                    raise
            finally:
                conn.execute("PRAGMA foreign_keys=ON")

        if from_version < 18:
            # v18 keeps each merchant coin's receiving wallet address and the
            # sealed payout credential on the singleton payment row. Additive
            # columns, so no table rebuild is needed; a v17 file upgraded in the
            # same connection already has them and the check is a no-op.
            conn.execute("PRAGMA foreign_keys=OFF")
            try:
                conn.execute("BEGIN IMMEDIATE")
                try:
                    columns = {
                        str(info[1])
                        for info in conn.execute(
                            "PRAGMA table_info(store_payment_config)"
                        ).fetchall()
                    }
                    if "gateway_wallets_json" not in columns:
                        conn.execute(
                            "ALTER TABLE store_payment_config ADD COLUMN"
                            " gateway_wallets_json TEXT NOT NULL DEFAULT '{}'"
                        )
                    if "gateway_payout_secret_sealed" not in columns:
                        conn.execute(
                            "ALTER TABLE store_payment_config ADD COLUMN"
                            " gateway_payout_secret_sealed TEXT NOT NULL DEFAULT ''"
                        )
                    violations = conn.execute("PRAGMA foreign_key_check").fetchall()
                    if violations:
                        raise RuntimeError(
                            "schema v18 migration left %d foreign key violation(s)"
                            % len(violations)
                        )
                    conn.execute("PRAGMA user_version=18")
                    conn.execute("COMMIT")
                except Exception:
                    conn.execute("ROLLBACK")
                    raise
            finally:
                conn.execute("PRAGMA foreign_keys=ON")

    # ── queries ─────────────────────────────────────────────────────────────

    def query(self, sql: str, params: Sequence[Any] = ()) -> List[sqlite3.Row]:
        return self.connection().execute(sql, tuple(params)).fetchall()

    def query_one(self, sql: str, params: Sequence[Any] = ()) -> Optional[sqlite3.Row]:
        return self.connection().execute(sql, tuple(params)).fetchone()

    def scalar(self, sql: str, params: Sequence[Any] = (), default: Any = None) -> Any:
        row = self.query_one(sql, params)
        if row is None or len(row) == 0:
            return default
        return row[0]

    def execute(self, sql: str, params: Sequence[Any] = ()) -> int:
        """Run one statement: the new row's id for an INSERT, affected rows otherwise.

        ``cursor.lastrowid`` must not be a fallback for a write, because SQLite
        leaves it at the value of the *previous* statement when this one changes no
        rows: an ``UPDATE … WHERE`` that matched nothing reports 1, and 1 is exactly
        what an outbox claim or a revoke reads as "I won". ``rowcount`` is the only
        honest answer for a write, so the verb decides which number to trust.
        """
        keyword = sql.lstrip().split(None, 1)[0].upper() if sql.strip() else ""
        cursor = self.connection().execute(sql, tuple(params))
        if keyword in ("INSERT", "REPLACE"):
            return int(cursor.lastrowid or 0)
        return int(cursor.rowcount) if cursor.rowcount > 0 else 0

    def execute_many(self, sql: str, seq: Sequence[Sequence[Any]]) -> int:
        return self.connection().executemany(sql, tuple(tuple(s) for s in seq)).rowcount

    def backup_to(self, destination: Path) -> Path:
        """A verified online copy of the live file, created owner-only.

        Same reasoning as :func:`_backup_before_migration`: WAL means a byte
        copy can miss committed pages, and a backup that does not pass
        ``PRAGMA integrity_check`` is worse than no backup because it looks like
        one. Refuses to overwrite an existing path.
        """
        destination = Path(destination)
        fd = os.open(str(destination), os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
        os.close(fd)
        dst = sqlite3.connect(str(destination), timeout=self.timeout_seconds)
        try:
            self.connection().backup(dst)
            result = dst.execute("PRAGMA integrity_check").fetchone()
            if result is None or result[0] != "ok":
                raise RuntimeError(
                    "backup %s failed PRAGMA integrity_check (%r)"
                    % (destination, result[0] if result else None)
                )
        except BaseException:
            dst.close()
            try:
                destination.unlink()
            except OSError:
                pass
            raise
        dst.close()
        os.chmod(destination, 0o600)
        return destination

    @contextmanager
    def transaction(self, immediate: bool = True) -> Iterator[sqlite3.Connection]:
        """A real transaction; commits on clean exit, rolls back on anything else.

        ``immediate`` takes the write lock at ``BEGIN`` instead of at the first
        write, which is what makes a read-modify-write sequence atomic. Pass
        ``immediate=False`` only for a transaction that cannot write.
        """
        conn = self.connection()
        if conn.in_transaction:
            # Nested: hand the caller the same connection without a second
            # BEGIN, which sqlite would reject mid-transaction. The outer frame
            # still owns the commit.
            yield conn
            return
        conn.execute("BEGIN IMMEDIATE" if immediate else "BEGIN")
        try:
            yield conn
        except BaseException:
            conn.execute("ROLLBACK")
            raise
        conn.execute("COMMIT")

    # ── convenience: settings ───────────────────────────────────────────────

    def get_setting(self, key: str, default: Any = None) -> Any:
        import json

        row = self.query_one("SELECT value_json FROM settings WHERE key = ?", (key,))
        if row is None:
            return default
        try:
            return json.loads(row["value_json"])
        except ValueError:
            return default

    def set_setting(self, key: str, value: Any) -> None:
        import json

        self.execute(
            "INSERT INTO settings (key, value_json, updated_at_ms) VALUES (?,?,?) "
            "ON CONFLICT(key) DO UPDATE SET value_json = excluded.value_json, updated_at_ms = excluded.updated_at_ms",
            (key, json.dumps(value, ensure_ascii=False, separators=(",", ":")), now_ms()),
        )

    # ── diagnostics ─────────────────────────────────────────────────────────

    def integrity_report(self) -> Dict[str, Any]:
        """Cheap health facts for ``/healthz`` — sizes and PRAGMA, never rows."""
        conn = self.connection()
        counts: Dict[str, int] = {}
        for table in ("contacts", "eco_sessions", "cards", "channels", "vouchers", "outbox", "sso_sessions"):
            counts[table] = int(conn.execute("SELECT COUNT(*) FROM %s" % table).fetchone()[0])  # noqa: S608 - fixed names
        # `PRAGMA wal_checkpoint(PASSIVE)` answers (busy, log, checkpointed):
        # the useful number is the frames still in the log, which is the third
        # column subtracted from the second, not either one alone.
        busy, log_frames, checkpointed = conn.execute("PRAGMA wal_checkpoint(PASSIVE)").fetchone()
        return {
            "db_bytes": self.path.stat().st_size if self.path.exists() else 0,
            "journal_mode": conn.execute("PRAGMA journal_mode").fetchone()[0],
            "schema_version": int(conn.execute("PRAGMA user_version").fetchone()[0]),
            "wal_uncheckpointed_frames": max(0, int(log_frames or 0) - int(checkpointed or 0)),
            "wal_checkpoint_busy": bool(busy),
            "rows": counts,
        }

    def table_sizes(self) -> List[Tuple[str, int]]:
        rows = self.query("SELECT name FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%' ORDER BY name")
        return [(r["name"], int(self.connection().execute("SELECT COUNT(*) FROM %s" % r["name"]).fetchone()[0])) for r in rows]  # noqa: S608 - fixed names


# ───────────────────────────────── self-test ────────────────────────────────


def self_test() -> List[str]:
    """The store itself: pragmas, thread ownership, transactions, constraints.

    This is the layer everything else inherits, so the suite checks the four
    properties the rest of the gateway assumes without asking: that a connection
    belongs to exactly one thread, that a transaction really is atomic, that the
    foreign keys in the DDL are enforced rather than decorative, and that a file
    written by a *newer* gateway is refused instead of downgraded underneath it.

    Returns the list of passed check names and raises :class:`AssertionError` on
    the first failure, so a caller cannot mistake a half-run suite for a green one.
    """
    import json
    import os
    import re
    import shutil
    import stat
    import tempfile
    import threading
    import time

    checks: List[str] = []
    tmp = Path(tempfile.mkdtemp(prefix="popopx-db-selftest-")).resolve()
    seq = [0]

    def credit(name: str) -> None:
        if name in checks:
            raise AssertionError("database self_test: %r is credited twice — a name must carry exactly one assertion" % name)
        checks.append(name)

    def check(name: str, condition: bool) -> None:
        if not condition:
            raise AssertionError("database self_test failed: %s" % name)
        credit(name)

    def fails(name: str, expected, call):
        try:
            call()
        except expected as exc:
            credit(name)
            return exc
        except Exception as exc:  # noqa: BLE001
            raise AssertionError("database self_test: %s raised %s (%s), expected %s" % (name, type(exc).__name__, exc, expected.__name__)) from exc
        raise AssertionError("database self_test: %s did not raise %s" % (name, expected.__name__))

    def new_db(timeout_seconds: float = 10.0, name: Optional[str] = None) -> Database:
        seq[0] += 1
        return Database(tmp / (name or "gateway-%d.sqlite3" % seq[0]), timeout_seconds=timeout_seconds)

    def touch_contact(db: Database, contact_id: int) -> None:
        db.execute("INSERT INTO contacts (contact_id, first_seen_ms, last_seen_ms) VALUES (?,?,?)", (contact_id, now_ms(), now_ms()))

    # ── 1. opening the file, and what the pragmas are then ──────────────────
    db = new_db()
    deep = Database(tmp / "nested" / "deeper" / "gateway.sqlite3")
    check("constructing_a_handle_touches_nothing", not db.path.exists() and not deep.path.exists() and not deep.path.parent.exists())
    conn = db.connection()
    check("the_parent_directory_is_created_on_first_use", db.path.is_file() and db.path.parent.is_dir())
    check("a_missing_parent_chain_is_made_not_blamed", deep.connection() is not None and deep.path.is_file() and deep.path.parent.is_dir())
    deep.close()
    check("a_fresh_store_is_owner_only", stat.S_IMODE(os.stat(db.path).st_mode) == 0o600)
    check("the_journal_is_wal", conn.execute("PRAGMA journal_mode").fetchone()[0] == "wal")
    check("foreign_keys_are_on_for_this_connection", conn.execute("PRAGMA foreign_keys").fetchone()[0] == 1)
    check("synchronous_is_normal_not_full", conn.execute("PRAGMA synchronous").fetchone()[0] == 1)
    check("temp_store_is_memory", conn.execute("PRAGMA temp_store").fetchone()[0] == 2)
    check("the_busy_timeout_follows_the_constructor", conn.execute("PRAGMA busy_timeout").fetchone()[0] == 10000)
    check("a_short_timeout_is_a_short_busy_wait", new_db(timeout_seconds=0.2).connection().execute("PRAGMA busy_timeout").fetchone()[0] == 200)
    check("autocommit_is_off_so_transactions_are_explicit", conn.isolation_level is None)
    check("rows_are_reachable_by_name", db.query_one("SELECT 1 AS one").keys() == ["one"] and db.query_one("SELECT 1 AS one")["one"] == 1)
    check("the_schema_version_is_recorded_in_the_file", conn.execute("PRAGMA user_version").fetchone()[0] == SCHEMA_VERSION)
    check("a_write_lands_in_the_wal_sidecar", db.execute("INSERT INTO settings (key, value_json, updated_at_ms) VALUES ('probe','1',1)") > 0 and (Path(str(db.path) + "-wal")).exists())
    db.close()

    # ── 2. the DDL is the schema: nothing less, nothing more ────────────────
    declared = sorted(re.findall(r"CREATE TABLE IF NOT EXISTS (\w+)", _DDL))
    present = sorted(name for name, _rows in new_db().table_sizes())
    check("every_declared_table_exists", len(declared) >= 20 and declared == present)
    check("no_undeclared_table_slipped_into_the_schema", set(present) - set(declared) == set())
    twice = new_db()
    twice.connection().executescript(_DDL)
    touch_contact(twice, 11)
    twice.connection().executescript(_DDL)
    check("re_running_the_ddl_keeps_the_rows", twice.scalar("SELECT COUNT(*) FROM contacts") == 1)
    check("re_running_the_ddl_keeps_the_version", twice.connection().execute("PRAGMA user_version").fetchone()[0] == SCHEMA_VERSION)
    corrupt = tmp / "not-a-database.sqlite3"
    corrupt.write_bytes(b"this is a text file, not a SQLite database\n")
    corrupt.chmod(0o600)
    fails("a_file_that_is_not_a_database_is_refused", sqlite3.DatabaseError, lambda: Database(corrupt).connection())

    # ── 2b. a v1 file is upgraded in place ──────────────────────────────────    # v1's callbacks CHECK rejected `unmatched` (what the router writes when no
    # handler claims a payload) and `error` (a handler that raised), so those
    # UPDATEs failed live and the row stayed at `received` — the bill_ack tap of
    # 2026-11-29 logged an IntegrityError instead of a verdict.
    fresh_cb = new_db()
    touch_contact(fresh_cb, 21)
    fresh_row = fresh_cb.execute(
        "INSERT INTO callbacks (ts_ms, contact_id, kind, marker, raw) VALUES (1, 21, 'card_callback', '::CB::x', 'raw')"
    )
    check(
        "a_fresh_store_accepts_the_router_verdicts",
        fresh_cb.execute("UPDATE callbacks SET status = 'unmatched' WHERE id = ?", (fresh_row,)) == 1
        and fresh_cb.execute("UPDATE callbacks SET status = 'error' WHERE id = ?", (fresh_row,)) == 1,
    )
    v1_path = tmp / "v1.sqlite3"
    old = sqlite3.connect(str(v1_path))
    old.executescript(
        """
        CREATE TABLE callbacks (
            id                  INTEGER PRIMARY KEY AUTOINCREMENT,
            ts_ms               INTEGER NOT NULL,
            contact_id          INTEGER,
            kind                TEXT NOT NULL,
            marker              TEXT NOT NULL,
            payload             TEXT,
            paid_ref            TEXT,
            raw                 TEXT NOT NULL,
            status              TEXT NOT NULL DEFAULT 'received'
                                CHECK (status IN ('received','handled','ignored','failed','duplicate')),
            handler             TEXT,
            error               TEXT,
            dedupe_key          TEXT UNIQUE,
            meta_json           TEXT
        );
        CREATE INDEX idx_callbacks_kind ON callbacks(kind, ts_ms DESC);
        """
    )
    old.execute("INSERT INTO callbacks (ts_ms, kind, marker, raw, status) VALUES (1,'text','::CB::ack','raw','handled')")
    old.execute("PRAGMA user_version=1")
    old.commit()
    old.close()
    v1_path.chmod(0o600)
    upgraded = Database(v1_path)
    up_conn = upgraded.connection()
    check("the_v1_file_reaches_the_current_version", up_conn.execute("PRAGMA user_version").fetchone()[0] == SCHEMA_VERSION)
    check("the_upgrade_keeps_the_existing_rows", upgraded.scalar("SELECT COUNT(*) FROM callbacks") == 1)
    check("the_upgraded_row_keeps_its_verdict", upgraded.scalar("SELECT status FROM callbacks WHERE id = 1") == "handled")
    check(
        "an_unmatched_verdict_fits_after_the_upgrade",
        upgraded.execute("UPDATE callbacks SET status = 'unmatched' WHERE id = 1") == 1
        and upgraded.scalar("SELECT status FROM callbacks WHERE id = 1") == "unmatched",
    )
    check(
        "a_handler_error_verdict_fits_too",
        upgraded.execute("UPDATE callbacks SET status = 'error' WHERE id = 1") == 1,
    )
    check("the_kind_index_survives_the_rebuild", up_conn.execute(
        "SELECT COUNT(*) FROM sqlite_master WHERE type='index' AND name='idx_callbacks_kind'").fetchone()[0] == 1)
    upgraded.close()

    # ── 2c. a v2 file is upgraded in place ──────────────────────────────────
    # v2's catalog CHECK admitted only `active`/`removed`; the review lifecycle
    # needs seven statuses plus a reason column, and SQLite cannot widen a CHECK
    # in place. The rebuild must republish live rows (never demote or drop one)
    # while the anonymous usage counters survive untouched.
    v2_path = tmp / "v2.sqlite3"
    old2 = sqlite3.connect(str(v2_path))
    old2.executescript(
        """
        CREATE TABLE catalog_services (
            service_id          TEXT PRIMARY KEY,
            schema              TEXT NOT NULL,
            name                TEXT NOT NULL,
            description         TEXT NOT NULL DEFAULT '',
            category            TEXT NOT NULL,
            capabilities_json   TEXT NOT NULL DEFAULT '[]',
            pricing             TEXT NOT NULL,
            price_per_call_cp   INTEGER,
            api_version         TEXT NOT NULL,
            endpoint            TEXT NOT NULL DEFAULT '',
            public_key          TEXT NOT NULL DEFAULT '',
            key_algorithm       TEXT NOT NULL DEFAULT '',
            manifest_json       TEXT NOT NULL,
            manifest_hash       TEXT NOT NULL,
            signature           TEXT NOT NULL DEFAULT '',
            quota_calls         INTEGER,
            quota_window_ms     INTEGER NOT NULL,
            status              TEXT NOT NULL DEFAULT 'active'
                                CHECK (status IN ('active','removed')),
            created_at_ms       INTEGER NOT NULL,
            updated_at_ms       INTEGER NOT NULL
        );
        CREATE INDEX catalog_services_browse ON catalog_services (status, category, pricing);
        CREATE TABLE usage_meter (
            service_id          TEXT NOT NULL,
            window_start_ms     INTEGER NOT NULL,
            status_code         INTEGER NOT NULL,
            calls               INTEGER NOT NULL DEFAULT 0,
            updated_at_ms       INTEGER NOT NULL,
            PRIMARY KEY (service_id, window_start_ms, status_code)
        );
        """
    )
    for service_id, category, status in (("svc_live", "translation", "active"), ("svc_gone", "media", "removed")):
        old2.execute(
            "INSERT INTO catalog_services (service_id, schema, name, category, pricing, price_per_call_cp,"
            " api_version, manifest_json, manifest_hash, quota_calls, quota_window_ms, status,"
            " created_at_ms, updated_at_ms)"
            " VALUES (?, 'popopx.service.manifest.v1', ?, ?, 'paid', 10, '1', '{\"a\":1}', ?, 5, 60000, ?, 1, 1)",
            (service_id, service_id, category, "hash-" + service_id, status),
        )
    old2.execute("INSERT INTO usage_meter (service_id, window_start_ms, status_code, calls, updated_at_ms) VALUES ('svc_live', 0, 200, 3, 5)")
    old2.execute("PRAGMA user_version=2")
    old2.commit()
    old2.close()
    v2_path.chmod(0o600)
    migrated = Database(v2_path)
    mig_conn = migrated.connection()
    check("the_v2_file_reaches_the_current_version", mig_conn.execute("PRAGMA user_version").fetchone()[0] == SCHEMA_VERSION)
    check("a_live_catalog_row_is_republished", migrated.scalar(
        "SELECT status FROM catalog_services WHERE service_id='svc_live'") == "published")
    check("a_removed_catalog_row_stays_removed", migrated.scalar(
        "SELECT status FROM catalog_services WHERE service_id='svc_gone'") == "removed")
    check("the_rebuild_clears_no_reason", migrated.scalar(
        "SELECT COUNT(*) FROM catalog_services WHERE status_reason <> ''") == 0)
    check("the_rebuild_keeps_the_manifest_identity", migrated.query_one(
        "SELECT manifest_hash, quota_calls FROM catalog_services WHERE service_id='svc_live'"
    )[:] == ("hash-svc_live", 5))
    check("the_rebuild_keeps_the_anonymous_counters", migrated.scalar(
        "SELECT calls FROM usage_meter WHERE service_id='svc_live'") == 3)
    check("the_browse_index_survives_the_rebuild", mig_conn.execute(
        "SELECT COUNT(*) FROM sqlite_master WHERE type='index' AND name='catalog_services_browse'").fetchone()[0] == 1)
    check(
        "the_review_lifecycle_fits_after_the_upgrade",
        migrated.execute("UPDATE catalog_services SET status='draft', status_reason='' WHERE service_id='svc_live'") == 1
        and migrated.execute("UPDATE catalog_services SET status='pending_review' WHERE service_id='svc_live'") == 1
        and migrated.execute("UPDATE catalog_services SET status='rejected', status_reason='incomplete' WHERE service_id='svc_live'") == 1,
    )
    backups = sorted(p for p in tmp.iterdir() if ".pre-migration-v2-" in p.name and p.name.endswith(".bak"))
    check("an_upgrade_writes_one_pre_migration_backup", len(backups) == 1)
    check("the_pre_migration_backup_keeps_the_old_version",
          int(sqlite3.connect(str(backups[0])).execute("PRAGMA user_version").fetchone()[0]) == 2)
    check("the_pre_migration_backup_is_intact",
          sqlite3.connect(str(backups[0])).execute("PRAGMA integrity_check").fetchone()[0] == "ok")
    check("the_pre_migration_backup_is_owner_only",
          (os.stat(backups[0]).st_mode & 0o777) == 0o600)
    fails(
        "a_retired_status_is_refused_after_the_upgrade",
        sqlite3.IntegrityError,
        lambda: migrated.execute("UPDATE catalog_services SET status='active' WHERE service_id='svc_live'"),
    )
    token_columns = [row[1] for row in mig_conn.execute("PRAGMA table_info(service_tokens)").fetchall()]
    check(
        "the_service_token_table_stores_no_plaintext_token",
        token_columns == ["id", "label", "service_id", "token_prefix", "token_hash", "scopes",
                          "allowed_plugins", "revoked", "expires_at_ms", "created_at_ms", "last_used_at_ms"],
    )
    audit_columns = [row[1] for row in mig_conn.execute("PRAGMA table_info(service_token_audit)").fetchall()]
    check(
        "the_service_token_audit_has_no_payload_column",
        audit_columns == ["id", "token_id", "service_id", "target", "action", "outcome", "reason", "created_at_ms"],
    )
    migrated.close()

    # ── 2d. a v3 file takes the v4 ALTER and the v5 nonce table ─────────────
    # v3 is the shape between the catalog rebuild and the outbox claim
    # timestamp. The v4 bookmark used to jump to SCHEMA_VERSION, so this fixture
    # is what proves the step now bookmarks 4 and that v5 is a real step rather
    # than a line in the DDL only.
    v3_path = tmp / "v3.sqlite3"
    old3 = sqlite3.connect(str(v3_path))
    old3.executescript(
        """
        CREATE TABLE catalog_services (
            service_id          TEXT PRIMARY KEY,
            schema              TEXT NOT NULL,
            name                TEXT NOT NULL,
            description         TEXT NOT NULL DEFAULT '',
            category            TEXT NOT NULL,
            capabilities_json   TEXT NOT NULL DEFAULT '[]',
            pricing             TEXT NOT NULL,
            price_per_call_cp   INTEGER,
            api_version         TEXT NOT NULL,
            endpoint            TEXT NOT NULL DEFAULT '',
            public_key          TEXT NOT NULL DEFAULT '',
            key_algorithm       TEXT NOT NULL DEFAULT '',
            manifest_json       TEXT NOT NULL,
            manifest_hash       TEXT NOT NULL,
            signature           TEXT NOT NULL DEFAULT '',
            quota_calls         INTEGER,
            quota_window_ms     INTEGER NOT NULL,
            status              TEXT NOT NULL DEFAULT 'draft',
            status_reason       TEXT NOT NULL DEFAULT '',
            created_at_ms       INTEGER NOT NULL,
            updated_at_ms       INTEGER NOT NULL
        );
        CREATE TABLE outbox (
            id                  INTEGER PRIMARY KEY AUTOINCREMENT,
            ts_ms               INTEGER NOT NULL,
            contact_id          INTEGER,
            frame_kind          TEXT NOT NULL,
            card_id             TEXT,
            body                TEXT NOT NULL,
            status              TEXT NOT NULL DEFAULT 'queued'
                                CHECK (status IN ('queued','in_flight','sent','failed','abandoned')),
            attempts            INTEGER NOT NULL DEFAULT 0,
            last_error          TEXT,
            corr_id             TEXT,
            credits_charged     INTEGER NOT NULL DEFAULT 0,
            sent_at_ms          INTEGER
        );
        """
    )
    old3.execute("PRAGMA user_version=3")
    old3.commit()
    old3.close()
    v3_path.chmod(0o600)
    up3 = Database(v3_path)
    up3_conn = up3.connection()
    check("the_v3_file_reaches_the_current_version",
          up3_conn.execute("PRAGMA user_version").fetchone()[0] == SCHEMA_VERSION)
    check("the_v4_alter_lands_on_a_v3_file",
          "claimed_at_ms" in [row[1] for row in up3_conn.execute("PRAGMA table_info(outbox)").fetchall()])
    check("the_v5_nonce_table_exists",
          up3_conn.execute(
              "SELECT COUNT(*) FROM sqlite_master WHERE type='table' AND name='h5_auth_nonces'"
          ).fetchone()[0] == 1)
    check("a_fresh_nonce_row_is_insertable",
          up3.execute(
              "INSERT INTO h5_auth_nonces (nonce, pairwise_uid, created_at_ms) VALUES (?,?,?)",
              ("a" * 32, "pw_x", 1),
          ) == 1)
    fails(
        "a_duplicate_nonce_is_refused_by_the_primary_key",
        sqlite3.IntegrityError,
        lambda: up3.execute(
            "INSERT INTO h5_auth_nonces (nonce, pairwise_uid, created_at_ms) VALUES (?,?,?)",
            ("a" * 32, "pw_y", 2),
        ),
    )
    backups_v3 = sorted(p for p in tmp.iterdir() if ".pre-migration-v3-" in p.name and p.name.endswith(".bak"))
    check("the_v3_upgrade_writes_one_pre_migration_backup", len(backups_v3) == 1)
    check("the_v3_backup_keeps_the_old_version",
          int(sqlite3.connect(str(backups_v3[0])).execute("PRAGMA user_version").fetchone()[0]) == 3)
    up3.close()

    # ── 3. one connection per thread, and loudly so ─────────────────────────
    main_conn = db.connection()
    main_id = id(main_conn)
    check("the_same_thread_gets_the_same_handle", db.connection() is main_conn)
    handles: List[Any] = []
    errors: List[str] = []

    def worker() -> None:
        try:
            other = db.connection()
            # Keep the object alive: a dead thread's thread-local can be freed and
            # CPython may hand the same address (and id()) to the next thread.
            handles.append(other)
            if other is main_conn:
                errors.append("a thread was handed another thread's connection")
        except Exception as exc:  # noqa: BLE001
            errors.append("%s: %s" % (type(exc).__name__, exc))

    threads = [threading.Thread(target=worker) for _ in range(4)]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join()
    handle_ids = [id(handle) for handle in handles]
    check("four_threads_opened_four_connections", errors == [] and len(set(handle_ids)) == 4 and all(value != main_id for value in handle_ids))
    crossed: List[str] = []

    def cross_use() -> None:
        try:
            main_conn.execute("SELECT 1")
            crossed.append("no exception")
        except sqlite3.ProgrammingError as exc:
            crossed.append(str(exc))

    other_thread = threading.Thread(target=cross_use)
    other_thread.start()
    other_thread.join()
    check("crossing_threads_with_a_handle_is_a_loud_error", crossed != [] and crossed[0] != "no exception" and "created in a thread" in crossed[0])
    check("close_all_releases_only_the_calling_thread", db.close_all() is None and db.connection() is not main_conn and db.connection() is db.connection())
    check("a_closed_handle_reopens_transparently", db.scalar("SELECT 1") == 1)
    main_conn_again = db.connection()
    reopened_in_thread: List[Any] = []

    def reopen_in_thread() -> None:
        try:
            db.close()
            reopened_in_thread.append(db.connection())
        except Exception as exc:  # noqa: BLE001
            reopened_in_thread.append(exc)

    thread = threading.Thread(target=reopen_in_thread)
    thread.start()
    thread.join()
    check("closing_from_another_thread_moves_that_threads_handle_only", len(reopened_in_thread) == 1 and not isinstance(reopened_in_thread[0], Exception) and reopened_in_thread[0] is not main_conn_again and db.connection() is main_conn_again)

    # ── 4. transactions: what commits, what does not ────────────────────────
    def write_in_transaction(handle: Database, key: str, value_json: str, error: Optional[BaseException] = None) -> None:
        """One transaction that writes ``key``, then raises ``error`` if given.

        Raising *inside* the block is the test: whatever escapes the ``with`` has
        to leave no trace, and the promise this module makes is about any
        :class:`BaseException`, not only the ones a caller thinks to catch.
        """
        with handle.transaction():
            handle.execute("INSERT INTO settings (key, value_json, updated_at_ms) VALUES (?,?,?)", (key, value_json, now_ms()))
            if error is not None:
                raise error

    tx = new_db()
    touch_contact(tx, 101)
    write_in_transaction(tx, "committed", '"yes"')
    check("a_clean_block_commits", tx.get_setting("committed") == "yes")
    fails("an_exception_rolls_the_block_back", ValueError, lambda: write_in_transaction(tx, "rolledback", '"no"', ValueError("the operator hit ctrl-c mid-write")))
    check("the_rolled_back_write_is_absent", tx.get_setting("rolledback", default="ABSENT") == "ABSENT")
    check("the_earlier_commit_survived_the_rollback", tx.get_setting("committed") == "yes")
    check("the_connection_is_usable_after_a_rollback", tx.scalar("SELECT COUNT(*) FROM settings") == 1)
    fails("a_base_exception_also_rolls_back", KeyboardInterrupt, lambda: write_in_transaction(tx, "interrupted", '"no"', KeyboardInterrupt()))
    check("the_interrupted_write_is_absent", tx.get_setting("interrupted", default="ABSENT") == "ABSENT" and tx.scalar("SELECT COUNT(*) FROM settings") == 1)
    check("no_transaction_is_left_open_after_the_interrupt", not tx.connection().in_transaction)

    # A nested frame *is* the outer transaction, so the only way to learn whether
    # it committed early is to look from a connection that is not inside it.
    viewer = Database(tx.path, timeout_seconds=1.0)
    viewer.connection()
    with tx.transaction():
        tx.execute("INSERT INTO settings (key, value_json, updated_at_ms) VALUES ('outer','1',1)")
        with tx.transaction() as inner_conn:
            inner_conn.execute("INSERT INTO settings (key, value_json, updated_at_ms) VALUES ('inner','2',1)")
        check("a_nested_frame_does_not_commit_early", viewer.get_setting("inner", default="ABSENT") == "ABSENT" and viewer.get_setting("outer", default="ABSENT") == "ABSENT")
    check("the_outer_commit_took_both_frames", tx.get_setting("inner") == 2 and tx.get_setting("outer") == 1)
    check("a_second_connection_sees_the_committed_pair", viewer.get_setting("inner") == 2 and viewer.get_setting("outer") == 1)
    viewer.close()
    with tx.transaction(immediate=False) as lazy:
        lazy.execute("INSERT INTO settings (key, value_json, updated_at_ms) VALUES ('deferred','3',1)")
    check("a_deferred_transaction_still_upgrades_to_a_write", tx.get_setting("deferred") == 3)
    refused = _blocked_writer(tx, 0.2)
    check("a_second_writer_on_a_held_lock_is_refused", any("locked" in line.lower() for line in refused))
    check("the_loser_wrote_nothing", tx.get_setting("blocked", default="ABSENT") == "ABSENT")
    check("the_winner_still_committed", tx.get_setting("holder") == 1)

    # ── 5. the constraints in the DDL are enforced, not comments ────────────
    fk = new_db()
    touch_contact(fk, 7)
    fails("a_session_for_a_missing_contact_is_refused", sqlite3.IntegrityError, lambda: fk.execute("INSERT INTO eco_sessions (pairwise_uid, contact_id, service_id, secret_hex, created_at_ms) VALUES ('p-missing',999,'popopx.official',?,?)", ("ab" * 16, now_ms())))
    fk.execute("INSERT INTO eco_sessions (pairwise_uid, contact_id, service_id, secret_hex, created_at_ms) VALUES ('p-one',7,'popopx.official',?,?)", ("ab" * 16, now_ms()))
    check("a_session_for_a_real_contact_is_accepted", fk.scalar("SELECT COUNT(*) FROM eco_sessions") == 1)
    check("deleting_the_contact_cascades_to_the_session", fk.execute("DELETE FROM contacts WHERE contact_id=7") == 1 and fk.scalar("SELECT COUNT(*) FROM eco_sessions") == 0)
    fails("one_service_identity_row_only", sqlite3.IntegrityError, lambda: fk.execute("INSERT INTO service_identity (id, service_id, display_name, created_at_ms, updated_at_ms) VALUES (2,'popopx.official','x',1,1)"))
    fk.execute("INSERT INTO service_identity (id, service_id, display_name, created_at_ms, updated_at_ms) VALUES (1,'popopx.official','POPOPX',1,1)")
    fails("a_second_identity_row_is_refused_by_the_primary_key", sqlite3.IntegrityError, lambda: fk.execute("INSERT INTO service_identity (id, service_id, display_name, created_at_ms, updated_at_ms) VALUES (1,'popopx.official','again',2,2)"))
    fails("an_identity_without_a_display_name_is_refused", sqlite3.IntegrityError, lambda: fk.execute("INSERT INTO service_identity (id, service_id, created_at_ms, updated_at_ms) VALUES (1,'popopx.official',3,3)"))
    touch_contact(fk, 8)
    fk.execute("INSERT INTO eco_sessions (pairwise_uid, contact_id, service_id, secret_hex, created_at_ms) VALUES ('p-two',8,'popopx.official',?,?)", ("cd" * 16, now_ms()))
    fails("the_same_secret_for_one_contact_is_a_conflict", sqlite3.IntegrityError, lambda: fk.execute("INSERT INTO eco_sessions (pairwise_uid, contact_id, service_id, secret_hex, created_at_ms) VALUES ('p-three',8,'popopx.official',?,?)", ("cd" * 16, now_ms())))
    touch_contact(fk, 9)
    # Contact 9 exists and `ef`… is a fresh secret for it, so the only rule the
    # next insert can break is the primary key on `pairwise_uid` — which is the
    # one being named. (A refusal that a foreign key would have raised anyway
    # would prove nothing about it.)
    fails("a_pairwise_uid_is_taken_once", sqlite3.IntegrityError, lambda: fk.execute("INSERT INTO eco_sessions (pairwise_uid, contact_id, service_id, secret_hex, created_at_ms) VALUES ('p-two',9,'popopx.official',?,?)", ("ab" * 16, now_ms())))
    fk.execute("INSERT INTO eco_sessions (pairwise_uid, contact_id, service_id, secret_hex, created_at_ms) VALUES ('p-four',9,'popopx.official',?,?)", ("ef" * 16, now_ms()))
    check("a_contact_may_hold_a_secret_another_contact_already_has", fk.scalar("SELECT COUNT(*) FROM eco_sessions WHERE contact_id=9") == 1)

    # ── 6. the verbs decide which number is trustworthy ─────────────────────
    ex = new_db()
    touch_contact(ex, 21)
    first_id = ex.execute("INSERT INTO contacts (contact_id, first_seen_ms, last_seen_ms) VALUES (22,1,1)")
    check("an_insert_answers_with_the_row_id", first_id == 22)
    check("an_insert_without_an_explicit_id_answers_with_the_new_rowid", ex.execute("INSERT INTO settings (key, value_json, updated_at_ms) VALUES ('rid','1',1)") > 0)
    check("a_lowercase_verb_is_still_a_verb", ex.execute("insert into settings (key, value_json, updated_at_ms) values ('lower','1',1)") > 0)
    check("a_leading_newline_does_not_hide_the_verb", ex.execute("\nINSERT INTO settings (key, value_json, updated_at_ms) VALUES ('nl','1',1)") > 0)
    check("an_update_that_matched_nothing_is_zero_not_one", ex.execute("UPDATE contacts SET blocked=1 WHERE contact_id=999") == 0)
    check("an_update_that_matched_is_the_row_count", ex.execute("UPDATE contacts SET blocked=1 WHERE contact_id=21") == 1)
    check("a_delete_reports_what_it_removed", ex.execute("DELETE FROM contacts WHERE contact_id=22") == 1)
    check("a_delete_of_nothing_is_zero", ex.execute("DELETE FROM contacts WHERE contact_id=22") == 0)
    check("a_read_through_execute_reports_nothing", ex.execute("SELECT 1") == 0)
    check("a_replace_reports_the_row_id", ex.execute("REPLACE INTO settings (key, value_json, updated_at_ms) VALUES ('rid','2',2)") > 0)
    inserted = ex.execute_many("INSERT INTO contacts (contact_id, first_seen_ms, last_seen_ms) VALUES (?,?,?)", [(31, 1, 1), (32, 1, 1), (33, 1, 1)])
    check("execute_many_reports_the_rows_it_touched", inserted == 3 and ex.scalar("SELECT COUNT(*) FROM contacts WHERE contact_id IN (31,32,33)") == 3)
    check("a_query_returns_rows_not_cursors", len(ex.query("SELECT contact_id FROM contacts")) == 4 and ex.query("SELECT contact_id FROM contacts")[0]["contact_id"] in (21, 31, 32, 33))
    check("a_list_of_params_is_accepted", ex.query_one("SELECT ? AS v", ["x"])["v"] == "x")
    check("query_one_of_no_rows_is_none", ex.query_one("SELECT 1 WHERE 0") is None)
    check("scalar_of_no_rows_is_the_default", ex.scalar("SELECT 1 WHERE 0", default="fallback") == "fallback")
    check("scalar_of_a_null_column_is_null_not_the_default", ex.scalar("SELECT NULL", default="fallback") is None)
    check("scalar_without_a_default_is_none", ex.scalar("SELECT 1 WHERE 0") is None)

    # ── 7. settings: JSON in one column, and what a bad row does ────────────
    st = new_db()
    for value in ({"a": [1, 2, "三"]}, [1, "two", None], 7, "text", True, None, 0.5):
        st.set_setting("probe", value)
        # The default is a sentinel, never ``None``: a read that fell through to
        # a missing row would otherwise answer ``None`` and agree with a stored
        # ``None``, and the round trip would be a tautology.
        check("a_%s_round_trips_through_the_settings_column" % type(value).__name__, st.get_setting("probe", default="ABSENT") == value)
    st.set_setting("cjk", "POPOPX 服务号")
    check("the_stored_json_is_not_backslash_escaped", st.scalar("SELECT value_json FROM settings WHERE key='cjk'") == '"POPOPX 服务号"')
    st.set_setting("cjk", "changed")
    check("setting_a_key_twice_updates_one_row", st.scalar("SELECT COUNT(*) FROM settings WHERE key='cjk'") == 1 and st.get_setting("cjk") == "changed")
    check("the_stamp_on_a_written_key_is_the_millisecond_clock", abs(int(st.scalar("SELECT updated_at_ms FROM settings WHERE key='cjk'")) - now_ms()) < 5000)
    st.execute("INSERT INTO settings (key, value_json, updated_at_ms) VALUES ('broken','{not json',1)")
    check("an_undecodable_row_answers_the_default_not_an_error", st.get_setting("broken", default="shrug") == "shrug")
    check("a_missing_key_answers_the_default", st.get_setting("never-set", default=42) == 42)
    check("a_missing_key_without_a_default_is_none", st.get_setting("never-set") is None)

    # ── 8. durability, versions and what a stranger file means ──────────────
    dur = new_db(name="durable.sqlite3")
    touch_contact(dur, 77)
    dur.set_setting("survives", "yes")
    schema_before = dur.connection().execute("PRAGMA schema_version").fetchone()[0]
    reopened = Database(dur.path)
    check("a_reopen_sees_the_rows", reopened.scalar("SELECT COUNT(*) FROM contacts WHERE contact_id=77") == 1 and reopened.get_setting("survives") == "yes")
    check("a_reopen_leaves_the_schema_alone", reopened.connection().execute("PRAGMA schema_version").fetchone()[0] == schema_before)
    check("a_reopen_keeps_the_version", reopened.connection().execute("PRAGMA user_version").fetchone()[0] == SCHEMA_VERSION)
    reopened.close()
    ahead = new_db(name="ahead.sqlite3")
    touch_contact(ahead, 5)
    ahead_rows = ahead.scalar("SELECT COUNT(*) FROM contacts")
    ahead.close()
    _set_user_version(ahead.path, SCHEMA_VERSION + 1)
    refusal = fails("a_schema_from_a_newer_gateway_is_refused", RuntimeError, lambda: Database(ahead.path).connection())
    check("the_refusal_says_which_way_is_newer", "newer gateway" in str(refusal) and str(SCHEMA_VERSION) in str(refusal) and str(SCHEMA_VERSION + 1) in str(refusal))
    check("the_newer_file_was_not_touched", _user_version(ahead.path) == SCHEMA_VERSION + 1)
    check("the_newer_file_kept_its_rows", _rows_of(ahead.path, "contacts") == ahead_rows)
    same_version = new_db(name="sameversion.sqlite3")
    same_version.close()
    _set_user_version(same_version.path, SCHEMA_VERSION)
    check("an_equal_version_reopens_quietly", Database(same_version.path).scalar("SELECT COUNT(*) FROM contacts") == 0)
    zeroed = new_db(name="zeroed.sqlite3")
    zeroed.close()
    _set_user_version(zeroed.path, 0)
    stamped = sqlite3.connect(str(zeroed.path), isolation_level=None)
    stamped.execute("CREATE TABLE only_upstream_has_this (a)")
    stamped.close()
    revived = Database(zeroed.path)
    revived.connection()
    check("a_file_with_no_version_recorded_is_bookmarked", _user_version(zeroed.path) == SCHEMA_VERSION)
    check("bookmarking_a_partial_file_keeps_its_tables", revived.scalar("SELECT COUNT(*) FROM only_upstream_has_this") == 0 and revived.scalar("SELECT COUNT(*) FROM contacts") == 0)
    check("the_bootstrap_runs_once_per_handle_not_per_query", revived._bootstrapped is True and revived.connection() is revived.connection() and Database(zeroed.path)._bootstrapped is False)
    revived.close()

    # ── 9. the health report, which is the only thing /healthz prints ───────
    rep = new_db()
    touch_contact(rep, 91)
    rep.set_setting("secret_probe", "SENTINEL-IN-A-ROW")
    report = rep.integrity_report()
    check("the_report_has_a_fixed_shape", set(report) == {"db_bytes", "journal_mode", "schema_version", "wal_uncheckpointed_frames", "wal_checkpoint_busy", "rows"})
    check("the_report_reads_the_pragmas_it_claims", report["journal_mode"] == "wal" and report["schema_version"] == SCHEMA_VERSION)
    check("the_report_counts_every_named_table", set(report["rows"]) == {"contacts", "eco_sessions", "cards", "channels", "vouchers", "outbox", "sso_sessions"} and report["rows"]["contacts"] == 1)
    check("the_row_counts_agree_with_the_table_sizes", dict(rep.table_sizes())["contacts"] == report["rows"]["contacts"])
    check("the_report_carries_numbers_and_flags_only", all(isinstance(value, (int, str, bool)) for key, value in report.items() if key != "rows") and all(isinstance(count, int) for count in report["rows"].values()) and isinstance(report["rows"], dict))
    check("no_row_of_data_is_in_the_report", "SENTINEL-IN-A-ROW" not in json.dumps(report) and "value_json" not in json.dumps(report))
    check("the_file_size_in_the_report_is_the_real_one", report["db_bytes"] == rep.path.stat().st_size and report["db_bytes"] > 0)
    check("the_uncheckpointed_frame_count_is_never_negative", report["wal_uncheckpointed_frames"] >= 0 and isinstance(report["wal_checkpoint_busy"], bool))
    check("the_report_is_cheap_and_repeatable", rep.integrity_report()["rows"] == report["rows"])
    check("now_ms_is_epoch_milliseconds", abs(now_ms() - int(time.time() * 1000)) < 2000 and len(str(now_ms())) == 13)

    shutil.rmtree(tmp, ignore_errors=True)
    return checks


def _blocked_writer(handle: Database, timeout_seconds: float) -> List[str]:
    """Try to start a second write transaction while ``handle`` holds one; report what came back.

    A *second* :class:`Database` is the point — one handle would reuse the same
    connection and prove nothing about the write lock. The other connection is
    opened before the outer transaction begins, because opening one bootstraps a
    schema, and bootstrap under a held lock is a different question from the one
    this answers.
    """
    other = Database(handle.path, timeout_seconds=timeout_seconds)
    other.connection()
    refused: List[str] = []
    try:
        with handle.transaction():
            handle.execute("INSERT INTO settings (key, value_json, updated_at_ms) VALUES ('holder','1',1)")
            try:
                with other.transaction():
                    other.execute("INSERT INTO settings (key, value_json, updated_at_ms) VALUES ('blocked','1',1)")
            except sqlite3.OperationalError as exc:
                refused.append(str(exc))
    finally:
        other.close()
    return refused


def _raw(path: Path) -> sqlite3.Connection:
    """A connection outside the :class:`Database` abstraction, for reading or rewriting what a gateway left behind.

    The version-number cases below have to be staged by something that is *not*
    this module — a file written by a different build is exactly the situation
    being tested — and ``isolation_level=None`` keeps SQLite in autocommit so a
    ``PRAGMA user_version`` lands without a transaction the fixture has to remember.
    """
    return sqlite3.connect(str(path), isolation_level=None)


def _set_user_version(path: Path, version: int) -> None:
    conn = _raw(path)
    conn.execute("PRAGMA user_version=%d" % int(version))
    conn.close()


def _user_version(path: Path) -> int:
    conn = _raw(path)
    try:
        return int(conn.execute("PRAGMA user_version").fetchone()[0])
    finally:
        conn.close()


def _rows_of(path: Path, table: str) -> int:
    conn = _raw(path)
    try:
        return int(conn.execute("SELECT COUNT(*) FROM %s" % table).fetchone()[0])  # noqa: S608 - fixed names
    finally:
        conn.close()
