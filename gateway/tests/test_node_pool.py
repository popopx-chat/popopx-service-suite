# Copyright (c) 2026 POPOPX (popopx.chat)
# SPDX-License-Identifier: AGPL-3.0-only
"""The node-pool parser and the env > vault > preset chain, as units.

The gateway self-test already walks these paths inside the module suites; this
file pins the same contracts from pytest so a change that only satisfies the
ad-hoc checker — or a checker that silently stops calling a case — still goes
red here. Every server URI in this file is a throwaway fixture and never leaves
the process through a message, log or report.
"""

from __future__ import annotations

import base64

import pytest

from app.node_pool import (
    NodePoolError,
    parse_pool,
    redact_node_uris,
    resolve_pool,
)

KEY = base64.urlsafe_b64encode(bytes(range(32))).decode("ascii").rstrip("=")


def pool(scheme="smp", hosts="relay1.example.com", port="", auth=""):
    auth_part = (":" + auth) if auth else ""
    port_part = (":" + port) if port else ""
    return "%s://%s%s@%s%s" % (scheme, KEY, auth_part, hosts, port_part)


def test_a_pool_parses_servers_and_alternate_hosts():
    parsed = parse_pool(pool(hosts="relay1.example.com,relay2.example.com:443"), "smp")
    assert len(parsed.servers) == 1
    assert parsed.host_count == 2
    assert parsed.servers[0].hosts == ("relay1.example.com", "relay2.example.com")
    assert parsed.servers[0].port == 443


def test_two_servers_are_space_separated_and_normalised():
    parsed = parse_pool("  %s\n\t%s " % (pool(hosts="a.example.com"), pool(hosts="b.example.com")), "smp")
    assert len(parsed.servers) == 2
    assert parsed.raw == "%s %s" % (parsed.servers[0].raw, parsed.servers[1].raw)


def test_the_public_placeholder_is_not_usable():
    parsed = parse_pool("smp://%s@example.invalid" % KEY, "smp")
    assert parsed.placeholder is True


def test_an_invalid_uri_is_refused_without_echoing_it():
    with pytest.raises(NodePoolError) as caught:
        parse_pool("smp://not-a-key@relay1.example.com", "smp")
    message = str(caught.value)
    assert "smp://" not in message and "not-a-key" not in message


def test_a_duplicate_server_is_refused():
    one = pool(hosts="relay1.example.com")
    with pytest.raises(NodePoolError):
        parse_pool(one + " " + one, "smp")


def test_the_masked_fingerprint_hides_the_full_key():
    parsed = parse_pool(pool(), "smp")
    full = parsed.servers[0].fingerprint
    masked = parsed.masked_fingerprints()[0]
    assert full not in masked
    assert masked.startswith("sha256:") and len(masked) < len(full) + 8


def test_a_signature_compares_parsed_fields_not_raw_spelling():
    lower = parse_pool(pool(hosts="relay1.example.com"), "smp")
    mixed = parse_pool(pool(hosts="Relay1.Example.COM"), "smp")
    assert lower.signatures() == mixed.signatures()
    assert lower.raw != mixed.raw


def test_an_alternate_host_changes_the_signature():
    one = parse_pool(pool(hosts="relay1.example.com"), "smp")
    alternate = parse_pool(pool(hosts="relay1.example.com,relay2.example.com"), "smp")
    assert one.signatures() != alternate.signatures()


def test_explicit_empty_env_disables_and_never_falls_through():
    resolution = resolve_pool(
        "smp",
        env_value="",
        env_explicit=True,
        vault_value=pool(),
        vault_stored=True,
        preset_value=pool(hosts="preset.example.com"),
    )
    assert resolution.explicit_empty is True
    assert resolution.usable is False and resolution.source == "env"


def test_an_invalid_explicit_env_never_falls_back_to_vault():
    resolution = resolve_pool(
        "smp",
        env_value="smp://nope",
        env_explicit=True,
        vault_value=pool(),
        vault_stored=True,
        preset_value=None,
    )
    assert resolution.source == "env"
    assert resolution.usable is False and resolution.error


def test_a_stored_but_unopened_vault_row_fails_closed():
    resolution = resolve_pool(
        "smp",
        env_value="",
        env_explicit=False,
        vault_value=None,
        vault_stored=True,
        preset_value=pool(hosts="preset.example.com"),
    )
    assert resolution.source == "vault"
    assert resolution.usable is False and resolution.error


def test_the_vault_wins_over_the_preset():
    resolution = resolve_pool(
        "smp",
        env_value="",
        env_explicit=False,
        vault_value=pool(hosts="vault.example.com"),
        vault_stored=True,
        preset_value=pool(hosts="preset.example.com"),
    )
    assert resolution.source == "vault"
    assert resolution.pool is not None
    assert resolution.pool.servers[0].hosts == ("vault.example.com",)


def test_a_placeholder_preset_is_reported_as_such():
    resolution = resolve_pool(
        "smp",
        env_value="",
        env_explicit=False,
        vault_value=None,
        vault_stored=False,
        preset_value="smp://%s@example.invalid" % KEY,
    )
    assert resolution.source == "preset"
    assert resolution.placeholder is True and resolution.usable is False


def test_redaction_covers_every_node_scheme():
    text = "failed smp://k@a.example.com xftp://k@b.example.com NTF://k@c.example.com"
    redacted = redact_node_uris(text)
    assert "a.example.com" not in redacted
    assert "b.example.com" not in redacted
    assert "c.example.com" not in redacted
    assert redacted.count("<redacted-node-uri>") == 3
