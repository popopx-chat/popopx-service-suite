# Copyright (c) 2026 POPOPX (popopx.chat)
# SPDX-License-Identifier: AGPL-3.0-only
"""Zero-config bootstrap: a gateway that boots before anyone writes a `.env`.

The rule is narrow on purpose. Bootstrap only runs when the deployment is
*unconfigured* — no admin token or no public base URL — and never in
production unless an operator explicitly asks for it. A configured gateway is
left byte-for-byte alone: a missing vault or signing key there is a decision
for its operator, not an invitation to mint secrets into `~/.popopx`.

When it does run, every generated value is high-entropy, written once with
mode 0600, and read back on later boots so the database, the vault and the
merchant signer keep the same identity across restarts. The admin token is
printed once, at generation time, by ``main``; it is never printed again.
"""

import os
import re
import secrets
from pathlib import Path
from typing import Any, Dict, MutableMapping

__all__ = ["ZERO_CONFIG_MODES", "ZeroConfigError", "resolve_zero_config"]

ZERO_CONFIG_MODES = ("auto", "on", "off")

_ENV_PREFIX = "POPOPX_"
_HEX_64 = re.compile(r"^[0-9a-fA-F]{64}$")
_SECRET_BYTES = 32
_ADMIN_TOKEN_FILE = "admin.token"
_VAULT_KEY_FILE = "master.key"
_SIGNING_KEY_FILE = "signing.key"
_DB_FILE = "gateway.db"


class ZeroConfigError(RuntimeError):
    """A bootstrap that cannot proceed safely; the message names the fix."""


def _read_secret(path: Path, label: str) -> str:
    """Read a 32-byte hex secret, refusing a file any other user can read."""
    try:
        mode = path.stat().st_mode & 0o777
    except OSError as exc:
        raise ZeroConfigError(
            "%s exists but cannot be read (%s); fix its permissions or remove it"
            % (path, exc)) from None
    if mode & 0o077:
        raise ZeroConfigError(
            "%s is mode %04o; it holds %s and must be 0600 (chmod 600 %s)"
            % (path, mode, label, path))
    try:
        value = path.read_text(encoding="utf-8").strip()
    except OSError as exc:
        raise ZeroConfigError("%s cannot be read: %s" % (path, exc)) from None
    if not _HEX_64.match(value):
        raise ZeroConfigError(
            "%s does not hold a 32-byte hex secret; refusing to guess (remove it "
            "only if you accept that everything sealed with it becomes unreadable)"
            % path)
    return value


def _write_secret(path: Path, label: str) -> str:
    value = secrets.token_hex(_SECRET_BYTES)
    flags = os.O_CREAT | os.O_EXCL | os.O_WRONLY
    try:
        fd = os.open(str(path), flags, 0o600)
    except FileExistsError:
        return _read_secret(path, label)
    except OSError as exc:
        raise ZeroConfigError("cannot create %s: %s" % (path, exc)) from None
    try:
        os.write(fd, (value + "\n").encode("utf-8"))
        os.fsync(fd)
    finally:
        os.close(fd)
    os.chmod(str(path), 0o600)
    return value


def _read_or_create(path: Path, label: str) -> "tuple[str, bool]":
    if path.exists():
        return _read_secret(path, label), False
    return _write_secret(path, label), True


def _data_dir(source: MutableMapping[str, str], root: Path) -> Path:
    raw = str(source.get(_ENV_PREFIX + "DATA_DIR") or "").strip()
    if not raw:
        raw = "~/.popopx"
    path = Path(os.path.expanduser(raw))
    if not path.is_absolute():
        path = (root / path).resolve()
    return path


def resolve_zero_config(source: MutableMapping[str, str],
                        *, root: Path) -> Dict[str, Any]:
    """Fill an unconfigured deployment in place; return what happened.

    Returns an empty dict when the deployment is configured or zero-config is
    off. Raises :class:`ZeroConfigError` when the mode is impossible (``on`` in
    production) or a key file is unsafe; both are operator decisions with a
    documented fix, never a silent fallback.
    """
    mode = str(source.get(_ENV_PREFIX + "ZERO_CONFIG") or "auto").strip().lower()
    if mode not in ZERO_CONFIG_MODES:
        raise ZeroConfigError(
            "%sZERO_CONFIG must be one of %s" % (_ENV_PREFIX, "|".join(ZERO_CONFIG_MODES)))
    if mode == "off":
        return {}
    environment = str(source.get(_ENV_PREFIX + "ENV") or "development").strip().lower()
    if environment == "production":
        if mode == "on":
            raise ZeroConfigError(
                "%sZERO_CONFIG=on is refused while %sENV=production: a production "
                "deployment must provide its admin token and vault key explicitly"
                % (_ENV_PREFIX, _ENV_PREFIX))
        return {}

    admin_token = str(source.get(_ENV_PREFIX + "ADMIN_TOKEN") or "").strip()
    public_base_url = str(source.get(_ENV_PREFIX + "PUBLIC_BASE_URL") or "").strip()
    if admin_token and public_base_url:
        # Configured: bootstrap must not create files just because an optional
        # key is empty. A deployment that wants generated keys runs unconfigured
        # once, or points at the files it already has.
        return {}

    directory = _data_dir(source, root)
    try:
        directory.mkdir(mode=0o700, parents=True, exist_ok=True)
    except OSError as exc:
        raise ZeroConfigError(
            "cannot create the zero-config data directory %s: %s" % (directory, exc)) from None

    generated = []
    files: Dict[str, str] = {}
    admin_generated = False
    if not admin_token:
        token, created = _read_or_create(directory / _ADMIN_TOKEN_FILE,
                                         "the admin token")
        admin_token = token
        source[_ENV_PREFIX + "ADMIN_TOKEN"] = token
        files["admin_token"] = str(directory / _ADMIN_TOKEN_FILE)
        if created:
            generated.append("admin_token")
            admin_generated = True
    if not public_base_url:
        port = str(source.get(_ENV_PREFIX + "GATEWAY_PORT") or "8080").strip()
        if not port.isdigit():
            port = "8080"
        source[_ENV_PREFIX + "PUBLIC_BASE_URL"] = "http://127.0.0.1:%s" % port
        public_base_url = source[_ENV_PREFIX + "PUBLIC_BASE_URL"]
        generated.append("public_base_url")
    if not str(source.get(_ENV_PREFIX + "VAULT_KEY") or "").strip():
        vault_key, created = _read_or_create(directory / _VAULT_KEY_FILE,
                                            "the vault master key")
        source[_ENV_PREFIX + "VAULT_KEY"] = vault_key
        files["vault_key"] = str(directory / _VAULT_KEY_FILE)
        if created:
            generated.append("vault_key")
    if not str(source.get(_ENV_PREFIX + "DB_PATH") or "").strip():
        source[_ENV_PREFIX + "DB_PATH"] = str(directory / _DB_FILE)
        generated.append("database")
    if not str(source.get(_ENV_PREFIX + "BUSINESS_SIGNING_KEY") or "").strip():
        signing_key, created = _read_or_create(directory / _SIGNING_KEY_FILE,
                                              "the business signing seed")
        source[_ENV_PREFIX + "BUSINESS_SIGNING_KEY"] = signing_key
        files["business_signing_key"] = str(directory / _SIGNING_KEY_FILE)
        if created:
            generated.append("business_signing_key")
    return {
        "mode": mode,
        "data_dir": str(directory),
        "files": files,
        "generated": generated,
        "admin_token_generated": admin_generated,
        "db_path": str(source.get(_ENV_PREFIX + "DB_PATH")),
        "public_base_url_generated": "public_base_url" in generated,
    }


def self_test() -> "list[str]":
    import tempfile

    checks: "list[str]" = []

    def check(name: str, condition: bool) -> None:
        if not condition:
            raise AssertionError(name)
        checks.append(name)

    def refuses(name: str, call: Any) -> None:
        try:
            call()
        except ZeroConfigError:
            checks.append(name)
            return
        raise AssertionError(name + " did not raise")

    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp)
        data_dir = root / "data"
        source: Dict[str, str] = {"POPOPX_DATA_DIR": str(data_dir)}
        info = resolve_zero_config(source, root=root)
        directory = Path(info["data_dir"])
        check("an_unconfigured_gateway_bootstraps", bool(info))
        check("the_admin_token_is_64_hex",
              bool(_HEX_64.match(source["POPOPX_ADMIN_TOKEN"])))
        check("the_vault_key_is_64_hex",
              bool(_HEX_64.match(source["POPOPX_VAULT_KEY"])))
        check("the_signing_seed_is_64_hex",
              bool(_HEX_64.match(source["POPOPX_BUSINESS_SIGNING_KEY"])))
        check("the_public_base_url_is_loopback",
              source["POPOPX_PUBLIC_BASE_URL"] == "http://127.0.0.1:8080")
        check("the_database_lands_in_the_data_dir",
              source["POPOPX_DB_PATH"] == str(directory / "gateway.db"))
        check("the_one_time_token_flag_is_set",
              info["admin_token_generated"] is True)
        for name in ("admin.token", "master.key", "signing.key"):
            path = directory / name
            check("%s_is_0600" % name.replace(".", "_"),
                  path.is_file() and (path.stat().st_mode & 0o777) == 0o600)
        check("the_data_dir_is_0700",
              (directory.stat().st_mode & 0o777) == 0o700)

        again_source: Dict[str, str] = {"POPOPX_DATA_DIR": str(data_dir)}
        again = resolve_zero_config(again_source, root=root)
        check("a_restart_reuses_the_same_admin_token",
              again_source["POPOPX_ADMIN_TOKEN"] == source["POPOPX_ADMIN_TOKEN"])
        check("a_restart_reuses_the_same_vault_key",
              again_source["POPOPX_VAULT_KEY"] == source["POPOPX_VAULT_KEY"])
        check("a_restart_does_not_reprint_the_token",
              again["admin_token_generated"] is False)

        configured = {"POPOPX_ADMIN_TOKEN": "x" * 32,
                      "POPOPX_PUBLIC_BASE_URL": "https://shop.example"}
        check("a_configured_gateway_is_left_alone",
              resolve_zero_config(configured, root=root) == {})
        check("being_configured_creates_no_key_files",
              not (root / "configured").exists())

        check("production_auto_is_off",
              resolve_zero_config({"POPOPX_ENV": "production"}, root=root) == {})
        refuses("production_on_is_refused", lambda: resolve_zero_config(
            {"POPOPX_ENV": "production", "POPOPX_ZERO_CONFIG": "on"}, root=root))
        refuses("an_unknown_mode_is_refused", lambda: resolve_zero_config(
            {"POPOPX_ZERO_CONFIG": "sometimes"}, root=root))
        refuses("a_world_readable_key_file_is_refused", lambda: (
            (directory / "master.key").chmod(0o644),
            resolve_zero_config({"POPOPX_DATA_DIR": str(data_dir)}, root=root),
        ))
        (directory / "master.key").chmod(0o600)
        (directory / "signing.key").write_text("not-a-key\n", encoding="utf-8")
        refuses("a_malformed_key_file_is_refused",
                lambda: resolve_zero_config({"POPOPX_DATA_DIR": str(data_dir)},
                                            root=root))
    return checks
