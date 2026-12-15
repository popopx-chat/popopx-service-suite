# Copyright (c) 2026 POPOPX (popopx.chat)
# SPDX-License-Identifier: AGPL-3.0-only
"""The signed, atomic, self-reverting update transaction.

Flow (every step writes to the hash-chained audit log):

1. fetch ``release-manifest.json`` and ``release-manifest.json.sig``; verify the
   detached Ed25519 signature over the raw bytes before parsing anything;
2. refuse versions that are not newer, products that are not ours, and
   ``min_schema_version`` above the database we are about to upgrade;
3. download the artifact and verify SHA-256 **and** byte size as it streams;
4. hot-back up SQLite to ``<db>.pre-update-<version>.bak`` (online backup API,
   ``PRAGMA integrity_check`` must be ``ok``, file mode 0600);
5. switch trees: managed installs swap the ``current`` symlink atomically;
   legacy installs (``<root>/src`` or the checkout itself) rename the live tree
   aside and rename the verified tree into place;
6. restart through the configured command and probe ``/healthz`` until the
   timeout. A non-200, a connection error, or a ``version`` field that does not
   name the release we just installed rolls everything back: old tree, old
   database, old process, and the audit log says which step failed.

Honest limits, written here so no operator has to discover them: the gateway
cannot fetch back keys it already handed out, a restart command is trusted as
configured, and a crash *between* the two legacy renames leaves the old tree
under its ``.old-`` name — recoverable by one ``mv`` and documented in
``docs/UPDATE_PROTOCOL.md``. A managed layout has no such window.
"""

from __future__ import annotations

import hashlib
import json
import os
import platform
import re
import shlex
import shutil
import sqlite3
import subprocess
import sys
import tarfile
import tempfile
import time
import urllib.error
import urllib.parse
import urllib.request
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

from updater.audit import UpdateAuditLog
from updater.manifest import (
    SIGNATURE_SUFFIX,
    UpdateManifest,
    current_platform,
    decode_signature,
    load_public_key,
    public_key_fingerprint,
    verify_manifest,
)

USER_AGENT = "popopx-suite-updater/1"
FETCH_TIMEOUT_SECONDS = 20
DOWNLOAD_TIMEOUT_SECONDS = 300
RESTART_TIMEOUT_SECONDS = 120
MAX_TREE_BYTES = 512 * 1024 * 1024
MAX_TREE_MEMBERS = 20000
UPDATE_MODES = ("manual", "security_only", "auto")
DEFAULT_CHECK_INTERVAL_SECONDS = 6 * 3600


class UpdateError(RuntimeError):
    """A step refused or failed; ``code`` is stable for the console and the log."""

    def __init__(self, code: str, message: str) -> None:
        super().__init__("%s: %s" % (code, message))
        self.code = code
        self.message = message


@dataclass(frozen=True)
class UpdateSettings:
    manifest_url: str = ""
    public_key_text: str = ""
    mode: str = "manual"
    check_interval_seconds: int = DEFAULT_CHECK_INTERVAL_SECONDS
    install_root: str = ""
    db_path: str = ""
    restart_command: str = ""
    health_url: str = ""
    health_timeout_seconds: int = 30
    audit_log: str = ""


def resolve_default_install_root(here: Optional[Path] = None) -> Path:
    """The directory that owns ``src/`` (or the checkout) and ``releases/``."""
    path = Path(here or __file__).resolve()
    candidate = path.parents[1].parent  # the directory containing ``gateway/``
    if candidate.name == "src":
        return candidate.parent
    if candidate.parent.name == "releases":
        return candidate.parent.parent
    return candidate


def settings_from_config(config: Any) -> UpdateSettings:
    """Build settings from an ``app.config.Config`` (attribute access only)."""
    db_path = str(getattr(config, "db_path", "") or "")
    audit = str(getattr(config, "update_audit_log", "") or "")
    if not audit and db_path:
        audit = str(Path(db_path).parent / "update-audit.jsonl")
    health = str(getattr(config, "update_health_url", "") or "")
    if not health:
        health = "http://127.0.0.1:%d/healthz" % int(getattr(config, "gateway_port", 8080) or 8080)
    return UpdateSettings(
        manifest_url=str(getattr(config, "update_manifest_url", "") or ""),
        public_key_text=str(getattr(config, "update_public_key", "") or ""),
        mode=str(getattr(config, "auto_update_mode", "manual") or "manual").lower(),
        check_interval_seconds=int(getattr(config, "update_check_interval_seconds",
                                           DEFAULT_CHECK_INTERVAL_SECONDS)),
        install_root=str(getattr(config, "update_install_root", "") or ""),
        db_path=db_path,
        restart_command=str(getattr(config, "update_restart_command", "") or ""),
        health_url=health,
        health_timeout_seconds=int(getattr(config, "update_health_timeout_seconds", 30) or 30),
        audit_log=audit,
    )


def mode_allows(mode: str, security_patch: bool, trigger: str) -> Tuple[bool, str]:
    """Whether this mode may *automatically* apply a given manifest.

    A manual trigger is the operator standing at the console or running the
    CLI — no mode refuses that. The mode only governs unattended runs
    (``daemon`` and the policy-driven ``update`` action).
    """
    mode = str(mode or "manual").lower()
    if mode not in UPDATE_MODES:
        return False, "mode_invalid"
    if trigger == "manual":
        return True, "manual_trigger"
    if mode == "manual":
        return False, "mode_manual"
    if mode == "security_only":
        return (True, "security_patch") if security_patch else (False, "security_only_skips")
    return True, "mode_auto"


def read_code_version(tree: Path) -> str:
    """``__version__`` out of ``gateway/app/__init__.py`` under ``tree``."""
    init = Path(tree) / "gateway" / "app" / "__init__.py"
    if not init.is_file():
        raise UpdateError("current_version_unknown", "%s has no gateway/app/__init__.py" % tree)
    match = re.search(r'^__version__\s*=\s*"([^"]+)"', init.read_text(encoding="utf-8"), re.M)
    if match is None:
        raise UpdateError("current_version_unknown", "%s has no __version__ literal" % init)
    return match.group(1)


def detect_layout(root: Path) -> Tuple[str, Path]:
    """``("managed", root/current)`` or ``("legacy", live tree)``."""
    root = Path(root)
    current = root / "current"
    if current.is_symlink() and (root / "releases").is_dir():
        return "managed", current
    src = root / "src"
    if (src / "gateway" / "app" / "__init__.py").is_file():
        return "legacy", src
    return "legacy", root


def _utc_stamp() -> str:
    return time.strftime("%Y%m%dT%H%M%SZ", time.gmtime())


class UpdateManager:
    def __init__(self, settings: UpdateSettings,
                 platform_name: Optional[str] = None) -> None:
        self.settings = settings
        self.root = Path(settings.install_root) if settings.install_root \
            else resolve_default_install_root()
        self.platform = platform_name or current_platform()
        self._last_check: Dict[str, Any] = {}

    # ── small helpers ───────────────────────────────────────────────────────

    @property
    def enabled(self) -> bool:
        return bool(self.settings.manifest_url)

    def _require_enabled(self) -> None:
        if not self.enabled:
            raise UpdateError(
                "update_disabled",
                "POPOPX_UPDATE_MANIFEST_URL is empty; the updater has no release source",
            )

    def _audit(self) -> UpdateAuditLog:
        path = self.settings.audit_log
        if not path:
            path = str(Path(self.settings.db_path or ".").parent / "update-audit.jsonl")
        try:
            return UpdateAuditLog(Path(path))
        except ValueError as exc:
            raise UpdateError("audit_log_broken", str(exc)) from None

    def _lock_path(self) -> Path:
        return self.root / ".popopx-update.lock"

    def _acquire_lock(self) -> int:
        path = self._lock_path()
        for attempt in (0, 1):
            try:
                fd = os.open(str(path), os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
                os.write(fd, str(os.getpid()).encode("ascii"))
                return fd
            except FileExistsError:
                try:
                    pid = int(path.read_text(encoding="ascii").strip() or "0")
                except (OSError, ValueError):
                    pid = 0
                if attempt == 0 and pid > 0:
                    try:
                        os.kill(pid, 0)
                    except OSError:
                        continue  # stale lock from a dead process; replace once
                elif attempt == 0:
                    continue
                raise UpdateError("update_in_progress",
                                  "another update holds %s" % path) from None
        raise UpdateError("update_in_progress", "cannot acquire %s" % path)

    def _release_lock(self, fd: int) -> None:
        try:
            os.close(fd)
        except OSError:
            pass
        try:
            os.unlink(str(self._lock_path()))
        except OSError:
            pass

    def _layout(self) -> Tuple[str, Path]:
        return detect_layout(self.root)

    def current_version(self) -> str:
        _, live = self._layout()
        return read_code_version(live)

    def _schema_version(self) -> Optional[int]:
        db = Path(self.settings.db_path) if self.settings.db_path else None
        if db is None or not db.is_file():
            return None
        try:
            conn = sqlite3.connect(str(db), timeout=10)
            try:
                row = conn.execute("PRAGMA user_version").fetchone()
            finally:
                conn.close()
        except sqlite3.Error:
            return None
        return int(row[0]) if row else None

    # ── network ─────────────────────────────────────────────────────────────

    def _get(self, url: str, limit: int, timeout: int) -> bytes:
        parsed = urllib.parse.urlsplit(url)
        if parsed.scheme not in ("http", "https"):
            raise UpdateError("url_scheme_refused", "only http(s) URLs are fetched, got %r" % parsed.scheme)
        request = urllib.request.Request(url, headers={"User-Agent": USER_AGENT})
        try:
            with urllib.request.urlopen(request, timeout=timeout) as response:
                status = getattr(response, "status", 200)
                data = response.read(limit + 1)
        except urllib.error.HTTPError as exc:
            raise UpdateError("fetch_http_error", "%s answered HTTP %d" % (url, exc.code)) from None
        except (urllib.error.URLError, OSError, ValueError) as exc:
            raise UpdateError("fetch_failed", "cannot fetch %s: %s" % (url, exc)) from None
        if status != 200:
            raise UpdateError("fetch_http_error", "%s answered HTTP %s" % (url, status))
        if len(data) > limit:
            raise UpdateError("response_too_large", "%s exceeded %d bytes" % (url, limit))
        return data

    def _signature_url(self, manifest_url: str) -> str:
        parsed = urllib.parse.urlsplit(manifest_url)
        return urllib.parse.urlunsplit(parsed._replace(path=parsed.path + SIGNATURE_SUFFIX))

    def fetch_manifest(self) -> Tuple[UpdateManifest, str]:
        """Manifest + verifying-key fingerprint, signature checked first."""
        self._require_enabled()
        raw = self._get(self.settings.manifest_url, 256 * 1024, FETCH_TIMEOUT_SECONDS)
        try:
            signature = decode_signature(
                self._get(self._signature_url(self.settings.manifest_url),
                          64 * 1024, FETCH_TIMEOUT_SECONDS))
        except UpdateError:
            raise
        public_key = load_public_key(self.settings.public_key_text)
        try:
            manifest = verify_manifest(raw, signature, public_key)
        except ValueError as exc:
            raise UpdateError(getattr(exc, "code", "manifest_invalid"), str(exc)) from None
        return manifest, public_key_fingerprint(public_key)

    # ── check ───────────────────────────────────────────────────────────────

    def _describe(self, manifest: UpdateManifest, key_fp: str,
                  trigger: str) -> Dict[str, Any]:
        current = self.current_version()
        newer = _newer(manifest.version, current)
        allowed, reason = mode_allows(self.settings.mode, manifest.security_patch, trigger)
        artifact = manifest.artifact_for(self.platform)
        schema = self._schema_version()
        return {
            "ok": True,
            "checked_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
            "current_version": current,
            "newer": bool(newer),
            "latest": manifest.to_dict(),
            "artifact": artifact.to_dict(),
            "verification": "signature_verified",
            "public_key_fingerprint": key_fp,
            "platform": self.platform,
            "mode": self.settings.mode,
            "policy_allowed": bool(allowed),
            "policy_reason": reason,
            "trigger": trigger,
            "schema_version": schema,
            "schema_ok": schema is None or schema >= manifest.min_schema_version,
        }

    def _checked(self, trigger: str) -> Tuple[Dict[str, Any], UpdateManifest, str]:
        """One fetch, one evaluation — apply continues with the very bytes it checked."""
        manifest, key_fp = self.fetch_manifest()
        return self._describe(manifest, key_fp, trigger), manifest, key_fp

    def check(self, trigger: str = "manual") -> Dict[str, Any]:
        audit = self._audit()
        try:
            result, manifest, key_fp = self._checked(trigger)
        except (UpdateError, ValueError) as exc:
            code = getattr(exc, "code", "update_failed")
            audit.append("check_failed", code=code, message=str(exc)[:300])
            self._last_check = {"ok": False, "code": code, "message": str(exc)[:300],
                                "checked_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())}
            if isinstance(exc, UpdateError):
                raise
            raise UpdateError(code, str(exc)) from None
        audit.append("check_ok", current=result["current_version"], latest=manifest.version,
                     newer=result["newer"], verification="signature_verified",
                     key_fp=key_fp, allowed=result["policy_allowed"],
                     reason=result["policy_reason"],
                     security_patch=manifest.security_patch)
        self._last_check = result
        return result

    # ── download / verify / extract ────────────────────────────────────────

    def _download_artifact(self, artifact: Any, destination: Path) -> None:
        parsed = urllib.parse.urlsplit(artifact.url)
        if parsed.scheme not in ("http", "https"):
            raise UpdateError("url_scheme_refused", "only http(s) artifacts are fetched")
        request = urllib.request.Request(artifact.url, headers={"User-Agent": USER_AGENT})
        hasher = hashlib.sha256()
        received = 0
        fd = os.open(str(destination), os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
        try:
            try:
                response = urllib.request.urlopen(request, timeout=DOWNLOAD_TIMEOUT_SECONDS)
            except urllib.error.HTTPError as exc:
                raise UpdateError("download_http_error", "%s answered HTTP %d" % (artifact.url, exc.code)) from None
            except (urllib.error.URLError, OSError, ValueError) as exc:
                raise UpdateError("download_failed", "cannot fetch %s: %s" % (artifact.url, exc)) from None
            with response:
                while True:
                    chunk = response.read(1 << 20)
                    if not chunk:
                        break
                    received += len(chunk)
                    if received > artifact.size:
                        raise UpdateError("artifact_size_mismatch",
                                          "artifact is larger than the signed %d bytes" % artifact.size)
                    hasher.update(chunk)
                    os.write(fd, chunk)
        finally:
            os.close(fd)
        if received != artifact.size:
            raise UpdateError("artifact_size_mismatch",
                              "artifact is %d bytes, the manifest says %d" % (received, artifact.size))
        digest = hasher.hexdigest()
        if digest != artifact.sha256:
            raise UpdateError("artifact_digest_mismatch",
                              "artifact sha256 %s != signed %s" % (digest, artifact.sha256))

    def _extract_tree(self, archive: Path, destination: Path) -> int:
        """Extract regular files and directories only; refuse links and ``..``."""
        free = shutil.disk_usage(str(destination.parent)).free
        if free < MAX_TREE_BYTES // 4:
            raise UpdateError("disk_space_low", "less than %d bytes free under %s"
                              % (MAX_TREE_BYTES // 4, destination.parent))
        os.makedirs(str(destination), exist_ok=True)
        members = 0
        total = 0
        with tarfile.open(str(archive), "r:gz") as tar:
            for member in tar:
                members += 1
                if members > MAX_TREE_MEMBERS:
                    raise UpdateError("archive_unsafe", "more than %d archive members" % MAX_TREE_MEMBERS)
                name = member.name
                parts = [p for p in name.split("/") if p not in ("", ".")]
                if name.startswith("/") or any(p == ".." for p in parts):
                    raise UpdateError("archive_unsafe", "member escapes the tree: %r" % name)
                if not parts:
                    continue
                target = destination.joinpath(*parts)
                if member.isdir():
                    target.mkdir(parents=True, exist_ok=True)
                    continue
                if not member.isfile():
                    raise UpdateError("archive_unsafe",
                                      "member %r is not a regular file or directory" % name)
                total += member.size
                if total > MAX_TREE_BYTES:
                    raise UpdateError("archive_unsafe", "archive expands past %d bytes" % MAX_TREE_BYTES)
                target.parent.mkdir(parents=True, exist_ok=True)
                source = tar.extractfile(member)
                if source is None:
                    raise UpdateError("archive_unsafe", "member %r has no data" % name)
                with source, open(target, "wb") as out:
                    shutil.copyfileobj(source, out, 1 << 20)
        return members

    # ── database backup / restore ──────────────────────────────────────────

    def _db_path(self) -> Optional[Path]:
        return Path(self.settings.db_path) if self.settings.db_path else None

    def backup_database(self, version: str) -> Optional[Path]:
        db = self._db_path()
        if db is None or not db.is_file():
            return None
        destination = Path(str(db) + ".pre-update-%s.bak" % version)
        if destination.exists():
            destination = Path(str(db) + ".pre-update-%s-%d.bak" % (version, os.getpid()))
        fd = os.open(str(destination), os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
        os.close(fd)
        try:
            source = sqlite3.connect(str(db), timeout=30)
            target = sqlite3.connect(str(destination))
            try:
                source.backup(target)
                verdict = target.execute("PRAGMA integrity_check").fetchone()
            finally:
                target.close()
                source.close()
        except sqlite3.Error as exc:
            destination.unlink(missing_ok=True)
            raise UpdateError("backup_failed", "SQLite hot backup failed: %s" % exc) from None
        if not verdict or verdict[0] != "ok":
            destination.unlink(missing_ok=True)
            raise UpdateError("backup_failed", "backup failed integrity_check: %r" % (verdict,))
        os.chmod(str(destination), 0o600)
        return destination

    def restore_database(self, backup: Path) -> None:
        db = self._db_path()
        if db is None:
            raise UpdateError("restore_failed", "no POPOPX_DB_PATH to restore into")
        try:
            source = sqlite3.connect(str(backup))
            target = sqlite3.connect(str(db), timeout=30)
            try:
                source.backup(target)
                verdict = target.execute("PRAGMA integrity_check").fetchone()
            finally:
                target.close()
                source.close()
        except sqlite3.Error as exc:
            raise UpdateError("restore_failed", "database restore failed: %s" % exc) from None
        if not verdict or verdict[0] != "ok":
            raise UpdateError("restore_failed", "restored database failed integrity_check")

    # ── restart / probe ─────────────────────────────────────────────────────

    def resolved_restart_command(self) -> str:
        if self.settings.restart_command.strip():
            return self.settings.restart_command.strip()
        if platform.system().lower() == "darwin":
            plist = Path("/Library/LaunchDaemons/com.popopx.gateway.plist")
            if plist.is_file():
                return "launchctl kickstart -k system/com.popopx.gateway"
        else:
            for unit in ("/etc/systemd/system/popopx-gateway.service",
                         "/lib/systemd/system/popopx-gateway.service"):
                if Path(unit).is_file():
                    return "systemctl restart popopx-gateway.service"
        raise UpdateError(
            "restart_unconfigured",
            "no service unit was detected; set POPOPX_UPDATE_RESTART_COMMAND so the "
            "updater can restart the gateway before probing it",
        )

    def _restart(self, command: str) -> None:
        # argv-style on purpose: the command is operator configuration, and a
        # shell would hand it the update channel's URLs and paths as syntax.
        try:
            argv = shlex.split(command)
        except ValueError as exc:
            raise UpdateError("restart_failed", "restart command cannot be parsed: %s" % exc) from None
        if not argv:
            raise UpdateError("restart_unconfigured", "the restart command is empty")
        try:
            completed = subprocess.run(argv, timeout=RESTART_TIMEOUT_SECONDS,
                                       capture_output=True, text=True)
        except subprocess.TimeoutExpired:
            raise UpdateError("restart_failed",
                              "restart command timed out after %ds" % RESTART_TIMEOUT_SECONDS) from None
        if completed.returncode != 0:
            tail = (completed.stderr or completed.stdout or "").strip().splitlines()[-3:]
            raise UpdateError("restart_failed",
                              "restart command exited %d: %s" % (completed.returncode, " | ".join(tail)))

    def _probe_once(self, expected_version: str) -> Tuple[bool, str]:
        try:
            with urllib.request.urlopen(
                    urllib.request.Request(self.settings.health_url,
                                           headers={"User-Agent": USER_AGENT}),
                    timeout=5) as response:
                if getattr(response, "status", 200) != 200:
                    return False, "HTTP %s" % getattr(response, "status", "?")
                body = response.read(64 * 1024)
        except (urllib.error.URLError, OSError, ValueError) as exc:
            return False, str(exc)
        try:
            payload = json.loads(body.decode("utf-8"))
        except (UnicodeDecodeError, ValueError):
            return True, "non-JSON 200"
        if isinstance(payload, dict) and "version" in payload:
            if str(payload.get("version")) != expected_version:
                return False, "running version %r != %r" % (payload.get("version"), expected_version)
        return True, "ok"

    def _wait_health(self, expected_version: str) -> Tuple[bool, str]:
        deadline = time.time() + max(1, int(self.settings.health_timeout_seconds))
        last = "no probe ran"
        while time.time() < deadline:
            ok, last = self._probe_once(expected_version)
            if ok:
                return True, last
            time.sleep(0.5)
        return False, last

    # ── tree switch ─────────────────────────────────────────────────────────

    def _switch_tree(self, staged_tree: Path, version: str) -> Dict[str, Any]:
        layout, live = self._layout()
        stamp = _utc_stamp()
        if layout == "managed":
            release = self.root / "releases" / version
            if release.exists():
                raise UpdateError("release_exists", "%s already exists" % release)
            os.rename(str(staged_tree), str(release))
            old_target = os.readlink(str(live))
            relative = os.path.relpath(str(release), str(self.root))
            temporary = self.root / (".current.tmp-%d" % os.getpid())
            os.symlink(relative, str(temporary))
            os.replace(str(temporary), str(live))
            return {"layout": "managed", "old_target": old_target,
                    "new_target": relative, "release_dir": str(release)}
        old_name = live.parent / ("%s.old-%s-%s" % (live.name, version, stamp))
        os.rename(str(live), str(old_name))
        try:
            os.rename(str(staged_tree), str(live))
        except OSError:
            os.rename(str(old_name), str(live))
            raise
        return {"layout": "legacy", "old_tree": str(old_name), "live_tree": str(live)}

    def _revert_tree(self, switch: Dict[str, Any]) -> None:
        if switch["layout"] == "managed":
            _, live = self._layout()
            temporary = self.root / (".current.revert-%d" % os.getpid())
            if temporary.is_symlink():
                temporary.unlink()
            os.symlink(switch["old_target"], str(temporary))
            os.replace(str(temporary), str(live))
            return
        live = Path(switch["live_tree"])
        stamp = _utc_stamp()
        failed = live.parent / ("%s.failed-%d-%s" % (live.name, os.getpid(), stamp))
        os.rename(str(live), str(failed))
        os.rename(switch["old_tree"], str(live))

    # ── apply ───────────────────────────────────────────────────────────────

    def _gate(self, manifest: UpdateManifest, trigger: str) -> Tuple[bool, str]:
        return mode_allows(self.settings.mode, manifest.security_patch, trigger)

    def apply(self, trigger: str = "manual") -> Dict[str, Any]:
        audit = self._audit()
        audit.append("apply_started", trigger=trigger, mode=self.settings.mode)
        lock = self._acquire_lock()
        staging: Optional[Path] = None
        switch: Optional[Dict[str, Any]] = None
        backup: Optional[Path] = None
        try:
            check, manifest, key_fp = self._checked(trigger)
            audit.append("check_ok", current=check["current_version"],
                         latest=manifest.version, newer=check["newer"],
                         verification="signature_verified", key_fp=key_fp,
                         allowed=check["policy_allowed"], reason=check["policy_reason"],
                         security_patch=manifest.security_patch)
            if not check["newer"]:
                audit.append("apply_skipped", reason="already_current",
                             version=check["current_version"])
                return {"ok": True, "action": "already_current",
                        "current_version": check["current_version"], "check": check}
            if not check["policy_allowed"]:
                audit.append("apply_skipped", reason=check["policy_reason"],
                             version=check["latest"]["version"], mode=self.settings.mode)
                return {"ok": True, "action": "policy_skip",
                        "reason": check["policy_reason"], "check": check}

            version = manifest.version
            audit.append("manifest_verified", version=version, tag=manifest.tag,
                         commit_sha=manifest.commit_sha, key_fp=key_fp,
                         security_patch=manifest.security_patch)

            schema = self._schema_version()
            if schema is not None and schema < manifest.min_schema_version:
                raise UpdateError(
                    "schema_too_old",
                    "database is schema v%d; this release starts at v%d"
                    % (schema, manifest.min_schema_version))

            artifact = manifest.artifact_for(self.platform)
            # Staging lives *next to* the install, never inside it: a legacy
            # layout whose live tree is the install root itself gets renamed
            # aside during the switch, and staging inside it would move too.
            staging = Path(tempfile.mkdtemp(
                prefix=".update-staging-%s-" % version, dir=str(self.root.parent)))
            archive = staging / "artifact.tar.gz"
            self._download_artifact(artifact, archive)
            audit.append("artifact_verified", sha256=artifact.sha256, size=artifact.size,
                         url_host=urllib.parse.urlsplit(artifact.url).hostname or "")
            tree = staging / "tree"
            members = self._extract_tree(archive, tree)
            try:
                staged_version = read_code_version(tree)
            except UpdateError:
                raise UpdateError("artifact_incomplete",
                                  "the archive has no gateway/app/__init__.py") from None
            if staged_version != version:
                raise UpdateError("artifact_version_mismatch",
                                  "archive says %s, the signed manifest says %s"
                                  % (staged_version, version))
            audit.append("release_staged", version=version, members=members)

            backup = self.backup_database(version)
            if backup is not None:
                audit.append("backup_created", path=str(backup))
            else:
                audit.append("backup_skipped", reason="database_absent")

            switch = self._switch_tree(tree, version)
            audit.append("switched", **switch)

            command = self.resolved_restart_command()
            self._restart(command)
            audit.append("restart_issued", command=command)
            healthy, detail = self._wait_health(version)
            if not healthy:
                audit.append("health_failed", expected_version=version, detail=detail[:300])
                raise UpdateError("health_check_failed",
                                  "the new version did not answer /healthz: %s" % detail)
            audit.append("health_passed", version=version, url_host=_host(self.settings.health_url))
            audit.append("apply_succeeded", from_version=check["current_version"],
                         to_version=version)
            return {"ok": True, "action": "upgraded",
                    "from_version": check["current_version"], "to_version": version,
                    "backup": str(backup) if backup else None,
                    "layout": switch["layout"], "check": check}
        except (UpdateError, ValueError) as exc:
            code = getattr(exc, "code", "update_failed")
            if switch is not None:
                self._rollback(audit, switch, backup, code, str(exc))
            else:
                audit.append("apply_failed", code=code, message=str(exc)[:300])
            if isinstance(exc, UpdateError):
                raise
            raise UpdateError(code, str(exc)) from None
        finally:
            if staging is not None:
                shutil.rmtree(str(staging), ignore_errors=True)
            self._release_lock(lock)

    def _rollback(self, audit: UpdateAuditLog, switch: Dict[str, Any],
                  backup: Optional[Path], code: str, message: str) -> None:
        """Undo tree, database and process; audit every step that refuses to undo."""
        audit.append("rollback_started", reason=code, message=message[:300])
        try:
            self._revert_tree(switch)
        except OSError as exc:
            audit.append("rollback_failed", step="tree", error=str(exc)[:300])
            raise UpdateError("rollback_failed", "tree revert failed: %s" % exc) from None
        command = ""
        try:
            command = self.resolved_restart_command()
            self._restart(command)
        except UpdateError as exc:
            audit.append("rollback_failed", step="restart", error=str(exc)[:300])
            raise UpdateError("rollback_failed", "restart after revert failed: %s" % exc) from None
        if backup is not None:
            try:
                self.restore_database(backup)
            except UpdateError as exc:
                audit.append("rollback_failed", step="database", error=str(exc)[:300])
                raise UpdateError("rollback_failed", "database restore failed: %s" % exc) from None
            try:
                self._restart(command)
            except UpdateError as exc:
                audit.append("rollback_failed", step="restart_after_restore", error=str(exc)[:300])
                raise UpdateError("rollback_failed",
                                  "restart after database restore failed: %s" % exc) from None
        old_version = read_code_version(self._layout()[1])
        healthy, detail = self._wait_health(old_version)
        if not healthy:
            audit.append("rollback_failed", step="health", error=detail[:300])
            raise UpdateError("rollback_failed", "the reverted version is not healthy: %s" % detail)
        audit.append("rollback_completed", restored_version=old_version,
                     database_restored=backup is not None)

    # ── fire-and-forget apply for the HTTP door ────────────────────────────

    def start_apply(self, trigger: str = "manual") -> Dict[str, Any]:
        """Spawn ``python -m updater apply`` detached; the request survives the restart."""
        self._require_enabled()
        gateway_dir = Path(__file__).resolve().parents[1]
        argv = [sys.executable, "-m", "updater", "apply", "--json",
                "--manifest-url", self.settings.manifest_url,
                "--install-root", str(self.root),
                "--health-url", self.settings.health_url,
                "--health-timeout", str(self.settings.health_timeout_seconds),
                "--audit-log", str(self._audit().path)]
        if self.settings.public_key_text:
            argv.extend(["--public-key", self.settings.public_key_text])
        if self.settings.db_path:
            argv.extend(["--db-path", self.settings.db_path])
        if self.settings.restart_command:
            argv.extend(["--restart-command", self.settings.restart_command])
        audit = self._audit()
        spawn_log = Path(str(audit.path) + ".spawn.log")
        spawn_log.parent.mkdir(parents=True, exist_ok=True)
        fd = os.open(str(spawn_log), os.O_APPEND | os.O_CREAT | os.O_WRONLY, 0o600)
        try:
            process = subprocess.Popen(argv, cwd=str(gateway_dir), stdout=fd,
                                       stderr=subprocess.STDOUT, stdin=subprocess.DEVNULL,
                                       start_new_session=True)
        finally:
            os.close(fd)
        audit.append("apply_dispatched", trigger=trigger, pid=process.pid)
        return {"ok": True, "started": True, "pid": process.pid,
                "audit_log": str(audit.path), "spawn_log": str(spawn_log)}

    # ── status ──────────────────────────────────────────────────────────────

    def status(self) -> Dict[str, Any]:
        try:
            layout, live = self._layout()
        except Exception:  # noqa: BLE001 — status must never take the console down
            layout, live = "unknown", self.root
        try:
            current = read_code_version(live)
        except UpdateError:
            current = ""
        if self.settings.audit_log:
            audit_path = Path(self.settings.audit_log)
        elif self.settings.db_path:
            audit_path = Path(self.settings.db_path).parent / "update-audit.jsonl"
        else:
            audit_path = self.root / "update-audit.jsonl"
        result: Dict[str, Any] = {
            "ok": True,
            "enabled": self.enabled,
            "mode": self.settings.mode,
            "current_version": current,
            "platform": self.platform,
            "layout": layout,
            "install_root": str(self.root),
            "manifest_url_host": _host(self.settings.manifest_url),
            "public_key_fingerprint": "",
            "audit": {"path": str(audit_path), "verified": True, "events": 0},
            "last_check": self._last_check or None,
            "last_apply": None,
        }
        try:
            public_key = load_public_key(self.settings.public_key_text)
            result["public_key_fingerprint"] = public_key_fingerprint(public_key)
        except ValueError:
            result["public_key_fingerprint"] = ""
        try:
            log = UpdateAuditLog(Path(audit_path))
            records = log.records(limit=500)
            result["audit"]["events"] = len(records)
            for name in ("apply_succeeded", "apply_failed", "rollback_completed", "rollback_failed"):
                tail = log.tail(name)
                if tail:
                    result["last_apply"] = tail
                    break
            if not result["last_check"]:
                for name in ("check_ok", "check_failed"):
                    tail = log.tail(name)
                    if tail:
                        result["last_check"] = tail
                        break
        except ValueError:
            result["audit"]["verified"] = False
        except OSError:
            result["audit"]["verified"] = False
        return result


def _host(url: str) -> str:
    try:
        return urllib.parse.urlsplit(url).hostname or ""
    except ValueError:
        return ""


def _newer(candidate: str, current: str) -> bool:
    from updater.manifest import is_newer
    return is_newer(candidate, current)


def self_test() -> List[str]:
    """Offline checks: policy matrix, layout detection, backup and extraction."""
    import tempfile

    checks: List[str] = []

    def check(name: str, condition: bool) -> None:
        if not condition:
            raise AssertionError("updater.manager self_test failed: %s" % name)
        checks.append(name)

    def refuse(name: str, code: str, call) -> None:
        try:
            call()
        except UpdateError as exc:
            if exc.code != code:
                raise AssertionError("updater.manager self_test: %s raised %r, expected %r"
                                     % (name, exc.code, code)) from exc
            checks.append(name)
            return
        raise AssertionError("updater.manager self_test: %s was accepted" % name)

    allowed, reason = mode_allows("manual", False, "manual")
    check("a_manual_trigger_is_never_refused_by_mode", allowed and reason == "manual_trigger")
    allowed, reason = mode_allows("manual", True, "auto")
    check("manual_mode_refuses_automatic_applies", not allowed and reason == "mode_manual")
    allowed, reason = mode_allows("security_only", False, "auto")
    check("security_only_refuses_feature_updates", not allowed and reason == "security_only_skips")
    allowed, reason = mode_allows("security_only", True, "auto")
    check("security_only_applies_security_patches", allowed and reason == "security_patch")
    allowed, reason = mode_allows("auto", False, "auto")
    check("auto_mode_applies_feature_updates", allowed and reason == "mode_auto")
    allowed, reason = mode_allows("nonsense", True, "auto")
    check("an_unknown_mode_never_auto_applies", not allowed and reason == "mode_invalid")

    root = Path(tempfile.mkdtemp(prefix="popopx-updater-selftest-")).resolve()
    try:
        (root / "src" / "gateway" / "app").mkdir(parents=True)
        (root / "src" / "gateway" / "app" / "__init__.py").write_text(
            '__version__ = "9.9.9"\n', encoding="utf-8")
        layout, live = detect_layout(root)
        check("a_legacy_install_is_detected", layout == "legacy" and live == root / "src")
        check("the_installed_version_is_read_from_the_tree",
              read_code_version(root / "src") == "9.9.9")

        releases = root / "releases"
        (releases / "9.9.9" / "gateway" / "app").mkdir(parents=True)
        (releases / "9.9.9" / "gateway" / "app" / "__init__.py").write_text(
            '__version__ = "9.9.9"\n', encoding="utf-8")
        os.symlink("releases/9.9.9", str(root / "current"))
        layout, live = detect_layout(root)
        check("a_managed_install_is_detected",
              layout == "managed" and str(live) == str(root / "current"))

        refuse("a_missing_version_literal_is_refused", "current_version_unknown",
               lambda: read_code_version(root / "releases" / "9.9.9" / "gateway"))

        db = root / "tiny.db"
        connection = sqlite3.connect(str(db))
        connection.execute("CREATE TABLE t (v TEXT)")
        connection.execute("INSERT INTO t VALUES ('before')")
        connection.commit()
        connection.close()
        settings = UpdateSettings(db_path=str(db), install_root=str(root),
                                  audit_log=str(root / "audit.jsonl"))
        manager = UpdateManager(settings, platform_name="linux-amd64")
        backup = manager.backup_database("9.9.9")
        check("the_hot_backup_is_named_after_the_target_version",
              backup is not None and backup.name == "tiny.db.pre-update-9.9.9.bak")
        check("the_hot_backup_is_owner_only", (backup.stat().st_mode & 0o777) == 0o600)
        check("the_hot_backup_holds_the_pre_update_rows",
              sqlite3.connect(str(backup)).execute("SELECT v FROM t").fetchone()[0] == "before")
        connection = sqlite3.connect(str(db))
        connection.execute("INSERT INTO t VALUES ('after')")
        connection.commit()
        connection.close()
        manager.restore_database(backup)
        rows = sqlite3.connect(str(db)).execute("SELECT v FROM t ORDER BY v").fetchall()
        check("a_restore_returns_the_backed_up_rows", [r[0] for r in rows] == ["before"])
        check("a_missing_database_has_no_backup",
              UpdateManager(UpdateSettings(db_path=str(root / "absent.db"),
                                           install_root=str(root)),
                            platform_name="linux-amd64").backup_database("9.9.9") is None)

        archive = root / "tree.tar.gz"
        payload = b"__version__ = \"9.9.9\"\n"
        with tarfile.open(str(archive), "w:gz") as tar:
            info = tarfile.TarInfo("gateway/app/__init__.py")
            info.size = len(payload)
            import io
            tar.addfile(info, io.BytesIO(payload))
        tree = root / "extracted"
        members = manager._extract_tree(archive, tree)
        check("a_clean_archive_extracts", members == 1 and
              read_code_version(tree) == "9.9.9")

        evil = root / "evil.tar.gz"
        with tarfile.open(str(evil), "w:gz") as tar:
            info = tarfile.TarInfo("../escape.txt")
            info.size = 4
            import io
            tar.addfile(info, io.BytesIO(b"evil"))
        refuse("an_archive_member_that_escapes_the_tree_is_refused", "archive_unsafe",
               lambda: manager._extract_tree(evil, root / "evil-tree"))
        link = root / "link.tar.gz"
        with tarfile.open(str(link), "w:gz") as tar:
            info = tarfile.TarInfo("gateway/escape")
            info.type = tarfile.SYMTYPE
            info.linkname = "/etc/passwd"
            info.size = 0
            tar.addfile(info)
        refuse("a_symlink_member_is_refused", "archive_unsafe",
               lambda: manager._extract_tree(link, root / "link-tree"))
        check("a_disabled_manager_refuses_to_check", manager.enabled is False)
        refuse("checking_without_a_manifest_url_is_refused", "update_disabled",
               lambda: manager.check())
    finally:
        shutil.rmtree(root, ignore_errors=True)
    return checks
