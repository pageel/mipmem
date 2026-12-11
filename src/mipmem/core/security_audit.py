"""Read-only 6-layer MP3 security audit engine for MipMem local runtime and vault."""

from __future__ import annotations

from dataclasses import asdict, dataclass
import json
import os
from pathlib import Path
import time
from typing import Any, Mapping, Optional
from urllib.parse import urlsplit

from mipmem.config import MipmemPaths, default_config, load_config
from mipmem.core.diagnostics import MipmemError
from mipmem.core.redactor import redact_with_stats, scrub_without_logging
from mipmem.core.subapps import _assert_trusted_local_entry
from mipmem.sync.git_backend import (
    _is_http_remote_url,
    validate_git_remote_url,
    validate_ssh_key_path,
    validate_ssh_strict_host_key_checking,
)

VAULT_SCAN_EXTENSIONS: frozenset[str] = frozenset(
    {".md", ".json", ".jsonl", ".toml", ".txt"}
)
VAULT_SCAN_SKIP_DIRS: frozenset[str] = frozenset({".git", ".cache"})
VAULT_SCAN_MAX_BYTES: int = 2 * 1024 * 1024
_SEVERITY_RANK: dict[str, int] = {
    "pass": 0,
    "info": 1,
    "warn": 2,
    "critical": 3,
}


def _is_posix_runtime() -> bool:
    """Return True when running on a POSIX host OS."""
    return os.name == "posix"


@dataclass(frozen=True)
class SecurityFinding:
    """Single finding emitted by the 6-layer read-only security audit."""

    id: str
    severity: str
    code: str
    message: str
    remediation: str

    def to_dict(self) -> dict[str, Any]:
        """Serialize this finding into a JSON-compatible dictionary."""
        return asdict(self)


@dataclass(frozen=True)
class SecurityAuditReport:
    """Aggregated report for mipmem health --security [--json]."""

    security_ok: bool
    summary: dict[str, int]
    checks: dict[str, str]
    findings: list[SecurityFinding]
    scanned_files: int
    skipped_files: int
    duration_ms: float

    def to_dict(self) -> dict[str, Any]:
        """Serialize the full audit report into a JSON-compatible dictionary."""
        return {
            "security_ok": self.security_ok,
            "summary": dict(self.summary),
            "checks": dict(self.checks),
            "findings": [item.to_dict() for item in self.findings],
            "scanned_files": self.scanned_files,
            "skipped_files": self.skipped_files,
            "duration_ms": self.duration_ms,
        }


def _add_finding(
    findings: list[SecurityFinding],
    *,
    layer: str,
    severity: str,
    code: str,
    message: str,
    remediation: str,
    home_dir: Optional[Path],
) -> None:
    """Append a home-scrubbed SecurityFinding with a deterministic layer ID."""
    findings.append(
        SecurityFinding(
            id=f"{layer}-{len(findings) + 1:02d}",
            severity=severity.upper(),
            code=code,
            message=scrub_without_logging(message, home_dir=home_dir),
            remediation=scrub_without_logging(remediation, home_dir=home_dir),
        )
    )


def _layer_status(findings: list[SecurityFinding], layer_prefix: str) -> str:
    """Return the highest severity status ('pass', 'info', 'warn', 'critical') for a layer."""
    best = "pass"
    for item in findings:
        if not item.id.startswith(f"{layer_prefix}-"):
            continue
        sev = item.severity.lower()
        if _SEVERITY_RANK.get(sev, 0) > _SEVERITY_RANK[best]:
            best = sev
    return best


def _audit_ssh_layer(
    findings: list[SecurityFinding],
    *,
    paths: MipmemPaths,
    cfg: Mapping[str, Any],
    home_dir: Optional[Path],
) -> None:
    """S1: Audit isolated SSH deploy key existence, symlink safety, perms, and host-key mode."""
    sync_tbl = cfg.get("sync", {})
    if not isinstance(sync_tbl, Mapping):
        return
    backend = str(sync_tbl.get("backend") or "none").strip().lower()
    remote_url = str(sync_tbl.get("vault_remote_url") or "").strip()
    raw_key = str(sync_tbl.get("ssh_key_path") or "").strip()
    strict_mode = str(sync_tbl.get("ssh_strict_host_key_checking") or "accept-new").strip()

    try:
        validate_ssh_strict_host_key_checking(strict_mode)
    except MipmemError as exc:
        _add_finding(
            findings,
            layer="S1",
            severity="CRITICAL",
            code=exc.code,
            message=exc.message,
            remediation="Set sync.ssh_strict_host_key_checking to 'accept-new' or 'yes'.",
            home_dir=home_dir,
        )

    if raw_key:
        try:
            validate_ssh_key_path(
                raw_key,
                vault_dir=paths.vault_dir,
                cache_dir=paths.cache_dir,
            )
            if not _is_posix_runtime():
                _add_finding(
                    findings,
                    layer="S1",
                    severity="INFO",
                    code="WINDOWS_SSH_ACL_ADVISORY",
                    message=(
                        "Non-POSIX runtime skips chmod 600 checks; verify SSH key ACLs "
                        "manually (icacls)."
                    ),
                    remediation="Run 'icacls <key_path> /inheritance:r' to restrict owner access.",
                    home_dir=home_dir,
                )
        except MipmemError as exc:
            _add_finding(
                findings,
                layer="S1",
                severity="CRITICAL",
                code=exc.code,
                message=exc.message,
                remediation="Store a regular 0600 SSH key outside the vault and cache directories.",
                home_dir=home_dir,
            )
    elif backend == "git" and remote_url.startswith(("git@", "ssh://")):
        _add_finding(
            findings,
            layer="S1",
            severity="WARN",
            code="SSH_KEY_NOT_ISOLATED",
            message=(
                "Git SSH remote relies on ambient SSH agent/default identity without --ssh-key."
            ),
            remediation="Configure 'mipmem config set sync.ssh_key_path <path_to_deploy_key>'.",
            home_dir=home_dir,
        )


def _audit_permissions_layer(
    findings: list[SecurityFinding],
    *,
    paths: MipmemPaths,
    home_dir: Optional[Path],
) -> None:
    """S2: Audit local config, cache, and vault permissions without vault_dir 0755 false alarms."""
    if paths.vault_dir.expanduser().is_symlink():
        _add_finding(
            findings,
            layer="S2",
            severity="CRITICAL",
            code="VAULT_SYMLINK_UNSAFE",
            message=f"Vault path cannot be a symlink: {paths.vault_dir}.",
            remediation="Point sync/core vault_path to a real directory instead of a symlink.",
            home_dir=home_dir,
        )
    if paths.config_file.expanduser().is_symlink():
        _add_finding(
            findings,
            layer="S2",
            severity="CRITICAL",
            code="CONFIG_SYMLINK_UNSAFE",
            message=f"Config path cannot be a symlink: {paths.config_file}.",
            remediation="Replace symlinked config.toml with a regular 0600 file.",
            home_dir=home_dir,
        )
    if not _is_posix_runtime():
        return

    uid = os.getuid()
    cfg_path = paths.config_file.expanduser()
    if cfg_path.is_file() and not cfg_path.is_symlink():
        st = cfg_path.stat()
        if st.st_uid != uid or (st.st_mode & 0o077) != 0:
            _add_finding(
                findings,
                layer="S2",
                severity="CRITICAL",
                code="CONFIG_PERMS_UNSAFE",
                message=(
                    f"Config file permissions are too open "
                    f"({oct(st.st_mode & 0o777)}): {cfg_path}."
                ),
                remediation=f"Run 'chmod 600 {cfg_path}'.",
                home_dir=home_dir,
            )

    cache_path = paths.cache_dir.expanduser()
    if cache_path.is_dir() and not cache_path.is_symlink():
        st = cache_path.stat()
        if st.st_uid != uid or (st.st_mode & 0o077) != 0:
            _add_finding(
                findings,
                layer="S2",
                severity="WARN",
                code="CACHE_DIR_PERMS_WIDE",
                message=f"Cache directory permissions are wider than 0700: {cache_path}.",
                remediation=f"Run 'chmod 700 {cache_path}'.",
                home_dir=home_dir,
            )

    vault_path = paths.vault_dir.expanduser()
    if vault_path.is_dir() and not vault_path.is_symlink():
        st = vault_path.stat()
        if st.st_uid != uid or (st.st_mode & 0o022) != 0:
            _add_finding(
                findings,
                layer="S2",
                severity="WARN",
                code="VAULT_DIR_WRITABLE",
                message=f"Vault directory is group/world-writable: {vault_path}.",
                remediation=f"Run 'chmod 755 {vault_path}' (or 700).",
                home_dir=home_dir,
            )


def _audit_subapps_layer(
    findings: list[SecurityFinding],
    *,
    paths: MipmemPaths,
    home_dir: Optional[Path],
) -> None:
    """S3: Audit apps.d/ directory and sub-app manifests reusing subapps trust checks."""
    apps_dir = paths.config_dir.expanduser() / "apps.d"
    if not apps_dir.exists() and not apps_dir.is_symlink():
        _add_finding(
            findings,
            layer="S3",
            severity="INFO",
            code="SUBAPPS_NOT_CONFIGURED",
            message="No apps.d/ delegate manifests found (sub-app delegation disabled).",
            remediation="No action needed unless per-host sub-app delegates are configured.",
            home_dir=home_dir,
        )
        return

    try:
        safe_dir = _assert_trusted_local_entry(
            apps_dir,
            expect_dir=True,
            vault_root=paths.vault_dir,
        )
    except MipmemError as exc:
        _add_finding(
            findings,
            layer="S3",
            severity="CRITICAL",
            code=exc.code,
            message=exc.message,
            remediation=f"Restrict {apps_dir} ownership and permissions to chmod 700.",
            home_dir=home_dir,
        )
        return

    for entry in sorted(safe_dir.iterdir()):
        if entry.suffix.lower() != ".json" and not entry.is_symlink():
            continue
        try:
            safe_manifest = _assert_trusted_local_entry(
                entry,
                expect_dir=False,
                vault_root=paths.vault_dir,
            )
            parsed = json.loads(safe_manifest.read_text(encoding="utf-8"))
        except MipmemError as exc:
            _add_finding(
                findings,
                layer="S3",
                severity="CRITICAL",
                code=exc.code,
                message=exc.message,
                remediation=f"Fix permissions or remove untrusted manifest {entry.name}.",
                home_dir=home_dir,
            )
            continue
        except (OSError, UnicodeDecodeError, json.JSONDecodeError):
            continue

        if isinstance(parsed, Mapping):
            raw_exec = str(parsed.get("executable") or "").strip()
            if raw_exec and ("/" in raw_exec or "\\" in raw_exec or raw_exec.startswith("~")):
                try:
                    _assert_trusted_local_entry(
                        Path(raw_exec),
                        expect_dir=False,
                        vault_root=paths.vault_dir,
                    )
                except MipmemError as exc:
                    _add_finding(
                        findings,
                        layer="S3",
                        severity="CRITICAL",
                        code=exc.code,
                        message=exc.message,
                        remediation=(
                            "Ensure delegate executable is owned by current user "
                            "and not 0o022-writable."
                        ),
                        home_dir=home_dir,
                    )


def _check_remote_string(
    findings: list[SecurityFinding],
    *,
    remote_url: str,
    has_ssh_key: bool,
    source_label: str,
    home_dir: Optional[Path],
) -> None:
    """Validate one Git remote URL for transport hygiene, credentials, and key parity."""
    try:
        clean_url = validate_git_remote_url(remote_url)
    except MipmemError as exc:
        _add_finding(
            findings,
            layer="S4",
            severity="CRITICAL",
            code=exc.code,
            message=f"{source_label}: {exc.message}",
            remediation="Replace with a clean ssh://, git@, or https:// remote URL.",
            home_dir=home_dir,
        )
        return

    lowered = clean_url.lower()
    if lowered.startswith("http://"):
        _add_finding(
            findings,
            layer="S4",
            severity="CRITICAL",
            code="INSECURE_GIT_REMOTE",
            message=f"{source_label}: insecure plaintext http:// remote configured ({clean_url}).",
            remediation="Switch vault_remote_url to SSH (git@ / ssh://) or https://.",
            home_dir=home_dir,
        )

    if "://" in clean_url:
        parsed = urlsplit(clean_url)
        has_userinfo_pass = (
            "@" in parsed.netloc and ":" in parsed.netloc.split("@", 1)[0]
        )
        if parsed.password is not None or has_userinfo_pass:
            _add_finding(
                findings,
                layer="S4",
                severity="CRITICAL",
                code="GIT_REMOTE_EMBEDDED_CREDENTIALS",
                message=(
                    f"{source_label}: embedded credentials detected in remote URL "
                    f"({clean_url})."
                ),
                remediation=(
                    "Remove username/password from remote URL and use an SSH deploy key "
                    "or credential helper."
                ),
                home_dir=home_dir,
            )

    if has_ssh_key and _is_http_remote_url(clean_url):
        _add_finding(
            findings,
            layer="S4",
            severity="CRITICAL",
            code="SSH_KEY_HTTP_REMOTE_MISMATCH",
            message=(
                f"{source_label}: sync.ssh_key_path cannot be paired with "
                f"HTTP(S) remote {clean_url}."
            ),
            remediation="Use an SSH remote URL (git@ / ssh://) or clear sync.ssh_key_path.",
            home_dir=home_dir,
        )


def _audit_git_remote_layer(
    findings: list[SecurityFinding],
    *,
    paths: MipmemPaths,
    cfg: Mapping[str, Any],
    home_dir: Optional[Path],
) -> None:
    """S4: Audit configured Git remote URL and local origin remote for transport hygiene."""
    sync_tbl = cfg.get("sync", {})
    if not isinstance(sync_tbl, Mapping):
        return
    backend = str(sync_tbl.get("backend") or "none").strip().lower()
    remote_url = str(sync_tbl.get("vault_remote_url") or "").strip()
    has_ssh_key = bool(str(sync_tbl.get("ssh_key_path") or "").strip())

    if backend == "git" and remote_url and remote_url != ("[" + "TBD]"):
        _check_remote_string(
            findings,
            remote_url=remote_url,
            has_ssh_key=has_ssh_key,
            source_label="config sync.vault_remote_url",
            home_dir=home_dir,
        )

    git_cfg = paths.vault_dir.expanduser() / ".git" / "config"
    if git_cfg.is_file() and not git_cfg.is_symlink():
        try:
            text = git_cfg.read_text(encoding="utf-8", errors="replace")
        except OSError:
            return
        in_origin = False
        for raw_line in text.splitlines():
            stripped = raw_line.strip()
            if stripped.startswith("["):
                in_origin = stripped.lower() == '[remote "origin"]'
                continue
            if in_origin and stripped.startswith("url") and "=" in stripped:
                origin_url = stripped.split("=", 1)[1].strip()
                if origin_url:
                    _check_remote_string(
                        findings,
                        remote_url=origin_url,
                        has_ssh_key=has_ssh_key,
                        source_label="git origin remote",
                        home_dir=home_dir,
                    )
                break


def _audit_vault_redaction_layer(
    findings: list[SecurityFinding],
    *,
    paths: MipmemPaths,
    cfg: Mapping[str, Any],
    home_dir: Optional[Path],
) -> tuple[int, int]:
    """S5: Scan vault text files while skipping .git/, .cache/, symlinks, and >2 MiB files."""
    vault_root = paths.vault_dir.expanduser()
    if not vault_root.is_dir() or vault_root.is_symlink():
        return 0, 0

    sync_tbl = cfg.get("sync", {}) if isinstance(cfg, Mapping) else {}
    raw_ssh_key = (
        str(sync_tbl.get("ssh_key_path") or "").strip()
        if isinstance(sync_tbl, Mapping)
        else ""
    )
    key_markers: list[str] = []
    if len(raw_ssh_key) >= 4:
        key_markers.append(raw_ssh_key)
        try:
            resolved_marker = str(Path(raw_ssh_key).expanduser().resolve())
            if len(resolved_marker) >= 4 and resolved_marker not in key_markers:
                key_markers.append(resolved_marker)
        except OSError:
            pass

    scanned_files = 0
    skipped_files = 0
    dirs_to_visit: list[Path] = [vault_root]

    while dirs_to_visit:
        current = dirs_to_visit.pop(0)
        try:
            entries = sorted(current.iterdir())
        except OSError:
            continue
        for entry in entries:
            if entry.name in VAULT_SCAN_SKIP_DIRS:
                skipped_files += 1
                continue
            if entry.is_symlink():
                skipped_files += 1
                continue
            if entry.is_dir():
                dirs_to_visit.append(entry)
                continue
            if not entry.is_file() or entry.suffix.lower() not in VAULT_SCAN_EXTENSIONS:
                continue
            try:
                if entry.stat().st_size > VAULT_SCAN_MAX_BYTES:
                    skipped_files += 1
                    continue
                content = entry.read_text(encoding="utf-8", errors="replace")
            except OSError:
                skipped_files += 1
                continue

            scanned_files += 1
            rel_label = entry.relative_to(vault_root).as_posix()
            red_res = redact_with_stats(content, home_dir=home_dir)
            if red_res.total_secrets > 0:
                families = ", ".join(sorted(red_res.redacted_counts.keys()))
                _add_finding(
                    findings,
                    layer="S5",
                    severity="CRITICAL",
                    code="VAULT_SECRET_EXPOSURE",
                    message=(
                        f"Unredacted secret pattern(s) ({families}) detected in vault file "
                        f"'{rel_label}'."
                    ),
                    remediation=(
                        f"Remove or redact secrets from '{rel_label}' and rewrite git history "
                        f"if already pushed."
                    ),
                    home_dir=home_dir,
                )
            if red_res.home_replacements > 0:
                _add_finding(
                    findings,
                    layer="S5",
                    severity="CRITICAL",
                    code="VAULT_HOME_PATH_EXPOSURE",
                    message=f"Unredacted $HOME path detected in vault file '{rel_label}'.",
                    remediation=f"Normalize home paths to '~' inside '{rel_label}'.",
                    home_dir=home_dir,
                )
            if any(marker in content for marker in key_markers):
                _add_finding(
                    findings,
                    layer="S5",
                    severity="CRITICAL",
                    code="VAULT_SSH_KEY_PATH_EXPOSURE",
                    message=(
                        f"Local ssh_key_path string leaked inside synced vault file "
                        f"'{rel_label}'."
                    ),
                    remediation=f"Remove host-local ssh_key_path references from '{rel_label}'.",
                    home_dir=home_dir,
                )

    if skipped_files > 0:
        _add_finding(
            findings,
            layer="S5",
            severity="INFO",
            code="VAULT_SCAN_PATHS_SKIPPED",
            message=(
                f"Skipped {skipped_files} non-audit path(s) (.git, .cache, symlinks, "
                f"or >2 MiB files)."
            ),
            remediation=(
                "No action required; excluded paths are intentionally skipped by guard policy."
            ),
            home_dir=home_dir,
        )
    return scanned_files, skipped_files


# @para-doc [#csa-security-health-audit]
def run_security_audit(
    *,
    paths: MipmemPaths,
    cfg: Optional[Mapping[str, Any]] = None,
    home_dir: Optional[Path] = None,
) -> SecurityAuditReport:
    """Execute read-only 6-layer MP3 security audit over MipMem runtime config and vault."""
    started = time.perf_counter()
    active_cfg: Mapping[str, Any]
    if cfg is not None:
        active_cfg = cfg
    elif paths.config_file.expanduser().is_file():
        active_cfg = load_config(paths.config_file)
    else:
        active_cfg = default_config()

    findings: list[SecurityFinding] = []
    _audit_ssh_layer(findings, paths=paths, cfg=active_cfg, home_dir=home_dir)
    _audit_permissions_layer(findings, paths=paths, home_dir=home_dir)
    _audit_subapps_layer(findings, paths=paths, home_dir=home_dir)
    _audit_git_remote_layer(findings, paths=paths, cfg=active_cfg, home_dir=home_dir)
    scanned_files, skipped_files = _audit_vault_redaction_layer(
        findings,
        paths=paths,
        cfg=active_cfg,
        home_dir=home_dir,
    )

    critical_count = sum(1 for item in findings if item.severity == "CRITICAL")
    warn_count = sum(1 for item in findings if item.severity == "WARN")
    info_count = sum(1 for item in findings if item.severity == "INFO")

    checks: dict[str, str] = {
        layer: _layer_status(findings, layer)
        for layer in ("S1", "S2", "S3", "S4", "S5")
    }
    if critical_count > 0:
        checks["S6"] = "critical"
    elif warn_count > 0:
        checks["S6"] = "warn"
    else:
        checks["S6"] = "pass"

    return SecurityAuditReport(
        security_ok=(critical_count == 0),
        summary={
            "critical": critical_count,
            "warn": warn_count,
            "info": info_count,
        },
        checks=checks,
        findings=findings,
        scanned_files=scanned_files,
        skipped_files=skipped_files,
        duration_ms=round((time.perf_counter() - started) * 1000.0, 3),
    )
