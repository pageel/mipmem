"""Unit, contract, and subprocess E2E tests for 6-layer mipmem health --security audit."""

from __future__ import annotations

import importlib
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
from typing import Any
import unittest
from unittest import mock

from mipmem.config import MipmemPaths, default_config, save_config
from mipmem.core.diagnostics import CLI_INVALID_ARGUMENT, SECURITY_AUDIT_FAILED
from mipmem.core.vault import init_vault


def _audit_mod() -> Any:
    """Import mipmem.core.security_audit dynamically for RED->GREEN TDD verification."""
    return importlib.import_module("mipmem.core.security_audit")


def _setup_clean_env(
    root: Path,
    *,
    vault_mode: int = 0o755,
) -> tuple[MipmemPaths, Path, dict[str, Any]]:
    """Create an isolated clean vault, cache, config, and synthetic home directory."""
    fake_home = root / "synthetic_home"
    fake_home.mkdir(parents=True, exist_ok=True)
    cfg_dir = root / "cfg"
    vault_dir = root / "vault"
    cache_dir = root / "cache"
    cfg_dir.mkdir(parents=True, exist_ok=True)
    cache_dir.mkdir(parents=True, exist_ok=True)
    os.chmod(cache_dir, 0o700)

    init_vault(vault_dir, host_id="host-alpha", home_dir=fake_home)
    os.chmod(vault_dir, vault_mode)

    cfg = default_config()
    cfg["core"]["host_id"] = "host-alpha"
    cfg["core"]["vault_path"] = str(vault_dir)
    cfg_file = cfg_dir / "config.toml"
    save_config(cfg, cfg_file)
    os.chmod(cfg_file, 0o600)

    paths = MipmemPaths(
        config_dir=cfg_dir,
        vault_dir=vault_dir,
        cache_dir=cache_dir,
        config_file=cfg_file,
    )
    return paths, fake_home, cfg


class TestSecurityAuditEngine(unittest.TestCase):
    """Verify Spec S6 6-layer read-only security audit matrix and scrubbing."""

    def test_clean_vault_with_0755_produces_zero_false_positives(self) -> None:
        mod = _audit_mod()
        with tempfile.TemporaryDirectory() as tmp_dir:
            paths, fake_home, cfg = _setup_clean_env(Path(tmp_dir), vault_mode=0o755)
            report = mod.run_security_audit(paths=paths, cfg=cfg, home_dir=fake_home)

            self.assertTrue(report.security_ok)
            self.assertEqual(report.summary["critical"], 0)
            self.assertEqual(report.summary["warn"], 0)
            self.assertGreaterEqual(report.scanned_files, 1)
            for layer in ("S1", "S2", "S3", "S4", "S5", "S6"):
                self.assertIn(layer, report.checks)

    @unittest.skipUnless(os.name == "posix", "POSIX permissions audit matrix")
    def test_s2_permissions_matrix_and_symlinked_vault(self) -> None:
        mod = _audit_mod()
        with tempfile.TemporaryDirectory() as tmp_dir:
            root = Path(tmp_dir)
            paths, fake_home, cfg = _setup_clean_env(root, vault_mode=0o777)
            os.chmod(paths.cache_dir, 0o755)
            report_warn = mod.run_security_audit(paths=paths, cfg=cfg, home_dir=fake_home)
            self.assertTrue(report_warn.security_ok)
            self.assertEqual(report_warn.summary["critical"], 0)
            self.assertGreaterEqual(report_warn.summary["warn"], 2)

            os.chmod(paths.config_file, 0o644)
            report_crit = mod.run_security_audit(paths=paths, cfg=cfg, home_dir=fake_home)
            self.assertFalse(report_crit.security_ok)
            self.assertGreaterEqual(report_crit.summary["critical"], 1)

            os.chmod(paths.config_file, 0o600)
            sym_vault = root / "vault_symlink"
            sym_vault.symlink_to(paths.vault_dir)
            sym_paths = MipmemPaths(
                config_dir=paths.config_dir,
                vault_dir=sym_vault,
                cache_dir=paths.cache_dir,
                config_file=paths.config_file,
            )
            report_sym = mod.run_security_audit(paths=sym_paths, cfg=cfg, home_dir=fake_home)
            self.assertFalse(report_sym.security_ok)
            self.assertGreaterEqual(report_sym.summary["critical"], 1)

    def test_s1_ssh_key_matrix_and_windows_info_branch(self) -> None:
        mod = _audit_mod()
        with tempfile.TemporaryDirectory() as tmp_dir:
            root = Path(tmp_dir)
            paths, fake_home, cfg = _setup_clean_env(root)
            cfg["sync"]["backend"] = "git"
            cfg["sync"]["vault_remote_url"] = "git@example.com:org/vault.git"

            # SSH remote without isolated ssh_key_path -> WARN only
            rep_no_key = mod.run_security_audit(paths=paths, cfg=cfg, home_dir=fake_home)
            self.assertTrue(rep_no_key.security_ok)
            self.assertGreaterEqual(rep_no_key.summary["warn"], 1)

            # Valid 0600 key outside vault -> zero S1 findings
            good_key = root / "keys" / "id_valid"
            good_key.parent.mkdir()
            good_key.write_text("SYNTHETIC-SSH-KEY\n", encoding="utf-8")
            os.chmod(good_key, 0o600)
            cfg["sync"]["ssh_key_path"] = str(good_key)
            rep_ok = mod.run_security_audit(paths=paths, cfg=cfg, home_dir=fake_home)
            self.assertTrue(rep_ok.security_ok)
            self.assertEqual(rep_ok.summary["critical"], 0)
            self.assertEqual(rep_ok.checks["S1"], "pass")

            # StrictHostKeyChecking=no -> CRITICAL
            cfg_no = json.loads(json.dumps(cfg))
            cfg_no["sync"]["ssh_strict_host_key_checking"] = "no"
            rep_strict_no = mod.run_security_audit(paths=paths, cfg=cfg_no, home_dir=fake_home)
            self.assertFalse(rep_strict_no.security_ok)
            self.assertGreaterEqual(rep_strict_no.summary["critical"], 1)

            if os.name == "posix":
                # 0644 key -> CRITICAL
                os.chmod(good_key, 0o644)
                rep_bad_mode = mod.run_security_audit(paths=paths, cfg=cfg, home_dir=fake_home)
                self.assertFalse(rep_bad_mode.security_ok)
                self.assertGreaterEqual(rep_bad_mode.summary["critical"], 1)

                # Symlinked key -> CRITICAL
                os.chmod(good_key, 0o600)
                sym_key = root / "keys" / "id_sym"
                sym_key.symlink_to(good_key)
                cfg["sync"]["ssh_key_path"] = str(sym_key)
                rep_sym_key = mod.run_security_audit(paths=paths, cfg=cfg, home_dir=fake_home)
                self.assertFalse(rep_sym_key.security_ok)

                # Key inside vault -> CRITICAL
                in_vault_key = paths.vault_dir / "id_leaked_location"
                in_vault_key.write_text("SYNTHETIC-SSH-KEY\n", encoding="utf-8")
                os.chmod(in_vault_key, 0o600)
                cfg["sync"]["ssh_key_path"] = str(in_vault_key)
                rep_inv = mod.run_security_audit(paths=paths, cfg=cfg, home_dir=fake_home)
                self.assertFalse(rep_inv.security_ok)
                in_vault_key.unlink()

            # Mocked non-POSIX emits Windows ACL INFO instead of POSIX errors
            cfg["sync"]["ssh_key_path"] = str(good_key)
            with (
                mock.patch("mipmem.core.security_audit._is_posix_runtime", return_value=False),
                mock.patch("mipmem.sync.git_backend._is_posix_runtime", return_value=False),
            ):
                rep_win = mod.run_security_audit(paths=paths, cfg=cfg, home_dir=fake_home)
            self.assertTrue(rep_win.security_ok)
            self.assertTrue(
                any(
                    f.severity == "INFO" and "icacls" in f.message.lower()
                    for f in rep_win.findings
                )
            )

    @unittest.skipUnless(os.name == "posix", "POSIX apps.d permissions checks")
    def test_s3_apps_d_validation_reuses_subapps_trust_checks(self) -> None:
        mod = _audit_mod()
        with tempfile.TemporaryDirectory() as tmp_dir:
            root = Path(tmp_dir)
            paths, fake_home, cfg = _setup_clean_env(root)

            # Absent apps.d -> INFO
            rep_absent = mod.run_security_audit(paths=paths, cfg=cfg, home_dir=fake_home)
            self.assertEqual(rep_absent.checks["S3"], "info")

            # World-writable manifest inside apps.d -> CRITICAL
            apps_dir = paths.config_dir / "apps.d"
            apps_dir.mkdir()
            os.chmod(apps_dir, 0o700)
            manifest = apps_dir / "demo.json"
            manifest.write_text(json.dumps({"subcommand": "demo", "executable": "/bin/true"}))
            os.chmod(manifest, 0o666)

            rep_bad_manifest = mod.run_security_audit(paths=paths, cfg=cfg, home_dir=fake_home)
            self.assertFalse(rep_bad_manifest.security_ok)
            self.assertEqual(rep_bad_manifest.checks["S3"], "critical")

    def test_s4_git_remote_hygiene_and_credential_scrubbing(self) -> None:
        mod = _audit_mod()
        with tempfile.TemporaryDirectory() as tmp_dir:
            root = Path(tmp_dir)
            paths, fake_home, cfg = _setup_clean_env(root)
            cfg["sync"]["backend"] = "git"

            # Plain http:// remote -> CRITICAL
            cfg["sync"]["vault_remote_url"] = "http://example.com/org/vault.git"
            rep_http = mod.run_security_audit(paths=paths, cfg=cfg, home_dir=fake_home)
            self.assertFalse(rep_http.security_ok)
            self.assertEqual(rep_http.checks["S4"], "critical")

            # Embedded URI password -> CRITICAL and password scrubbed
            secret_pw = "Super" + "SecretPass99"
            cfg["sync"]["vault_remote_url"] = (
                "https://" + "alice:" + secret_pw + "@example.com/org/vault.git"
            )
            rep_creds = mod.run_security_audit(paths=paths, cfg=cfg, home_dir=fake_home)
            self.assertFalse(rep_creds.security_ok)
            serialized = json.dumps(rep_creds.to_dict())
            self.assertNotIn(secret_pw, serialized)
            self.assertIn("[REDACTED:URI_PASSWORD]", serialized)

            # Valid https:// remote paired with ssh_key_path -> CRITICAL
            good_key = root / "id_key"
            good_key.write_text("KEY\n", encoding="utf-8")
            os.chmod(good_key, 0o600)
            cfg["sync"]["vault_remote_url"] = "https://example.com/org/vault.git"
            cfg["sync"]["ssh_key_path"] = str(good_key)
            rep_mismatch = mod.run_security_audit(paths=paths, cfg=cfg, home_dir=fake_home)
            self.assertFalse(rep_mismatch.security_ok)
            self.assertEqual(rep_mismatch.checks["S4"], "critical")

    def test_s5_vault_scan_skip_guards_and_leak_detection_with_home_scrubbing(self) -> None:
        mod = _audit_mod()
        with tempfile.TemporaryDirectory() as tmp_dir:
            root = Path(tmp_dir)
            paths, fake_home, cfg = _setup_clean_env(root)
            secret_tok = "ghp_" + "A" * 24
            pem_blob = (
                "-----BEGIN"
                + " PRIVATE KEY-----\nMIIFAKEKEYDATA\n-----END"
                + " PRIVATE KEY-----\n"
            )
            key_path = root / "keys" / "id_mipmem_priv"
            key_path.parent.mkdir()
            key_path.write_text("KEY\n", encoding="utf-8")
            os.chmod(key_path, 0o600)
            cfg["sync"]["ssh_key_path"] = str(key_path)

            # Noise under .git/, .cache/, symlink, and >2MiB file must be skipped safely
            (paths.vault_dir / ".git").mkdir(exist_ok=True)
            (paths.vault_dir / ".git" / "config.toml").write_text(
                f"token = '{secret_tok}'\n",
                encoding="utf-8",
            )
            (paths.vault_dir / ".cache").mkdir(exist_ok=True)
            (paths.vault_dir / ".cache" / "scratch.json").write_text(
                json.dumps({"tok": secret_tok}),
                encoding="utf-8",
            )
            oversized = paths.vault_dir / "hosts" / "host-alpha" / "huge.txt"
            oversized.write_text(("x" * (2 * 1024 * 1024 + 32)) + secret_tok, encoding="utf-8")

            outside = root / "outside.md"
            outside.write_text(secret_tok, encoding="utf-8")
            if os.name == "posix":
                (paths.vault_dir / "hosts" / "host-alpha" / "escape.md").symlink_to(outside)

            rep_skips = mod.run_security_audit(paths=paths, cfg=cfg, home_dir=fake_home)
            self.assertTrue(rep_skips.security_ok)
            self.assertGreaterEqual(rep_skips.skipped_files, 1)

            # Now write real leaked secret, PEM, raw $HOME, and raw ssh_key_path into vault markdown
            leaked_md = paths.vault_dir / "hosts" / "host-alpha" / "leak.md"
            leaked_md.write_text(
                f"token={secret_tok}\n{pem_blob}home={fake_home / 'secret.txt'}\nkey={key_path}\n",
                encoding="utf-8",
            )
            rep_leaked = mod.run_security_audit(paths=paths, cfg=cfg, home_dir=fake_home)
            self.assertFalse(rep_leaked.security_ok)
            self.assertGreaterEqual(rep_leaked.summary["critical"], 1)

            payload_json = json.dumps(rep_leaked.to_dict())
            self.assertNotIn(secret_tok, payload_json)
            self.assertNotIn("MIIFAKEKEYDATA", payload_json)
            self.assertNotIn(str(fake_home), payload_json)
            self.assertIn("~", payload_json)


class TestHealthSecurityCliAndFastPath(unittest.TestCase):
    """Verify mipmem health --security [--json], no doctor alias, and fast-path isolation."""

    def test_cli_health_security_json_plain_and_exit_codes(self) -> None:
        with tempfile.TemporaryDirectory() as tmp_dir:
            root = Path(tmp_dir)
            paths, fake_home, cfg = _setup_clean_env(root)
            repo_src = str(Path(__file__).resolve().parents[1] / "src")
            env = {
                **os.environ,
                "PYTHONPATH": repo_src,
                "HOME": str(fake_home),
                "MIPMEM_CONFIG_DIR": str(paths.config_dir),
                "MIPMEM_VAULT_DIR": str(paths.vault_dir),
                "MIPMEM_CACHE_DIR": str(paths.cache_dir),
            }

            clean_proc = subprocess.run(
                [sys.executable, "-m", "mipmem", "health", "--security", "--json"],
                env=env,
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(clean_proc.returncode, 0, msg=clean_proc.stderr + clean_proc.stdout)
            payload = json.loads(clean_proc.stdout)
            self.assertTrue(payload["success"])
            self.assertTrue(payload["security_ok"])
            self.assertIn("summary", payload)
            self.assertIn("checks", payload)
            self.assertIn("findings", payload)

            # Introduce critical vault leak -> exit 1 + SECURITY_AUDIT_FAILED
            secret_tok = "ghp_" + "B" * 24
            (paths.vault_dir / "hosts" / "host-alpha" / "note.md").write_text(
                f"leaked={secret_tok}\n",
                encoding="utf-8",
            )
            fail_json = subprocess.run(
                [sys.executable, "-m", "mipmem", "health", "--security", "--json"],
                env=env,
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(fail_json.returncode, 1, msg=fail_json.stderr + fail_json.stdout)
            fail_payload = json.loads(fail_json.stdout)
            self.assertFalse(fail_payload["success"])
            self.assertFalse(fail_payload["security_ok"])
            self.assertEqual(fail_payload["error"]["code"], SECURITY_AUDIT_FAILED)
            self.assertNotIn(secret_tok, fail_json.stdout)

            fail_plain = subprocess.run(
                [sys.executable, "-m", "mipmem", "health", "--security"],
                env=env,
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(fail_plain.returncode, 1)
            self.assertIn(SECURITY_AUDIT_FAILED, fail_plain.stdout + fail_plain.stderr)

            # Confirm no 'doctor' top-level alias exists
            doctor_proc = subprocess.run(
                [sys.executable, "-m", "mipmem", "doctor", "--json"],
                env=env,
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertNotEqual(doctor_proc.returncode, 0)
            doctor_err = json.loads(doctor_proc.stdout)
            self.assertEqual(doctor_err["error"]["code"], CLI_INVALID_ARGUMENT)

    def test_fast_health_does_not_import_security_audit(self) -> None:
        with tempfile.TemporaryDirectory() as tmp_dir:
            root = Path(tmp_dir)
            repo_src = str(Path(__file__).resolve().parents[1] / "src")
            env = {
                **os.environ,
                "PYTHONPATH": repo_src,
                "HOME": str(root / "home"),
                "MIPMEM_CONFIG_DIR": str(root / "cfg"),
                "MIPMEM_VAULT_DIR": str(root / "vault"),
                "MIPMEM_CACHE_DIR": str(root / "cache"),
            }
            (root / "home").mkdir()
            proc = subprocess.run(
                [
                    sys.executable,
                    "-c",
                    "import sys; "
                    "from mipmem.cli import main; "
                    "rc = main(['health', '--json']); "
                    "assert rc == 0, rc; "
                    "assert 'mipmem.core.security_audit' not in sys.modules, list(sys.modules); "
                    "print('FAST_HEALTH_NO_SECURITY_AUDIT')",
                ],
                env=env,
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(proc.returncode, 0, msg=proc.stderr + proc.stdout)
            self.assertIn("FAST_HEALTH_NO_SECURITY_AUDIT", proc.stdout)


if __name__ == "__main__":
    unittest.main()
