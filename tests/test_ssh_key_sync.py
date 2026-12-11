"""Unit, contract, and offline fake-ssh E2E tests for Phase 1 SSH key sync isolation."""

from __future__ import annotations

import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest import mock

from mipmem.cli import main as cli_main
from mipmem.cli_commands import _build_parser
from mipmem.config import default_config, load_config, save_config
from mipmem.core.diagnostics import (
    CLI_INVALID_ARGUMENT,
    CP_SYN_01,
    SYNC_SSH_KEY_INVALID,
    SYNC_SSH_KEY_PERMS_UNSAFE,
    MipmemError,
)
from mipmem.core.vault import init_vault
from mipmem.sync import git_backend
from mipmem.sync.base import read_sync_status, resolve_sync_backend


def _write_dummy_key(path: Path, mode: int = 0o600) -> Path:
    """Create a synthetic private key placeholder file with explicit permissions."""
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text("SYNTHETIC-TEST-SSH-KEY-DATA\n", encoding="utf-8")
    os.chmod(path, mode)
    return path


class TestGitRemoteUrlAllowlist(unittest.TestCase):
    """Verify Spec S6 validate_git_remote_url() allowlist and injection hardening."""

    def test_accepts_valid_ssh_scp_http_and_local_paths(self) -> None:
        valid_remotes = (
            "git@example.com:org/vault.git",
            "ssh://git@example.com:2222/org/vault.git",
            "https://example.com/org/vault.git",
            "http://example.com/org/vault.git",
            "/tmp/mipmem-bare-vault.git",
        )
        for remote in valid_remotes:
            with self.subTest(remote=remote):
                self.assertEqual(git_backend.validate_git_remote_url(remote), remote)

    def test_rejects_ext_fd_remote_helpers_flag_hosts_and_control_chars(self) -> None:
        malicious_remotes = (
            "ext::sh -c id",
            "fd::17/repo",
            "git-remote-foo::bar",
            "ssh://-oProxyCommand=id/repo",
            "ssh://-user@example.com/repo",
            "git@-oProxyCommand=id:org/repo",
            "ftp://example.com/repo.git",
            "-u/evil",
            "[" + "TBD]",
            "",
            "https://example.com/org/vault.git\n--upload-pack=id",
            "https://example.com/org/vault.git\rfoo",
            "https://example.com/org/vault.git\x00",
        )
        for remote in malicious_remotes:
            with self.subTest(remote=remote):
                with self.assertRaises(MipmemError) as ctx:
                    git_backend.validate_git_remote_url(remote)
                self.assertEqual(ctx.exception.code, CLI_INVALID_ARGUMENT)


class TestSshKeyPathGuard(unittest.TestCase):
    """Verify validate_ssh_key_path() symlink, vault isolation, perms, and OS parity."""

    def test_rejects_empty_metachars_symlinks_dirs_and_vault_cache_paths(self) -> None:
        with tempfile.TemporaryDirectory() as tmp_dir:
            root = Path(tmp_dir)
            vault_dir = root / "vault"
            cache_dir = root / "cache"
            vault_dir.mkdir()
            cache_dir.mkdir()

            real_key = _write_dummy_key(root / "keys" / "id_valid", 0o600)
            symlink_key = root / "keys" / "id_symlink"
            if os.name == "posix":
                symlink_key.symlink_to(real_key)
                with self.assertRaises(MipmemError) as ctx_sym:
                    git_backend.validate_ssh_key_path(
                        str(symlink_key),
                        vault_dir=vault_dir,
                        cache_dir=cache_dir,
                    )
                self.assertEqual(ctx_sym.exception.code, SYNC_SSH_KEY_INVALID)

            in_vault_key = _write_dummy_key(vault_dir / "id_inside_vault", 0o600)
            in_cache_key = _write_dummy_key(cache_dir / "id_inside_cache", 0o600)
            key_dir = root / "key_dir"
            key_dir.mkdir()

            invalid_inputs = (
                "",
                "   ",
                str(real_key) + ";id",
                str(real_key) + "&id",
                str(real_key) + "|id",
                str(real_key) + "$(id)",
                str(real_key) + "`id`",
                str(real_key) + ">out",
                str(real_key) + "<in",
                str(real_key) + "\x00",
                str(real_key) + "\n",
                str(real_key) + "\r",
                str(root / "keys" / "does_not_exist"),
                str(key_dir),
                str(in_vault_key),
                str(in_cache_key),
            )
            for candidate in invalid_inputs:
                with self.subTest(candidate=candidate):
                    with self.assertRaises(MipmemError) as ctx:
                        git_backend.validate_ssh_key_path(
                            candidate,
                            vault_dir=vault_dir,
                            cache_dir=cache_dir,
                        )
                    self.assertEqual(ctx.exception.code, SYNC_SSH_KEY_INVALID)

    @unittest.skipUnless(os.name == "posix", "POSIX permission mode enforcement")
    def test_posix_permissions_uid_and_wsl_drvfs_hint(self) -> None:
        with tempfile.TemporaryDirectory() as tmp_dir:
            root = Path(tmp_dir)
            vault_dir = root / "vault"
            cache_dir = root / "cache"
            vault_dir.mkdir()
            cache_dir.mkdir()

            for unsafe_mode in (0o644, 0o640, 0o604):
                bad_key = _write_dummy_key(root / f"id_{unsafe_mode:o}", unsafe_mode)
                with self.subTest(mode=oct(unsafe_mode)):
                    with self.assertRaises(MipmemError) as ctx:
                        git_backend.validate_ssh_key_path(
                            str(bad_key),
                            vault_dir=vault_dir,
                            cache_dir=cache_dir,
                        )
                    self.assertEqual(ctx.exception.code, SYNC_SSH_KEY_PERMS_UNSAFE)

            good_key = _write_dummy_key(root / "id_0600", 0o600)
            with mock.patch("mipmem.sync.git_backend.os.getuid", return_value=os.getuid() + 1000):
                with self.assertRaises(MipmemError) as ctx_uid:
                    git_backend.validate_ssh_key_path(
                        str(good_key),
                        vault_dir=vault_dir,
                        cache_dir=cache_dir,
                    )
                self.assertEqual(ctx_uid.exception.code, SYNC_SSH_KEY_PERMS_UNSAFE)

            drvfs_bad = _write_dummy_key(root / "id_drvfs", 0o777)
            with mock.patch("mipmem.sync.git_backend._is_wsl_drvfs_path", return_value=True):
                with self.assertRaises(MipmemError) as ctx_wsl:
                    git_backend.validate_ssh_key_path(
                        str(drvfs_bad),
                        vault_dir=vault_dir,
                        cache_dir=cache_dir,
                    )
                self.assertEqual(ctx_wsl.exception.code, SYNC_SSH_KEY_PERMS_UNSAFE)
                self.assertIn("ext4", ctx_wsl.exception.message.lower())

            resolved = git_backend.validate_ssh_key_path(
                str(good_key),
                vault_dir=vault_dir,
                cache_dir=cache_dir,
            )
            self.assertEqual(resolved, good_key.resolve())

    def test_windows_skips_posix_bitcheck_and_accepts_regular_key(self) -> None:
        with tempfile.TemporaryDirectory() as tmp_dir:
            root = Path(tmp_dir)
            key = _write_dummy_key(root / "id_win", 0o644)
            with mock.patch("mipmem.sync.git_backend._is_posix_runtime", return_value=False):
                resolved = git_backend.validate_ssh_key_path(
                    str(key),
                    vault_dir=root / "vault",
                    cache_dir=root / "cache",
                )
            self.assertEqual(resolved, key.resolve())


class TestGitSshCommandAndEnv(unittest.TestCase):
    """Verify _build_git_ssh_command(), _git_env(), and OpenSSH hints."""

    def test_build_command_modes_quoting_and_env_cleanup(self) -> None:
        with tempfile.TemporaryDirectory() as tmp_dir:
            root = Path(tmp_dir)
            key_path = _write_dummy_key(root / "my keys" / "id_mipmem", 0o600)

            cmd = git_backend._build_git_ssh_command(
                key_path,
                strict_host_key_checking="accept-new",
                ignore_user_config=False,
            )
            self.assertIn("-o IdentitiesOnly=yes", cmd)
            self.assertIn("-o BatchMode=yes", cmd)
            self.assertIn("-o StrictHostKeyChecking=accept-new", cmd)
            self.assertNotIn("-F ", cmd)

            cmd_yes = git_backend._build_git_ssh_command(
                key_path,
                strict_host_key_checking="yes",
                ignore_user_config=True,
            )
            self.assertIn("-o StrictHostKeyChecking=yes", cmd_yes)
            self.assertIn("-F /dev/null" if os.name != "nt" else "-F none", cmd_yes)

            with self.assertRaises(MipmemError) as ctx_no:
                git_backend._build_git_ssh_command(key_path, strict_host_key_checking="no")
            self.assertEqual(ctx_no.exception.code, CLI_INVALID_ARGUMENT)

            win_sample_key = Path("/c/Users/example/key dir/id_test")
            win_quote_key = Path("/c/Users/example/bad'quote/id_test")
            with mock.patch("mipmem.sync.git_backend.os.name", "nt"):
                win_cmd = git_backend._build_git_ssh_command(
                    win_sample_key,
                    strict_host_key_checking="yes",
                    ignore_user_config=True,
                )
                self.assertIn("'/c/Users/example/key dir/id_test'", win_cmd)
                self.assertIn("-F none", win_cmd)
                with self.assertRaises(MipmemError) as ctx_quote:
                    git_backend._build_git_ssh_command(win_quote_key)
                self.assertEqual(ctx_quote.exception.code, SYNC_SSH_KEY_INVALID)

            polluted = {
                "GIT_SSH": "/usr/bin/bad-ssh",
                "SSH_ASKPASS": "/usr/bin/bad-askpass",
                "SSH_ASKPASS_REQUIRE": "force",
                "GIT_TERMINAL_PROMPT": "1",
            }
            with mock.patch.dict(os.environ, polluted, clear=False):
                env = git_backend._git_env(ssh_command=cmd)
            self.assertNotIn("GIT_SSH", env)
            self.assertNotIn("SSH_ASKPASS", env)
            self.assertEqual(env["SSH_ASKPASS_REQUIRE"], "never")
            self.assertEqual(env["GIT_TERMINAL_PROMPT"], "0")
            self.assertEqual(env["GIT_SSH_COMMAND"], cmd)

    def test_openssh_legacy_accept_new_diagnostic_guidance(self) -> None:
        raw_err = "command-line line 0: Unsupported option \"accept-new\""
        msg = git_backend._annotate_ssh_transport_error(
            raw_err,
            strict_host_key_checking="accept-new",
        )
        self.assertIn("sync.ssh_strict_host_key_checking", msg)
        self.assertIn("yes", msg)
        self.assertNotIn('= "no"', msg.lower())


class TestConfigAndCliSshKeyContract(unittest.TestCase):
    """Verify schema defaults, parser options, config validation, and SSOT unset."""

    def test_default_config_and_parser_contract(self) -> None:
        cfg = default_config()
        self.assertEqual(cfg["sync"]["ssh_key_path"], "")
        self.assertEqual(cfg["sync"]["ssh_strict_host_key_checking"], "accept-new")
        self.assertIs(cfg["sync"]["ssh_ignore_user_config"], False)

        parser = _build_parser()
        parsed = parser.parse_args(
            [
                "join",
                "git@example.com:org/vault.git",
                "--ssh-key",
                "/tmp/id_example",
                "--strict-host-key-checking",
                "yes",
            ]
        )
        self.assertEqual(parsed.ssh_key, "/tmp/id_example")
        self.assertEqual(parsed.strict_host_key_checking, "yes")

        with self.assertRaises(MipmemError) as ctx_bad_choice:
            parser.parse_args(
                [
                    "join",
                    "git@example.com:org/vault.git",
                    "--strict-host-key-checking",
                    "no",
                ]
            )
        self.assertEqual(ctx_bad_choice.exception.code, CLI_INVALID_ARGUMENT)

    def test_config_set_validates_ssh_settings_and_syncs_core_ssh_command(self) -> None:
        with tempfile.TemporaryDirectory() as tmp_dir:
            root = Path(tmp_dir)
            vault_dir = root / "vault"
            cache_dir = root / "cache"
            cfg_dir = root / "cfg"
            key_path = _write_dummy_key(root / "keys" / "id_host", 0o600)

            env = {
                "MIPMEM_VAULT_DIR": str(vault_dir),
                "MIPMEM_CACHE_DIR": str(cache_dir),
                "MIPMEM_CONFIG_DIR": str(cfg_dir),
            }
            init_vault(vault_dir, host_id="host-alpha")
            subprocess.run(["git", "-C", str(vault_dir), "init"], check=True, capture_output=True)
            cfg = default_config()
            cfg["core"]["host_id"] = "host-alpha"
            cfg["core"]["vault_path"] = str(vault_dir)
            cfg["sync"]["backend"] = "git"
            cfg["sync"]["vault_remote_url"] = "git@example.com:org/vault.git"
            save_config(cfg, cfg_dir / "config.toml")

            with mock.patch.dict(os.environ, env, clear=False):
                rc_bad = cli_main(
                    ["config", "set", "sync.ssh_strict_host_key_checking", "no", "--json"]
                )
                self.assertEqual(rc_bad, 1)

                rc_set = cli_main(
                    ["config", "set", "sync.ssh_key_path", str(key_path), "--json"]
                )
                self.assertEqual(rc_set, 0)

                get_cmd = subprocess.run(
                    ["git", "-C", str(vault_dir), "config", "--local", "--get", "core.sshCommand"],
                    capture_output=True,
                    text=True,
                    check=False,
                )
                self.assertEqual(get_cmd.returncode, 0)
                self.assertIn(str(key_path.resolve()), get_cmd.stdout)

                rc_clear = cli_main(["config", "set", "sync.ssh_key_path", "", "--json"])
                self.assertEqual(rc_clear, 0)

                unset_cmd = subprocess.run(
                    ["git", "-C", str(vault_dir), "config", "--local", "--get", "core.sshCommand"],
                    capture_output=True,
                    text=True,
                    check=False,
                )
                self.assertNotEqual(unset_cmd.returncode, 0)

    def test_rejects_ssh_key_paired_with_https_remote(self) -> None:
        with tempfile.TemporaryDirectory() as tmp_dir:
            root = Path(tmp_dir)
            key_path = _write_dummy_key(root / "id_test", 0o600)
            cfg = default_config()
            cfg["core"]["host_id"] = "host-alpha"
            cfg["core"]["vault_path"] = str(root / "vault")
            cfg["sync"]["backend"] = "git"
            cfg["sync"]["vault_remote_url"] = "https://example.com/org/vault.git"
            cfg["sync"]["ssh_key_path"] = str(key_path)

            with self.assertRaises(MipmemError) as ctx:
                resolve_sync_backend(cfg, vault_dir=root / "vault", cache_dir=root / "cache")
            self.assertEqual(ctx.exception.code, CLI_INVALID_ARGUMENT)

            with self.assertRaises(MipmemError) as ctx_join:
                git_backend.join_git_vault(
                    "https://example.com/org/vault.git",
                    vault_dir=root / "vault2",
                    cache_dir=root / "cache2",
                    config_file=root / "cfg2" / "config.toml",
                    host_id="host-alpha",
                    ssh_key_path=str(key_path),
                    skip_sync=True,
                )
            self.assertEqual(ctx_join.exception.code, CLI_INVALID_ARGUMENT)


class TestDetachedSyncFailureObservability(unittest.TestCase):
    """Verify detached Stop sync records sync_status.json and CP-SYN-01 on key errors."""

    def test_detached_sync_persists_status_and_log_on_resolve_failure(self) -> None:
        with tempfile.TemporaryDirectory() as tmp_dir:
            root = Path(tmp_dir)
            vault_dir = root / "vault"
            cache_dir = root / "cache"
            cfg_file = root / "cfg" / "config.toml"
            unsafe_key = _write_dummy_key(root / "keys" / "id_unsafe", 0o644)

            init_vault(vault_dir, host_id="host-alpha")
            cfg = default_config()
            cfg["core"]["host_id"] = "host-alpha"
            cfg["core"]["vault_path"] = str(vault_dir)
            cfg["sync"]["backend"] = "git"
            cfg["sync"]["vault_remote_url"] = "git@example.com:org/vault.git"
            cfg["sync"]["ssh_key_path"] = str(unsafe_key)
            save_config(cfg, cfg_file)

            env = {
                "MIPMEM_VAULT_DIR": str(vault_dir),
                "MIPMEM_CACHE_DIR": str(cache_dir),
                "MIPMEM_CONFIG_DIR": str(cfg_file.parent),
            }
            with mock.patch.dict(os.environ, env, clear=False):
                rc = cli_main(
                    ["sync", "--detached", "--vault", str(vault_dir), "--config", str(cfg_file)]
                )

            expected_code = (
                SYNC_SSH_KEY_PERMS_UNSAFE if os.name == "posix" else CLI_INVALID_ARGUMENT
            )
            if os.name == "posix":
                self.assertEqual(rc, 1)
                status = read_sync_status(cache_dir)
                assert status is not None
                self.assertFalse(status["ok"])
                self.assertEqual(status["error_code"], expected_code)

                log_lines = (cache_dir / "mipmem.log").read_text(encoding="utf-8").splitlines()
                events = [json.loads(line) for line in log_lines if CP_SYN_01 in line]
                self.assertTrue(events)
                last_ev = events[-1]
                self.assertEqual(last_ev["error_code"], expected_code)
                self.assertTrue(last_ev["details"]["ssh_key_isolated"])


@unittest.skipUnless(os.name == "posix", "Offline POSIX executable ssh shim E2E")
class TestOfflineFakeSshShimE2E(unittest.TestCase):
    """Verify full clone/sync/SSOT unset against a local bare repo using a fake ssh shim."""

    def test_join_ssh_key_sync_and_ssot_unset_offline_e2e(self) -> None:
        with tempfile.TemporaryDirectory() as tmp_dir:
            root = Path(tmp_dir)
            bare_repo = root / "remote-bare.git"
            seed_repo = root / "seed"
            shim_dir = root / "shim-bin"
            shim_log = root / "ssh-shim.jsonl"
            vault_dir = root / "vault-beta"
            cache_dir = root / "cache-beta"
            cfg_file = root / "cfg-beta" / "config.toml"
            key_a = _write_dummy_key(root / "keys" / "id_mipmem_a", 0o600)
            key_b = _write_dummy_key(root / "keys" / "id_mipmem_b", 0o600)

            subprocess.run(
                ["git", "init", "--bare", str(bare_repo)],
                check=True,
                capture_output=True,
            )
            subprocess.run(
                ["git", "-C", str(bare_repo), "symbolic-ref", "HEAD", "refs/heads/main"],
                check=True,
                capture_output=True,
            )
            seed_repo.mkdir()
            subprocess.run(["git", "-C", str(seed_repo), "init"], check=True, capture_output=True)
            subprocess.run(
                ["git", "-C", str(seed_repo), "checkout", "-b", "main"],
                check=True,
                capture_output=True,
            )
            (seed_repo / "README.md").write_text("# Seed Vault\n", encoding="utf-8")
            subprocess.run(["git", "-C", str(seed_repo), "add", "README.md"], check=True)
            subprocess.run(
                [
                    "git",
                    "-C",
                    str(seed_repo),
                    "-c",
                    "user.name=Seed",
                    "-c",
                    "user.email=seed@example.com",
                    "commit",
                    "-m",
                    "seed commit",
                ],
                check=True,
                capture_output=True,
            )
            subprocess.run(
                ["git", "-C", str(seed_repo), "remote", "add", "origin", str(bare_repo)],
                check=True,
            )
            subprocess.run(
                ["git", "-C", str(seed_repo), "push", "-u", "origin", "main"],
                check=True,
                capture_output=True,
            )

            shim_dir.mkdir()
            shim_script = shim_dir / "ssh"
            shim_script.write_text(
                "\n".join(
                    [
                        f"#!{sys.executable}",
                        "import json, os, subprocess, sys",
                        "log_file = os.environ['MIPMEM_FAKE_SSH_LOG']",
                        "with open(log_file, 'a', encoding='utf-8') as fh:",
                        "    fh.write(json.dumps({",
                        "        'argv': sys.argv[1:],",
                        "        'GIT_SSH_COMMAND': os.environ.get('GIT_SSH_COMMAND'),",
                        "        'GIT_SSH': os.environ.get('GIT_SSH'),",
                        "        'SSH_ASKPASS': os.environ.get('SSH_ASKPASS'),",
                        "        'SSH_ASKPASS_REQUIRE': os.environ.get('SSH_ASKPASS_REQUIRE'),",
                        "        'GIT_TERMINAL_PROMPT': os.environ.get('GIT_TERMINAL_PROMPT'),",
                        "    }) + '\\n')",
                        "cmd = sys.argv[-1]",
                        "ok_prefixes = ('git-upload-pack', 'git-receive-pack')",
                        "if not cmd.startswith(ok_prefixes):",
                        "    sys.stderr.write(f'unexpected ssh command: {cmd!r}\\n')",
                        "    raise SystemExit(2)",
                        "rc = subprocess.run(['/bin/sh', '-c', cmd], check=False).returncode",
                        "raise SystemExit(rc)",
                    ]
                )
                + "\n",
                encoding="utf-8",
            )
            os.chmod(shim_script, 0o755)

            ssh_remote = f"ssh://fake.local{bare_repo.as_posix()}"
            repo_src = str(Path(__file__).resolve().parents[1] / "src")
            sub_env = {
                **os.environ,
                "PATH": f"{shim_dir}{os.pathsep}{os.environ.get('PATH', '')}",
                "PYTHONPATH": repo_src,
                "MIPMEM_CACHE_DIR": str(cache_dir),
                "MIPMEM_VAULT_DIR": str(vault_dir),
                "MIPMEM_CONFIG_DIR": str(cfg_file.parent),
                "MIPMEM_FAKE_SSH_LOG": str(shim_log),
                "GIT_SSH": "/bin/false",
                "SSH_ASKPASS": "/bin/false",
            }
            join_proc = subprocess.run(
                [
                    sys.executable,
                    "-m",
                    "mipmem",
                    "join",
                    ssh_remote,
                    "--host",
                    "host-beta",
                    "--ssh-key",
                    str(key_a),
                    "--vault",
                    str(vault_dir),
                    "--config",
                    str(cfg_file),
                    "--json",
                ],
                env=sub_env,
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(join_proc.returncode, 0, msg=join_proc.stderr + join_proc.stdout)
            join_payload = json.loads(join_proc.stdout)
            self.assertTrue(join_payload["success"])
            self.assertTrue(join_payload["ssh_key_isolated"])

            saved = load_config(cfg_file)
            self.assertEqual(saved["sync"]["ssh_key_path"], str(key_a.resolve()))
            self.assertEqual(saved["sync"]["ssh_strict_host_key_checking"], "accept-new")

            git_ssh_cfg = subprocess.run(
                ["git", "-C", str(vault_dir), "config", "--local", "--get", "core.sshCommand"],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(git_ssh_cfg.returncode, 0)
            self.assertIn(str(key_a.resolve()), git_ssh_cfg.stdout)

            shim_entries = [
                json.loads(line)
                for line in shim_log.read_text(encoding="utf-8").splitlines()
                if line.strip()
            ]
            self.assertGreaterEqual(len(shim_entries), 1)
            for entry in shim_entries:
                argv = entry["argv"]
                self.assertIn("-i", argv)
                self.assertIn(str(key_a.resolve()), argv)
                self.assertIn("IdentitiesOnly=yes", argv)
                self.assertIn("BatchMode=yes", argv)
                self.assertIn("StrictHostKeyChecking=accept-new", argv)
                self.assertIsNone(entry["GIT_SSH"])
                self.assertIsNone(entry["SSH_ASKPASS"])
                self.assertEqual(entry["SSH_ASKPASS_REQUIRE"], "never")
                self.assertEqual(entry["GIT_TERMINAL_PROMPT"], "0")

            backend_b = git_backend.GitSyncBackend(
                vault_dir=vault_dir,
                cache_dir=cache_dir,
                remote_url=ssh_remote,
                host_id="host-beta",
                ssh_key_path=str(key_b),
            )
            backend_b._ensure_repo()
            updated_cfg = subprocess.run(
                ["git", "-C", str(vault_dir), "config", "--local", "--get", "core.sshCommand"],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(updated_cfg.returncode, 0)
            self.assertIn(str(key_b.resolve()), updated_cfg.stdout)

            backend_plain = git_backend.GitSyncBackend(
                vault_dir=vault_dir,
                cache_dir=cache_dir,
                remote_url=ssh_remote,
                host_id="host-beta",
                ssh_key_path=None,
            )
            backend_plain._ensure_repo()
            cleared_cfg = subprocess.run(
                ["git", "-C", str(vault_dir), "config", "--local", "--get", "core.sshCommand"],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertNotEqual(cleared_cfg.returncode, 0)


if __name__ == "__main__":
    unittest.main()
