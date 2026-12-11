"""Tests for the two-layer pre-write secret redactor and log scrubbing."""

from __future__ import annotations

import json
import os
from pathlib import Path
import tempfile
import unittest
from unittest import mock

from mipmem.config import default_config, load_config, save_config
from mipmem.core.diagnostics import (
    CLI_INVALID_ARGUMENT,
    MipmemError,
    RotatingJsonLogger,
    register_default_scrubber,
)
from mipmem.core import redactor
from mipmem.core.redactor import redact_text, redact_with_stats


class TestRedactor(unittest.TestCase):
    """Verify 8+ secret families, Markdown preservation, $HOME bounds, and CP-RED-01."""

    def setUp(self) -> None:
        self.addCleanup(register_default_scrubber, None)

    def test_redacts_all_secret_families_including_code_fences_and_tables(self) -> None:
        openai_key = "sk" + "-" + ("A" * 32)
        openai_proj = "sk" + "-proj-" + ("B" * 32)
        google_key = "AIza" + ("C" * 35)
        gh_pat = "ghp" + "_" + ("D" * 36)
        gh_fine = "github" + "_pat_" + ("E" * 28)
        gh_oauth = "gho" + "_" + ("F" * 36)
        aws_key = "AKIA" + ("G" * 16)
        jwt_tok = "eyJ" + ("a" * 12) + "." + "eyJ" + ("b" * 12) + "." + ("c" * 16)
        pem_hdr = "-----BEGIN " + "OPENSSH PRIVATE KEY-----"
        pem_ftr = "-----END " + "OPENSSH PRIVATE KEY-----"
        pem_block = f"{pem_hdr}\nb3BlbnNzaC1rZXktdjE=\nline2secret\n{pem_ftr}"
        db_uri = "postgresql://dbuser:" + "s3cr3tPass" + "@db.example.com:5432/prod"

        sample = (
            "# Secrets Note\n\n"
            "| Service | Value |\n"
            "| :--- | :--- |\n"
            f"| OpenAI | `{openai_key}` |\n"
            f"| ProjectKey | {openai_proj} |\n"
            f"| Google | {google_key} |\n"
            f"| Database | {db_uri} |\n\n"
            "```python\n"
            f'GH_PAT = "{gh_pat}"\n'
            f'GH_FINE = "{gh_fine}"\n'
            f'GH_OAUTH = "{gh_oauth}"\n'
            f'AWS_ID = "{aws_key}"\n'
            f'JWT = "{jwt_tok}"\n'
            "```\n\n"
            "```pem\n"
            f"{pem_block}\n"
            "```\n"
        )

        with tempfile.TemporaryDirectory() as tmp_dir:
            logger = RotatingJsonLogger(log_path=Path(tmp_dir) / "mipmem.log")
            result = redact_with_stats(sample, home_dir=Path("/home/alice"))
            self.assertGreaterEqual(result.total_secrets, 10)

            cleaned = redact_text(sample, home_dir=Path("/home/alice"), logger=logger)
            for raw_secret in (
                openai_key,
                openai_proj,
                google_key,
                gh_pat,
                gh_fine,
                gh_oauth,
                aws_key,
                jwt_tok,
                "b3BlbnNzaC1rZXktdjE=",
                "s3cr3tPass",
            ):
                self.assertNotIn(raw_secret, cleaned)

            # Markdown fence and table integrity preserved.
            self.assertIn("```python\n", cleaned)
            self.assertIn("```pem\n", cleaned)
            self.assertEqual(cleaned.count("```"), sample.count("```"))
            self.assertEqual(cleaned.count("|"), sample.count("|"))
            expected_uri = (
                "postgresql://dbuser:[REDACTED:URI_PASSWORD]@db.example.com:5432/prod"
            )
            self.assertIn(expected_uri, cleaned)
            self.assertEqual(
                redact_text(cleaned, home_dir=Path("/home/alice"), logger=logger),
                cleaned,
            )

    def test_home_path_boundary_normalization(self) -> None:
        text_alice = (
            "Read /home/alice/project/file.py and /home/alice\n"
            "Keep /home/alicex/project/file.py intact\n"
        )
        redacted_alice = redact_text(text_alice, home_dir=Path("/home/alice"))
        self.assertIn("~/project/file.py", redacted_alice)
        self.assertIn("and ~\n", redacted_alice)
        self.assertIn("/home/alicex/project/file.py", redacted_alice)

        with tempfile.TemporaryDirectory() as tmp_dir:
            short_home = Path(tmp_dir) / "an"
            sibling_home = Path(tmp_dir) / "anna" / "repo"
            sample = f"A={short_home}/cfg B={sibling_home}/src C={short_home}"
            redacted_short = redact_text(sample, home_dir=short_home)
            self.assertIn("A=~/cfg", redacted_short)
            self.assertIn(f"B={sibling_home}/src", redacted_short)
            self.assertIn("C=~", redacted_short)

    def test_cp_red_01_logging_only_on_secret_match(self) -> None:
        gh_pat = "ghp" + "_" + ("Z" * 36)
        with tempfile.TemporaryDirectory() as tmp_dir:
            log_file = Path(tmp_dir) / "mipmem.log"
            logger = RotatingJsonLogger(log_path=log_file)

            clean_out = redact_text(
                "Nothing secret in /home/alice/notes.md",
                home_dir=Path("/home/alice"),
                logger=logger,
            )
            self.assertIn("~/notes.md", clean_out)
            self.assertFalse(log_file.exists())

            secret_out = redact_text(
                f"token={gh_pat}",
                home_dir=Path("/home/alice"),
                logger=logger,
            )
            self.assertNotIn(gh_pat, secret_out)
            self.assertTrue(log_file.exists())

            entries = [
                json.loads(line)
                for line in log_file.read_text(encoding="utf-8").splitlines()
            ]
            self.assertEqual(len(entries), 1)
            self.assertEqual(entries[0]["event"], "CP-RED-01")
            self.assertEqual(entries[0]["component"], "redactor")
            counts = entries[0]["details"]["redacted_counts"]
            self.assertEqual(counts.get("GITHUB_PAT"), 1)
            self.assertNotIn(gh_pat, log_file.read_text(encoding="utf-8"))

    def test_diagnostics_default_scrubber_stops_secret_in_logs_without_recursion(self) -> None:
        api_key = "sk" + "-" + ("Q" * 32)
        with tempfile.TemporaryDirectory() as tmp_dir:
            cache_dir = Path(tmp_dir) / "cache"
            logger = RotatingJsonLogger()
            with mock.patch.dict(
                os.environ,
                {"MIPMEM_CACHE_DIR": str(cache_dir)},
                clear=False,
            ):
                logger.log_event("INFO", "test", "EVT-1", details={"leaked": api_key})

            raw_log = (cache_dir / "mipmem.log").read_text(encoding="utf-8")
            self.assertNotIn(api_key, raw_log)
            self.assertIn("[REDACTED:OPENAI_KEY]", raw_log)
            self.assertEqual(len(raw_log.splitlines()), 1)

    def test_word_boundary_prevents_slug_false_positives_and_catches_real_keys(self) -> None:
        clean_slugs = (
            "2026-11-10_disk" + "-cleanup-guide_1d3f0c67 "
            + "ask" + "-question-about-architecture-12345678 "
            + "task" + "-runner-bootstrap-configuration-9999"
        )
        slug_res = redact_with_stats(clean_slugs, home_dir=Path("/home/alice"))
        self.assertEqual(slug_res.text, clean_slugs)
        self.assertEqual(slug_res.total_secrets, 0)
        self.assertEqual(slug_res.redacted_counts, {})

        openai_key = "sk" + "-" + ("A" * 28)
        openai_proj = "sk" + "-proj-" + ("B" * 28)
        google_key = "AIza" + ("C" * 35)
        aws_key = "AKIA" + ("D" * 16)
        gh_pat = "ghp" + "_" + ("E" * 30)
        gh_fine = "github" + "_pat_" + ("F" * 24)
        gh_oauth = "gho" + "_" + ("G" * 30)
        jwt_tok = "eyJ" + ("a" * 10) + ".eyJ" + ("b" * 10) + "." + ("c" * 12)

        real_samples = [
            openai_key,
            f"OPENAI_API_KEY={openai_key}",
            f"key:{openai_proj}",
            f'"{openai_key}"',
            f"'{openai_proj}'",
            f"bearer {jwt_tok}",
            f"path/{google_key}",
            f"prefix_{aws_key}",
            f"TOKEN={gh_pat}",
            f"FINE={gh_fine}",
            f"OAUTH={gh_oauth}",
        ]
        joined = "\n".join(real_samples)
        redacted = redact_with_stats(joined, home_dir=Path("/home/alice"))
        self.assertGreaterEqual(redacted.total_secrets, 11)
        for secret in (
            openai_key,
            openai_proj,
            google_key,
            aws_key,
            gh_pat,
            gh_fine,
            gh_oauth,
            jwt_tok,
        ):
            self.assertNotIn(secret, redacted.text)

    def test_custom_redactor_bounds_order_and_zero_recursion(self) -> None:
        self.addCleanup(redactor.reset_custom_redactor)
        self.addCleanup(register_default_scrubber, None)

        rules = redactor.configure_custom_redactor(
            extra_prefixes=("mycorp_tok_",),
            extra_literals=("project-codename-alpha",),
        )
        self.assertEqual(rules.extra_prefixes, ("mycorp_tok_",))
        self.assertEqual(rules.extra_literals, ("project-codename-alpha",))

        custom_token = "mycorp_tok_" + "X1Y2Z3W4"
        openai_key = "sk" + "-" + ("P" * 28)
        sample = f"built={openai_key} custom={custom_token} lit=project-codename-alpha"
        res = redact_with_stats(sample, home_dir=Path("/tmp/example_home"))
        self.assertNotIn(openai_key, res.text)
        self.assertNotIn(custom_token, res.text)
        self.assertNotIn("project-codename-alpha", res.text)
        self.assertIn("[REDACTED:OPENAI_KEY]", res.text)
        self.assertIn("[REDACTED:CUSTOM_PREFIX]", res.text)
        self.assertIn("[REDACTED:CUSTOM_LITERAL]", res.text)
        self.assertEqual(res.redacted_counts.get("OPENAI_KEY"), 1)
        self.assertEqual(res.redacted_counts.get("CUSTOM_PREFIX"), 1)
        self.assertEqual(res.redacted_counts.get("CUSTOM_LITERAL"), 1)

        # Validation bounds: >32 prefixes, invalid regex chars, >64 literals, short/blank literal.
        with self.assertRaises(MipmemError) as ctx_pcount:
            redactor.configure_custom_redactor(
                extra_prefixes=[f"pfx_{i:02d}" for i in range(33)]
            )
        self.assertEqual(ctx_pcount.exception.code, CLI_INVALID_ARGUMENT)

        with self.assertRaises(MipmemError) as ctx_pre:
            redactor.configure_custom_redactor(extra_prefixes=["(evil.*)+"])
        self.assertEqual(ctx_pre.exception.code, CLI_INVALID_ARGUMENT)

        with self.assertRaises(MipmemError) as ctx_lcount:
            redactor.configure_custom_redactor(
                extra_literals=[f"literal-{i:03d}" for i in range(65)]
            )
        self.assertEqual(ctx_lcount.exception.code, CLI_INVALID_ARGUMENT)

        for bad_lit in ("short", "      ", "\t\n  \r  "):
            with self.assertRaises(MipmemError) as ctx_lit:
                redactor.configure_custom_redactor(extra_literals=[bad_lit])
            self.assertEqual(ctx_lit.exception.code, CLI_INVALID_ARGUMENT)

        # Zero recursion when load_config emits CP-CFG-01 while custom literal is active
        with tempfile.TemporaryDirectory() as tmp_dir:
            base = Path(tmp_dir)
            cfg_file = base / "config.toml"
            cache_dir = base / "cache"
            cfg = default_config()
            save_config(cfg, cfg_file)
            redactor.configure_custom_redactor(extra_literals=("local_only", "mycorp-secret-7"))
            with (
                mock.patch.dict(os.environ, {"MIPMEM_CACHE_DIR": str(cache_dir)}, clear=False),
                mock.patch.object(
                    redactor,
                    "configure_custom_redactor",
                    side_effect=AssertionError("redact must never reload config"),
                ),
            ):
                loaded = load_config(cfg_file)
                self.assertEqual(loaded["sync"]["backend"], "none")

    def test_leaf_only_json_redaction_preserves_schema_keys_for_literals_and_logs(self) -> None:
        self.addCleanup(redactor.reset_custom_redactor)
        self.addCleanup(register_default_scrubber, None)
        redactor.configure_custom_redactor(extra_literals=("event_id", "status", "payload"))

        record = {
            "event_id": "evt-status-payload-123",
            "status": "ok",
            "payload": {"status": "running event_id=9", "nested": ["payload", "keep-clean"]},
        }
        scrubbed = redactor.redact_json_values(record)
        self.assertIn("event_id", scrubbed)
        self.assertIn("status", scrubbed)
        self.assertIn("payload", scrubbed)
        self.assertEqual(scrubbed["payload"]["status"], "running [REDACTED:CUSTOM_LITERAL]=9")

        with tempfile.TemporaryDirectory() as tmp_dir:
            log_file = Path(tmp_dir) / "mipmem.log"
            logger = RotatingJsonLogger(log_path=log_file)
            logger.log_event(
                "INFO",
                "test",
                "CP-RED-01",
                details={"status": "status", "payload": "payload"},
            )
            raw_line = log_file.read_text(encoding="utf-8").strip()
            parsed = json.loads(raw_line)
            self.assertIn("event", parsed)
            self.assertEqual(parsed["details"]["status"], "[REDACTED:CUSTOM_LITERAL]")
            self.assertEqual(parsed["details"]["payload"], "[REDACTED:CUSTOM_LITERAL]")


if __name__ == "__main__":
    unittest.main()
