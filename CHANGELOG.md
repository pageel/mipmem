# Changelog

<!-- ⚠️ SOURCE-VERIFIED — Cross-referenced with src/mipmem/, plugin.json, hooks.json, mcp_config.json, scripts/, .github/workflows/ on 2026-12-11 -->

All notable changes to `mipmem` will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [1.2.0] - 2026-12-11

### Added

- **Per-Host `--ssh-key` Isolation & Remote URL Allowlist (`sync/git_backend.py`, `sync/base.py`, `cli_commands.py`, `config.py`):**
  - Added `[sync].ssh_key_path`, `ssh_strict_host_key_checking` (`"accept-new"` | `"yes"`), and `ssh_ignore_user_config` alongside `--ssh-key <path>` on `mipmem join` and `mipmem sync` (persisting per-host `sync.ssh_key_path` when supplied to `join`).
  - Implemented `validate_git_remote_url()` strict remote scheme allowlist (`git@host:...`, `ssh://`, `https://`, `http://`, or local filesystem path/bare repo; rejecting `ext::`, control characters, whitespace, and leading `-` option injection), POSIX `0o077` key permission & location checks (`validate_ssh_key_path()`), `_build_git_ssh_command()` (`BatchMode=yes`, `IdentitiesOnly=yes`, optional `-F /dev/null`, strict single-quoted `.as_posix()` path), `_git_env()` stripping `GIT_SSH`/`GIT_SSH_COMMAND`/`SSH_ASKPASS`/`SSH_ASKPASS_REQUIRE`, and `_ensure_repo()` SSOT sync/unset of repository-local `core.sshCommand`.
  - Extended detached sync (`MP7`) with `sync_status.json` error persistence (`CP-SYN-01`) and offline fake-`ssh` shim E2E tests (`tests/test_ssh_key_sync.py`); added `S6_ERROR_CODES` (`SYNC_SSH_KEY_INVALID`, `SYNC_SSH_KEY_PERMS_UNSAFE`, `SECURITY_AUDIT_FAILED`) raising `ALL_ERROR_CODES` from `27` to `30`.
- **6-Layer Read-Only Security Audit (`core/security_audit.py`, `cli_commands.py`):**
  - Added `run_security_audit()` (`mipmem health --security [--json]`) auditing layers `S1–S6` (SSH private key permissions & vault-containment check, `config.toml` / `vault_dir` POSIX modes with `0755` vault-dir false-positive immunity, `apps.d` ownership/perms reusing `subapps.py`, remote URL & `core.sshCommand` parity, bounded plaintext secret scan skipping `.git/`/`.cache/`/symlinks/`> 2 MiB`, and `[redactor]` rule validity), scrubbing `$HOME` to `~` and returning `SECURITY_AUDIT_FAILED` iff `critical > 0` while keeping `cli.py` fast-path `< 25ms`.
- **Zero-IO Custom `[redactor]`, Leaf-Only JSON Scrubbing & `/mem config` Security Boundary (`core/redactor.py`, `core/vault.py`, `core/diagnostics.py`, `adapters/slash_mem.py`, `adapters/hook_io.py`, `mcp/server.py`, `config.py`, `cli_commands.py`):**
  - Added `configure_custom_redactor()` / `configure_custom_redactor_from_config()` (`<= 32` escaped linear $O(n)$ `extra_prefixes`, `<= 64` `extra_literals` of length `>= 6`, zero disk I/O, built-in patterns run first) configured once after `load_config()` across CLI, Hook, Slash, and MCP entrypoints (`MP8`).
  - Added `redact_json_values()` to `core/vault.py` (`append_mutation_event()`) and `core/diagnostics.py` (`RotatingJsonLogger.log_event()`) to scrub only leaf string values prior to `json.dumps()` without corrupting JSON schema keys (`MP8`).

### Security

- **In-Chat Config Boundary & Secret Masking (`config.py`, `cli_commands.py`, `adapters/slash_mem.py`):**
  - Added `mask_sensitive_config()` masking `redactor.extra_literals` and embedded URL credentials by default in both `mipmem config show` and `/mem config show|get`, with terminal-only `--reveal` opt-in.
  - Blocked interactive chat `/mem config show --reveal` and `/mem config set` mutations on `IN_CHAT_LOCKED_CONFIG_KEYS` (`sync.ssh_key_path`, `sync.ssh_strict_host_key_checking`, `sync.ssh_ignore_user_config`, `redactor.*`) with `SLASH_COMMAND_INVALID` to mitigate prompt-injection downgrade and secret-reflection attacks (`MP8`).

## [1.1.3] - 2026-11-28

### Fixed

- **`BUG-07` Antigravity `proto_utils.go:34` `metadata` Panic Workaround & `0`-Token Slash Restore (`adapters/hook_io.py`):**
  - Updated `render_user_markdown_response()` to emit `{"injectSteps": [{"errorMessage": {"userMessage": ...}}], "terminationBehavior": "terminate"}` by default (avoiding the Antigravity Go runtime `utils.scrubMessage()` panic when inspecting string values inside `systemMessage.metadata`), restoring immediate `0`-LLM-token `/mem` and `/mipmem:mem` command termination on both Antigravity CLI and IDE.
  - Added `_colorize_for_cli()` to inject ANSI resets and readable semantic colors when `surface == "cli"` (preventing solid red TUI text) while keeping `ide` and `generic` outputs as clean plain Markdown; passed `surface=surface` from `handle_pre_invocation()`.
  - Preserved opt-in `MIPMEM_HOOK_USE_USER_MARKDOWN=1` (and `use_user_markdown=True`) to restore `systemMessage.metadata.user_markdown` once the upstream runtime fixes `metadata` map scrubbing.
- **`plugin.json` `suggestedPrompts` Cap (`plugin.json`, `adapters/plugin_manifest.py`):**
  - Trimmed `suggestedPrompts` in `plugin.json` from `4` to `3` entries (`"/mem status"`, `"/mem bs list"`, `"/mem handoff"`) to eliminate Antigravity `plugins.go:439` truncation warnings, and enforced `<= 3` entries in `validate_plugin_bundle()`.

## [1.1.2] - 2026-11-27

### Fixed

- **`BUG-05` 0-Indexed `PreInvocation` Hook Gating (`cli.py`, `adapters/hook_io.py`):**
  - Updated `_fast_flat_skip()` in `src/mipmem/cli.py` and `handle_pre_invocation()` / `_safe_invocation_num()` in `src/mipmem/adapters/hook_io.py` to treat `invocationNum == 0` as the first model step of each user turn (with missing/malformed values defaulting to `0`) and fast-skip any nonzero `invocationNum` (`!= 0`), preventing follow-up tool loops from re-running L1 recall while fixing step-1 `/` interception and topic-shift recall.
  - Hardened `_fast_flat_skip()` JSON key detection with a delimiter check (`pos > 0 and compact[pos - 1] in "{,"`) so string values containing `"invocationNum":1` do not trigger false fast-skips without importing `json`, `re`, or `sqlite3`.
- **`BUG-06` Plugin-Qualified `/mipmem:mem` Prefix Interception (`adapters/hook_io.py`, `adapters/slash_mem.py`, `adapters/agy_ide.py`):**
  - Consolidated `SLASH_MEM_PREFIXES` (`"/mipmem:mem"`, `"/mem"`) and `is_slash_mem_command()` across hook routing, slash-command stripping, and IDE title extraction so plugin-qualified `/mipmem:mem ...` commands execute cleanly at `0` LLM tokens (`terminationBehavior: "terminate"`, `metadata.user_markdown`) at `invocationNum == 0`.
- **`CP-HK-01` Hook Diagnostic Telemetry (`adapters/hook_io.py`):**
  - Added `invocation_num` to `details_extra` on `slash_mem` and `injected_l1` `CP-HK-01` checkpoint logs to match `skipped_fast` observability.

### Added

- **Automated Docs/Changelog Version-Drift Gate (`scripts/verify_release.py`):**
  - Added `_audit_docs_versions()` to verify `README.md` / `README.vi.md` versioned headings and Repository Layout manifest entries alongside the top `CHANGELOG.md` heading against `pyproject.toml`, while ignoring historical references such as `v1.0.x` and `v2.2`.

## [1.1.1] - 2026-11-26

### Fixed

- **`mipmem init` & `--refresh-guide` Existing `host_id` Preservation (`cli_commands.py`):**
  - Updated `_handle_init()` to load an existing `config.toml` before calling `init_vault()` and preserve a valid configured `core.host_id` whenever `--host` is omitted (preventing `mipmem init --refresh-guide` or re-running `mipmem init` from overwriting a custom `host_id` with `default_host_id()` or creating a spurious `hosts/<default>/` shard).
  - Preserved explicit `--host <id>` overrides and `default_host_id()` fallback on fresh environments without an existing `config.toml`; added isolated 4-scenario regression tests in `tests/test_cli.py`.

## [1.1.0] - 2026-11-26

### Added

- **Self-Describing Private Vault Guides (`core/vault.py`, `sync/git_backend.py`):**
  - Added host-agnostic, English-first constants `DEFAULT_VAULT_AGENTS_MD` and `DEFAULT_VAULT_README_MD` plus `ensure_vault_onboarding_guides()` (`write-if-missing` inside `init_vault()`, explicit override via `mipmem init --refresh-guide`), including a **Safety Guard** requiring explicit user confirmation before installs or shell RC edits and logging `CP-VLT-01`.
  - Updated `GitSyncBackend._stage_and_commit_single_writer()` to stage root `AGENTS.md` and `README.md` when created or refreshed locally without silently overwriting them during `mipmem sync`.
- **One-Line Conflict-Safe Multi-Host Onboarding CLI (`mipmem join <vault_remote_url>`):**
  - Added `validate_git_remote_url()` (blocking empty strings, placeholders, control characters, and leading `-` CLI flag injection) and `join_git_vault()` in `src/mipmem/sync/git_backend.py` using `shell=False`, `GIT_TERMINAL_PROMPT=0`, `--`, and `core.filemode=false`, handling empty unborn remotes cleanly, rebuilding `.cache/global_fts.db`, and logging `CP-SYN-01` (`direction: "join"`).
  - Enforced `JOIN_VAULT_OCCUPIED` (blocking occupied non-matching directories) and `JOIN_HOST_CONFLICT` (scanning `hosts/*/` to prevent duplicate host writes unless `--adopt-host` is explicitly passed); registered lazy `mipmem join` subcommand in `src/mipmem/cli_commands.py` (`--host`, `--adopt-host`, `--locale`, `--no-sync-on-stop`, `--skip-sync`, `--vault`, `--config`, `--json`) while keeping `cli.py` fast-path untouched.
  - Extended `core/diagnostics.py` with `S5_ERROR_CODES` (`JOIN_HOST_CONFLICT`, `JOIN_VAULT_OCCUPIED`, raising `ALL_ERROR_CODES` from `25` to `27`).

### Fixed

- **`BUG-02` Redactor Word-Boundary & Legacy `bs_id` Auto-Heal (`core/redactor.py`, `core/brainstorms.py`):**
  - Added `(?<![A-Za-z0-9])` lookbehind guards to `_TOKEN_RULES` (preventing false-positive `OPENAI_KEY` redaction on compound identifiers such as `disk-...` while preserving 100% real token redaction).
  - Added read-only in-memory `bs_id` auto-heal in `_build_shard_from_disk()` falling back to `md_path.stem` when legacy `.meta.json` files contain invalid or redacted IDs without mutating foreign host shards (`MP5`).
- **`BUG-03` Antigravity IDE Envelope Wrapper Stripping (`adapters/agy_ide.py`):**
  - Added `_strip_ide_prompt_wrappers()` in `_extract_user_text()` to strip root-level `<USER_REQUEST>...</USER_REQUEST>` and trailing `<ADDITIONAL_METADATA>...</ADDITIONAL_METADATA>` envelopes cleanly while leaving prose and fenced code blocks intact.

## [1.0.1] - 2026-11-25

### Fixed

- Added `--config <path>` support to `mipmem sync` in `src/mipmem/cli_commands.py` and propagated custom configuration overrides through `_resolve_active_paths()` and `_resolve_host_and_locale()`, resolving the detached `Stop`-hook background sync failure (`unrecognized arguments: --config ...`) and returning `CLI_INVALID_ARGUMENT` when a custom `--config` path is missing or a symlink.
- Added redacted `CP-SYN-01` error logging (`direction: "detached_cli"`) in `dispatch_full_cli()` (`_log_detached_cli_error()`) so `--detached` background worker failures prior to `backend.sync()` are persisted to `<cache_dir>/mipmem.log` instead of failing silently under `DEVNULL`.

### Added

- Added `--if-configured` flag to `mipmem sync` returning exit code `0` (`skipped: true`) when the vault is uninitialized or `[sync].backend = "none"`, enabling safe shell wrappers and automation hooks.
- Added caller-parser contract verification (`_build_detached_sync_argv()` against `_build_parser().parse_args()`) and non-mocked `subprocess` E2E tests for bare Git and Folder detached sync (`tests/test_sync.py`, `tests/test_cli.py`).
- Documented the portable Linux Bash/Zsh `agy()` exit-flush wrapper (`timeout --signal=INT 20`, `--if-configured`, exit-code preservation, and `auto_sync_on_stop = true` vs `false` modes) in `README.md` and `README.vi.md`.

## [1.0.0] - 2026-11-25

### Added

- **Per-Host Private Sub-Apps Drop-In Contract (`mipmem.core.subapps`):**
  - Added validated per-host telemetry reader (`load_subapp_telemetry()`) supporting `detail_file` (with legacy `detail_path` fallback) and strict `Path.resolve().is_relative_to(host_dir)` anti-traversal guards.
  - Added token-budgeted `L0 Radar` presenter (`format_l0_telemetry_lines()`) and unified fleet aggregator (`build_fleet_status()`, `format_fleet_markdown()`), surfacing real telemetry and cached sync alerts across `L0`, `/mem fleet`, `mipmem fleet --json`, and `mem_fleet_status()`.
  - Added RCE-safe local `apps.d` command delegator (`discover_app_delegates()`, `run_app_delegate()`) reading strictly from `<config_dir>/apps.d/*.json`, refusing Vault-embedded configs, untrusted UIDs, and `0o022` permissions, enforcing `shell=False` and `timeout_sec <= 15s`, redacting outputs, and blocking collisions with core `/mem` subcommands (`CP-SUB-01`).
- **Multi-Host Conflict-Free Vault Sync (`mipmem.sync`):**
  - Added lightweight `sync` package marker, `SyncBackend` `Protocol`, `SyncResult`, `[sync].folder_path` config key (backward-compatible), exclusive `fcntl.flock` helper (`acquire_sync_lock()`), and atomic `<cache_dir>/sync_status.json` telemetry store in `src/mipmem/sync/base.py`.
  - Added conflict-free `GitSyncBackend` (`src/mipmem/sync/git_backend.py`) with `GIT_TERMINAL_PROMPT=0`, single-writer staging, `git pull --rebase --autostash`, automatic `git rebase --abort` + `SYNC_CONFLICT_DETECTED` alert persistence, and detached `Stop`-hook background sync worker (`spawn_detached_sync()`, `0ms` UI wait).
  - Added single-writer `FolderSyncBackend` (`src/mipmem/sync/folder_backend.py`) for Syncthing and shared local directories with nested-vault and symlink-escape guards (`CP-SYN-01`), plus `/mem sync` in `adapters/slash_mem.py`.
- **Opt-In Atomic Self-Update, Lazy CLI Subcommands & Clean-Room/Release Auditors:**
  - Added install-mode detector (`zipapp`, `uv`, `pipx`, `pip`, `plugin`, `git-dev`), HTTPS allowlist guard to `pageel/mipmem` GitHub Releases, `SHA256SUMS` verifier, `ZipFile.testzip()` + pre-swap `health --json` smoke check, and atomic `os.replace()` updater (`src/mipmem/core/updater.py::run_self_update`, `CP-UPD-01`).
  - Added lazy CLI subcommands `fleet`, `sync`, and `self-update` plus expanded `health --deep` diagnostics (`sync_backend`, `last_sync_status`, `subapp_delegates_count`) in `src/mipmem/cli_commands.py` while keeping fast-path `cli.py` `< 25ms`.
  - Extended `scripts/check_cleanroom.py` with `scan_git_history()` (`--git-history`) and `.whl`/`.tar.gz` dist scanning (`--dist-dir`), and added `scripts/verify_release.py` (`validate_release_readiness()`).
- **Dual-Channel `v1.0.0` Packaging, OIDC Workflows & Bilingual Docs:**
  - Updated `pyproject.toml` (`version = "1.0.0"`, `Pageel Contributors` zero-PII metadata, `keywords`, `classifiers`, `[project.urls]`), `src/mipmem/__init__.py`, `plugin.json`, and rebuilt deterministic `bin/mipmem.pyz` (`100755`).
  - Added `.github/workflows/release.yml` (GitHub Release provenance attestation + `SHA256SUMS` + PyPI OIDC Trusted Publishing with PEP 740 attestations and zero static tokens) and upgraded `.github/workflows/ci.yml` (`src/mipmem/sync/*.py`, `verify_release.py`, and automatic `macos-latest` smoke runs for public repos).
  - Added Vietnamese companion guide `README.vi.md` and updated `README.md` with all 4 `v1.0.0` install channels, Sub-Apps, Sync, and opt-in self-update workflows.
  - Extended `core/diagnostics.py` with `S4_ERROR_CODES` (`7` codes, total `25`) and `CP-SUB-01` / `CP-SYN-01` / `CP-UPD-01`.

## [0.3.0] - 2026-11-22

### Added

- **Dual Antigravity CLI/IDE Transcript Adapters (`mipmem.adapters`):**
  - Added `NormalizedConversation`, `TranscriptAdapter` `Protocol`, and `detect_surface_from_path()` (`cli` | `ide` | `generic`) in `src/mipmem/adapters/base.py`.
  - Added read-only Antigravity CLI SQLite harvester (`src/mipmem/adapters/agy_cli.py::extract_cli_conversation`) opening `conversation_summaries.db` strictly with `mode=ro` (`timeout=2.0`), filtering subagents (`nesting_depth > 0` or non-empty `parent_conversation_id`), supporting JSONL fallback, and logging `CP-ADP-01`.
  - Added Antigravity IDE JSONL harvester (`src/mipmem/adapters/agy_ide.py::extract_ide_conversation`) extracting `USER_INPUT`, `PLANNER_RESPONSE`, and `edited_files`/`touched_files`, lazily expanding steps with `truncated_fields` from `transcript_full.jsonl`, tolerating corrupted JSON lines, and intentionally skipping `artifactDirectoryPath` auto-scans.
- **Unified `user_markdown` Hook Engine, `/mem` Dispatcher & Fast Hook Router:**
  - Added `render_user_markdown_response()`, `render_system_injection()`, bounded `4 MB` stdin reader, and fail-open `run_hook_safe()` in `src/mipmem/adapters/hook_io.py` (`CP-HK-01`).
  - Added shell-free local `/mem` command dispatcher (`src/mipmem/adapters/slash_mem.py::dispatch_slash_mem`) supporting `help`, `status`, `recall`, `list`, `bs [list|save|view|status]`, `config [show|get|set]`, and `handoff` with surface-aware GFM table widths and safe UTF-8 file guards (`<= 2 MB`, non-symlink, non-binary).
  - Added `handle_session_start()` (`L0 <= 300` on `active`, `{}` on `passive`/`disabled`), `handle_pre_invocation()` (0-LLM-token `/mem` intercept via `metadata.user_markdown` + `terminationBehavior: "terminate"` on both CLI & IDE; active-only `L1 <= 450` Topic-Shift/Intent Gate), and `handle_stop()` (skipping `TERMINAL_CUSTOM_HOOK`, `continuationActive`, `disabled`, and subagents; redacting secrets; idempotent session writes; `PRIMARY_WORK` `latest_handoff.md` updates; incremental FTS5 sync).
  - Added sub-25ms fast hook router (`src/mipmem/cli.py::_fast_hook_dispatch`) bypassing `argparse`/`json`/`sqlite3` on no-op hook skips while keeping `_fast_health()` untouched.
- **Universal Local Memory MCP Server (`mipmem mcp`):**
  - Added stdlib JSON-RPC 2.0 transport (`src/mipmem/mcp/server.py::StdioJsonRpcTransport` & `run_mcp_server`) auto-detecting both `NDJSON` and `Content-Length` stdio framing with a `4 MB` message cap, standard `-32700/-32600/-32601/-32602/-32603` error codes, and strict `stdout` purity (`CP-MCP-01`).
  - Added 6 lazy local MCP tools (`src/mipmem/mcp/tools.py::McpToolRegistry`): `mem_recall`, `mem_bs_list`, `mem_bs_slice`, `mem_bs_save` (inline content or user-confirmed `file_path` with safety guards + redaction), `mem_handoff`, and `mem_fleet_status` (`subapp_telemetry: []`), wired via `mipmem mcp` in `cli_commands.py`.
- **Isolated Native Antigravity Plugin Bundle & CI Validation:**
  - Added Native Antigravity Plugin root files (`plugin.json`, flat-array `hooks.json`, relative `mcp_config.json`, plain-Markdown `rules/AGENTS.md` enforcing opt-in artifact capture confirmation, and `skills/mem/SKILL.md`) plus automated validator (`src/mipmem/adapters/plugin_manifest.py::validate_plugin_bundle`).
  - Extended `core/diagnostics.py` with `S3_ERROR_CODES` (`7` codes, total `18`) and `CP-HK-01` / `CP-ADP-01` / `CP-MCP-01`; updated `.github/workflows/ci.yml` to compile-check `adapters/` & `mcp/` and enforce `assert_valid_plugin_bundle()`.

## [0.2.0] - 2026-11-20

### Added

- **Bilingual i18n Lexicons & Vietnamese `đ/Đ` FTS5 Folding (`mipmem.i18n`):**
  - Added `LocaleLexicon` registry (`get_lexicon("en"|"vi")`), anchor token extraction, adjacent bigram builder, and bilingual intent/brainstorm cues (`src/mipmem/i18n/{__init__,en,vi}.py`).
  - Added `fold_vietnamese_d()` (`NFC` + `đ→d`, `Đ→D`) and `normalize_vi_text()` so unaccented Vietnamese queries (`"da may"`, `"dong bo"`, `"dinh tuyen"`) match accurately on SQLite FTS5 `unicode61 remove_diacritics 2` while preserving accented display text in metadata tables.
- **Canonical Sessions, Dual-Anchor Salience & Cross-Host Workstreams:**
  - Added Canonical Session Markdown Frontmatter `v1` parser/formatter (`mipmem.core.sessions`) with agent-agnostic `surface` values (`cli|ide|mcp|generic`), backward-compatible plain-Markdown fallback for migrated `v2` sessions, and redacted atomic writes via `vault.py`.
  - Added Dual-Anchor Salience scorer (`mipmem.core.salience.score_session_salience`) separating `PRIMARY_WORK` vs `UTILITY_MICRO` with an anti-abuse `+25` Brainstorm Bonus.
  - Added deterministic cross-host Workstream auto-threading (`mipmem.core.workstreams.thread_workstreams`) using file/title Jaccard clustering and local compaction to `.cache/merged_compacted_memory.md`.
- **Fence-Aware Brainstorm AST, Sharded Store & 4-Layer Mipmap Engine:**
  - Added stateful Fence-Aware Markdown AST parser (`mipmem.core.brainstorms.parse_markdown_ast`) ignoring `#` inside ```` ``` ```` / `~~~` blocks and skipping a single leading `H1` document title so `§1` targets the first `H2` body section.
  - Added `save_brainstorm_shard()`, backward-compatible `.meta.json` reader (9-field `v0.1.0` sidecars computed on-the-fly), and conflict-free cross-host `update_brainstorm_status()` writing solely to the actor host's `mutations.jsonl`.
  - Added zero-dep `estimate_tokens()`, fence-safe token-budgeted `render_l0_radar()` (`<= 300`), `render_l1_skeleton()` (`<= 450`, `CP-MIP-01`), and surgical `slice_brainstorm_l2()` (`§k`, `#Lstart-Lend`, and full `L3`) in `mipmem.core.mipmap`.
- **Incremental SQLite FTS5 Engine, Bigram Recall, Topic-Shift Gate & Lazy CLI:**
  - Added incremental self-healing FTS5 indexer (`mipmem.core.fts_recall.sync_fts_index`, `CP-IDX-01`) implementing the 5-table + 2-FTS5-table + 3-index `.cache/global_fts.db` Read Model with `PRAGMA user_version=1`, `busy_timeout=3000`, `WAL → DELETE` fallback, `remove_diacritics 2 → unicode61` fallback, racy-safe directory cursor pruning (`< 10ms` incremental sync on 500 sessions), and deterministic CRDT-lite LWW projection (`MAX((ts_utc, actor_host, event_id))`).
  - Added `RecallBackend` `Protocol`, `SqliteFtsRecallBackend`, and `recall_memory()` (`CP-FTS-01`) with FTS5 syntax sanitization, Anchor Gate, 6-column `bm25()`, Bigram `NEAR` (`x3.5`), salience/recency re-ranking (`< 5ms` p99 on 500 sessions + 50 brainstorms), and prefix fallback.
  - Added per-conversation Topic-Shift Novelty Gate (`evaluate_topic_shift`, LRU `64` atomic JSON persistence) and extended `core/diagnostics.py` with `S2_ERROR_CODES` (`5` codes) and `CP-IDX-01` / `CP-FTS-01` / `CP-MIP-01`.
  - Added lazy CLI subcommands (`index`, `recall`, `bs [list|save|view|status]`, and `health --deep`) in `mipmem.cli_commands` while keeping `mipmem.cli::_fast_health()` untouched and `< 25ms`.

## [0.1.0] - 2026-11-18

### Added

- **Diagnostics & Clean-Room Foundation:**
  - Added rotating JSONL diagnostics logger (`mipmem.core.diagnostics.RotatingJsonLogger`, `2 MB x 2` backups) with canonical error taxonomy and JSON CLI error envelopes.
  - Added clean-room static scanner (`scripts/check_cleanroom.py`) inspecting source trees and `.pyz`/`.zip` archives for secrets, personal paths, forbidden binaries/databases, bytecode artifacts, and disallowed markers.
- **Two-Layer Pre-Write Secret Redactor & Configuration:**
  - Added pre-write secret scrubber (`mipmem.core.redactor.redact_text`) and `$HOME` path normalization integrated into all Vault writes and diagnostic logs (`CP-RED-01`).
  - Added unified XDG/environment directory resolver, Python `3.9–3.13` zero-dependency TOML codec (`tomllib` + minimal subset fallback), and Most-Restrictive-Wins 3-mode Workspace Policy evaluator (`mipmem.config`).
- **Sharded Multi-Host Vault & Mutation Journal:**
  - Added host-isolated Vault initializer (`init_vault`), symlink-aware traversal and single-writer ownership guards (`atomic_write_vault_file`), and append-only CRDT-lite JSONL journal appender (`append_mutation_event`, `CP-VLT-01`) with cross-platform file locking and NTFS/WSL `chmod` fallbacks.
- **Legacy v2 Migrator, Lazy CLI & Deterministic `.pyz` Bundle:**
  - Added idempotent, non-destructive migrator (`mipmem.core.migrate_v2.migrate_from_v2`) supporting `--dry-run` default previews, SHA-256 manifest deduplication, conflict protection, and 9-field `.meta.json` brainstorm sidecars.
  - Added lean fast-path CLI router (`mipmem.cli`) and lazy subcommand dispatcher (`mipmem.cli_commands`) supporting `init`, `config`, `health`, and `migrate`.
  - Added deterministic stdlib zipapp bundler (`scripts/build_pyz.py`) producing `bin/mipmem.pyz` with `< 25ms` cold-start on POSIX mounts.
