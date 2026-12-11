"""Two-layer pre-write secret redactor and $HOME normalization for MipMem."""

from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path
import re
import time
from typing import Any, Mapping, Optional, Sequence

from mipmem.core.diagnostics import (
    CLI_INVALID_ARGUMENT,
    CP_RED_01,
    MipmemError,
    RotatingJsonLogger,
    register_default_scrubber,
)

_PEM_PATTERN = re.compile(
    "-----BEGIN"
    + r" [A-Z0-9 ]*PRIVATE KEY-----[\s\S]*?-----END"
    + r" [A-Z0-9 ]*PRIVATE KEY-----"
)
_URI_PASS_PATTERN = re.compile(
    r"(://[A-Za-z0-9_.-]+:)(?!\[REDACTED:)([^@\s/\"']+)(@)"
)

_TOKEN_RULES: tuple[tuple[str, re.Pattern[str], str], ...] = (
    (
        "GITHUB_FINE_PAT",
        re.compile(r"(?<![A-Za-z0-9])" + "github" + r"_pat_[A-Za-z0-9_]{20,}"),
        "[REDACTED:GITHUB_FINE_PAT]",
    ),
    (
        "GITHUB_PAT",
        re.compile(r"(?<![A-Za-z0-9])" + "ghp" + r"_[A-Za-z0-9]{20,}"),
        "[REDACTED:GITHUB_PAT]",
    ),
    (
        "GITHUB_OAUTH",
        re.compile(r"(?<![A-Za-z0-9])gh[ousr]" + r"_[A-Za-z0-9]{20,}"),
        "[REDACTED:GITHUB_OAUTH]",
    ),
    (
        "OPENAI_KEY",
        re.compile(r"(?<![A-Za-z0-9])" + "sk" + r"-(?:proj-)?[A-Za-z0-9_-]{20,}"),
        "[REDACTED:OPENAI_KEY]",
    ),
    (
        "GOOGLE_API_KEY",
        re.compile(r"(?<![A-Za-z0-9])" + "AIza" + r"[0-9A-Za-z_-]{30,}"),
        "[REDACTED:GOOGLE_API_KEY]",
    ),
    (
        "AWS_ACCESS_KEY",
        re.compile(r"(?<![A-Za-z0-9])" + "AKIA" + r"[0-9A-Z]{16}"),
        "[REDACTED:AWS_ACCESS_KEY]",
    ),
    (
        "JWT_TOKEN",
        re.compile(
            r"(?<![A-Za-z0-9])"
            + "eyJ"
            + r"[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}"
        ),
        "[REDACTED:JWT_TOKEN]",
    ),
)


MAX_CUSTOM_PREFIXES = 32
MAX_CUSTOM_LITERALS = 64
MIN_CUSTOM_LITERAL_LEN = 6
_CUSTOM_PREFIX_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{2,31}$")


@dataclass(frozen=True)
class CustomRedactorRules:
    """In-memory compiled custom prefix and literal redaction rules (zero disk I/O)."""

    extra_prefixes: tuple[str, ...] = ()
    extra_literals: tuple[str, ...] = ()
    prefix_patterns: tuple[re.Pattern[str], ...] = ()
    literal_pattern: Optional[re.Pattern[str]] = None


_active_custom_rules: CustomRedactorRules = CustomRedactorRules()


def validate_custom_redactor_prefixes(raw_prefixes: Sequence[Any]) -> tuple[str, ...]:
    """Validate linear-time custom secret prefixes (<=32 items matching prefix bounds)."""
    if isinstance(raw_prefixes, (str, bytes)) or not isinstance(raw_prefixes, Sequence):
        raise MipmemError(
            CLI_INVALID_ARGUMENT,
            "redactor.extra_prefixes must be a list of strings.",
        )
    cleaned: list[str] = []
    seen: set[str] = set()
    for item in raw_prefixes:
        if not isinstance(item, str):
            raise MipmemError(
                CLI_INVALID_ARGUMENT,
                "redactor.extra_prefixes entries must be strings.",
            )
        val = item.strip()
        if not _CUSTOM_PREFIX_RE.match(val):
            raise MipmemError(
                CLI_INVALID_ARGUMENT,
                f"Invalid redactor prefix {item!r}: expected ^[A-Za-z0-9][A-Za-z0-9._-]{{2,31}}$.",
            )
        if val not in seen:
            seen.add(val)
            cleaned.append(val)
    if len(cleaned) > MAX_CUSTOM_PREFIXES:
        raise MipmemError(
            CLI_INVALID_ARGUMENT,
            f"redactor.extra_prefixes exceeds maximum {MAX_CUSTOM_PREFIXES} items.",
        )
    return tuple(cleaned)


def validate_custom_redactor_literals(raw_literals: Sequence[Any]) -> tuple[str, ...]:
    """Validate custom secret literals (<=64 items, length >=6, non-whitespace)."""
    if isinstance(raw_literals, (str, bytes)) or not isinstance(raw_literals, Sequence):
        raise MipmemError(
            CLI_INVALID_ARGUMENT,
            "redactor.extra_literals must be a list of strings.",
        )
    cleaned: list[str] = []
    seen: set[str] = set()
    for item in raw_literals:
        if not isinstance(item, str):
            raise MipmemError(
                CLI_INVALID_ARGUMENT,
                "redactor.extra_literals entries must be strings.",
            )
        if not item.strip() or len(item) < MIN_CUSTOM_LITERAL_LEN:
            raise MipmemError(
                CLI_INVALID_ARGUMENT,
                f"Invalid redactor literal (len={len(item)}): must be non-whitespace "
                f"with length >= {MIN_CUSTOM_LITERAL_LEN}.",
            )
        if item not in seen:
            seen.add(item)
            cleaned.append(item)
    if len(cleaned) > MAX_CUSTOM_LITERALS:
        raise MipmemError(
            CLI_INVALID_ARGUMENT,
            f"redactor.extra_literals exceeds maximum {MAX_CUSTOM_LITERALS} items.",
        )
    return tuple(cleaned)


# @para-doc [#csa-redactor-custom-rules]
def configure_custom_redactor(
    extra_prefixes: Sequence[str] = (),
    extra_literals: Sequence[str] = (),
) -> CustomRedactorRules:
    """Validate and compile custom redactor rules into process memory (zero disk I/O)."""
    global _active_custom_rules
    clean_prefixes = validate_custom_redactor_prefixes(extra_prefixes)
    clean_literals = validate_custom_redactor_literals(extra_literals)
    prefix_patterns = tuple(
        re.compile(r"(?<![A-Za-z0-9])" + re.escape(pfx) + r"[A-Za-z0-9._-]{8,}")
        for pfx in clean_prefixes
    )
    literal_pattern: Optional[re.Pattern[str]] = None
    if clean_literals:
        ordered = sorted(clean_literals, key=len, reverse=True)
        literal_pattern = re.compile("|".join(re.escape(lit) for lit in ordered))
    _active_custom_rules = CustomRedactorRules(
        extra_prefixes=clean_prefixes,
        extra_literals=clean_literals,
        prefix_patterns=prefix_patterns,
        literal_pattern=literal_pattern,
    )
    return _active_custom_rules


def configure_custom_redactor_from_config(cfg: Mapping[str, Any]) -> CustomRedactorRules:
    """Configure in-memory custom redactor safely from a loaded config mapping."""
    if not isinstance(cfg, Mapping):
        return _active_custom_rules
    red_tbl = cfg.get("redactor")
    if not isinstance(red_tbl, Mapping):
        return configure_custom_redactor()
    raw_prefixes = red_tbl.get("extra_prefixes", ())
    raw_literals = red_tbl.get("extra_literals", ())
    try:
        return configure_custom_redactor(
            extra_prefixes=raw_prefixes if isinstance(raw_prefixes, Sequence) else (),
            extra_literals=raw_literals if isinstance(raw_literals, Sequence) else (),
        )
    except MipmemError:
        return configure_custom_redactor()


def get_custom_redactor_rules() -> CustomRedactorRules:
    """Return currently active compiled custom redactor rules."""
    return _active_custom_rules


def reset_custom_redactor() -> None:
    """Reset in-memory custom redactor rules back to defaults."""
    global _active_custom_rules
    _active_custom_rules = CustomRedactorRules()


@dataclass(frozen=True)
class RedactionResult:
    """Result returned by redact_with_stats with match counts per secret family."""

    text: str
    redacted_counts: dict[str, int] = field(default_factory=dict)
    home_replacements: int = 0

    @property
    def total_secrets(self) -> int:
        """Return the total number of redacted secret matches."""
        return sum(self.redacted_counts.values())


def _safe_home_dir(home_dir: Optional[Path]) -> Optional[str]:
    """Return a normalized home path string suitable for boundary-safe replacement."""
    try:
        candidate = str(home_dir if home_dir is not None else Path.home())
    except RuntimeError:
        return None
    normalized = candidate.rstrip("/\\")
    if len(normalized) <= 1:
        return None
    return normalized


# @para-doc [#csa-redactor-token-word-boundary]
def redact_with_stats(text: str, home_dir: Optional[Path] = None) -> RedactionResult:
    """Apply pattern and path redaction and return redacted text with statistics."""
    if not text:
        return RedactionResult(text=text, redacted_counts={}, home_replacements=0)

    counts: dict[str, int] = {}
    working = text

    def _replace_pem(_match: re.Match[str]) -> str:
        counts["PEM_PRIVATE_KEY"] = counts.get("PEM_PRIVATE_KEY", 0) + 1
        return "[REDACTED:PEM_PRIVATE_KEY]"

    working = _PEM_PATTERN.sub(_replace_pem, working)

    def _replace_uri(match: re.Match[str]) -> str:
        counts["URI_PASSWORD"] = counts.get("URI_PASSWORD", 0) + 1
        return f"{match.group(1)}[REDACTED:URI_PASSWORD]{match.group(3)}"

    working = _URI_PASS_PATTERN.sub(_replace_uri, working)

    for label, pattern, token in _TOKEN_RULES:
        def _replace_token(_match: re.Match[str], key: str = label, repl: str = token) -> str:
            counts[key] = counts.get(key, 0) + 1
            return repl

        working = pattern.sub(_replace_token, working)

    custom_rules = _active_custom_rules
    for pat in custom_rules.prefix_patterns:
        def _replace_custom_prefix(_match: re.Match[str]) -> str:
            counts["CUSTOM_PREFIX"] = counts.get("CUSTOM_PREFIX", 0) + 1
            return "[REDACTED:CUSTOM_PREFIX]"

        working = pat.sub(_replace_custom_prefix, working)

    if custom_rules.literal_pattern is not None:
        def _replace_custom_literal(_match: re.Match[str]) -> str:
            counts["CUSTOM_LITERAL"] = counts.get("CUSTOM_LITERAL", 0) + 1
            return "[REDACTED:CUSTOM_LITERAL]"

        working = custom_rules.literal_pattern.sub(_replace_custom_literal, working)

    home_replacements = 0
    home_str = _safe_home_dir(home_dir)
    if home_str is not None and home_str in working:
        boundary_re = re.compile(re.escape(home_str) + r"(?=$|[/\\:\s\"'`)\],;!?|])")

        def _replace_home(_match: re.Match[str]) -> str:
            nonlocal home_replacements
            home_replacements += 1
            return "~"

        working = boundary_re.sub(_replace_home, working)

    return RedactionResult(
        text=working,
        redacted_counts=counts,
        home_replacements=home_replacements,
    )


def redact_json_values(
    obj: Any,
    *,
    home_dir: Optional[Path] = None,
    logger: Optional[RotatingJsonLogger] = None,
    emit_log: bool = True,
) -> Any:
    """Recursively redact only leaf string values before json.dumps() (MP8)."""
    started = time.perf_counter()
    agg_counts: dict[str, int] = {}
    agg_homes = 0

    def _walk(node: Any) -> Any:
        nonlocal agg_homes
        if isinstance(node, str):
            res = redact_with_stats(node, home_dir=home_dir)
            for k, v in res.redacted_counts.items():
                agg_counts[k] = agg_counts.get(k, 0) + v
            agg_homes += res.home_replacements
            return res.text
        if isinstance(node, Mapping):
            return {k: _walk(v) for k, v in node.items()}
        if isinstance(node, list):
            return [_walk(item) for item in node]
        if isinstance(node, tuple):
            return [_walk(item) for item in node]
        return node

    redacted = _walk(obj)
    if emit_log and sum(agg_counts.values()) > 0:
        elapsed_ms = (time.perf_counter() - started) * 1000.0
        active_logger = logger if logger is not None else RotatingJsonLogger()
        active_logger.log_event(
            "INFO",
            "redactor",
            CP_RED_01,
            duration_ms=elapsed_ms,
            details={
                "redacted_counts": agg_counts,
                "home_replacements": agg_homes,
            },
        )
    return redacted


def scrub_without_logging(text: str, home_dir: Optional[Path] = None) -> str:
    """Scrub secrets and $HOME paths without emitting diagnostic log events."""
    return redact_with_stats(text, home_dir=home_dir).text


# @para-doc [#csa-redactor-secret-scrub]
def redact_text(
    text: str,
    home_dir: Optional[Path] = None,
    *,
    logger: Optional[RotatingJsonLogger] = None,
) -> str:
    """Redact secrets and normalize $HOME paths before any disk or log write."""
    started = time.perf_counter()
    result = redact_with_stats(text, home_dir=home_dir)
    if result.total_secrets > 0:
        elapsed_ms = (time.perf_counter() - started) * 1000.0
        active_logger = logger if logger is not None else RotatingJsonLogger()
        active_logger.log_event(
            "INFO",
            "redactor",
            CP_RED_01,
            duration_ms=elapsed_ms,
            details={
                "redacted_counts": result.redacted_counts,
                "home_replacements": result.home_replacements,
            },
        )
    return result.text


register_default_scrubber(scrub_without_logging)
