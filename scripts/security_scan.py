#!/usr/bin/env python3
"""High-confidence secret pattern scan for the repository.

Prints only pattern IDs, file paths, and line numbers — never the
matched content. Two tiers:

- Tier 1 (all files): private-key blocks, well-known token formats.
- Tier 2 (excluding ``tests/``): generic ``password = "value"`` style
  assignments. Tests use obviously fake local-mock credentials and are
  excluded from tier 2; tier 1 still applies to them.

Placeholder-looking values (example/test/***REDACTED***/template
markers and GitHub ``${{ ... }}`` expressions) are ignored.
"""

from __future__ import annotations

import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SKIP_DIRS = {".git", "__pycache__", ".venv", "node_modules", "backups", "logs"}
SKIP_FILES = {Path(__file__).resolve()}

TIER1 = {
    "private_key_block": re.compile(
        r"-----BEGIN (?:RSA |EC |OPENSSH |DSA )?PRIVATE KEY-----"
    ),
    "github_token": re.compile(r"\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{20,}\b"),
    "github_pat": re.compile(r"\bgithub_pat_[A-Za-z0-9_]{20,}\b"),
    "aws_access_key": re.compile(r"\bAKIA[0-9A-Z]{16}\b"),
    "slack_token": re.compile(r"\bxox[baprs]-[A-Za-z0-9-]{10,}\b"),
    "generic_bearer_token": re.compile(r"(?i)\bBearer\s+[A-Za-z0-9._\-]{20,}"),
}

TIER2 = {
    "secret_assignment": re.compile(
        r"(?i)\b(?:password|passwd|secret|token|api[_-]?key|access[_-]?key)"
        r"\s*[:=]\s*['\"]([^'\"]+)['\"]"
    ),
    "secret_assignment_unquoted": re.compile(
        r"(?im)^[^\n#]*\b(?:password|passwd|secret|token|api[_-]?key|access[_-]?key)"
        r"\s*[:=]\s*([^\s#,'\"\]]+)"
    ),
}

CONFIG_SUFFIXES = {".yml", ".yaml", ".env", ".properties", ".json", ".toml", ".ini", ".cfg"}

PLACEHOLDER_HINTS = (
    "example", "placeholder", "redacted", "***", "your-", "your_",
    "test-", "test_", "local-mock", "fake", "dummy", "changeme",
    "${{", "<", "todo",
)


def _looks_like_placeholder(value: str) -> bool:
    lowered = value.lower()
    return len(value) < 8 or any(hint in lowered for hint in PLACEHOLDER_HINTS)


def scan(root: Path) -> list[tuple[str, str, int]]:
    findings: list[tuple[str, str, int]] = []
    for path in sorted(root.rglob("*")):
        if not path.is_file():
            continue
        relative = path.relative_to(root)
        if any(part in SKIP_DIRS for part in relative.parts):
            continue
        if path.resolve() in SKIP_FILES:
            continue
        try:
            text = path.read_text(encoding="utf-8", errors="strict")
        except (OSError, UnicodeDecodeError):
            continue  # binary / unreadable: not scannable as text
        in_tests = relative.parts[:1] == ("tests",)
        for line_number, line in enumerate(text.splitlines(), start=1):
            for name, pattern in TIER1.items():
                if pattern.search(line):
                    findings.append((name, relative.as_posix(), line_number))
            if not in_tests:
                for name, pattern in TIER2.items():
                    # Unquoted assignments are only meaningful in config
                    # files; in Python they match type annotations and
                    # os.getenv(...) reads, which are not literal values.
                    if name == "secret_assignment_unquoted" and path.suffix.lower() not in CONFIG_SUFFIXES:
                        continue
                    match = pattern.search(line)
                    if match and not _looks_like_placeholder(match.group(1)):
                        findings.append((name, relative.as_posix(), line_number))
    return findings


def main(argv: list[str] | None = None) -> int:
    args = list(sys.argv[1:] if argv is None else argv)
    root = Path(args[0]).resolve() if args else ROOT
    findings = scan(root)
    if findings:
        print("security scan findings (content intentionally not shown):")
        for name, rel, line in findings:
            print(f"- {name}: {rel}:{line}")
        return 1
    print("security scan: no high-confidence secret patterns found")
    return 0


if __name__ == "__main__":
    sys.exit(main())
