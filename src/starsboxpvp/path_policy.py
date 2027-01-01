"""Strict relative-path policy shared by SFTP and local staging code.

Only server-relative POSIX paths under an allowlist are accepted.
Absolute paths, ``..`` traversal (including backslash forms), ``~``
expansion, drive letters, and NUL bytes are always rejected.
"""

from __future__ import annotations

import re
from pathlib import Path, PurePosixPath

DEFAULT_READ_ROOTS: tuple[str, ...] = ("logs", "plugins")
DEFAULT_READ_FILES: frozenset[str] = frozenset(
    {
        "server.properties",
        "paper-global.yml",
        "paper-world-defaults.yml",
        "bukkit.yml",
        "spigot.yml",
        "commands.yml",
        "help.yml",
        "eula.txt",
    }
)

_DRIVE_PATTERN = re.compile(r"^[A-Za-z]:")


class PathPolicyError(ValueError):
    """Raised when a path violates the allowlist policy."""


def validate_relative_path(
    raw: str | Path,
    allowed_roots: tuple[str, ...] = DEFAULT_READ_ROOTS,
    allowed_files: frozenset[str] = DEFAULT_READ_FILES,
) -> PurePosixPath:
    """Validate and normalize a server-relative path.

    Returns a normalized :class:`PurePosixPath`. Raises
    :class:`PathPolicyError` with a generic message (the offending
    path itself is never echoed into logs by callers using this API).
    """
    text = str(raw)
    if not text or not text.strip():
        raise PathPolicyError("path must not be empty")
    if "\x00" in text:
        raise PathPolicyError("path must not contain NUL bytes")
    if text.startswith("/") or text.startswith("~") or _DRIVE_PATTERN.match(text):
        raise PathPolicyError("absolute paths are not allowed")

    # Treat backslashes as separators for the check so Windows-style
    # traversal ("..\\..\\x") cannot slip through on any platform.
    unified = text.replace("\\", "/")
    raw_parts = unified.split("/")
    if any(part == ".." for part in raw_parts):
        raise PathPolicyError("path traversal is not allowed")

    parts = [part for part in raw_parts if part not in ("", ".")]
    if not parts:
        raise PathPolicyError("path must not be empty")

    normalized = PurePosixPath(*parts)
    posix = normalized.as_posix()

    if posix in allowed_files:
        return normalized
    first = parts[0]
    for root in allowed_roots:
        root_parts = [p for p in root.replace("\\", "/").split("/") if p not in ("", ".")]
        if parts[: len(root_parts)] == root_parts:
            return normalized
    raise PathPolicyError("path is outside the allowed roots")


def resolve_under(base: Path, relative: PurePosixPath) -> Path:
    """Resolve ``relative`` under ``base`` and verify containment.

    ``Path.resolve`` follows symlinks for existing components, so a
    symlink inside ``base`` pointing outside is rejected here.
    """
    base_resolved = base.resolve()
    candidate = (base_resolved / Path(*relative.parts)).resolve()
    if not candidate.is_relative_to(base_resolved):
        raise PathPolicyError("resolved path escapes the base directory")
    return candidate
