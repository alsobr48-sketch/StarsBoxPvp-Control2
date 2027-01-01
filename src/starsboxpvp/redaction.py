"""Secrets redaction helpers.

Every report/log path in StarsBoxPvp should pass user-controlled text
through these helpers before printing or persisting it. The functions
here are deliberately conservative: when in doubt, mask the value.
"""

from __future__ import annotations

import re

REDACTED = "***REDACTED***"

_SENSITIVE_KEY_PARTS = (
    "password",
    "passwd",
    "pwd",
    "secret",
    "token",
    "api_key",
    "apikey",
    "api-key",
    "auth_key",
    "private_key",
    "credential",
    "access_key",
)

# key=value / key: value patterns for common secret-bearing keys.
_KV_PATTERN = re.compile(
    r"(?i)\b(password|passwd|pwd|secret|token|api[_-]?key|access[_-]?key|"
    r"private[_-]?key|credential|auth(?:orization)?|rcon\.password)"
    r"(\s*[:=]\s*)([^\s,;'\"]+)"
)
_BEARER_PATTERN = re.compile(r"(?i)\b(Bearer\s+)[A-Za-z0-9._\-]+")
_PRIVATE_KEY_PATTERN = re.compile(
    r"-----BEGIN [A-Z ]*PRIVATE KEY-----.*?-----END [A-Z ]*PRIVATE KEY-----",
    re.DOTALL,
)
_URL_CRED_PATTERN = re.compile(r"://([^/\s:@]+):([^/\s:@]+)@")


def is_sensitive_key(key: str) -> bool:
    """Return True if a config/log key looks like it carries a secret."""
    normalized = key.strip().lower().replace("-", "_")
    if normalized == "rcon.password":
        return True
    parts = normalized.replace(".", "_").split("_")
    joined = "_".join(parts)
    return any(part in joined for part in _SENSITIVE_KEY_PARTS)


def mask_value_for_key(key: str, value: object) -> str:
    """Return a display-safe string for a config value."""
    if is_sensitive_key(key):
        return REDACTED
    text = "" if value is None else str(value)
    return redact_text(text)


def redact_text(text: str) -> str:
    """Mask secret-looking values inside free text."""
    if not text:
        return text
    redacted = _PRIVATE_KEY_PATTERN.sub(REDACTED, text)
    redacted = _URL_CRED_PATTERN.sub(r"://\1:" + REDACTED + "@", redacted)
    redacted = _BEARER_PATTERN.sub(r"\1" + REDACTED, redacted)
    redacted = _KV_PATTERN.sub(lambda m: f"{m.group(1)}{m.group(2)}{REDACTED}", redacted)
    return redacted


def safe_preview(text: str, max_length: int = 240) -> str:
    """Single-line, redacted, length-capped preview for reports/logs."""
    collapsed = " ".join(redact_text(text).split())
    if len(collapsed) > max_length:
        return collapsed[: max_length - 3] + "..."
    return collapsed
