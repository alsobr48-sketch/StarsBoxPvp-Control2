"""Hash-bound, proposal-only edits for existing plugin YAML scalars.

This module never writes to SFTP. It validates one existing scalar setting,
builds a deterministic replacement preview, and binds the exact proposal to
the original and proposed file hashes plus a short manual-review expiry.
"""
from __future__ import annotations

import hashlib
import hmac
import json
import math
import re
import secrets
from datetime import datetime, timedelta, timezone
from pathlib import PurePosixPath
from typing import Any

import yaml

from .path_policy import PathPolicyError, validate_relative_path
from .redaction import is_sensitive_key, redact_text, safe_preview

_MAX_CONFIG_BYTES = 64 * 1024
_MAX_DIFF_CHARS = 8_000
_PROPOSAL_TTL = timedelta(minutes=30)
_PLUGIN_NAME = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$")
_KEY_COMPONENT = re.compile(r"^[A-Za-z][A-Za-z0-9_-]{0,63}$")
_PROPOSAL_ID = re.compile(r"^SFP-[A-F0-9]{12}$")
_APPROVAL_ID = re.compile(r"^APR-[A-F0-9]{12}$")
_SECRET_VALUE_PATTERN = re.compile(
    r"(?i)(?:sk-[A-Za-z0-9_-]{16,}|AIza[0-9A-Za-z_-]{30,}|"
    r"gh[pousr]_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,}|AKIA[0-9A-Z]{16})"
)
_PROTECTED_KEY = re.compile(
    r"(?i)(password|passwd|pwd|secret|token|api.?key|private.?key|"
    r"credential|authorization|auth|rcon|database|webhook)"
)


class ConfigEditProposalError(ValueError):
    """Raised when a configuration-edit proposal is unsafe or invalid."""


class _UniqueSafeLoader(yaml.SafeLoader):
    """Safe YAML loader that rejects duplicate or non-text mapping keys."""

    def construct_mapping(self, node: yaml.MappingNode, deep: bool = False) -> dict[str, Any]:
        if not isinstance(node, yaml.MappingNode):
            raise ConfigEditProposalError("configuration mappings must be YAML objects")
        self.flatten_mapping(node)
        result: dict[str, Any] = {}
        for key_node, value_node in node.value:
            key = self.construct_object(key_node, deep=deep)
            if not isinstance(key, str):
                raise ConfigEditProposalError("configuration mapping keys must be text")
            if key in result:
                raise ConfigEditProposalError("duplicate YAML mapping keys are not allowed")
            result[key] = self.construct_object(value_node, deep=deep)
        return result


_UNSIGNED_FIELDS = (
    "proposal_id",
    "action",
    "path",
    "key_path",
    "value",
    "original_sha256",
    "proposed_sha256",
    "created_at",
    "expires_at",
    "diff_preview",
    "formatting_may_change_comments",
)


def _now_utc(value: datetime | None = None) -> datetime:
    current = value or datetime.now(timezone.utc)
    if current.tzinfo is None or current.utcoffset() is None:
        raise ConfigEditProposalError("proposal timestamps must include a timezone")
    return current.astimezone(timezone.utc)


def _iso(value: datetime) -> str:
    return value.isoformat().replace("+00:00", "Z")


def _parse_time(value: object) -> datetime:
    if not isinstance(value, str):
        raise ConfigEditProposalError("proposal timestamp is invalid")
    try:
        parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError:
        raise ConfigEditProposalError("proposal timestamp is invalid") from None
    if parsed.tzinfo is None or parsed.utcoffset() is None:
        raise ConfigEditProposalError("proposal timestamp must include a timezone")
    return parsed.astimezone(timezone.utc)


def _canonical_digest(payload: dict[str, Any]) -> str:
    try:
        encoded = json.dumps(
            payload,
            ensure_ascii=False,
            sort_keys=True,
            separators=(",", ":"),
            allow_nan=False,
        ).encode("utf-8")
    except (TypeError, ValueError):
        raise ConfigEditProposalError("proposal cannot be encoded safely") from None
    return hashlib.sha256(encoded).hexdigest()


def validate_config_edit_path(raw_path: str) -> str:
    if not isinstance(raw_path, str):
        raise ConfigEditProposalError("configuration path must be text")
    try:
        normalized = validate_relative_path(raw_path)
    except PathPolicyError as exc:
        raise ConfigEditProposalError(str(exc)) from None
    parts = normalized.parts
    if len(parts) != 3 or parts[0] != "plugins":
        raise ConfigEditProposalError(
            "only plugins/<Plugin>/config.yml or settings.yml can be proposed"
        )
    plugin = parts[1]
    filename = parts[2].casefold()
    if not _PLUGIN_NAME.fullmatch(plugin):
        raise ConfigEditProposalError("plugin directory name is not allowed")
    if "geyser" in plugin.casefold() or "floodgate" in plugin.casefold():
        raise ConfigEditProposalError("Bedrock plugin configuration is outside this scope")
    if filename not in {"config.yml", "config.yaml", "settings.yml", "settings.yaml"}:
        raise ConfigEditProposalError("only config.yml/config.yaml/settings.yml/settings.yaml are allowed")
    return normalized.as_posix()


def _validate_key_path(raw_key_path: str) -> tuple[str, ...]:
    if not isinstance(raw_key_path, str) or not raw_key_path or len(raw_key_path) > 256:
        raise ConfigEditProposalError("key_path must be a non-empty dotted path")
    parts = tuple(raw_key_path.split("."))
    if not 1 <= len(parts) <= 6:
        raise ConfigEditProposalError("key_path depth must be between 1 and 6")
    for part in parts:
        if not _KEY_COMPONENT.fullmatch(part):
            raise ConfigEditProposalError("key_path contains an invalid component")
        if is_sensitive_key(part) or _PROTECTED_KEY.search(part):
            raise ConfigEditProposalError("sensitive or security-related settings cannot be proposed")
    return parts


def _validate_yaml_tree(value: Any, *, depth: int = 0, seen: set[int] | None = None,
                        count: list[int] | None = None) -> None:
    if seen is None:
        seen = set()
    if count is None:
        count = [0]
    count[0] += 1
    if count[0] > 5000 or depth > 16:
        raise ConfigEditProposalError("configuration structure exceeds safety limits")
    if isinstance(value, dict):
        identity = id(value)
        if identity in seen:
            raise ConfigEditProposalError("recursive YAML aliases are not allowed")
        seen.add(identity)
        for key, item in value.items():
            if not isinstance(key, str):
                raise ConfigEditProposalError("configuration mapping keys must be text")
            _validate_yaml_tree(item, depth=depth + 1, seen=seen, count=count)
        seen.remove(identity)
        return
    if isinstance(value, list):
        identity = id(value)
        if identity in seen:
            raise ConfigEditProposalError("recursive YAML aliases are not allowed")
        seen.add(identity)
        for item in value:
            _validate_yaml_tree(item, depth=depth + 1, seen=seen, count=count)
        seen.remove(identity)
        return
    if value is None or type(value) in (str, bool, int):
        return
    if type(value) is float and math.isfinite(value):
        return
    raise ConfigEditProposalError("configuration contains an unsupported YAML value")


def _validate_scalar_value(old_value: Any, new_value: Any) -> None:
    if isinstance(old_value, (dict, list)) or old_value is None:
        raise ConfigEditProposalError("only an existing non-null scalar setting can be changed")
    if type(old_value) is bool:
        if type(new_value) is not bool:
            raise ConfigEditProposalError("new value must remain a boolean")
    elif type(old_value) is int:
        if type(new_value) is not int or abs(new_value) > 2_147_483_647:
            raise ConfigEditProposalError("new value must remain a bounded integer")
    elif type(old_value) is float:
        if type(new_value) not in (int, float) or not math.isfinite(float(new_value)):
            raise ConfigEditProposalError("new value must remain a finite number")
    elif type(old_value) is str:
        if type(new_value) is not str or len(new_value) > 512:
            raise ConfigEditProposalError("new value must remain text of at most 512 characters")
        if any(ord(char) < 32 or ord(char) == 127 for char in new_value):
            raise ConfigEditProposalError("new text must not contain control characters or newlines")
        compact = new_value.strip()
        token_like = bool(_SECRET_VALUE_PATTERN.search(new_value)) or (
            len(compact) >= 40 and re.fullmatch(r"[A-Za-z0-9_+/=-]+", compact) is not None
        )
        if redact_text(new_value) != new_value or token_like:
            raise ConfigEditProposalError("secret-like values cannot be proposed")
    else:
        raise ConfigEditProposalError("only string, boolean, integer, and finite-number settings are supported")


def _load_yaml(data: bytes) -> tuple[str, dict[str, Any]]:
    if not isinstance(data, bytes) or not data or len(data) > _MAX_CONFIG_BYTES:
        raise ConfigEditProposalError("configuration must be non-empty and at most 64 KiB")
    try:
        text = data.decode("utf-8", errors="strict")
        loaded = yaml.load(text, Loader=_UniqueSafeLoader)
    except UnicodeDecodeError:
        raise ConfigEditProposalError("configuration must be valid UTF-8") from None
    except yaml.YAMLError:
        raise ConfigEditProposalError("configuration is not valid safe YAML") from None
    except RecursionError:
        raise ConfigEditProposalError("configuration nesting is too deep") from None
    if not isinstance(loaded, dict):
        raise ConfigEditProposalError("configuration root must be a YAML mapping")
    _validate_yaml_tree(loaded)
    return text, loaded


def _build_new_yaml(original: dict[str, Any], key_parts: tuple[str, ...],
                    new_value: Any) -> tuple[bytes, Any]:
    current: Any = original
    for component in key_parts[:-1]:
        if not isinstance(current, dict) or component not in current:
            raise ConfigEditProposalError("key_path does not identify an existing setting")
        current = current[component]
    leaf = key_parts[-1]
    if not isinstance(current, dict) or leaf not in current:
        raise ConfigEditProposalError("key_path does not identify an existing setting")
    old_value = current[leaf]
    _validate_scalar_value(old_value, new_value)
    if old_value == new_value and type(old_value) is type(new_value):
        raise ConfigEditProposalError("proposed value is identical to the current value")
    current[leaf] = new_value
    try:
        rendered = yaml.safe_dump(
            original,
            allow_unicode=True,
            sort_keys=False,
            default_flow_style=False,
            width=1000,
        ).encode("utf-8")
    except (yaml.YAMLError, TypeError, ValueError, RecursionError):
        raise ConfigEditProposalError("updated configuration could not be serialized safely") from None
    if not rendered or len(rendered) > _MAX_CONFIG_BYTES:
        raise ConfigEditProposalError("updated configuration exceeds the 64 KiB limit")
    return rendered, old_value


def _safe_scalar_preview(value: Any) -> str:
    if isinstance(value, str):
        compact = value.strip()
        token_like = bool(_SECRET_VALUE_PATTERN.search(value)) or (
            len(compact) >= 40 and re.fullmatch(r"[A-Za-z0-9_+/=-]+", compact) is not None
        )
        if token_like:
            return "[secret-like value withheld]"
        return safe_preview(value, max_length=120)
    if type(value) is bool:
        return "true" if value else "false"
    return str(value)


def _diff_preview(key_path: str, old_value: Any, new_value: Any) -> str:
    # Never include a full-file diff: unrelated YAML comments or settings may
    # contain credentials. Expose only the selected scalar and redact strings.
    preview = "\n".join([
        f"setting: {key_path}",
        f"- current: {_safe_scalar_preview(old_value)}",
        f"+ proposed: {_safe_scalar_preview(new_value)}",
        "[only the selected scalar is shown; all other file content is withheld]",
    ])
    if len(preview) > _MAX_DIFF_CHARS:
        return preview[:_MAX_DIFF_CHARS - 32] + "\n[preview truncated]"
    return preview


def build_config_edit_proposal(
    path: str,
    original_content: bytes,
    key_path: str,
    value: Any,
    *,
    now: datetime | None = None,
) -> dict[str, Any]:
    """Build a proposal for one existing non-sensitive YAML scalar; never write it."""
    normalized_path = validate_config_edit_path(path)
    key_parts = _validate_key_path(key_path)
    _original_text, parsed = _load_yaml(original_content)
    new_content, old_value = _build_new_yaml(parsed, key_parts, value)
    diff_preview = _diff_preview(".".join(key_parts), old_value, value)
    created = _now_utc(now)
    expires = created + _PROPOSAL_TTL

    unsigned: dict[str, Any] = {
        "proposal_id": "SFP-" + secrets.token_hex(6).upper(),
        "action": "set_yaml_scalar",
        "path": normalized_path,
        "key_path": ".".join(key_parts),
        "value": value,
        "original_sha256": hashlib.sha256(original_content).hexdigest(),
        "proposed_sha256": hashlib.sha256(new_content).hexdigest(),
        "created_at": _iso(created),
        "expires_at": _iso(expires),
        "diff_preview": diff_preview,
        "formatting_may_change_comments": True,
    }
    digest = _canonical_digest(unsigned)
    return {
        **unsigned,
        "approval_required": True,
        "approval_digest": digest,
        "approval_id": "APR-" + digest[:12].upper(),
        "executed": False,
        "execution_status": "not_executed",
    }


def rebuild_config_edit_content(
    proposal: dict[str, Any],
    original_content: bytes,
) -> bytes:
    """Rebuild the exact proposed YAML bytes from a verified proposal and live original.

    The returned bytes are not written. Both source and result hashes are checked
    so an executor cannot substitute another key, value, path, or source file.
    """
    if not isinstance(proposal, dict):
        raise ConfigEditProposalError("configuration proposal must be an object")
    try:
        normalized_path = validate_config_edit_path(proposal["path"])
        if normalized_path != proposal["path"]:
            raise ConfigEditProposalError("configuration proposal path is not canonical")
        key_parts = _validate_key_path(proposal["key_path"])
        expected_original = proposal["original_sha256"]
        expected_proposed = proposal["proposed_sha256"]
        if not isinstance(expected_original, str) or not re.fullmatch(r"[0-9a-f]{64}", expected_original):
            raise ConfigEditProposalError("configuration proposal original hash is invalid")
        if not isinstance(expected_proposed, str) or not re.fullmatch(r"[0-9a-f]{64}", expected_proposed):
            raise ConfigEditProposalError("configuration proposal proposed hash is invalid")
        if hashlib.sha256(original_content).hexdigest() != expected_original:
            raise ConfigEditProposalError("live configuration no longer matches the approved original")
        _original_text, parsed = _load_yaml(original_content)
        rebuilt, _old_value = _build_new_yaml(parsed, key_parts, proposal["value"])
    except KeyError:
        raise ConfigEditProposalError("configuration proposal is incomplete") from None
    if hashlib.sha256(rebuilt).hexdigest() != expected_proposed:
        raise ConfigEditProposalError("rebuilt configuration does not match the approved proposal hash")
    return rebuilt


def verify_config_edit_proposal(
    proposal: dict[str, Any],
    typed_digest: str,
    typed_approval_id: str,
    *,
    now: datetime | None = None,
) -> bool:
    """Verify an unchanged proposal and its 30-minute manual-review window."""
    expected_fields = set(_UNSIGNED_FIELDS) | {
        "approval_required", "approval_digest", "approval_id", "executed", "execution_status",
    }
    if not isinstance(proposal, dict) or set(proposal) != expected_fields:
        return False
    if proposal.get("action") != "set_yaml_scalar":
        return False
    if proposal.get("approval_required") is not True:
        return False
    if proposal.get("executed") is not False or proposal.get("execution_status") != "not_executed":
        return False
    proposal_id = proposal.get("proposal_id")
    if not isinstance(proposal_id, str) or not _PROPOSAL_ID.fullmatch(proposal_id):
        return False
    if not isinstance(proposal.get("path"), str) or not isinstance(proposal.get("key_path"), str):
        return False
    if not isinstance(proposal.get("diff_preview"), str):
        return False
    if proposal.get("formatting_may_change_comments") is not True:
        return False
    for name in ("original_sha256", "proposed_sha256"):
        value = proposal.get(name)
        if not isinstance(value, str) or not re.fullmatch(r"[0-9a-f]{64}", value):
            return False
    digest = proposal.get("approval_digest")
    approval_id = proposal.get("approval_id")
    if not isinstance(digest, str) or not re.fullmatch(r"[0-9a-f]{64}", digest):
        return False
    if not isinstance(typed_digest, str) or not hmac.compare_digest(digest, typed_digest):
        return False
    expected_approval = "APR-" + digest[:12].upper()
    if not isinstance(approval_id, str) or not hmac.compare_digest(approval_id, expected_approval):
        return False
    if not isinstance(typed_approval_id, str) or not hmac.compare_digest(typed_approval_id, expected_approval):
        return False
    try:
        created = _parse_time(proposal.get("created_at"))
        expires = _parse_time(proposal.get("expires_at"))
        current = _now_utc(now)
        validate_config_edit_path(proposal["path"])
        _validate_key_path(proposal["key_path"])
    except (ConfigEditProposalError, TypeError, ValueError):
        return False
    if expires - created != _PROPOSAL_TTL or created > current + timedelta(seconds=30):
        return False
    if current >= expires:
        return False
    try:
        if type(proposal["value"]) not in (str, bool, int, float):
            return False
        if type(proposal["value"]) is float and not math.isfinite(proposal["value"]):
            return False
    except (KeyError, TypeError, ValueError):
        return False
    unsigned = {name: proposal[name] for name in _UNSIGNED_FIELDS}
    try:
        expected_digest = _canonical_digest(unsigned)
    except ConfigEditProposalError:
        return False
    return hmac.compare_digest(digest, expected_digest)
