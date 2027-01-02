"""Typed, approval-bound proposals for a small set of Minecraft admin actions.

This module never opens a network connection and never executes a command.
It validates an action, produces a command preview and binds approval to the
exact proposal digest. A later executor must revalidate the digest and expiry.
"""
from __future__ import annotations

import hashlib
import hmac
import json
import re
import secrets
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from typing import Any

_APPROVAL_TTL = timedelta(minutes=30)
_PLAYER_NAME = re.compile(r"^[A-Za-z0-9_]{3,16}$")
_ALLOWED_DIFFICULTIES = frozenset({"peaceful", "easy", "normal", "hard"})
_ALLOWED_WEATHER = frozenset({"clear", "rain", "thunder"})
_ALLOWED_TIMES = frozenset({"day", "noon", "night", "midnight"})
_ALLOWED_GAMERULES = frozenset({
    "keepInventory",
    "mobGriefing",
    "doDaylightCycle",
    "doWeatherCycle",
    "naturalRegeneration",
    "doFireTick",
    "announceAdvancements",
})


class ProposalError(ValueError):
    """Raised when an admin action cannot be safely represented."""


@dataclass(frozen=True)
class ActionProposal:
    proposal_id: str
    action: str
    arguments: dict[str, Any]
    command_preview: str
    created_at: str
    expires_at: str
    approval_digest: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "proposal_id": self.proposal_id,
            "action": self.action,
            "arguments": dict(self.arguments),
            "command_preview": self.command_preview,
            "created_at": self.created_at,
            "expires_at": self.expires_at,
            "approval_digest": self.approval_digest,
            "approval_id": "APR-" + self.approval_digest[:12].upper(),
            "approval_required": True,
            "executed": False,
            "execution_status": "not_executed",
        }


def _now_utc(value: datetime | None = None) -> datetime:
    current = value or datetime.now(timezone.utc)
    if current.tzinfo is None:
        raise ProposalError("proposal time must include a timezone")
    return current.astimezone(timezone.utc)


def _digest(payload: dict[str, Any]) -> str:
    canonical = json.dumps(
        payload, ensure_ascii=False, sort_keys=True, separators=(",", ":")
    ).encode("utf-8")
    return hashlib.sha256(canonical).hexdigest()


def _safe_text(value: Any, *, field: str, max_chars: int) -> str:
    if not isinstance(value, str):
        raise ProposalError(f"{field} must be text")
    normalized = value.strip()
    if not normalized or len(normalized) > max_chars:
        raise ProposalError(f"{field} must contain 1 to {max_chars} characters")
    try:
        encoded = normalized.encode("utf-8", errors="strict")
    except UnicodeEncodeError:
        raise ProposalError(f"{field} must be valid UTF-8 text") from None
    if len(encoded) > 480:
        raise ProposalError(f"{field} exceeds the UTF-8 byte limit")
    if any(ord(char) < 0x20 or ord(char) == 0x7F for char in normalized):
        raise ProposalError(f"{field} must not contain control characters")
    if any(char in normalized for char in (";", "\\", "`")):
        raise ProposalError(f"{field} contains a command-separator character")
    return normalized


def build_action_proposal(
    action: str,
    arguments: dict[str, Any] | None = None,
    *,
    now: datetime | None = None,
) -> ActionProposal:
    """Validate and prepare an exact command proposal; never execute it."""
    if not isinstance(action, str):
        raise ProposalError("action must be text")
    name = action.strip().lower()
    args = {} if arguments is None else arguments
    if not isinstance(args, dict):
        raise ProposalError("action arguments must be an object")

    if name == "broadcast":
        if set(args) != {"message"}:
            raise ProposalError("broadcast requires only the message field")
        message = _safe_text(args["message"], field="message", max_chars=240)
        command = f"say {message}"
        normalized = {"message": message}
    elif name == "set_difficulty":
        if set(args) != {"value"} or not isinstance(args.get("value"), str) or args["value"] not in _ALLOWED_DIFFICULTIES:
            raise ProposalError("difficulty value must be peaceful, easy, normal, or hard")
        value = args["value"]
        command = f"difficulty {value}"
        normalized = {"value": value}
    elif name == "set_weather":
        if set(args) != {"value"} or not isinstance(args.get("value"), str) or args["value"] not in _ALLOWED_WEATHER:
            raise ProposalError("weather value must be clear, rain, or thunder")
        value = args["value"]
        command = f"weather {value}"
        normalized = {"value": value}
    elif name == "set_time":
        if set(args) != {"value"} or not isinstance(args.get("value"), str) or args["value"] not in _ALLOWED_TIMES:
            raise ProposalError("time value must be day, noon, night, or midnight")
        value = args["value"]
        command = f"time set {value}"
        normalized = {"value": value}
    elif name == "set_gamerule":
        if set(args) != {"rule", "value"}:
            raise ProposalError("gamerule requires exactly rule and value")
        rule = args["rule"]
        value = args["value"]
        if not isinstance(rule, str) or rule not in _ALLOWED_GAMERULES or not isinstance(value, bool):
            raise ProposalError("gamerule or boolean value is not on the approved catalog")
        command = f"gamerule {rule} {str(value).lower()}"
        normalized = {"rule": rule, "value": value}
    elif name in {"whitelist_add", "whitelist_remove"}:
        if set(args) != {"player"}:
            raise ProposalError("whitelist action requires only the player field")
        player = args["player"]
        if not isinstance(player, str) or not _PLAYER_NAME.fullmatch(player):
            raise ProposalError("player must be a valid Java username (3-16 letters, numbers, underscore)")
        operation = "add" if name == "whitelist_add" else "remove"
        command = f"whitelist {operation} {player}"
        normalized = {"player": player}
    else:
        raise ProposalError("action is not on the explicit admin proposal allowlist")

    current = _now_utc(now)
    expires = current + _APPROVAL_TTL
    unsigned = {
        "action": name,
        "arguments": normalized,
        "command_preview": command,
        "created_at": current.isoformat().replace("+00:00", "Z"),
        "expires_at": expires.isoformat().replace("+00:00", "Z"),
        "proposal_id": "SAP-" + secrets.token_hex(6).upper(),
    }
    digest = _digest(unsigned)
    return ActionProposal(
        proposal_id=unsigned["proposal_id"],
        action=name,
        arguments=normalized,
        command_preview=command,
        created_at=unsigned["created_at"],
        expires_at=unsigned["expires_at"],
        approval_digest=digest,
    )


def verify_proposal_approval(
    proposal: ActionProposal | dict[str, Any],
    typed_digest: str,
    *,
    now: datetime | None = None,
) -> bool:
    """Check an explicit digest confirmation and expiry; this grants no access."""
    if not isinstance(typed_digest, str) or not re.fullmatch(r"[0-9a-f]{64}", typed_digest):
        return False
    if isinstance(proposal, ActionProposal):
        proposal_data = proposal.to_dict()
    elif isinstance(proposal, dict):
        proposal_data = proposal
    else:
        return False
    try:
        expiry = datetime.fromisoformat(str(proposal_data["expires_at"]).replace("Z", "+00:00"))
        created = datetime.fromisoformat(str(proposal_data["created_at"]).replace("Z", "+00:00"))
    except (KeyError, TypeError, ValueError):
        return False
    current = _now_utc(now)
    if (created.tzinfo is None or expiry.tzinfo is None or expiry <= created
            or expiry - created > _APPROVAL_TTL or current > expiry):
        return False
    if created > current + timedelta(minutes=1):
        return False

    unsigned = {
        "action": proposal_data.get("action"),
        "arguments": proposal_data.get("arguments"),
        "command_preview": proposal_data.get("command_preview"),
        "created_at": proposal_data.get("created_at"),
        "expires_at": proposal_data.get("expires_at"),
        "proposal_id": proposal_data.get("proposal_id"),
    }
    expected = _digest(unsigned)
    stored = proposal_data.get("approval_digest")
    return (
        isinstance(stored, str)
        and hmac.compare_digest(stored, expected)
        and hmac.compare_digest(typed_digest, expected)
    )
