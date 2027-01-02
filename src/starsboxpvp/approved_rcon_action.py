"""Manual, environment-driven entrypoint for one approved RCON proposal.

This command is intended only for the dedicated workflow_dispatch workflow.
No network connection is made until the exact proposal, digest, typed approval
ID, and explicit confirmation have all passed validation.
"""
from __future__ import annotations

import json
import os
import re
import stat
import sys
from typing import Any, Callable

from .approved_rcon_executor import ApprovedRconExecutor
from .rcon_client import RconClient
from .security_gate import PermissionLevel, SafetyGate

_MAX_PROPOSAL_BYTES = 16 * 1024
_DIGEST_PATTERN = re.compile(r"^[0-9a-f]{64}$")
_APPROVAL_PATTERN = re.compile(r"^APR-[A-F0-9]{12}$")


class ApprovedActionConfigError(ValueError):
    """Raised for missing or malformed manual workflow inputs."""


def _strict_object(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    result: dict[str, Any] = {}
    for key, value in pairs:
        if key in result:
            raise ApprovedActionConfigError("proposal JSON contains duplicate keys")
        result[key] = value
    return result


def _load_proposal(raw: str) -> dict[str, Any]:
    if not isinstance(raw, str) or not raw.strip():
        raise ApprovedActionConfigError("proposal JSON is required")
    if len(raw.encode("utf-8")) > _MAX_PROPOSAL_BYTES:
        raise ApprovedActionConfigError("proposal JSON exceeds the size limit")
    try:
        value = json.loads(raw, object_pairs_hook=_strict_object)
    except (json.JSONDecodeError, UnicodeEncodeError):
        raise ApprovedActionConfigError("proposal JSON is invalid") from None
    if not isinstance(value, dict):
        raise ApprovedActionConfigError("proposal JSON must be an object")
    return value


def _load_workflow_event_inputs(event_path: str) -> dict[str, str]:
    """Read workflow_dispatch inputs without echoing them through step env logs."""
    if not event_path:
        raise ApprovedActionConfigError("GitHub Actions event file is missing")
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)
    try:
        descriptor = os.open(event_path, flags)
    except OSError:
        raise ApprovedActionConfigError("GitHub Actions event file could not be opened") from None
    try:
        with os.fdopen(descriptor, "rb") as handle:
            metadata = os.fstat(handle.fileno())
            if not stat.S_ISREG(metadata.st_mode) or metadata.st_size > 128 * 1024:
                raise ApprovedActionConfigError("GitHub Actions event file is invalid")
            raw = handle.read(128 * 1024 + 1)
    except ApprovedActionConfigError:
        raise
    except OSError:
        raise ApprovedActionConfigError("GitHub Actions event file could not be read") from None
    if len(raw) > 128 * 1024:
        raise ApprovedActionConfigError("GitHub Actions event file exceeds the size limit")
    try:
        event = json.loads(raw)
    except (json.JSONDecodeError, UnicodeDecodeError):
        raise ApprovedActionConfigError("GitHub Actions event payload is invalid") from None
    inputs = event.get("inputs") if isinstance(event, dict) else None
    if not isinstance(inputs, dict):
        raise ApprovedActionConfigError("workflow_dispatch inputs are missing")
    mapping = {
        "STARSBOX_PROPOSAL_JSON": "proposal_json",
        "STARSBOX_TYPED_APPROVAL_DIGEST": "approval_digest",
        "STARSBOX_MANUAL_APPROVAL_ID": "approval_id",
        "STARSBOX_REVIEWED_COMMAND": "reviewed_command",
        "STARSBOX_CONFIRM_APPLY": "confirm_apply",
    }
    return {
        target: str(inputs.get(source_name, ""))
        for target, source_name in mapping.items()
    }


def run_from_env(
    env: dict[str, str] | None = None,
    *,
    client_factory: Callable[..., RconClient] = RconClient,
    now=None,
) -> dict[str, Any]:
    """Validate manual inputs before constructing or connecting an RCON client."""
    if env is None:
        source = dict(os.environ)
        source.update(_load_workflow_event_inputs(source.get("GITHUB_EVENT_PATH", "")))
    else:
        source = env
    if str(source.get("STARSBOX_CONFIRM_APPLY", "")).strip().lower() != "true":
        return {
            "ok": True,
            "executed": False,
            "reason": "explicit_manual_confirmation_missing",
        }

    proposal = _load_proposal(source.get("STARSBOX_PROPOSAL_JSON", ""))
    digest = str(source.get("STARSBOX_TYPED_APPROVAL_DIGEST", "")).strip()
    approval_id = str(source.get("STARSBOX_MANUAL_APPROVAL_ID", "")).strip()
    reviewed_command = str(source.get("STARSBOX_REVIEWED_COMMAND", "")).strip()
    if not reviewed_command or reviewed_command != proposal.get("command_preview"):
        raise ApprovedActionConfigError("reviewed command does not match the proposal preview")
    if not _DIGEST_PATTERN.fullmatch(digest):
        raise ApprovedActionConfigError("typed approval digest is invalid")
    if not _APPROVAL_PATTERN.fullmatch(approval_id):
        raise ApprovedActionConfigError("manual approval ID is invalid")

    host = str(source.get("MC_RCON_HOST", "")).strip()
    password = source.get("MC_RCON_PASSWORD", "")
    raw_port = str(source.get("MC_RCON_PORT", "")).strip()
    if not host or not password or not raw_port:
        raise ApprovedActionConfigError("RCON configuration is incomplete")
    try:
        port = int(raw_port)
    except ValueError:
        raise ApprovedActionConfigError("RCON port is invalid") from None
    if not 1 <= port <= 65535:
        raise ApprovedActionConfigError("RCON port is invalid")

    # Explicit in-code unlock exists only in this manual, owner-triggered CLI.
    # Environment flags elsewhere remain unable to unlock the SafetyGate.
    gate = SafetyGate(
        level=PermissionLevel.APPLY,
        enable_apply=True,
        manual_approval_id=approval_id,
    )
    client = client_factory(host, port, password, timeout=10)
    executor = ApprovedRconExecutor(client, gate)
    result = executor.execute_proposal(
        proposal,
        typed_digest=digest,
        typed_approval_id=approval_id,
        now=now,
    )
    return {"ok": True, "result": result}


def main() -> int:
    try:
        result = run_from_env()
    except Exception as exc:
        # Never echo the proposal, command, RCON reply, host, or credential.
        error = {
            "ok": False,
            "error_type": type(exc).__name__,
            "error": "manual RCON action was rejected or failed safely",
        }
        print(json.dumps(error, ensure_ascii=False))
        return 2
    print(json.dumps(result, ensure_ascii=False))
    return 0


if __name__ == "__main__":
    sys.exit(main())
