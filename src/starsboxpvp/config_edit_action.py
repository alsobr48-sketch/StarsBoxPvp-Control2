"""GitHub Actions entrypoint for manually approved one-file SFTP config transactions.

This module is not imported by the Gemini tool router. It reads explicit
workflow_dispatch inputs, validates them before connecting, and exposes only
prepare/apply/rollback subcommands to the dedicated workflow.
"""
from __future__ import annotations

import argparse
import json
import os
import re
import stat
import sys
from pathlib import Path
from typing import Any, Callable

from .config_edit_executor import (
    ConfigApplyError,
    apply_config_edit,
    decode_rollback_key,
    decrypt_config_rollback_container,
    prepare_config_edit,
    rollback_config_edit,
)
from .config_edit_proposals import verify_config_edit_proposal
from .sftp_paramiko import ParamikoSftpTransport

_MAX_PROPOSAL_BYTES = 16 * 1024
_MAX_EVENT_BYTES = 128 * 1024
_MAX_BACKUP_BYTES = 128 * 1024
_DIGEST = re.compile(r"^[0-9a-f]{64}$")
_APPROVAL = re.compile(r"^APR-[A-F0-9]{12}$")
_RUN_ID = re.compile(r"^[0-9]{1,20}$")


class ConfigActionInputError(ValueError):
    """Malformed or missing manual workflow input."""


def _strict_object(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    result: dict[str, Any] = {}
    for key, value in pairs:
        if key in result:
            raise ConfigActionInputError("JSON contains duplicate keys")
        result[key] = value
    return result


def _load_proposal(raw: str) -> dict[str, Any]:
    if not isinstance(raw, str) or not raw.strip():
        raise ConfigActionInputError("proposal JSON is required")
    if len(raw.encode("utf-8")) > _MAX_PROPOSAL_BYTES:
        raise ConfigActionInputError("proposal JSON exceeds the size limit")
    try:
        value = json.loads(raw, object_pairs_hook=_strict_object)
    except (json.JSONDecodeError, UnicodeEncodeError, ConfigActionInputError):
        raise ConfigActionInputError("proposal JSON is invalid") from None
    if not isinstance(value, dict):
        raise ConfigActionInputError("proposal JSON must be an object")
    return value


def _load_event_inputs(event_path: str) -> dict[str, str]:
    if not event_path:
        raise ConfigActionInputError("GitHub Actions event file is missing")
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)
    try:
        descriptor = os.open(event_path, flags)
    except OSError:
        raise ConfigActionInputError("GitHub Actions event file could not be opened") from None
    try:
        with os.fdopen(descriptor, "rb") as handle:
            metadata = os.fstat(handle.fileno())
            if not stat.S_ISREG(metadata.st_mode) or metadata.st_size > _MAX_EVENT_BYTES:
                raise ConfigActionInputError("GitHub Actions event file is invalid")
            raw = handle.read(_MAX_EVENT_BYTES + 1)
    except ConfigActionInputError:
        raise
    except OSError:
        raise ConfigActionInputError("GitHub Actions event file could not be read") from None
    if len(raw) > _MAX_EVENT_BYTES:
        raise ConfigActionInputError("GitHub Actions event file exceeds the size limit")
    try:
        event = json.loads(raw)
    except (json.JSONDecodeError, UnicodeDecodeError):
        raise ConfigActionInputError("GitHub Actions event payload is invalid") from None
    inputs = event.get("inputs") if isinstance(event, dict) else None
    if not isinstance(inputs, dict):
        raise ConfigActionInputError("workflow_dispatch inputs are missing")
    mapping = {
        "STARSBOX_MODE": "mode",
        "STARSBOX_PROPOSAL_JSON": "proposal_json",
        "STARSBOX_TYPED_APPROVAL_DIGEST": "approval_digest",
        "STARSBOX_MANUAL_APPROVAL_ID": "approval_id",
        "STARSBOX_CONFIRM_APPLY": "confirm_apply",
        "STARSBOX_BACKUP_RUN_ID": "backup_run_id",
        "STARSBOX_ROLLBACK_APPROVAL_ID": "rollback_approval_id",
        "STARSBOX_CONFIRM_ROLLBACK": "confirm_rollback",
    }
    return {target: str(inputs.get(source_name, "")) for target, source_name in mapping.items()}


def _source_env(env: dict[str, str] | None) -> dict[str, str]:
    source = dict(os.environ) if env is None else dict(env)
    event_path = source.get("GITHUB_EVENT_PATH", "")
    if event_path:
        source.update(_load_event_inputs(event_path))
    return source


def _is_true(value: object) -> bool:
    return str(value).strip().lower() == "true"


def _load_backup(path_value: str) -> bytes:
    if not path_value:
        raise ConfigActionInputError("encrypted rollback artifact file is required")
    path = Path(path_value)
    try:
        metadata = path.lstat()
    except OSError:
        raise ConfigActionInputError("encrypted rollback artifact file is unavailable") from None
    if not stat.S_ISREG(metadata.st_mode) or path.is_symlink() or not 1 <= metadata.st_size <= _MAX_BACKUP_BYTES:
        raise ConfigActionInputError("encrypted rollback artifact file is invalid")
    try:
        data = path.read_bytes()
    except OSError:
        raise ConfigActionInputError("encrypted rollback artifact could not be read") from None
    if len(data) != metadata.st_size or len(data) > _MAX_BACKUP_BYTES:
        raise ConfigActionInputError("encrypted rollback artifact changed while being read")
    return data


def _write_backup(path_value: str, data: bytes) -> None:
    if not path_value or not isinstance(data, bytes) or not 1 <= len(data) <= _MAX_BACKUP_BYTES:
        raise ConfigActionInputError("encrypted rollback output path or data is invalid")
    destination = Path(path_value)
    parent = destination.parent
    if parent.is_symlink() or not parent.is_dir() or destination.exists() or destination.is_symlink():
        raise ConfigActionInputError("refusing to overwrite or follow an existing rollback artifact path")
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0)
    try:
        descriptor = os.open(destination, flags, 0o600)
        with os.fdopen(descriptor, "wb") as handle:
            handle.write(data)
            handle.flush()
            os.fsync(handle.fileno())
    except OSError:
        raise ConfigActionInputError("encrypted rollback artifact could not be saved safely") from None


def _connection(source: dict[str, str], transport_factory: Callable[..., Any]):
    required = (
        "MC_SFTP_HOST", "MC_SFTP_PORT", "MC_SFTP_USERNAME",
        "MC_SFTP_HOST_KEY_SHA256", "MC_SFTP_PASSWORD",
    )
    missing = [name for name in required if not str(source.get(name, "")).strip()]
    if missing:
        raise ConfigActionInputError("SFTP connection configuration is incomplete")
    try:
        port = int(source["MC_SFTP_PORT"])
    except (ValueError, TypeError):
        raise ConfigActionInputError("SFTP port configuration is invalid") from None
    if not 1 <= port <= 65535:
        raise ConfigActionInputError("SFTP port configuration is invalid")
    return transport_factory(
        host=source["MC_SFTP_HOST"],
        port=port,
        username=source["MC_SFTP_USERNAME"],
        password=source["MC_SFTP_PASSWORD"],
        expected_host_key_fingerprint=source["MC_SFTP_HOST_KEY_SHA256"],
        timeout=20,
    )


def run_action(
    command: str,
    *,
    env: dict[str, str] | None = None,
    transport_factory: Callable[..., Any] = ParamikoSftpTransport,
    now=None,
    output_path: str = "",
    backup_path: str = "",
) -> dict[str, Any]:
    """Run one explicit workflow phase. No connection occurs before input validation."""
    source = _source_env(env)
    mode = str(source.get("STARSBOX_MODE", "")).strip()
    if command in {"prepare", "apply"} and mode != "apply":
        raise ConfigActionInputError("workflow mode does not match the requested apply phase")
    if command == "rollback" and mode != "rollback":
        raise ConfigActionInputError("workflow mode does not match the requested rollback phase")

    if command in {"prepare", "apply"}:
        if not _is_true(source.get("STARSBOX_CONFIRM_APPLY", "")):
            return {"ok": True, "executed": False, "reason": "manual_apply_confirmation_missing"}
        proposal = _load_proposal(source.get("STARSBOX_PROPOSAL_JSON", ""))
        digest = str(source.get("STARSBOX_TYPED_APPROVAL_DIGEST", "")).strip()
        approval_id = str(source.get("STARSBOX_MANUAL_APPROVAL_ID", "")).strip()
        if not _DIGEST.fullmatch(digest) or not _APPROVAL.fullmatch(approval_id):
            raise ConfigActionInputError("typed approval digest or ID is invalid")
        if not verify_config_edit_proposal(proposal, digest, approval_id, now=now):
            raise ConfigActionInputError("proposal or manual approval is invalid or expired")
    elif command == "rollback":
        if not _is_true(source.get("STARSBOX_CONFIRM_ROLLBACK", "")):
            return {"ok": True, "executed": False, "reason": "manual_rollback_confirmation_missing"}
        run_id = str(source.get("STARSBOX_BACKUP_RUN_ID", "")).strip()
        if not _RUN_ID.fullmatch(run_id):
            raise ConfigActionInputError("backup workflow run ID must contain digits only")
        approval_id = str(source.get("STARSBOX_ROLLBACK_APPROVAL_ID", "")).strip()
        if not _APPROVAL.fullmatch(approval_id):
            raise ConfigActionInputError("typed rollback approval ID is invalid")
    else:
        raise ConfigActionInputError("unknown config transaction command")

    encryption_key = str(source.get("STARSBOX_BACKUP_ENCRYPTION_KEY", ""))
    decode_rollback_key(encryption_key)
    if command == "prepare" and not output_path:
        raise ConfigActionInputError("encrypted rollback output path is required")
    if command in {"apply", "rollback"}:
        backup_container = _load_backup(backup_path)
        # Authenticate the artifact before opening any network connection.
        backup = decrypt_config_rollback_container(backup_container, encryption_key)
        if command == "apply":
            if (backup["proposal_id"] != proposal["proposal_id"]
                    or backup["approval_id"] != approval_id
                    or backup["approval_digest"] != digest):
                raise ConfigActionInputError("rollback artifact does not match the supplied proposal")
        elif backup["approval_id"] != approval_id:
            raise ConfigActionInputError("rollback approval ID does not match the encrypted artifact")

    transport = _connection(source, transport_factory)
    try:
        transport.connect()
        if command == "prepare":
            backup_container = prepare_config_edit(
                transport, proposal, typed_digest=digest,
                typed_approval_id=approval_id, encryption_key=encryption_key, now=now,
            )
            _write_backup(output_path, backup_container)
            return {
                "ok": True,
                "prepared": True,
                "proposal_id": proposal["proposal_id"],
                "original_sha256": proposal["original_sha256"],
                "proposed_sha256": proposal["proposed_sha256"],
                "encrypted_backup_bytes": len(backup_container),
            }
        if command == "apply":
            result = apply_config_edit(
                transport, proposal, backup_container,
                typed_digest=digest, typed_approval_id=approval_id,
                encryption_key=encryption_key, confirm_apply=True, now=now,
            )
            return {"ok": True, "result": result}
        result = rollback_config_edit(
            transport, backup_container, encryption_key=encryption_key,
            typed_approval_id=approval_id, confirm_rollback=True,
        )
        return {"ok": True, "result": result}
    finally:
        transport.close()


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="One-file, manually approved SFTP config transaction.")
    parser.add_argument("command", choices=("prepare", "apply", "rollback"))
    parser.add_argument("--output", default="", help="New encrypted artifact destination (prepare only).")
    parser.add_argument("--backup", default="", help="Encrypted rollback artifact path (apply/rollback).")
    args = parser.parse_args(argv)
    try:
        result = run_action(
            args.command, output_path=args.output, backup_path=args.backup
        )
    except Exception as exc:
        # Deliberately omit exception text: it may originate in remote metadata.
        print(json.dumps({
            "ok": False,
            "error_type": type(exc).__name__,
            "error": "SFTP config transaction was rejected or failed safely; review the workflow inputs and retained encrypted artifact.",
        }, ensure_ascii=False), file=sys.stderr)
        return 2
    print(json.dumps(result, ensure_ascii=False))
    return 0


if __name__ == "__main__":
    sys.exit(main())
