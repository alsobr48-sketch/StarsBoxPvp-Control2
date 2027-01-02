"""Manually approved, single-file SFTP config transactions with encrypted rollback.

The transaction is intentionally separate from the Gemini read-only router.
A durable encrypted artifact must exist before the atomic SFTP replacement.
"""
from __future__ import annotations

import base64
import binascii
import hashlib
import hmac
import json
import re
import secrets
from typing import Any

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from .config_edit_proposals import (
    ConfigEditProposalError,
    rebuild_config_edit_content,
    validate_config_edit_path,
    verify_config_edit_proposal,
)
from .security_gate import OperationRequest, PermissionLevel, SafetyGate
from .sftp_client import SftpError, SftpReader

MAGIC = b"STARSBOX-CONFIG-ROLLBACK\x01"
NONCE_BYTES = 12
KEY_BYTES = 32
MAX_CONFIG_BYTES = 64 * 1024
MAX_CONTAINER_BYTES = 128 * 1024
_PROPOSAL_ID = re.compile(r"^SFP-[A-F0-9]{12}$")
_APPROVAL_ID = re.compile(r"^APR-[A-F0-9]{12}$")
_SHA256 = re.compile(r"^[0-9a-f]{64}$")


class ConfigApplyError(RuntimeError):
    """A manual SFTP configuration transaction was rejected or failed safely."""


class ConfigRollbackError(ConfigApplyError):
    """A single-file rollback was rejected or failed safely."""


def decode_rollback_key(value: str) -> bytes:
    if not isinstance(value, str) or not value.strip():
        raise ConfigApplyError("required config rollback encryption secret is missing")
    try:
        key = base64.b64decode(value.strip(), validate=True)
    except (ValueError, binascii.Error, UnicodeEncodeError):
        raise ConfigApplyError("config rollback encryption key must be base64 for 32 random bytes") from None
    if len(key) != KEY_BYTES:
        raise ConfigApplyError("config rollback encryption key must be base64 for 32 random bytes")
    return key


def _strict_object(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    result: dict[str, Any] = {}
    for key, value in pairs:
        if key in result:
            raise ConfigApplyError("encrypted rollback metadata contains duplicate keys")
        result[key] = value
    return result


def _reader(transport: Any) -> SftpReader:
    return SftpReader(
        transport,
        allowed_roots=("plugins",),
        allowed_files=frozenset(),
        max_file_bytes=MAX_CONFIG_BYTES,
        max_list_entries=100,
        retries=0,
    )


def _read_target(reader: SftpReader, path: str) -> bytes:
    normalized = validate_config_edit_path(path)
    if normalized != path:
        raise ConfigApplyError("config target path is not canonical")
    try:
        before = reader.stat(normalized)
        if before.is_directory is not False or before.size is None or not 1 <= before.size <= MAX_CONFIG_BYTES:
            raise ConfigApplyError("config target must be a regular file between 1 byte and 64 KiB")
        data = reader.read_file(normalized)
        after = reader.stat(normalized)
    except SftpError:
        raise ConfigApplyError("SFTP target inspection or read failed safely") from None
    if (after.is_directory is not False or after.size != len(data)
            or before.size != after.size or not 1 <= len(data) <= MAX_CONFIG_BYTES):
        raise ConfigApplyError("config target changed while it was being read")
    return data


def _verify_proposal(
    proposal: dict[str, Any],
    typed_digest: str,
    typed_approval_id: str,
    *,
    now=None,
) -> str:
    if not verify_config_edit_proposal(
        proposal, typed_digest, typed_approval_id, now=now
    ):
        raise ConfigApplyError("proposal, approval digest, approval ID, or 30-minute review window is invalid")
    try:
        path = validate_config_edit_path(proposal["path"])
    except ConfigEditProposalError:
        raise ConfigApplyError("proposal target is outside the approved plugin-config scope") from None
    if path != proposal["path"]:
        raise ConfigApplyError("proposal target path is not canonical")
    return path


def _build_payload(
    proposal: dict[str, Any],
    original_content: bytes,
    typed_digest: str,
) -> dict[str, Any]:
    path = validate_config_edit_path(proposal["path"])
    proposed_content = rebuild_config_edit_content(proposal, original_content)
    original_hash = hashlib.sha256(original_content).hexdigest()
    proposed_hash = hashlib.sha256(proposed_content).hexdigest()
    return {
        "format": 1,
        "path": path,
        "proposal_id": proposal["proposal_id"],
        "approval_id": proposal["approval_id"],
        "approval_digest": typed_digest,
        "original_sha256": original_hash,
        "proposed_sha256": proposed_hash,
        "original_content_b64": base64.b64encode(original_content).decode("ascii"),
    }


def encrypt_config_rollback_container(
    proposal: dict[str, Any],
    original_content: bytes,
    typed_digest: str,
    encryption_key: str,
) -> bytes:
    """Create a self-contained, authenticated AES-256-GCM container for one file."""
    if len(original_content) > MAX_CONFIG_BYTES:
        raise ConfigApplyError("original config exceeds the rollback file-size limit")
    payload = _build_payload(proposal, original_content, typed_digest)
    key = decode_rollback_key(encryption_key)
    encoded = json.dumps(
        payload, ensure_ascii=False, sort_keys=True, separators=(",", ":")
    ).encode("utf-8")
    nonce = secrets.token_bytes(NONCE_BYTES)
    container = MAGIC + nonce + AESGCM(key).encrypt(nonce, encoded, MAGIC)
    if len(container) > MAX_CONTAINER_BYTES:
        raise ConfigApplyError("encrypted rollback container exceeds its size limit")
    # Verify the exact bytes that will be uploaded before allowing the caller
    # to persist them as a GitHub Actions artifact.
    decrypt_config_rollback_container(container, encryption_key)
    return container


def decrypt_config_rollback_container(
    container: bytes,
    encryption_key: str,
) -> dict[str, Any]:
    """Authenticate and validate a rollback container; never write to SFTP."""
    if (not isinstance(container, bytes) or len(container) > MAX_CONTAINER_BYTES
            or not container.startswith(MAGIC)
            or len(container) <= len(MAGIC) + NONCE_BYTES + 16):
        raise ConfigRollbackError("encrypted rollback container header or size is invalid")
    key = decode_rollback_key(encryption_key)
    nonce_start = len(MAGIC)
    nonce = container[nonce_start:nonce_start + NONCE_BYTES]
    ciphertext = container[nonce_start + NONCE_BYTES:]
    try:
        plaintext = AESGCM(key).decrypt(nonce, ciphertext, MAGIC)
    except InvalidTag:
        raise ConfigRollbackError("encrypted rollback authentication failed") from None
    try:
        payload = json.loads(plaintext.decode("utf-8"), object_pairs_hook=_strict_object)
    except (json.JSONDecodeError, UnicodeDecodeError, ConfigApplyError):
        raise ConfigRollbackError("encrypted rollback metadata is invalid") from None
    expected_fields = {
        "format", "path", "proposal_id", "approval_id", "approval_digest",
        "original_sha256", "proposed_sha256", "original_content_b64",
    }
    if not isinstance(payload, dict) or set(payload) != expected_fields:
        raise ConfigRollbackError("encrypted rollback metadata fields are invalid")
    if type(payload.get("format")) is not int or payload["format"] != 1:
        raise ConfigRollbackError("encrypted rollback format is unsupported")
    try:
        path = validate_config_edit_path(payload["path"])
    except (ConfigEditProposalError, TypeError):
        raise ConfigRollbackError("encrypted rollback target path is invalid") from None
    if path != payload["path"]:
        raise ConfigRollbackError("encrypted rollback target path is not canonical")
    if not isinstance(payload.get("proposal_id"), str) or not _PROPOSAL_ID.fullmatch(payload["proposal_id"]):
        raise ConfigRollbackError("encrypted rollback proposal ID is invalid")
    if not isinstance(payload.get("approval_id"), str) or not _APPROVAL_ID.fullmatch(payload["approval_id"]):
        raise ConfigRollbackError("encrypted rollback approval ID is invalid")
    digest = payload.get("approval_digest")
    if not isinstance(digest, str) or not _SHA256.fullmatch(digest):
        raise ConfigRollbackError("encrypted rollback approval digest is invalid")
    if not hmac.compare_digest(payload["approval_id"], "APR-" + digest[:12].upper()):
        raise ConfigRollbackError("encrypted rollback approval binding is invalid")
    for field in ("original_sha256", "proposed_sha256"):
        if not isinstance(payload.get(field), str) or not _SHA256.fullmatch(payload[field]):
            raise ConfigRollbackError("encrypted rollback file hash is invalid")
    if payload["original_sha256"] == payload["proposed_sha256"]:
        raise ConfigRollbackError("encrypted rollback hashes must describe a real change")
    encoded_original = payload.get("original_content_b64")
    if not isinstance(encoded_original, str):
        raise ConfigRollbackError("encrypted rollback file data is missing")
    try:
        original = base64.b64decode(encoded_original, validate=True)
    except (ValueError, binascii.Error):
        raise ConfigRollbackError("encrypted rollback file data is invalid") from None
    if not 1 <= len(original) <= MAX_CONFIG_BYTES:
        raise ConfigRollbackError("encrypted rollback file data exceeds its size limit")
    if hashlib.sha256(original).hexdigest() != payload["original_sha256"]:
        raise ConfigRollbackError("encrypted rollback original file hash does not match")
    return {**payload, "original_content": original}


def _require_gate(
    path: str,
    approval_id: str,
    *,
    operation: str,
    content: bytes,
    expected_hash: str,
    backup_verified: bool,
) -> None:
    gate = SafetyGate(
        level=PermissionLevel.APPLY,
        enable_apply=True,
        manual_approval_id=approval_id,
    )
    gate.require(OperationRequest(
        operation=operation,
        level=PermissionLevel.APPLY,
        path=path,
        path_allowed=True,
        backup_verified=backup_verified,
        content_verified=hashlib.sha256(content).hexdigest() == expected_hash,
        manual_approval_id=approval_id,
        post_check="read back the exact remote file and verify its SHA-256",
    ))


def _atomic_replace(
    transport: Any,
    path: str,
    content: bytes,
    *,
    current_hash: str,
    new_hash: str,
    approval_id: str,
    operation: str,
) -> None:
    writer = getattr(transport, "atomic_replace_config", None)
    if not callable(writer):
        raise ConfigApplyError("SFTP transport lacks the required atomic config writer")
    try:
        writer(
            path,
            content,
            expected_current_sha256=current_hash,
            expected_new_sha256=new_hash,
            manual_approval_id=approval_id,
            backup_verified=True,
            confirmation=True,
            operation=operation,
        )
    except Exception:
        raise ConfigApplyError("atomic SFTP config replacement failed; the encrypted rollback artifact is retained") from None


def prepare_config_edit(
    transport: Any,
    proposal: dict[str, Any],
    *,
    typed_digest: str,
    typed_approval_id: str,
    encryption_key: str,
    now=None,
) -> bytes:
    """Read and validate the selected live config, then produce its encrypted backup."""
    path = _verify_proposal(proposal, typed_digest, typed_approval_id, now=now)
    reader = _reader(transport)
    original = _read_target(reader, path)
    if hashlib.sha256(original).hexdigest() != proposal["original_sha256"]:
        raise ConfigApplyError("live config changed since the proposal was created")
    # Rebuild now, before creating the artifact, so malformed or mismatched
    # proposed content never advances to the apply phase.
    rebuild_config_edit_content(proposal, original)
    return encrypt_config_rollback_container(
        proposal, original, typed_digest, encryption_key
    )


def apply_config_edit(
    transport: Any,
    proposal: dict[str, Any],
    rollback_container: bytes,
    *,
    typed_digest: str,
    typed_approval_id: str,
    encryption_key: str,
    confirm_apply: bool,
    now=None,
) -> dict[str, Any]:
    """Apply one approved YAML scalar, automatically restoring the original on a detected failure."""
    if confirm_apply is not True:
        raise ConfigApplyError("explicit manual apply confirmation is required")
    path = _verify_proposal(proposal, typed_digest, typed_approval_id, now=now)
    backup = decrypt_config_rollback_container(rollback_container, encryption_key)
    for field in (
        "path", "proposal_id", "approval_id", "approval_digest",
        "original_sha256", "proposed_sha256",
    ):
        if not hmac.compare_digest(str(backup[field]), str(
            path if field == "path" else proposal[field] if field not in {"approval_digest"} else typed_digest
        )):
            raise ConfigApplyError("encrypted rollback artifact does not belong to this approved proposal")
    original = backup["original_content"]
    if hashlib.sha256(original).hexdigest() != proposal["original_sha256"]:
        raise ConfigApplyError("encrypted rollback original does not match the proposal")

    reader = _reader(transport)
    live_original = _read_target(reader, path)
    if not hmac.compare_digest(hashlib.sha256(live_original).hexdigest(), proposal["original_sha256"]):
        raise ConfigApplyError("live config changed after rollback preparation; no write was attempted")
    if not hmac.compare_digest(live_original, original):
        raise ConfigApplyError("live config bytes differ from the encrypted rollback copy")
    proposed = rebuild_config_edit_content(proposal, live_original)
    proposed_hash = hashlib.sha256(proposed).hexdigest()
    original_hash = hashlib.sha256(original).hexdigest()
    _require_gate(
        path, typed_approval_id, operation="apply_edit", content=proposed,
        expected_hash=proposed_hash, backup_verified=True,
    )

    try:
        _atomic_replace(
            transport, path, proposed, current_hash=original_hash,
            new_hash=proposed_hash, approval_id=typed_approval_id,
            operation="apply_edit",
        )
        written = _read_target(reader, path)
        if hashlib.sha256(written).hexdigest() != proposed_hash:
            raise ConfigApplyError("remote post-write hash did not match the proposal")
    except Exception:
        # Atomic rename means the target should be either the exact old file
        # or the exact proposed file. Never overwrite an unrelated third state.
        try:
            current = _read_target(reader, path)
            current_hash = hashlib.sha256(current).hexdigest()
            if current_hash == proposed_hash:
                _require_gate(
                    path, typed_approval_id, operation="restore_overwrite",
                    content=original, expected_hash=original_hash, backup_verified=True,
                )
                _atomic_replace(
                    transport, path, original, current_hash=proposed_hash,
                    new_hash=original_hash, approval_id=typed_approval_id,
                    operation="restore_overwrite",
                )
                restored = _read_target(reader, path)
                if hashlib.sha256(restored).hexdigest() == original_hash:
                    raise ConfigApplyError("apply verification failed; the original file was automatically restored")
            elif current_hash == original_hash:
                raise ConfigApplyError("apply failed before changing the target; the original file remains intact")
            else:
                raise ConfigApplyError("remote target is in an unexpected state; retain the encrypted artifact for manual recovery")
        except ConfigApplyError:
            raise
        except Exception:
            raise ConfigApplyError("apply failed and automatic rollback could not be verified; retain the encrypted artifact for recovery") from None
        raise ConfigApplyError("apply failed; the original file was automatically restored")
    return {
        "status": "applied_and_verified",
        "path": path,
        "proposal_id": proposal["proposal_id"],
        "approval_id": typed_approval_id,
        "original_sha256": original_hash,
        "applied_sha256": proposed_hash,
        "automatic_rollback_available": True,
    }


def rollback_config_edit(
    transport: Any,
    rollback_container: bytes,
    *,
    encryption_key: str,
    typed_approval_id: str,
    confirm_rollback: bool,
) -> dict[str, Any]:
    """Restore the one artifact-bound file only when it is still exactly the applied version."""
    if confirm_rollback is not True:
        raise ConfigRollbackError("explicit manual rollback confirmation is required")
    backup = decrypt_config_rollback_container(rollback_container, encryption_key)
    if not isinstance(typed_approval_id, str) or not hmac.compare_digest(
        backup["approval_id"], typed_approval_id
    ):
        raise ConfigRollbackError("typed rollback approval ID does not match the encrypted artifact")

    path = backup["path"]
    original = backup["original_content"]
    original_hash = backup["original_sha256"]
    proposed_hash = backup["proposed_sha256"]
    reader = _reader(transport)
    current = _read_target(reader, path)
    current_hash = hashlib.sha256(current).hexdigest()
    if current_hash == original_hash:
        return {
            "status": "already_restored",
            "path": path,
            "proposal_id": backup["proposal_id"],
            "original_sha256": original_hash,
        }
    if current_hash != proposed_hash:
        raise ConfigRollbackError(
            "remote config is neither the exact applied version nor the original; refusing to overwrite newer changes"
        )

    _require_gate(
        path, typed_approval_id, operation="restore_overwrite",
        content=original, expected_hash=original_hash, backup_verified=True,
    )
    _atomic_replace(
        transport, path, original, current_hash=proposed_hash,
        new_hash=original_hash, approval_id=typed_approval_id,
        operation="restore_overwrite",
    )
    restored = _read_target(reader, path)
    if hashlib.sha256(restored).hexdigest() != original_hash:
        raise ConfigRollbackError("remote rollback failed its post-restore hash check")
    return {
        "status": "restored_and_verified",
        "path": path,
        "proposal_id": backup["proposal_id"],
        "original_sha256": original_hash,
    }
