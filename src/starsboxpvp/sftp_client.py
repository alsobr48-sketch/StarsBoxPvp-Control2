"""Safe SFTP layer: path policy, read/write separation, bounded retries.

The actual SSH transport lives in :mod:`starsboxpvp.sftp_paramiko` and
is only imported when a future, approved connection phase runs. This
module defines the transport interface so the policy logic can be unit
tested against an in-memory fake without any network or credentials.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import re
import struct
import time
from dataclasses import dataclass
from pathlib import PurePosixPath
from typing import Callable, Protocol

from .path_policy import (
    DEFAULT_READ_FILES,
    DEFAULT_READ_ROOTS,
    PathPolicyError,
    validate_relative_path,
)
from .security_gate import OperationRequest, PermissionDeniedError, PermissionLevel, SafetyGate

DEFAULT_MAX_FILE_BYTES = 5_000_000
_FINGERPRINT_PATTERN = re.compile(r"^SHA256:[A-Za-z0-9+/]+={0,2}$")


class SftpError(RuntimeError):
    """Base error for SFTP-layer failures (messages stay generic)."""


class SftpConfigError(SftpError):
    """Raised for missing/invalid connection configuration."""


class SftpGateError(SftpError):
    """Raised when a write is attempted without APPLY clearance."""


def host_key_fingerprint_sha256(key_blob: bytes) -> str:
    """OpenSSH-style SHA256 fingerprint of a public-key blob.

    Plain RSA keys negotiated as ``rsa-sha2-256``/``rsa-sha2-512`` are
    canonicalized to their ``ssh-rsa`` blob first, because OpenSSH
    fingerprints are computed over the ``ssh-rsa`` encoding regardless
    of the negotiated signature algorithm. Without this, a correct
    RSA host key presented with a SHA2 algorithm name would mismatch.
    """
    canonical = _canonical_rsa_blob(key_blob)
    digest = hashlib.sha256(canonical).digest()
    return "SHA256:" + base64.b64encode(digest).decode("ascii").rstrip("=")


def _canonical_rsa_blob(key_blob: bytes) -> bytes:
    if len(key_blob) < 4:
        return key_blob
    (alg_len,) = struct.unpack(">I", key_blob[:4])
    if alg_len == 0 or 4 + alg_len > len(key_blob):
        return key_blob
    algorithm = key_blob[4 : 4 + alg_len]
    if algorithm in (b"rsa-sha2-256", b"rsa-sha2-512"):
        return struct.pack(">I", len(b"ssh-rsa")) + b"ssh-rsa" + key_blob[4 + alg_len :]
    return key_blob


def validate_fingerprint_format(fingerprint: str) -> str:
    normalized = fingerprint.strip()
    if not _FINGERPRINT_PATTERN.match(normalized):
        raise SftpConfigError(
            "expected host-key fingerprint must look like SHA256:<base64>"
        )
    return normalized


def verify_host_key_fingerprint(key_blob: bytes, expected_fingerprint: str) -> None:
    """Constant-time check of a presented host key against the pinned one."""
    expected = validate_fingerprint_format(expected_fingerprint)
    presented = host_key_fingerprint_sha256(key_blob)
    if not hmac.compare_digest(presented, expected):
        raise SftpConfigError("SSH host key fingerprint mismatch; refusing to proceed")


@dataclass(frozen=True)
class SftpEntry:
    path: str
    size: int | None = None
    is_directory: bool | None = None
    is_symlink: bool = False

    def to_dict(self) -> dict[str, object]:
        return {"path": self.path, "size": self.size, "is_directory": self.is_directory,
                "is_symlink": self.is_symlink}


class SftpTransport(Protocol):
    """Minimal transport contract used by the safe reader/writer."""

    def read_bytes(self, remote_relative_path: str, max_bytes: int) -> bytes: ...
    def list_dir(self, remote_relative_path: str) -> list[SftpEntry]: ...
    def stat(self, remote_relative_path: str) -> SftpEntry: ...
    def lstat(self, remote_relative_path: str) -> SftpEntry: ...
    def write_bytes(self, remote_relative_path: str, data: bytes) -> None: ...
    def close(self) -> None: ...


class SftpReader:
    """Read-only SFTP operations behind the path allowlist."""

    def __init__(
        self,
        transport: SftpTransport,
        *,
        allowed_roots: tuple[str, ...] = DEFAULT_READ_ROOTS,
        allowed_files: frozenset[str] = DEFAULT_READ_FILES,
        max_file_bytes: int = DEFAULT_MAX_FILE_BYTES,
        max_list_entries: int = 5000,
        retries: int = 2,
        backoff_seconds: float = 0.25,
        sleep: Callable[[float], None] = time.sleep,
    ) -> None:
        if retries < 0 or retries > 5:
            raise SftpConfigError("retries must be between 0 and 5")
        self._transport = transport
        self._allowed_roots = allowed_roots
        self._allowed_files = allowed_files
        self._max_file_bytes = max_file_bytes
        self._max_list_entries = max_list_entries
        self._retries = retries
        self._backoff = backoff_seconds
        self._sleep = sleep

    def validate_path(self, raw: str) -> PurePosixPath:
        """Validate a server-relative path against the allowlist."""
        return self._validate(raw)

    def _validate(self, raw: str) -> PurePosixPath:
        try:
            return validate_relative_path(raw, self._allowed_roots, self._allowed_files)
        except PathPolicyError as exc:
            raise SftpError(str(exc)) from exc

    def _with_retry(self, operation: Callable[[], object]) -> object:
        attempt = 0
        while True:
            try:
                return operation()
            except (TimeoutError, ConnectionError, OSError) as exc:
                if attempt >= self._retries:
                    # Generic message: transport errors may embed paths/hosts.
                    raise SftpError(
                        "SFTP operation failed after bounded retries"
                    ) from exc
                self._sleep(self._backoff * (2**attempt))
                attempt += 1

    def _check_no_symlink_components(self, relative: PurePosixPath) -> None:
        lstat = getattr(self._transport, "lstat", None)
        if not callable(lstat):
            raise SftpError("SFTP transport lacks required symlink inspection")
        prefix = PurePosixPath()
        for part in relative.parts:
            prefix = prefix / part
            entry = self._with_retry(lambda path=prefix.as_posix(): lstat(path))
            if not isinstance(entry, SftpEntry):
                raise SftpError("SFTP transport returned invalid path metadata")
            if entry.is_symlink:
                raise SftpError("symbolic links are not allowed in readable paths")

    def read_file(self, remote_path: str) -> bytes:
        relative = self._validate(remote_path)
        self._check_no_symlink_components(relative)
        data = self._with_retry(
            lambda: self._transport.read_bytes(relative.as_posix(), self._max_file_bytes)
        )
        assert isinstance(data, (bytes, bytearray))
        if len(data) > self._max_file_bytes:
            raise SftpError("remote file exceeds the configured size limit")
        return bytes(data)

    def read_text(self, remote_path: str, *, encoding: str = "utf-8") -> str:
        return self.read_file(remote_path).decode(encoding, errors="replace")

    def read_latest_log(self) -> str:
        """Future-phase helper: fetch logs/latest.log within size bounds."""
        return self.read_text("logs/latest.log")

    def list_directory(self, remote_path: str) -> list[SftpEntry]:
        relative = self._validate(remote_path)
        self._check_no_symlink_components(relative)
        entries = self._with_retry(
            lambda: self._transport.list_dir(relative.as_posix())
        )
        assert isinstance(entries, list)
        if len(entries) > self._max_list_entries:
            raise SftpError("directory listing exceeds the configured entry limit")
        # Sanitize server-supplied names: only the final path component
        # is kept, so a hostile/buggy server cannot smuggle traversal
        # sequences into downstream path handling.
        sanitized: list[SftpEntry] = []
        for entry in entries:
            base_name = entry.path.replace("\\", "/").rstrip("/").rsplit("/", 1)[-1]
            if base_name in ("", ".", ".."):
                continue
            sanitized.append(
                SftpEntry(path=base_name, size=entry.size, is_directory=entry.is_directory,
                          is_symlink=entry.is_symlink)
            )
        return sanitized

    def list_plugin_jars(self) -> list[SftpEntry]:
        entries = self.list_directory("plugins")
        return [
            entry
            for entry in entries
            if not entry.is_symlink and entry.path.rsplit("/", 1)[-1].lower().endswith(".jar")
        ]

    def stat(self, remote_path: str) -> SftpEntry:
        relative = self._validate(remote_path)
        self._check_no_symlink_components(relative)
        result = self._with_retry(
            lambda: self._transport.stat(relative.as_posix())
        )
        assert isinstance(result, SftpEntry)
        # Always report the validated relative path, never a
        # server-supplied echo of it.
        return SftpEntry(
            path=relative.as_posix(), size=result.size, is_directory=result.is_directory
        )


class SftpWriter:
    """Server writes are gated and disabled in this build.

    A future phase may implement ``write_bytes`` only after the
    SecurityGate grants APPLY with manual approval, a verified backup,
    verified content, and a post-check — and only through a transport
    wired for production. Until then every attempt raises, even with a
    powerless gate passed by mistake.
    """

    # Hard build-level lock. Tests assert this stays False.
    SERVER_WRITES_ENABLED = False

    def __init__(self, transport: SftpTransport, reader: SftpReader) -> None:
        self._transport = transport
        self._reader = reader

    def write_file(
        self,
        remote_path: str,
        data: bytes,
        *,
        gate: SafetyGate,
        manual_approval_id: str,
        backup_verified: bool,
        post_check: str,
    ) -> None:
        relative = self._reader.validate_path(remote_path)
        request = OperationRequest(
            operation="apply_edit",
            level=PermissionLevel.APPLY,
            path=relative.as_posix(),
            path_allowed=True,
            backup_verified=backup_verified,
            content_verified=bool(data),
            manual_approval_id=manual_approval_id,
            post_check=post_check,
        )
        try:
            gate.require(request)
        except PermissionDeniedError as exc:
            raise SftpGateError(str(exc)) from exc
        raise SftpGateError(
            "server writes are disabled in this build; use STAGE proposals only"
        )
