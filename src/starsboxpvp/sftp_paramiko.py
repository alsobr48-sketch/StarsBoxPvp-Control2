"""Paramiko-backed SFTP transport for the explicitly invoked read-only workflow.

Safety properties:
- Refuses to connect unless a pinned host-key fingerprint and/or a
  known_hosts file is configured *before* any socket is opened.
- Unknown host keys are rejected (never auto-accepted).
- No agent/key discovery surprises: ``allow_agent=False`` and
  ``look_for_keys=False``; an explicit password or key file is used.
- Reads are size-capped; the password is never repr'd or logged.
- Constructing this object performs no network activity. ``connect()``
  is only called by a future approved phase — never by tests here
  against a real server.
"""

from __future__ import annotations

from pathlib import Path
import stat as stat_module
from typing import Optional

from .sftp_client import (
    SftpConfigError,
    SftpError,
    SftpEntry,
    validate_fingerprint_format,
    verify_host_key_fingerprint,
)


class ParamikoSftpTransport:
    def __init__(
        self,
        *,
        host: str,
        port: int,
        username: str,
        password: Optional[str] = None,
        private_key_path: Optional[Path] = None,
        expected_host_key_fingerprint: Optional[str] = None,
        known_hosts_path: Optional[Path] = None,
        timeout: float = 10.0,
    ) -> None:
        if not host or not host.strip() or "://" in host or any(c.isspace() for c in host):
            raise SftpConfigError("a bare SSH/SFTP host name is required")
        if not 1 <= int(port) <= 65535:
            raise SftpConfigError("port must be between 1 and 65535")
        if not username or not username.strip():
            raise SftpConfigError("an SFTP username is required")
        if password is None and private_key_path is None:
            raise SftpConfigError(
                "either a password (from a secret store) or a private key path is required"
            )
        if expected_host_key_fingerprint is None and known_hosts_path is None:
            raise SftpConfigError(
                "host identity verification is required: configure a pinned "
                "SHA256 fingerprint and/or a known_hosts file before connecting"
            )
        self._host = host
        self._port = int(port)
        self._username = username
        self._password = password
        self._private_key_path = Path(private_key_path) if private_key_path else None
        self._expected_fingerprint = (
            validate_fingerprint_format(expected_host_key_fingerprint)
            if expected_host_key_fingerprint
            else None
        )
        self._known_hosts_path = Path(known_hosts_path) if known_hosts_path else None
        self._timeout = float(timeout)
        self._client = None
        self._sftp = None

    def __repr__(self) -> str:
        return "ParamikoSftpTransport(host=<redacted>, username=<redacted>)"

    def connect(self) -> None:
        """Open the SSH/SFTP session after explicit caller invocation."""
        try:
            import paramiko
        except ImportError as exc:  # pragma: no cover - exercised via CI deps
            raise SftpConfigError(
                "paramiko is not installed; install requirements-dev.txt"
            ) from exc

        expected = self._expected_fingerprint
        known_hosts = self._known_hosts_path

        class _PinnedHostKeyPolicy(paramiko.MissingHostKeyPolicy):
            def missing_host_key(self, client, hostname, key):  # noqa: ANN001
                if expected is not None:
                    verify_host_key_fingerprint(key.asbytes(), expected)
                    return
                raise paramiko.SSHException("unknown SSH host key; refusing to connect")

        client = paramiko.SSHClient()
        if expected is not None:
            # A pinned fingerprint is authoritative: every presented host
            # key is checked against it, known or unknown.
            client.set_missing_host_key_policy(_PinnedHostKeyPolicy())
        elif known_hosts is not None:
            try:
                client.load_host_keys(str(known_hosts))
            except OSError as exc:
                raise SftpConfigError("configured known_hosts file could not be read") from exc
            client.set_missing_host_key_policy(paramiko.RejectPolicy())

        try:
            client.connect(
                hostname=self._host,
                port=self._port,
                username=self._username,
                password=self._password,
                key_filename=str(self._private_key_path) if self._private_key_path else None,
                timeout=self._timeout,
                banner_timeout=self._timeout,
                auth_timeout=self._timeout,
                allow_agent=False,
                look_for_keys=False,
            )
            # Treat opening the SFTP subsystem as part of connection setup.
            # If it fails, close the already-authenticated SSH client instead
            # of leaving its socket/session alive without a retained handle.
            sftp = client.open_sftp()
        except SftpConfigError:
            client.close()
            raise
        except Exception as exc:
            client.close()
            raise SftpError("SSH/SFTP session setup failed (details intentionally omitted)") from exc
        self._client = client
        self._sftp = sftp

    def _require_sftp(self):
        if self._sftp is None:
            raise SftpConfigError("transport is not connected")
        return self._sftp

    def read_bytes(self, remote_relative_path: str, max_bytes: int) -> bytes:
        sftp = self._require_sftp()
        chunks: list[bytes] = []
        total = 0
        with sftp.open(remote_relative_path, "rb") as handle:
            while True:
                chunk = handle.read(64 * 1024)
                if not chunk:
                    break
                total += len(chunk)
                if total > max_bytes:
                    raise SftpConfigError("remote file exceeds the configured size limit")
                chunks.append(chunk)
        return b"".join(chunks)

    def list_dir(self, remote_relative_path: str) -> list[SftpEntry]:
        sftp = self._require_sftp()
        entries: list[SftpEntry] = []
        for item in sftp.listdir_attr(remote_relative_path):
            entries.append(
                SftpEntry(
                    path=item.filename,
                    size=item.st_size,
                    is_directory=bool(item.st_mode and stat_module.S_ISDIR(item.st_mode)),
                    is_symlink=bool(item.st_mode and stat_module.S_ISLNK(item.st_mode)),
                )
            )
        return entries

    def lstat(self, remote_relative_path: str) -> SftpEntry:
        """Inspect a remote path without following symbolic links."""
        sftp = self._require_sftp()
        attrs = sftp.lstat(remote_relative_path)
        return SftpEntry(
            path=remote_relative_path,
            size=attrs.st_size,
            is_directory=bool(attrs.st_mode and stat_module.S_ISDIR(attrs.st_mode)),
            is_symlink=bool(attrs.st_mode and stat_module.S_ISLNK(attrs.st_mode)),
        )

    def stat(self, remote_relative_path: str) -> SftpEntry:
        sftp = self._require_sftp()
        attrs = sftp.stat(remote_relative_path)
        return SftpEntry(
            path=remote_relative_path,
            size=attrs.st_size,
            is_directory=bool(attrs.st_mode and stat_module.S_ISDIR(attrs.st_mode)),
            is_symlink=bool(attrs.st_mode and stat_module.S_ISLNK(attrs.st_mode)),
        )

    def write_bytes(self, remote_relative_path: str, data: bytes) -> None:
        # Production writes stay disabled at the SftpWriter layer; this
        # transport method exists only to complete the interface for a
        # future reviewed phase and must not be called directly.
        raise SftpConfigError("direct transport writes are disabled")

    def close(self) -> None:
        try:
            if self._sftp is not None:
                self._sftp.close()
        finally:
            if self._client is not None:
                self._client.close()
            self._sftp = None
            self._client = None

    def __enter__(self) -> "ParamikoSftpTransport":
        self.connect()
        return self

    def __exit__(self, *exc: object) -> None:
        self.close()
