from __future__ import annotations

import hashlib
import stat
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from starsboxpvp.sftp_client import SftpConfigError
from starsboxpvp.sftp_paramiko import ParamikoSftpTransport

TARGET = "plugins/StarsBoxPvp/config.yml"
ORIGINAL = b"combat:\n  cooldown: 4\n"
PROPOSED = b"combat:\n  cooldown: 6\n"
APPROVAL = "APR-0123456789AB"


class MemoryHandle:
    def __init__(self, server, path: str, mode: str) -> None:
        self.server = server
        self.path = path
        self.mode = mode
        self.buffer = bytearray() if "w" in mode or "x" in mode else bytearray(server.files[path])
        self.closed = False

    def __enter__(self):
        return self

    def __exit__(self, exc_type, exc, traceback):
        if exc_type is None and ("w" in self.mode or "x" in self.mode):
            self.server.files[self.path] = bytes(self.buffer)
        self.closed = True

    def read(self, size: int = -1) -> bytes:
        data = bytes(self.buffer)
        if size is None or size < 0:
            return data
        return data[:size]

    def write(self, data: bytes) -> int:
        self.buffer.extend(data)
        return len(data)

    def flush(self) -> None:
        return None


class MemorySftp:
    def __init__(self, *, expose_posix_rename: bool = True) -> None:
        self.files = {TARGET: ORIGINAL}
        self.modes = {TARGET: stat.S_IFREG | 0o640}
        self.directories = {
            "plugins": stat.S_IFDIR | 0o755,
            "plugins/StarsBoxPvp": stat.S_IFDIR | 0o750,
        }
        self.rename_calls = 0
        self.temp_files: set[str] = set()
        if not expose_posix_rename:
            self.posix_rename = None

    def lstat(self, path: str):
        if path in self.directories:
            return type("Attrs", (), {"st_mode": self.directories[path], "st_size": 0})()
        if path in self.files:
            return type("Attrs", (), {
                "st_mode": self.modes[path],
                "st_size": len(self.files[path]),
            })()
        raise FileNotFoundError(path)

    def open(self, path: str, mode: str):
        if "x" in mode and path in self.files:
            raise FileExistsError(path)
        if "x" in mode:
            self.temp_files.add(path)
        if "r" in mode and path not in self.files:
            raise FileNotFoundError(path)
        return MemoryHandle(self, path, mode)

    def chmod(self, path: str, mode: int) -> None:
        self.modes[path] = stat.S_IFREG | mode

    def posix_rename(self, old: str, new: str) -> None:
        self.rename_calls += 1
        if old not in self.files:
            raise FileNotFoundError(old)
        self.files[new] = self.files.pop(old)
        self.modes[new] = self.modes.pop(old)

    def remove(self, path: str) -> None:
        self.files.pop(path, None)
        self.modes.pop(path, None)
        self.temp_files.discard(path)


class ParamikoAtomicConfigWriteTests(unittest.TestCase):
    def _transport(self, sftp: MemorySftp) -> ParamikoSftpTransport:
        transport = ParamikoSftpTransport(
            host="sftp.example.invalid",
            port=22,
            username="test",
            password="test-only",
            expected_host_key_fingerprint="SHA256:" + ("A" * 43),
        )
        transport._sftp = sftp
        return transport

    def _replace(self, transport: ParamikoSftpTransport) -> None:
        transport.atomic_replace_config(
            TARGET,
            PROPOSED,
            expected_current_sha256=hashlib.sha256(ORIGINAL).hexdigest(),
            expected_new_sha256=hashlib.sha256(PROPOSED).hexdigest(),
            manual_approval_id=APPROVAL,
            backup_verified=True,
            confirmation=True,
            operation="apply_edit",
        )

    def test_atomic_replace_writes_exact_bytes_and_preserves_mode(self):
        sftp = MemorySftp()
        transport = self._transport(sftp)
        self._replace(transport)
        self.assertEqual(sftp.files[TARGET], PROPOSED)
        self.assertEqual(stat.S_IMODE(sftp.modes[TARGET]), 0o640)
        self.assertEqual(sftp.rename_calls, 1)
        self.assertFalse(sftp.temp_files)

    def test_wrong_current_hash_refuses_before_creating_temporary_file(self):
        sftp = MemorySftp()
        transport = self._transport(sftp)
        with self.assertRaises(SftpConfigError):
            transport.atomic_replace_config(
                TARGET, PROPOSED,
                expected_current_sha256="0" * 64,
                expected_new_sha256=hashlib.sha256(PROPOSED).hexdigest(),
                manual_approval_id=APPROVAL,
                backup_verified=True,
                confirmation=True,
            )
        self.assertEqual(sftp.files[TARGET], ORIGINAL)
        self.assertEqual(sftp.rename_calls, 0)
        self.assertFalse(sftp.temp_files)

    def test_missing_atomic_rename_extension_refuses_non_atomic_write(self):
        sftp = MemorySftp(expose_posix_rename=False)
        transport = self._transport(sftp)
        with self.assertRaisesRegex(SftpConfigError, "atomic POSIX rename"):
            self._replace(transport)
        self.assertEqual(sftp.files[TARGET], ORIGINAL)
        self.assertEqual(sftp.rename_calls, 0)
        self.assertFalse(sftp.temp_files)

    def test_invalid_confirmation_or_scope_is_rejected(self):
        sftp = MemorySftp()
        transport = self._transport(sftp)
        with self.assertRaises(SftpConfigError):
            transport.atomic_replace_config(
                TARGET, PROPOSED,
                expected_current_sha256=hashlib.sha256(ORIGINAL).hexdigest(),
                expected_new_sha256=hashlib.sha256(PROPOSED).hexdigest(),
                manual_approval_id=APPROVAL,
                backup_verified=True,
                confirmation=False,
            )
        with self.assertRaises(SftpConfigError):
            transport.atomic_replace_config(
                "plugins/Floodgate/config.yml", PROPOSED,
                expected_current_sha256=hashlib.sha256(ORIGINAL).hexdigest(),
                expected_new_sha256=hashlib.sha256(PROPOSED).hexdigest(),
                manual_approval_id=APPROVAL,
                backup_verified=True,
                confirmation=True,
            )
        self.assertEqual(sftp.files[TARGET], ORIGINAL)
        self.assertEqual(sftp.rename_calls, 0)

    def test_general_transport_write_remains_disabled(self):
        transport = self._transport(MemorySftp())
        with self.assertRaises(SftpConfigError):
            transport.write_bytes(TARGET, PROPOSED)
        self.assertEqual(transport._sftp.files[TARGET], ORIGINAL)


if __name__ == "__main__":
    unittest.main()
