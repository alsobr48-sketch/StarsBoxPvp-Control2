from __future__ import annotations

import base64
import hashlib
import sys
import tempfile
import unittest
from datetime import datetime, timezone
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from starsboxpvp.remote_plugin_backup import (
    MAGIC, PluginBackupError, PluginBackupIntegrityError,
    create_encrypted_plugin_backup, decode_encryption_key, verify_encrypted_container,
)
from starsboxpvp.sftp_client import SftpEntry


class FakeReader:
    def __init__(self, files: dict[str, bytes], directories: dict[str, list[SftpEntry]]):
        self.files = files
        self.directories = directories
        self.read_paths: list[str] = []

    def list_directory(self, path: str) -> list[SftpEntry]:
        return list(self.directories[path])

    def stat(self, path: str) -> SftpEntry:
        return SftpEntry(path, size=len(self.files[path]), is_directory=False)

    def read_file(self, path: str) -> bytes:
        self.read_paths.append(path)
        return self.files[path]


class RemotePluginBackupTests(unittest.TestCase):
    def setUp(self):
        self.key = base64.b64encode(bytes(range(32))).decode("ascii")
        self.files = {
            "plugins/Alpha.jar": b"JAR_BINARY_ALPHA",
            "plugins/Alpha/config.yml": b"enabled: true\nsecret: not-a-real-secret",
            "plugins/Alpha/users/private.json": b'{"player":"private"}',
            "plugins/Alpha/cache/cache.db": b"database-content",
            "plugins/Geyser-Spigot/config.yml": b"bedrock-config",
            "plugins/Alpha/private.sqlite": b"sqlite-content",
        }
        self.directories = {
            "plugins": [
                SftpEntry("Alpha.jar", len(self.files["plugins/Alpha.jar"]), False),
                SftpEntry("Alpha", None, True),
                SftpEntry("Geyser-Spigot", None, True),
                SftpEntry("linked.jar", 1, False, is_symlink=True),
            ],
            "plugins/Alpha": [
                SftpEntry("config.yml", len(self.files["plugins/Alpha/config.yml"]), False),
                SftpEntry("users", None, True),
                SftpEntry("cache", None, True),
                SftpEntry("private.sqlite", len(self.files["plugins/Alpha/private.sqlite"]), False),
            ],
        }
        self.reader = FakeReader(self.files, self.directories)
        self.clock = lambda: datetime(2027, 1, 1, tzinfo=timezone.utc)

    def test_backup_is_encrypted_and_contains_only_selected_static_files(self):
        with tempfile.TemporaryDirectory() as tmp:
            output = Path(tmp) / "plugins.sbx"
            result = create_encrypted_plugin_backup(self.reader, output, self.key, clock=self.clock)
            self.assertTrue(result["encryption_verified"])
            self.assertEqual(result["file_count"], 2)
            self.assertEqual(result["source_bytes"], len(self.files["plugins/Alpha.jar"]) + len(self.files["plugins/Alpha/config.yml"]))
            self.assertEqual(set(self.reader.read_paths), {"plugins/Alpha.jar", "plugins/Alpha/config.yml"})
            raw = output.read_bytes()
            self.assertTrue(raw.startswith(MAGIC))
            self.assertNotIn(b"JAR_BINARY_ALPHA", raw)
            self.assertNotIn(b"enabled: true", raw)
            self.assertNotIn(b"private.json", raw)
            self.assertEqual(output.stat().st_mode & 0o777, 0o600)
            verification = verify_encrypted_container(raw, decode_encryption_key(self.key))
            self.assertEqual(verification, {"verified": True, "checked_files": 2, "total_file_bytes": result["source_bytes"]})

    def test_invalid_key_formats_are_rejected(self):
        for invalid in ("", "not-base64", base64.b64encode(b"short").decode()):
            with self.assertRaises(PluginBackupError):
                decode_encryption_key(invalid)

    def test_wrong_key_and_ciphertext_tampering_are_rejected(self):
        with tempfile.TemporaryDirectory() as tmp:
            output = Path(tmp) / "plugins.sbx"
            create_encrypted_plugin_backup(self.reader, output, self.key, clock=self.clock)
            raw = output.read_bytes()
            wrong_key = base64.b64encode(b"z" * 32).decode()
            with self.assertRaises(PluginBackupIntegrityError):
                verify_encrypted_container(raw, decode_encryption_key(wrong_key))
            tampered = raw[:-1] + bytes([raw[-1] ^ 1])
            with self.assertRaises(PluginBackupIntegrityError):
                verify_encrypted_container(tampered, decode_encryption_key(self.key))

    def test_existing_backup_is_never_overwritten(self):
        with tempfile.TemporaryDirectory() as tmp:
            output = Path(tmp) / "plugins.sbx"
            output.write_bytes(b"keep-existing")
            with self.assertRaisesRegex(PluginBackupError, "overwrite"):
                create_encrypted_plugin_backup(self.reader, output, self.key, clock=self.clock)
            self.assertEqual(output.read_bytes(), b"keep-existing")

    def test_file_change_during_backup_aborts_before_writing_container(self):
        class ChangingReader(FakeReader):
            def __init__(self, *args, **kwargs):
                super().__init__(*args, **kwargs)
                self.stat_calls = {}
            def stat(self, path):
                count = self.stat_calls.get(path, 0) + 1
                self.stat_calls[path] = count
                size = len(self.files[path]) if count == 1 else len(self.files[path]) + 1
                return SftpEntry(path, size=size, is_directory=False)
        reader = ChangingReader(self.files, self.directories)
        with tempfile.TemporaryDirectory() as tmp:
            output = Path(tmp) / "plugins.sbx"
            with self.assertRaisesRegex(PluginBackupError, "changed"):
                create_encrypted_plugin_backup(reader, output, self.key, clock=self.clock)
            self.assertFalse(output.exists())


if __name__ == "__main__":
    unittest.main()