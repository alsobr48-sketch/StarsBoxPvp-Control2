from __future__ import annotations

import base64
import hashlib
import io
import json
import os
import stat
import sys
import tempfile
import unittest
import zipfile
from datetime import datetime, timezone
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from starsboxpvp.remote_plugin_backup import MAGIC, create_encrypted_plugin_backup
from starsboxpvp.restore_plugin_backup import restore_encrypted_plugin_backup
from starsboxpvp.remote_plugin_backup import PluginBackupError, PluginBackupIntegrityError
from starsboxpvp.sftp_client import SftpEntry


class FakeReader:
    def __init__(self, files: dict[str, bytes], directories: dict[str, list[SftpEntry]]):
        self.files = files
        self.directories = directories

    def list_directory(self, path: str) -> list[SftpEntry]:
        return list(self.directories[path])

    def stat(self, path: str) -> SftpEntry:
        return SftpEntry(path, size=len(self.files[path]), is_directory=False)

    def read_file(self, path: str) -> bytes:
        return self.files[path]


class EncryptedPluginRestoreTests(unittest.TestCase):
    def setUp(self):
        self.key = base64.b64encode(bytes(range(32))).decode("ascii")
        self.files = {
            "plugins/Alpha.jar": b"ALPHA-JAR-DATA",
            "plugins/Alpha/config.yml": b"enabled: true\n",
        }
        directories = {
            "plugins": [
                SftpEntry("Alpha.jar", len(self.files["plugins/Alpha.jar"]), False),
                SftpEntry("Alpha", None, True),
            ],
            "plugins/Alpha": [
                SftpEntry("config.yml", len(self.files["plugins/Alpha/config.yml"]), False),
            ],
        }
        self.reader = FakeReader(self.files, directories)
        self.clock = lambda: datetime(2027, 1, 2, tzinfo=timezone.utc)
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name)
        self.container = self.root / "plugins.sbx"
        create_encrypted_plugin_backup(
            self.reader, self.container, self.key, clock=self.clock
        )

    def tearDown(self):
        self.tmp.cleanup()

    def test_restore_extracts_only_verified_files_to_private_local_staging(self):
        destination = self.root / "restore-staging"
        result = restore_encrypted_plugin_backup(
            self.container, destination, self.key
        )
        self.assertEqual(result["status"], "restored_to_local_staging")
        self.assertEqual(result["file_count"], 2)
        self.assertEqual(result["total_file_bytes"], sum(map(len, self.files.values())))
        for relative, data in self.files.items():
            self.assertEqual((destination / relative).read_bytes(), data)
            self.assertEqual((destination / relative).stat().st_mode & 0o777, 0o600)
        self.assertEqual(destination.stat().st_mode & 0o777, 0o700)
        self.assertFalse(result["server_modified"])
        self.assertFalse(result["server_connection_opened"])

    def test_existing_destination_is_never_overwritten(self):
        destination = self.root / "existing"
        destination.mkdir()
        sentinel = destination / "keep.txt"
        sentinel.write_text("keep", encoding="utf-8")
        with self.assertRaisesRegex(PluginBackupError, "overwrite"):
            restore_encrypted_plugin_backup(self.container, destination, self.key)
        self.assertEqual(sentinel.read_text(encoding="utf-8"), "keep")

    def test_wrong_key_is_rejected_without_creating_destination(self):
        destination = self.root / "wrong-key-output"
        wrong_key = base64.b64encode(b"x" * 32).decode("ascii")
        with self.assertRaises(PluginBackupIntegrityError):
            restore_encrypted_plugin_backup(self.container, destination, wrong_key)
        self.assertFalse(destination.exists())

    def test_ciphertext_tampering_is_rejected_without_creating_destination(self):
        raw = self.container.read_bytes()
        self.container.write_bytes(raw[:-1] + bytes([raw[-1] ^ 1]))
        destination = self.root / "tampered-output"
        with self.assertRaises(PluginBackupIntegrityError):
            restore_encrypted_plugin_backup(self.container, destination, self.key)
        self.assertFalse(destination.exists())

    def test_symlink_zip_entries_are_rejected(self):
        payload = b"not-a-regular-file"
        manifest = {
            "format": 1,
            "scope": "plugins_static_files",
            "created_at": "2027-01-02T00:00:00+00:00",
            "complete": True,
            "file_count": 1,
            "total_file_bytes": len(payload),
            "entries": [{
                "path": "plugins/Alpha.jar",
                "size": len(payload),
                "sha256": hashlib.sha256(payload).hexdigest(),
            }],
        }
        buffer = io.BytesIO()
        with zipfile.ZipFile(buffer, "w", compression=zipfile.ZIP_DEFLATED) as archive:
            info = zipfile.ZipInfo("plugins/Alpha.jar")
            info.external_attr = (stat.S_IFLNK | 0o777) << 16
            archive.writestr(info, payload)
            archive.writestr("manifest.json", json.dumps(manifest).encode("utf-8"))

        nonce = os.urandom(12)
        encrypted = MAGIC + nonce + AESGCM(base64.b64decode(self.key)).encrypt(
            nonce, buffer.getvalue(), MAGIC
        )
        self.container.write_bytes(encrypted)
        destination = self.root / "symlink-output"
        with self.assertRaises(PluginBackupIntegrityError):
            restore_encrypted_plugin_backup(self.container, destination, self.key)
        self.assertFalse(destination.exists())


if __name__ == "__main__":
    unittest.main()
