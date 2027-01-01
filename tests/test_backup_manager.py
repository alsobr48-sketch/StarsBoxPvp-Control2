import hashlib
import json
import sys
import tempfile
import unittest
from datetime import datetime, timezone
from pathlib import Path
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from starsboxpvp.backup_manager import (  # noqa: E402
    BackupError,
    BackupManager,
    IntegrityError,
    RestoreGateError,
)

FIXED = datetime(2026, 1, 2, 3, 4, 5, tzinfo=timezone.utc)


def manager(root):
    return BackupManager(Path(root), clock=lambda: FIXED)


def make_source(base: Path) -> Path:
    source = base / "world"
    (source / "plugins" / "Foo").mkdir(parents=True)
    (source / "empty-dir").mkdir()
    (source / "server.properties").write_text("motd=hello\n", encoding="utf-8")
    (source / "plugins" / "Foo" / "config.yml").write_text("enabled: true\n", encoding="utf-8")
    return source


class BackupManagerTests(unittest.TestCase):
    def test_create_and_verify_with_hashes(self):
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            source = make_source(base)
            mgr = manager(base / "backups")
            backup = mgr.create_backup(source, label="test world")
            self.assertTrue(backup.name.startswith("20260102T030405Z_test-world"))
            manifest = json.loads((backup / "manifest.json").read_text(encoding="utf-8"))
            self.assertEqual(len(manifest["entries"]), 2)
            for entry in manifest["entries"]:
                stored = backup / "files" / Path(*entry["path"].split("/"))
                self.assertEqual(entry["sha256"], hashlib.sha256(stored.read_bytes()).hexdigest())
            report = mgr.verify(backup)
            self.assertTrue(report.ok, report.issues)
            self.assertEqual(report.checked_files, 2)

    def test_corruption_detected_and_restore_refused(self):
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            backup = manager(base / "backups").create_backup(make_source(base))
            stored = backup / "files" / "server.properties"
            stored.write_bytes(stored.read_bytes() + b"corrupt")
            mgr = manager(base / "backups")
            report = mgr.verify(backup)
            self.assertFalse(report.ok)
            self.assertTrue(any("server.properties" in i for i in report.issues))
            destination = base / "restored"
            with self.assertRaises(IntegrityError):
                mgr.restore(backup, destination, confirm=True)
            self.assertFalse(destination.exists())

    def test_second_backup_same_timestamp_never_overwrites(self):
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            source = make_source(base)
            mgr = manager(base / "backups")
            first = mgr.create_backup(source, label="snap")
            first_bytes = (first / "files" / "server.properties").read_bytes()
            (source / "server.properties").write_text("motd=changed\n", encoding="utf-8")
            second = mgr.create_backup(source, label="snap")
            self.assertNotEqual(first, second)
            self.assertEqual((first / "files" / "server.properties").read_bytes(), first_bytes)
            self.assertEqual(mgr.list_backups(), sorted([first.name, second.name]))

    def test_restore_requires_confirm_and_empty_destination(self):
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            mgr = manager(base / "backups")
            backup = mgr.create_backup(make_source(base))

            dest = base / "restored"
            with self.assertRaises(RestoreGateError):
                mgr.restore(backup, dest)  # no confirm

            report = mgr.restore(backup, dest, confirm=True)
            self.assertTrue(report.ok)
            self.assertEqual(
                (dest / "plugins" / "Foo" / "config.yml").read_text(encoding="utf-8"),
                "enabled: true\n",
            )
            self.assertTrue((dest / "empty-dir").is_dir())

            occupied = base / "occupied"
            occupied.mkdir()
            keep = occupied / "keep.txt"
            keep.write_text("do not touch", encoding="utf-8")
            with self.assertRaises(RestoreGateError):
                mgr.restore(backup, occupied, confirm=True)
            self.assertEqual(keep.read_text(encoding="utf-8"), "do not touch")

    def test_manifest_traversal_rejected(self):
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            mgr = manager(base / "backups")
            backup = mgr.create_backup(make_source(base))
            manifest_path = backup / "manifest.json"
            manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
            manifest["entries"][0]["path"] = "../evil.txt"
            manifest_path.write_text(json.dumps(manifest), encoding="utf-8")
            with self.assertRaises(IntegrityError):
                mgr.verify(backup)
            with self.assertRaises(IntegrityError):
                mgr.restore(backup, base / "out", confirm=True)
            self.assertFalse((base / "evil.txt").exists())

    def test_failed_backup_cleans_incomplete_directory(self):
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            source = make_source(base)
            mgr = manager(base / "backups")
            original = BackupManager._copy_verified
            calls = {"count": 0}

            def flaky(self, src, dst):
                calls["count"] += 1
                if calls["count"] == 2:
                    raise OSError("simulated copy failure")
                return original(self, src, dst)

            with patch.object(BackupManager, "_copy_verified", flaky):
                with self.assertRaises(OSError):
                    mgr.create_backup(source, label="flaky")
            self.assertEqual(mgr.list_backups(), [])
            leftovers = list((base / "backups").iterdir()) if (base / "backups").exists() else []
            self.assertEqual(leftovers, [])

    def test_missing_source_rejected(self):
        with tempfile.TemporaryDirectory() as tmp:
            with self.assertRaises(BackupError):
                manager(Path(tmp) / "backups").create_backup(Path(tmp) / "nope")


    def test_restore_refuses_symlink_destination(self):
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            mgr = manager(base / "backups")
            backup = mgr.create_backup(make_source(base))
            outside = base / "outside"
            outside.mkdir()
            link = base / "restore-link"
            link.symlink_to(outside, target_is_directory=True)

            with self.assertRaises(RestoreGateError):
                mgr.restore(backup, link, confirm=True)
            self.assertEqual(list(outside.iterdir()), [])

    def test_verify_refuses_symlinked_backup_file(self):
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            mgr = manager(base / "backups")
            backup = mgr.create_backup(make_source(base))
            stored = backup / "files" / "server.properties"
            external = base / "external.properties"
            external.write_text("motd=external\\n", encoding="utf-8")
            stored.unlink()
            stored.symlink_to(external)

            with self.assertRaises(IntegrityError):
                mgr.verify(backup)

if __name__ == "__main__":
    unittest.main()
