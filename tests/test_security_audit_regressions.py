"""Regression tests for findings from the independent security audit."""

import json
import sys
import tempfile
import unittest
import zipfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))

from starsboxpvp.backup_manager import BackupManager, IntegrityError, RestoreGateError  # noqa: E402
from starsboxpvp.config_manager import ConfigError, rollback_stage, stage_change  # noqa: E402
from starsboxpvp.plugin_manager import parse_jar  # noqa: E402
import security_scan  # noqa: E402


class BackupAuditRegressionTests(unittest.TestCase):
    def _source(self, base: Path) -> Path:
        source = base / "data"
        source.mkdir(parents=True, exist_ok=True)
        (source / "a.txt").write_text("alpha", encoding="utf-8")
        return source

    def test_restore_destination_file_refused_cleanly(self):
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            mgr = BackupManager(base / "backups")
            backup = mgr.create_backup(self._source(base))
            victim = base / "victim.txt"
            victim.write_text("keep", encoding="utf-8")
            with self.assertRaises(RestoreGateError):
                mgr.restore(backup, victim, confirm=True)
            self.assertEqual(victim.read_text(encoding="utf-8"), "keep")

    def test_manifest_directory_traversal_rejected(self):
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            mgr = BackupManager(base / "backups")
            backup = mgr.create_backup(self._source(base))
            manifest_path = backup / "manifest.json"
            manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
            manifest["directories"] = ["../escape"]
            manifest_path.write_text(json.dumps(manifest), encoding="utf-8")
            with self.assertRaises(IntegrityError):
                mgr.verify(backup)

    def test_source_inside_backup_root_rejected(self):
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            inside = base / "backups" / "nested-source"
            inside.mkdir(parents=True)
            (inside / "f.txt").write_text("x", encoding="utf-8")
            with self.assertRaises(Exception):
                BackupManager(base / "backups").create_backup(inside)


class ConfigRollbackAuditRegressionTests(unittest.TestCase):
    def test_tampered_manifest_paths_rejected(self):
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            old = base / "app.yml"
            new = base / "app.new.yml"
            old.write_text("motd: old\n", encoding="utf-8")
            new.write_text("motd: new\n", encoding="utf-8")
            stage_dir = base / "stage"
            stage_change(old, new, stage_dir)
            manifest_path = stage_dir / "stage-manifest.json"
            manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
            manifest["backup_file"] = "../staged/app.yml"
            manifest_path.write_text(json.dumps(manifest), encoding="utf-8")
            old.write_text("motd: current\n", encoding="utf-8")
            with self.assertRaises(ConfigError):
                rollback_stage(stage_dir, old, confirm=True)
            self.assertEqual(old.read_text(encoding="utf-8"), "motd: current\n")


class PluginAuditRegressionTests(unittest.TestCase):
    def test_oversized_plugin_yml_is_not_loaded(self):
        with tempfile.TemporaryDirectory() as tmp:
            jar = Path(tmp) / "Huge-9.9.jar"
            with zipfile.ZipFile(jar, "w") as archive:
                archive.writestr("plugin.yml", "name: EvilHuge\n" + ("# padding\n" * 200_000))
            info = parse_jar(jar)
            # Oversized plugin.yml is refused, so the filename fallback applies.
            self.assertEqual(info.plugin_name, "Huge")
            self.assertEqual(info.version, "9.9")


class SecretScannerAuditRegressionTests(unittest.TestCase):
    def test_unquoted_assignment_detected_without_leaking_value(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "leak.yml").write_text(
                "password: Sup3rUnquotedValue99\n", encoding="utf-8"
            )
            findings = security_scan.scan(root)
            self.assertTrue(any(name == "secret_assignment_unquoted" for name, _, _ in findings))
            self.assertNotIn("Sup3rUnquotedValue99", repr(findings))

    def test_placeholder_assignment_not_flagged(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "sample.yml").write_text(
                "password: ***REDACTED***\ntoken: ${{ secrets.EXAMPLE }}\n",
                encoding="utf-8",
            )
            findings = security_scan.scan(root)
            self.assertEqual([f for f in findings if f[1] == "sample.yml"], [])


if __name__ == "__main__":
    unittest.main()


class SftpSanitizationAuditTests(unittest.TestCase):
    def test_malicious_listing_names_sanitized_and_stat_path_forced(self):
        from starsboxpvp.sftp_client import SftpEntry, SftpReader

        class EvilTransport:
            def read_bytes(self, path, max_bytes):
                return b""

            def list_dir(self, path):
                return [
                    SftpEntry("../../evil.jar", 1, False),
                    SftpEntry("..\\..\\evil2.jar", 1, False),
                    SftpEntry("..", None, True),
                    SftpEntry("Good.jar", 2, False),
                ]

            def lstat(self, path):
                if path in ("plugins", "logs"):
                    return SftpEntry(path, is_directory=True)
                return SftpEntry(path, 1, False)

            def stat(self, path):
                return SftpEntry("../../etc/passwd", 1, False)

            def write_bytes(self, path, data):
                raise AssertionError("must not be called")

            def close(self):
                pass

        reader = SftpReader(EvilTransport(), sleep=lambda seconds: None)
        names = [entry.path for entry in reader.list_directory("plugins")]
        self.assertEqual(names, ["evil.jar", "evil2.jar", "Good.jar"])
        self.assertEqual(reader.stat("logs/latest.log").path, "logs/latest.log")
