from __future__ import annotations

import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from starsboxpvp.java_warning_diagnostics import diagnose_java_warnings
from starsboxpvp.sftp_client import SftpEntry


class FakeSftpReader:
    def __init__(self, log, plugins):
        self.log = log
        self.plugins = plugins
        self.calls = []

    def read_latest_log(self):
        self.calls.append("logs/latest.log")
        return self.log

    def list_plugin_jars(self):
        self.calls.append("plugins")
        return self.plugins


class JavaWarningDiagnosticsTests(unittest.TestCase):
    def test_attributes_warning_to_known_plugin_without_leaking_log_content(self):
        log = (
            "[Server thread/WARN]: Could not pass event PlayerJoinEvent to "
            "StarsGuardAI v1.0.1\n"
            "java.lang.IllegalStateException: SensitivePlayer from 203.0.113.44 "
            "token=PRIVATE_TOKEN_VALUE\n"
            "\tat com.starsboxpvp.guard.PlayerJoinListener.onJoin(PlayerJoinListener.java:42)\n"
            "\tat org.bukkit.plugin.SimplePluginManager.callEvent(SimplePluginManager.java:1)\n"
        )
        reader = FakeSftpReader(
            log,
            [
                SftpEntry("StarsGuardAI.jar", 12345, False),
                SftpEntry("Geyser-Spigot.jar", 12345, False),
            ],
        )

        result = diagnose_java_warnings(reader)

        self.assertEqual(result["status"], "ok")
        self.assertEqual(result["installed_plugin_count"], 2)
        self.assertEqual(result["java_warning_count"], 1)
        self.assertEqual(reader.calls, ["logs/latest.log", "plugins"])
        versions = {item["plugin_jar"]: item["version"] for item in result["plugin_versions"]}
        self.assertEqual(versions["StarsGuardAI"], "1.0.1")
        finding = result["findings"][0]
        self.assertIn("StarsGuardAI", finding["matched_installed_plugins"])
        self.assertEqual(finding["event_class"], "PlayerJoinEvent")
        self.assertIn("com.starsboxpvp.guard.PlayerJoinListener.onJoin", finding["top_stack_frames"])
        rendered = str(result)
        for private_value in (
            "SensitivePlayer", "203.0.113.44", "PRIVATE_TOKEN_VALUE",
            "PlayerJoinListener.java", "IllegalStateException:",
        ):
            self.assertNotIn(private_value, rendered)

    def test_plugin_version_is_parsed_from_jar_filename(self):
        reader = FakeSftpReader(
            "[Server thread/WARN]: java.lang.IllegalStateException\n",
            [SftpEntry("ViaVersion-5.13.2.jar", 10, False)],
        )
        result = diagnose_java_warnings(reader)
        self.assertEqual(result["plugin_versions"][0]["version"], "5.13.2")
        self.assertEqual(result["plugin_versions"][0]["version_source"], "jar_filename")

    def test_generic_warning_without_plugin_is_not_misattributed(self):
        reader = FakeSftpReader(
            "[Server thread/WARN]: Java exception occurred\n",
            [SftpEntry("Geyser-Spigot.jar", 10, False)],
        )
        result = diagnose_java_warnings(reader)
        self.assertEqual(result["java_warning_count"], 1)
        self.assertEqual(result["findings"][0]["matched_installed_plugins"], [])
        self.assertEqual(result["findings"][0]["patterns"], ["generic_java_warning"])

    def test_plain_java_class_reference_is_separated_from_an_exception(self):
        reader = FakeSftpReader(
            "[Server thread/WARN]: ViaVersion references java.lang.String\n",
            [SftpEntry("ViaVersion.jar", 10, False)],
        )
        result = diagnose_java_warnings(reader)
        self.assertEqual(result["java_warning_count"], 0)
        self.assertEqual(result["java_type_reference_count"], 1)
        reference = result["java_type_references"][0]
        self.assertEqual(reference["line"], 1)
        self.assertIn("ViaVersion", reference["matched_installed_plugins"])
        self.assertEqual(reference["java_class_references"], ["java.lang.String"])

    def test_oversized_log_is_rejected(self):
        reader = FakeSftpReader("x" * (2 * 1024 * 1024 + 1), [])
        result = diagnose_java_warnings(reader)
        self.assertEqual(result, {"status": "latest_log_too_large"})

    def test_non_java_warnings_are_not_returned(self):
        reader = FakeSftpReader(
            "[Server thread/WARN]: Geyser handshake warning\n",
            [SftpEntry("Geyser-Spigot.jar", 10, False)],
        )
        result = diagnose_java_warnings(reader)
        self.assertEqual(result["findings"], [])
        self.assertEqual(result["java_warning_count"], 0)


if __name__ == "__main__":
    unittest.main()
