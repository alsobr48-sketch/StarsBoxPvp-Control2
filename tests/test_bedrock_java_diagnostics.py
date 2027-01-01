from __future__ import annotations

import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from starsboxpvp.bedrock_java_diagnostics import diagnose_bedrock_java
from starsboxpvp.sftp_client import SftpEntry


class FakeSftpReader:
    def __init__(self, files, log, entries):
        self.files = files
        self.log = log
        self.entries = entries
        self.read_paths = []

    def list_directory(self, path):
        self.read_paths.append(("list", path))
        return self.entries

    def read_text(self, path):
        self.read_paths.append(("read", path))
        if path not in self.files:
            raise OSError("not found")
        return self.files[path]

    def stat(self, path):
        self.read_paths.append(("stat", path))
        if path == "plugins/floodgate/key.pem":
            return SftpEntry(path, size=2048, is_directory=False)
        raise FileNotFoundError(path)

    def read_latest_log(self):
        self.read_paths.append(("read", "logs/latest.log"))
        return self.log


class BedrockJavaDiagnosticsTests(unittest.TestCase):
    def setUp(self):
        self.geyser_yaml = """
bedrock:
  address: "0.0.0.0"
  port: 19132
java:
  address: "auto"
  port: 25565
  auth-type: "floodgate"
debug-mode: false
password: "GEYSER_SECRET_123"
"""
        self.floodgate_yaml = """
key-file-name: "key.pem"
username-prefix: "PrivatePlayerPrefix"
replace-spaces: true
token: "FLOODGATE_SECRET_456"
"""
        self.log = (
            "[Server thread/WARN]: [Geyser-Spigot] Bedrock handshake warning "
            "for PrivatePlayer at 203.0.113.77\n"
            "java.lang.IllegalStateException: PrivatePlayer failed at 203.0.113.77 "
            "token=LOG_SECRET_789\n"
            "\tat com.example.starsbox.Listener.handle(Listener.java:55)\n"
            "\tat org.bukkit.plugin.SimplePluginManager.callEvent(SimplePluginManager.java:1)\n"
            "Caused by: java.net.ConnectException: remote 203.0.113.77\n"
            "\tat com.example.starsbox.Client.connect(Client.java:88)\n"
        )
        self.reader = FakeSftpReader(
            files={
                "plugins/Geyser-Spigot/config.yml": self.geyser_yaml,
                "plugins/floodgate/config.yml": self.floodgate_yaml,
            },
            log=self.log,
            entries=[
                SftpEntry("Geyser-Spigot", is_directory=True),
                SftpEntry("floodgate", is_directory=True),
                SftpEntry("AuthMe", is_directory=True),
                SftpEntry("key.pem", is_directory=False, is_symlink=True),
            ],
        )

    def test_returns_only_safe_configuration_metadata(self):
        result = diagnose_bedrock_java(self.reader)
        geyser = result["configurations"]["geyser"]
        floodgate = result["configurations"]["floodgate"]
        self.assertEqual(geyser["status"], "ok")
        self.assertEqual(geyser["bedrock_port"], 19132)
        self.assertEqual(geyser["java_port"], 25565)
        self.assertEqual(geyser["java_address_mode"], "auto")
        self.assertEqual(geyser["java_auth_type"], "floodgate")
        self.assertFalse(geyser["floodgate_key_file_explicitly_configured"])
        self.assertTrue(floodgate["key_file_configured"])
        self.assertEqual(floodgate["key_file_metadata_status"], "present_regular_file")
        self.assertEqual(floodgate["key_file_size_bytes"], 2048)
        self.assertTrue(floodgate["username_prefix_configured"])
        self.assertTrue(floodgate["replace_spaces"])
        rendered = str(result)
        for private_value in (
            "0.0.0.0", "PrivatePlayerPrefix", "GEYSER_SECRET_123",
            "FLOODGATE_SECRET_456", "key.pem", "203.0.113.77",
        ):
            self.assertNotIn(private_value, rendered)

    def test_exception_context_contains_only_class_and_method_names(self):
        result = diagnose_bedrock_java(self.reader)
        records = result["log_context"]["java_exceptions"]
        self.assertGreaterEqual(len(records), 2)
        self.assertEqual(records[0]["exception_type"], "java.lang.IllegalStateException")
        self.assertEqual(
            records[0]["top_stack_frames"][0],
            "com.example.starsbox.Listener.handle",
        )
        rendered = str(result)
        for private_value in (
            "PrivatePlayer", "203.0.113.77", "LOG_SECRET_789",
            "Listener.java", "Client.java",
        ):
            self.assertNotIn(private_value, rendered)
        self.assertEqual([1], result["log_context"]["geyser_floodgate_warning_line_numbers"])

    def test_only_expected_config_directories_and_latest_log_are_read(self):
        diagnose_bedrock_java(self.reader)
        self.assertEqual(
            self.reader.read_paths,
            [
                ("list", "plugins"),
                ("read", "plugins/Geyser-Spigot/config.yml"),
                ("read", "plugins/floodgate/config.yml"),
                ("stat", "plugins/floodgate/key.pem"),
                ("read", "logs/latest.log"),
            ],
        )

    def test_floodgate_key_file_metadata_does_not_read_key_contents(self):
        result = diagnose_bedrock_java(self.reader)
        self.assertEqual(
            result["configurations"]["floodgate"]["key_file_metadata_status"],
            "present_regular_file",
        )
        self.assertEqual(
            result["configurations"]["floodgate"]["key_file_size_bytes"],
            2048,
        )
        self.assertEqual(
            self.reader.read_paths.count(("stat", "plugins/floodgate/key.pem")),
            1,
        )
        self.assertNotIn("key.pem", str(result))

    def test_missing_floodgate_key_file_is_reported_without_content_read(self):
        class MissingKeyReader(FakeSftpReader):
            def stat(self, path):
                self.read_paths.append(("stat", path))
                raise FileNotFoundError(path)

        reader = MissingKeyReader(
            files={
                "plugins/Geyser-Spigot/config.yml": self.geyser_yaml,
                "plugins/floodgate/config.yml": self.floodgate_yaml,
            },
            log="",
            entries=[
                SftpEntry("Geyser-Spigot", is_directory=True),
                SftpEntry("floodgate", is_directory=True),
            ],
        )
        result = diagnose_bedrock_java(reader)
        self.assertEqual(
            result["configurations"]["floodgate"]["key_file_metadata_status"],
            "missing_or_unreadable",
        )
        self.assertNotIn("key.pem", str(result))

    def test_missing_config_directories_are_reported_without_raw_paths(self):
        reader = FakeSftpReader(files={}, log="", entries=[])
        result = diagnose_bedrock_java(reader)
        self.assertEqual(
            result["configurations"]["geyser"]["status"],
            "directory_not_found",
        )
        self.assertEqual(
            result["configurations"]["floodgate"]["status"],
            "directory_not_found",
        )

    def test_invalid_yaml_returns_status_only(self):
        reader = FakeSftpReader(
            files={
                "plugins/Geyser-Spigot/config.yml": "password: DO_NOT_PRINT\n  broken: [",
                "plugins/floodgate/config.yml": self.floodgate_yaml,
            },
            log="",
            entries=[
                SftpEntry("Geyser-Spigot", is_directory=True),
                SftpEntry("floodgate", is_directory=True),
            ],
        )
        result = diagnose_bedrock_java(reader)
        self.assertTrue(result["configurations"]["geyser"]["status"].startswith("invalid_yaml"))
        self.assertNotIn("DO_NOT_PRINT", str(result))


if __name__ == "__main__":
    unittest.main()
