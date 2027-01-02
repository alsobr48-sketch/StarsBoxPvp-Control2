"""Tests for the fixed read-only tool router."""
from __future__ import annotations

import sys
import unittest
from unittest.mock import patch
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from starsboxpvp.security_gate import SafetyGate
from starsboxpvp.sftp_client import SftpEntry, SftpReader
from starsboxpvp.tool_orchestrator import ReadOnlyToolRouter, ToolDispatchError


class FakeRcon:
    def __init__(self, version_responses=None):
        self.commands = []
        self.version_responses = list(version_responses or [])

    def execute_readonly(self, command):
        self.commands.append(command)
        if command == "version" and self.version_responses:
            return self.version_responses.pop(0)
        return {"list": "There are 1 of a max of 20 players online: Alice", "tps": "20.0",
                "version": "Paper mock", "plugins": "Plugins (1): Test"}[command]


class FakeSftpTransport:
    def read_bytes(self, path, max_bytes):
        return {
            "logs/latest.log": (
                b"[Server thread/ERROR]: Failed to load plugin PrivatePlayer from "
                b"203.0.113.44 due to missing dependency"
            ),
            "server.properties": b"motd=StarsBoxPvp",
        }[path]

    def list_dir(self, path):
        return [SftpEntry("Test.jar", 10, False), SftpEntry("readme.txt", 2, False)]

    def lstat(self, path):
        if path in ("logs", "plugins"):
            return SftpEntry(path, is_directory=True)
        if path in ("logs/latest.log", "server.properties"):
            return SftpEntry(path, size=10, is_directory=False)
        raise FileNotFoundError(path)

    def stat(self, path):
        return SftpEntry(path, 10, False)

    def write_bytes(self, path, data):
        raise AssertionError("writes must never be called")

    def close(self):
        pass


class ReadOnlyRouterTests(unittest.TestCase):
    def setUp(self):
        self.rcon = FakeRcon()
        self.sftp = SftpReader(FakeSftpTransport(), sleep=lambda _: None)
        self.router = ReadOnlyToolRouter(gate=SafetyGate(), rcon=self.rcon, sftp=self.sftp)

    def test_fixed_tool_inventory(self):
        self.assertEqual(len(self.router.available_tools()), 15)
        self.assertNotIn("server.execute", self.router.available_tools())

    def test_admin_action_returns_proposal_only_and_never_calls_rcon(self):
        result = self.router.dispatch(
            "server.propose_action", {"action": "set_weather", "value": "rain"}
        )
        self.assertEqual(result["mode"], "proposal-only")
        self.assertEqual(result["data"]["command_preview"], "weather rain")
        self.assertTrue(result["data"]["approval_required"])
        self.assertFalse(result["data"]["executed"])
        self.assertEqual(self.rcon.commands, [])

    def test_admin_action_rejects_unallowlisted_console_commands(self):
        with self.assertRaises(ToolDispatchError):
            self.router.dispatch("server.propose_action", {"action": "stop"})
        self.assertEqual(self.rcon.commands, [])

    def test_players_result_exposes_count_without_names(self):
        result = self.router.dispatch("server.players")
        self.assertEqual(result["data"]["online_player_count"], 1)
        self.assertTrue(result["data"]["player_names_withheld"])
        self.assertNotIn("Alice", str(result))
        self.assertEqual(self.rcon.commands, ["list"])

    def test_combined_diagnostics_uses_only_fixed_rcon_reads_and_hides_player_names(self):
        result = self.router.dispatch("server.diagnostics")
        data = result["data"]
        self.assertEqual(data["players"]["online_player_count"], 1)
        self.assertTrue(data["players"]["player_names_withheld"])
        self.assertEqual(data["tps"]["response"], "20.0")
        self.assertEqual(data["version"]["response"], "Paper mock")
        self.assertEqual(data["plugins"]["response"], "Plugins (1): Test")
        self.assertNotIn("Alice", str(result))
        self.assertEqual(self.rcon.commands, ["list", "tps", "version", "plugins"])

    def test_combined_diagnostics_retries_pending_paper_version_once(self):
        rcon = FakeRcon(version_responses=[
            "Checking version, please wait...",
            "This server is running Paper version 1.21.11-133",
        ])
        delays = []
        router = ReadOnlyToolRouter(gate=SafetyGate(), rcon=rcon, sleep=delays.append)

        result = router.dispatch("server.diagnostics")

        self.assertEqual(
            result["data"]["version"]["response"],
            "This server is running Paper version 1.21.11-133",
        )
        self.assertEqual(rcon.commands, ["list", "tps", "version", "version", "plugins"])
        self.assertEqual(delays, [1.0])

    def test_combined_diagnostics_bounds_pending_version_retries(self):
        rcon = FakeRcon(version_responses=[
            "Checking version, please wait...",
            "Checking version, please wait...",
            "Checking version, please wait...",
        ])
        delays = []
        router = ReadOnlyToolRouter(gate=SafetyGate(), rcon=rcon, sleep=delays.append)

        result = router.dispatch("server.diagnostics")

        self.assertEqual(
            result["data"]["version"]["response"],
            "Checking version, please wait...",
        )
        self.assertEqual(rcon.commands, ["list", "tps", "version", "version", "version", "plugins"])
        self.assertEqual(delays, [1.0, 1.0])

    def test_rcon_reads_use_only_fixed_commands(self):
        self.assertIn("20.0", self.router.dispatch("server.tps")["data"]["response"])
        self.assertEqual(self.rcon.commands, ["tps"])

    def test_latest_log_returns_diagnostics_not_raw_log(self):
        result = self.router.dispatch("server.latest_log_diagnostics")
        self.assertEqual(result["mode"], "read-only")
        self.assertIn("findings", result["data"])
        self.assertNotIn("content", result["data"])

    def test_full_diagnostics_combines_rcon_and_sftp_and_excludes_bedrock(self):
        java_result = {
            "status": "ok",
            "installed_plugin_names": ["ViaVersion", "Geyser-Spigot", "floodgate-spigot"],
            "plugin_versions": [
                {"plugin_jar": "ViaVersion", "version": "5.13.2", "version_source": "explicit_startup_log_token"},
                {"plugin_jar": "Geyser-Spigot", "version": "2.13.0-SNAPSHOT", "version_source": "explicit_startup_log_token"},
                {"plugin_jar": "floodgate-spigot", "version": None, "version_source": "not_found"},
            ],
            "java_warning_count": 1, "java_error_count": 0,
            "findings": [{
                "line": 205, "patterns": ["generic_java_warning"],
                "matched_installed_plugins": ["ViaVersion"], "event_class": None,
                "exception_types": [], "top_stack_frames": [], "severity": "WARN",
                "category": "java_generic", "occurrences": 1,
            }],
        }
        with patch("starsboxpvp.java_warning_diagnostics.diagnose_java_warnings", return_value=java_result):
            result = self.router.dispatch("server.full_diagnostics")
        data = result["data"]
        self.assertEqual(data["server"]["online_player_count"], 1)
        self.assertTrue(data["server"]["player_names_withheld"])
        self.assertEqual(data["server"]["tps_response"], "20.0")
        self.assertEqual(data["server"]["version_response"], "Paper mock")
        self.assertEqual(data["logs"]["non_bedrock_actionable_finding_count"], 1)
        self.assertEqual(data["logs"]["non_bedrock_actionable_findings"][0]["category"], "plugin_load")
        self.assertEqual(data["plugins"]["installed_non_bedrock_plugin_names"], ["ViaVersion"])
        self.assertEqual(data["plugins"]["versions"][0]["version"], "5.13.2")
        finding = data["java_warning_attribution"]["findings"][0]
        self.assertEqual(finding["context_plugin_names"], ["ViaVersion"])
        self.assertFalse(finding["stack_trace_or_exception_identified"])
        self.assertTrue(all("evidence" not in item for item in data["logs"]["non_bedrock_actionable_findings"]))
        self.assertNotIn("geyser", str(data).casefold())
        self.assertNotIn("floodgate", str(data).casefold())
        self.assertNotIn("PrivatePlayer", str(data))
        self.assertNotIn("203.0.113.44", str(data))
        self.assertEqual(self.rcon.commands, ["list", "tps", "version", "plugins"])

    def test_full_diagnostics_requires_both_clients(self):
        router = ReadOnlyToolRouter(gate=SafetyGate(), rcon=self.rcon)
        with self.assertRaises(ToolDispatchError):
            router.dispatch("server.full_diagnostics")

    def test_bedrock_java_diagnostics_is_allowlisted_and_read_only(self):
        with patch(
            "starsboxpvp.bedrock_java_diagnostics.diagnose_bedrock_java",
            return_value={"privacy": "safe"},
        ) as diagnose:
            result = self.router.dispatch("server.bedrock_java_diagnostics")
        self.assertEqual(result["mode"], "read-only")
        self.assertEqual(result["data"], {"privacy": "safe"})
        diagnose.assert_called_once_with(self.sftp)
        self.assertIn("server.bedrock_java_diagnostics", self.router.available_tools())

    def test_java_warning_diagnostics_is_allowlisted_and_read_only(self):
        with patch(
            "starsboxpvp.java_warning_diagnostics.diagnose_java_warnings",
            return_value={"status": "ok", "findings": []},
        ) as diagnose:
            result = self.router.dispatch("server.java_warning_diagnostics")
        self.assertEqual(result["mode"], "read-only")
        self.assertEqual(result["data"], {"status": "ok", "findings": []})
        diagnose.assert_called_once_with(self.sftp)
        self.assertIn("server.java_warning_diagnostics", self.router.available_tools())

    def test_latest_log_diagnostics_withholds_player_identifiers_and_ip_evidence(self):
        result = self.router.dispatch("server.latest_log_diagnostics")
        rendered = str(result)
        self.assertIn("plugin_load", rendered)
        self.assertIn("[original log evidence withheld]", rendered)
        self.assertNotIn("PrivatePlayer", rendered)
        self.assertNotIn("203.0.113.44", rendered)
        self.assertNotIn("content", result["data"])

    def test_plugin_inventory_is_filtered_to_jars(self):
        result = self.router.dispatch("server.plugin_files")
        self.assertEqual([x["path"] for x in result["data"]["plugins"]], ["Test.jar"])

    def test_plugin_inventory_reports_metadata_counts_without_names_or_contents(self):
        directories = {
            "plugins": [
                SftpEntry("Alpha", None, True),
                SftpEntry("Geyser-Spigot", None, True),
                SftpEntry("Alpha.jar", 10, False),
                SftpEntry("floodgate-spigot.jar", 500, False),
                SftpEntry("linked", 0, True, is_symlink=True),
            ],
            "plugins/Alpha": [
                SftpEntry("config.yml", 30, False),
                SftpEntry("private-users.db", 100, False),
                SftpEntry("messages", None, True),
            ],
            "plugins/Alpha/messages": [SftpEntry("private-name.json", 20, False)],
        }
        with patch.object(self.sftp, "list_directory", side_effect=lambda path: directories[path]):
            result = self.router.dispatch("server.plugin_inventory")
        data = result["data"]
        self.assertEqual(data["files_scanned"], 4)
        self.assertEqual(data["directories_scanned"], 2)
        self.assertEqual(data["total_file_bytes"], 160)
        self.assertEqual(data["files_by_extension"], {".db": 1, ".jar": 1, ".json": 1, ".yml": 1})
        self.assertEqual(data["symlinks_skipped"], 1)
        self.assertFalse(data["file_contents_read"])
        self.assertTrue(data["file_names_withheld"])
        self.assertNotIn("private-users.db", str(result))
        self.assertNotIn("private-name", str(result))
        self.assertNotIn("Geyser", str(result))
        self.assertNotIn("floodgate", str(result).casefold())
        self.assertIn("server.plugin_inventory", self.router.available_tools())

    def test_read_file_requires_exact_arguments_and_allowlisted_path(self):
        with self.assertRaises(ToolDispatchError):
            self.router.dispatch("server.read_file", {"path": "../secret"})
        with self.assertRaises(ToolDispatchError):
            self.router.dispatch("server.read_file", {"path": "server.properties", "extra": 1})
        result = self.router.dispatch("server.read_file", {"path": "server.properties"})
        self.assertEqual(result["data"]["content"], "motd=StarsBoxPvp")

    def test_binary_and_database_files_are_not_exposed(self):
        for path in ("plugins/AuthMe/users.db", "plugins/Floodgate/key.pem",
                     "plugins/Test/plugin.jar", "plugins/Test/world.dat"):
            with self.assertRaises(ToolDispatchError):
                self.router.dispatch("server.read_file", {"path": path})

    def test_available_tools_reflect_injected_clients(self):
        router = ReadOnlyToolRouter(gate=SafetyGate())
        self.assertEqual(router.available_tools(), ("server.status", "server.propose_action"))

    def test_unknown_and_write_tools_are_rejected(self):
        for name in ("shell.exec", "server.stop", "server.write_file", "unknown"):
            with self.assertRaises(ToolDispatchError):
                self.router.dispatch(name)

    def test_status_reports_configuration_not_live_connection(self):
        result = self.router.dispatch("server.status")
        self.assertTrue(result["data"]["rcon_configured"])
        self.assertTrue(result["data"]["sftp_configured"])

    def test_missing_rcon_is_reported_without_network_activity(self):
        router = ReadOnlyToolRouter(gate=SafetyGate())
        with self.assertRaises(ToolDispatchError):
            router.dispatch("server.players")


if __name__ == "__main__":
    unittest.main()
