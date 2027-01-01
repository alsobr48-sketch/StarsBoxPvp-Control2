"""Tests for the manual read-only server entry point."""

from __future__ import annotations

import contextlib
import io
import os
import unittest
from unittest.mock import Mock, patch

from starsboxpvp import readonly_server


class ReadOnlyServerConfigTests(unittest.TestCase):
    def test_required_env_rejects_missing_and_trims_values(self):
        with patch.dict(os.environ, {}, clear=True):
            with self.assertRaisesRegex(ValueError, "MC_SFTP_HOST"):
                readonly_server._required("MC_SFTP_HOST")
        with patch.dict(os.environ, {"MC_SFTP_HOST": " host.example "}, clear=True):
            self.assertEqual(readonly_server._required("MC_SFTP_HOST"), "host.example")

    def test_port_validation(self):
        with patch.dict(os.environ, {"PORT": "25575"}, clear=True):
            self.assertEqual(readonly_server._port("PORT"), 25575)
        for value in ("zero", "0", "65536", "-1"):
            with patch.dict(os.environ, {"PORT": value}, clear=True):
                with self.assertRaisesRegex(ValueError, "PORT"):
                    readonly_server._port("PORT")

    def test_rcon_tool_requires_configuration_before_connecting(self):
        with patch.dict(os.environ, {}, clear=True):
            with self.assertRaisesRegex(ValueError, "MC_RCON_HOST"):
                readonly_server.run_tool("server.players")

    def test_sftp_tool_requires_host_identity_and_credentials_before_connecting(self):
        env = {"MC_SFTP_HOST": "example.invalid", "MC_SFTP_PORT": "2222"}
        with patch.dict(os.environ, env, clear=True):
            with self.assertRaisesRegex(ValueError, "MC_SFTP_USERNAME"):
                readonly_server.run_tool("server.latest_log_diagnostics")

    def test_sftp_preflight_reports_missing_setting_names_without_values(self):
        output = io.StringIO()
        with patch.dict(os.environ, {}, clear=True):
            with contextlib.redirect_stderr(output):
                result = readonly_server.main(["--tool", "server.latest_log_diagnostics"])

        self.assertEqual(result, 2)
        for name in (
            "MC_SFTP_HOST", "MC_SFTP_PORT", "MC_SFTP_USERNAME",
            "MC_SFTP_HOST_KEY_SHA256", "MC_SFTP_PASSWORD",
        ):
            self.assertIn(name, output.getvalue())
        self.assertNotIn("password=", output.getvalue())
        self.assertNotIn("example.invalid", output.getvalue())

    def test_ai_question_requires_gemini_key_before_server_connections(self):
        with patch.dict(os.environ, {}, clear=True):
            with self.assertRaisesRegex(ValueError, "GEMINI_API_KEY"):
                readonly_server.run_question("What is the server TPS?")

    def test_gemini_mode_ignores_disabled_service_without_its_password(self):
        env = {"GEMINI_API_KEY": "fake-key", "MC_RCON_HOST": "unused.example",
               "MC_RCON_PORT": "25575"}
        with patch.dict(os.environ, env, clear=True):
            with self.assertRaisesRegex(ValueError, "At least one read-only server connection"):
                readonly_server.run_question("What is TPS?")

    def test_gemini_mode_rejects_partial_rcon_when_password_is_present(self):
        env = {"GEMINI_API_KEY": "fake-key", "MC_RCON_PASSWORD": "mock-password"}
        with patch.dict(os.environ, env, clear=True):
            with self.assertRaisesRegex(ValueError, "RCON configuration is incomplete"):
                readonly_server.run_question("What is TPS?")

    def test_gemini_mode_rejects_partial_sftp_when_password_is_present(self):
        env = {"GEMINI_API_KEY": "fake-key", "MC_SFTP_PASSWORD": "mock-password"}
        with patch.dict(os.environ, env, clear=True):
            with self.assertRaisesRegex(ValueError, "SFTP configuration is incomplete"):
                readonly_server.run_question("Diagnose the log.")

    def test_cli_requires_path_only_for_file_read(self):
        with self.assertRaises(SystemExit):
            readonly_server.main(["--tool", "server.read_file"])
        with self.assertRaises(SystemExit):
            readonly_server.main(["--tool", "server.tps", "--path", "server.properties"])

    def test_combined_diagnostics_is_a_supported_cli_rcon_tool(self):
        output = io.StringIO()
        with patch.object(
            readonly_server, "run_tool", return_value={"mode": "read-only", "data": {}}
        ) as run_tool:
            with contextlib.redirect_stdout(output):
                result = readonly_server.main(["--tool", "server.diagnostics"])
        self.assertEqual(result, 0)
        run_tool.assert_called_once_with("server.diagnostics", None)
        self.assertIn('"ok": true', output.getvalue())

    def test_full_diagnostics_is_a_supported_cli_tool(self):
        output = io.StringIO()
        with patch.object(readonly_server, "run_tool", return_value={"mode": "read-only", "data": {}}) as run_tool:
            with contextlib.redirect_stdout(output):
                result = readonly_server.main(["--tool", "server.full_diagnostics"])
        self.assertEqual(result, 0)
        run_tool.assert_called_once_with("server.full_diagnostics", None)
        self.assertIn('"ok": true', output.getvalue())

    def test_plugin_inventory_is_a_supported_cli_sftp_tool(self):
        output = io.StringIO()
        with patch.object(readonly_server, "run_tool", return_value={"mode": "read-only", "data": {}}) as run_tool:
            with contextlib.redirect_stdout(output):
                result = readonly_server.main(["--tool", "server.plugin_inventory"])
        self.assertEqual(result, 0)
        run_tool.assert_called_once_with("server.plugin_inventory", None)
        self.assertIn('"ok": true', output.getvalue())

    def test_bedrock_java_diagnostics_is_a_supported_cli_sftp_tool(self):
        output = io.StringIO()
        with patch.object(
            readonly_server, "run_tool", return_value={"mode": "read-only", "data": {}}
        ) as run_tool:
            with contextlib.redirect_stdout(output):
                result = readonly_server.main(["--tool", "server.bedrock_java_diagnostics"])
        self.assertEqual(result, 0)
        run_tool.assert_called_once_with("server.bedrock_java_diagnostics", None)
        self.assertIn('"ok": true', output.getvalue())

    def test_java_warning_diagnostics_is_a_supported_cli_sftp_tool(self):
        output = io.StringIO()
        with patch.object(
            readonly_server, "run_tool", return_value={"mode": "read-only", "data": {}}
        ) as run_tool:
            with contextlib.redirect_stdout(output):
                result = readonly_server.main(["--tool", "server.java_warning_diagnostics"])
        self.assertEqual(result, 0)
        run_tool.assert_called_once_with("server.java_warning_diagnostics", None)
        self.assertIn('"ok": true', output.getvalue())

    def test_cli_emits_json_result(self):
        output = io.StringIO()
        with patch.object(readonly_server, "run_tool", return_value={"mode": "read-only"}):
            with contextlib.redirect_stdout(output):
                result = readonly_server.main(["--tool", "server.tps"])
        self.assertEqual(result, 0)
        self.assertIn('"ok": true', output.getvalue())
        self.assertIn('"mode": "read-only"', output.getvalue())

    def test_cli_shows_safe_rcon_error_details(self):
        output = io.StringIO()
        with patch.object(
            readonly_server, "run_tool",
            side_effect=readonly_server.RconError("connection to RCON was refused"),
        ):
            with contextlib.redirect_stderr(output):
                result = readonly_server.main(["--tool", "server.tps"])
        self.assertEqual(result, 2)
        self.assertIn("connection to RCON was refused", output.getvalue())

    def test_cli_suppresses_sensitive_exception_details(self):
        output = io.StringIO()
        with patch.object(readonly_server, "run_tool", side_effect=RuntimeError("password=do-not-print")):
            with contextlib.redirect_stderr(output):
                result = readonly_server.main(["--tool", "server.tps"])
        self.assertEqual(result, 2)
        self.assertIn("RuntimeError", output.getvalue())
        self.assertNotIn("do-not-print", output.getvalue())


if __name__ == "__main__":
    unittest.main()
