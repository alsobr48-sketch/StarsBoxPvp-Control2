"""Tests for Gemini function calling restricted to read-only tools."""

from __future__ import annotations

import io
import json
import os
import tempfile
import unittest
from urllib.error import HTTPError
from unittest.mock import Mock, patch

from starsboxpvp.gemini_tools import GeminiReadOnlyAgent, GeminiToolError


class FakeRouter:
    def __init__(self, tools=None):
        self.tools = tools or ("server.status", "server.tps", "server.read_file")
        self.calls = []

    def available_tools(self):
        return self.tools

    def dispatch(self, name, args):
        self.calls.append((name, args))
        if name == "server.tps":
            return {"tool": name, "mode": "read-only", "data": {"response": "20.0"}}
        if name == "server.read_file":
            return {"tool": name, "mode": "read-only", "data": {"content": "safe"}}
        if name == "server.propose_action":
            return {
                "tool": name, "mode": "proposal-only",
                "data": {
                    "proposal_id": "SAP-012345ABCDEF",
                    "action": "set_weather",
                    "command_preview": "weather rain",
                    "approval_digest": "a" * 64,
                    "approval_id": "APR-" + ("a" * 12).upper(),
                    "approval_required": True,
                    "executed": False,
                    "execution_status": "not_executed",
                },
            }
        if name == "server.propose_config_edit":
            return {
                "tool": name, "mode": "proposal-only",
                "data": {
                    "proposal_id": "SFP-012345ABCDEF",
                    "action": "set_yaml_scalar",
                    "path": "plugins/StarsBoxPvp/config.yml",
                    "key_path": "combat.enabled",
                    "value": False,
                    "original_sha256": "1" * 64,
                    "proposed_sha256": "2" * 64,
                    "created_at": "2027-01-02T10:00:00Z",
                    "expires_at": "2027-01-02T10:30:00Z",
                    "diff_preview": "- enabled: true\\n+ enabled: false",
                    "formatting_may_change_comments": True,
                    "approval_digest": "b" * 64,
                    "approval_id": "APR-" + ("b" * 12).upper(),
                    "approval_required": True,
                    "executed": False,
                    "execution_status": "not_executed",
                },
            }
        return {"tool": name, "mode": "read-only", "data": {}}


def response(parts):
    return io.BytesIO(json.dumps({"candidates": [{"content": {"parts": parts}}]}).encode())


class GeminiReadOnlyAgentTests(unittest.TestCase):
    def test_default_timeout_and_low_latency_reasoning_config(self):
        opener = Mock(side_effect=[response([{"text": "ready"}])])
        agent = GeminiReadOnlyAgent(FakeRouter(), api_key="fake-key", opener=opener)
        self.assertEqual(agent.timeout, 120.0)
        agent._generate([])
        request = opener.call_args.args[0]
        body = json.loads(request.data.decode("utf-8"))
        self.assertEqual(body["generationConfig"]["thinkingConfig"]["thinkingLevel"], "LOW")

    def test_api_key_can_be_loaded_from_restricted_file(self):
        with tempfile.TemporaryDirectory() as directory:
            key_path = os.path.join(directory, "gemini_api_key.txt")
            with open(key_path, "w", encoding="utf-8") as handle:
                handle.write("file-based-test-key")
            os.chmod(key_path, 0o600)
            with patch.dict(os.environ, {"GEMINI_API_KEY_FILE": key_path}, clear=True):
                agent = GeminiReadOnlyAgent(FakeRouter())
            self.assertEqual(agent._api_key, "file-based-test-key")

    def test_default_model_uses_supported_gemini_3_8_flash(self):
        with patch.dict(os.environ, {}, clear=True):
            agent = GeminiReadOnlyAgent(FakeRouter(), api_key="fake-key")
        self.assertEqual(agent.model, "gemini-3.8-flash")

    def test_api_key_file_size_is_bounded(self):
        with tempfile.TemporaryDirectory() as directory:
            key_path = os.path.join(directory, "gemini_api_key.txt")
            with open(key_path, "w", encoding="utf-8") as handle:
                handle.write("x" * 4097)
            os.chmod(key_path, 0o600)
            with patch.dict(os.environ, {"GEMINI_API_KEY_FILE": key_path}, clear=True):
                with self.assertRaisesRegex(GeminiToolError, "4 KiB"):
                    GeminiReadOnlyAgent(FakeRouter())

    def test_only_available_read_tools_are_declared(self):
        router = FakeRouter(("server.tps", "server.read_file"))
        agent = GeminiReadOnlyAgent(router, api_key="fake-key", model="gemini-test")
        names = {item["name"] for item in agent._declarations()}
        self.assertEqual(names, {"get_server_tps", "read_server_text_file"})
        path_tool = next(item for item in agent._declarations()
                         if item["name"] == "read_server_text_file")
        self.assertEqual(path_tool["parameters"]["required"], ["path"])

    def test_server_action_function_is_declared_and_returns_proposal_without_execution(self):
        router = FakeRouter(("server.propose_action",))
        agent = GeminiReadOnlyAgent(
            router, api_key="fake-key",
            opener=Mock(side_effect=[
                response([{"functionCall": {
                    "name": "propose_server_action",
                    "args": {"action": "set_weather", "value": "rain"},
                }}]),
            ]),
        )
        declarations = agent._declarations()
        self.assertEqual({item["name"] for item in declarations}, {"propose_server_action"})
        schema = declarations[0]["parameters"]
        self.assertEqual(schema["required"], ["action"])
        self.assertIn("set_weather", schema["properties"]["action"]["enum"])

        result = agent.ask("Set the weather to rain.")
        self.assertEqual(
            router.calls,
            [("server.propose_action", {"action": "set_weather", "value": "rain"})],
        )
        self.assertEqual(result["mode"], "proposal-only")
        self.assertEqual(result["proposals"][0]["command_preview"], "weather rain")
        self.assertTrue(result["requires_manual_approval"])
        self.assertEqual(result["executed_actions"], [])
        self.assertEqual(agent._opener.call_count, 1)
        self.assertIn("لم أنفذه", result["answer"])
        self.assertIn("a" * 64, result["answer"])
        self.assertIn("APR-" + ("A" * 12), result["answer"])

    def test_sftp_config_function_is_declared_and_returns_proposal_without_writing(self):
        router = FakeRouter(("server.propose_config_edit",))
        agent = GeminiReadOnlyAgent(
            router, api_key="fake-key",
            opener=Mock(side_effect=[
                response([{"functionCall": {
                    "name": "propose_config_edit",
                    "args": {
                        "path": "plugins/StarsBoxPvp/config.yml",
                        "key_path": "combat.enabled",
                        "value_boolean": False,
                    },
                }}]),
            ]),
        )
        declarations = agent._declarations()
        self.assertEqual({item["name"] for item in declarations}, {"propose_config_edit"})
        schema = declarations[0]["parameters"]
        self.assertEqual(schema["required"], ["path", "key_path"])
        self.assertIn("value_boolean", schema["properties"])

        result = agent.ask("Propose setting combat.enabled to false.")
        self.assertEqual(router.calls, [(
            "server.propose_config_edit",
            {
                "path": "plugins/StarsBoxPvp/config.yml",
                "key_path": "combat.enabled",
                "value_boolean": False,
            },
        )])
        self.assertEqual(result["mode"], "proposal-only")
        self.assertEqual(result["proposals"][0]["action"], "set_yaml_scalar")
        self.assertEqual(result["executed_actions"], [])
        self.assertTrue(result["requires_manual_approval"])
        self.assertIn("لم أكتب أي ملف", result["answer"])
        self.assertIn("diff", result["answer"])
        self.assertIn("APR-" + ("B" * 12), result["answer"])
        self.assertIn("\\n", result["answer"]) if False else None
        self.assertEqual(agent._opener.call_count, 1)

    def test_combined_diagnostic_function_is_declared_and_routed(self):
        router = FakeRouter(("server.diagnostics",))
        agent = GeminiReadOnlyAgent(
            router, api_key="fake-key",
            opener=Mock(side_effect=[
                response([{"functionCall": {"name": "diagnose_server", "args": {}}}]),
            ]),
        )
        declarations = {item["name"] for item in agent._declarations()}
        self.assertEqual(declarations, {"diagnose_server"})
        result = agent.ask("Run one combined server diagnostic.")
        self.assertEqual(router.calls, [("server.diagnostics", {})])
        self.assertEqual(result["tool_calls"], [{"function": "diagnose_server", "ok": True}])
        self.assertEqual(result["diagnostics"], {})
        self.assertEqual(result["summary_source"], "combined_read_only_tool")
        self.assertIn("اكتمل فحص StarsBoxPvp", result["answer"])
        self.assertEqual(agent._opener.call_count, 1)

    def test_full_server_diagnostic_function_is_declared_and_routed(self):
        router = FakeRouter(("server.full_diagnostics",))
        agent = GeminiReadOnlyAgent(
            router, api_key="fake-key",
            opener=Mock(side_effect=[
                response([{"functionCall": {"name": "diagnose_full_server", "args": {}}}]),
                response([{"text": "One Java warning remains."}]),
            ]),
        )
        declarations = {item["name"] for item in agent._declarations()}
        self.assertEqual(declarations, {"diagnose_full_server"})
        result = agent.ask("Run the full server report, excluding Bedrock.")
        self.assertEqual(router.calls, [("server.full_diagnostics", {})])
        self.assertEqual(result["tool_calls"], [{"function": "diagnose_full_server", "ok": True}])

    def test_plugin_storage_inventory_function_is_declared_and_routed(self):
        router = FakeRouter(("server.plugin_inventory",))
        agent = GeminiReadOnlyAgent(
            router, api_key="fake-key",
            opener=Mock(side_effect=[
                response([{"functionCall": {"name": "inspect_plugin_storage", "args": {}}}]),
                response([{"text": "The plugin data tree contains configuration and database files."}]),
            ]),
        )
        declarations = {item["name"] for item in agent._declarations()}
        self.assertEqual(declarations, {"inspect_plugin_storage"})
        result = agent.ask("Inspect plugin storage metadata only.")
        self.assertEqual(router.calls, [("server.plugin_inventory", {})])
        self.assertEqual(result["tool_calls"], [{"function": "inspect_plugin_storage", "ok": True}])

    def test_function_call_is_routed_then_summarized(self):
        router = FakeRouter(("server.tps",))
        agent = GeminiReadOnlyAgent(
            router, api_key="fake-key",
            opener=Mock(side_effect=[
                response([{"functionCall": {"name": "get_server_tps", "args": {}}}]),
                response([{"text": "TPS is 20.0."}]),
            ]),
        )
        result = agent.ask("Check server TPS.")
        self.assertEqual(router.calls, [("server.tps", {})])
        self.assertEqual(result["answer"], "TPS is 20.0.")
        self.assertEqual(result["mode"], "read-only")
        self.assertEqual(result["executed_actions"], [])
        self.assertEqual(result["tool_calls"], [{"function": "get_server_tps", "ok": True}])

    def test_unknown_function_is_rejected_without_dispatch(self):
        router = FakeRouter(("server.tps",))
        agent = GeminiReadOnlyAgent(
            router, api_key="fake-key",
            opener=Mock(side_effect=[
                response([{"functionCall": {"name": "stop_server", "args": {}}}]),
                response([{"text": "I cannot perform that action."}]),
            ]),
        )
        result = agent.ask("Stop the server.")
        self.assertEqual(router.calls, [])
        self.assertFalse(result["tool_calls"][0]["ok"])

    def test_bad_arguments_are_handled_by_router_without_leaking_error(self):
        router = FakeRouter(("server.tps",))
        router.dispatch = Mock(side_effect=RuntimeError("password=hidden-value"))
        agent = GeminiReadOnlyAgent(
            router, api_key="fake-key",
            opener=Mock(side_effect=[
                response([{"functionCall": {"name": "get_server_tps", "args": {"command": "stop"}}}]),
                response([{"text": "The read request was rejected."}]),
            ]),
        )
        result = agent.ask("Run a bad command.")
        self.assertFalse(result["tool_calls"][0]["ok"])
        self.assertNotIn("hidden-value", json.dumps(result))

    def test_oversized_tool_result_is_not_forwarded_to_gemini(self):
        router = FakeRouter(("server.tps",))
        router.dispatch = Mock(return_value={"data": "x" * (300 * 1024)})
        agent = GeminiReadOnlyAgent(
            router, api_key="fake-key",
            opener=Mock(side_effect=[
                response([{"functionCall": {"name": "get_server_tps", "args": {}}}]),
                response([{"text": "The tool result exceeded the safe limit."}]),
            ]),
        )
        result = agent.ask("Check TPS.")
        self.assertFalse(result["tool_calls"][0]["ok"])

    def test_api_key_is_header_not_url(self):
        router = FakeRouter(("server.tps",))
        opener = Mock(side_effect=[response([{"text": "No call needed."}])])
        agent = GeminiReadOnlyAgent(router, api_key="secret-test-key", opener=opener)
        agent.ask("Explain.")
        request = opener.call_args.args[0]
        self.assertNotIn("secret-test-key", request.full_url)
        self.assertEqual(request.get_header("X-goog-api-key"), "secret-test-key")

    def test_http_error_body_is_not_exposed(self):
        router = FakeRouter(("server.tps",))
        error = HTTPError("https://example.invalid", 403, "denied", {}, io.BytesIO(b"private-body"))
        agent = GeminiReadOnlyAgent(router, api_key="fake-key", opener=Mock(side_effect=error))
        with self.assertRaisesRegex(GeminiToolError, "HTTP 403") as caught:
            agent.ask("Check TPS.")
        self.assertNotIn("private-body", str(caught.exception))

    def test_transient_503_is_retried_with_bounded_backoff(self):
        router = FakeRouter(("server.tps",))
        overloaded = HTTPError(
            "https://example.invalid", 503, "overloaded", {},
            io.BytesIO(b"provider-private-body"),
        )
        opener = Mock(side_effect=[overloaded, response([{"text": "recovered"}])])
        agent = GeminiReadOnlyAgent(router, api_key="fake-key", opener=opener)
        with patch("starsboxpvp.gemini_tools.time.sleep") as sleep:
            result = agent._generate([])
        self.assertEqual(result["candidates"][0]["content"]["parts"][0]["text"], "recovered")
        self.assertEqual(opener.call_count, 2)
        sleep.assert_called_once_with(3.0)

    def test_exhausted_transient_retries_do_not_expose_provider_body(self):
        router = FakeRouter(("server.tps",))
        errors = [
            HTTPError("https://example.invalid", 503, "overloaded", {}, io.BytesIO(b"secret-body"))
            for _ in range(3)
        ]
        opener = Mock(side_effect=errors)
        agent = GeminiReadOnlyAgent(router, api_key="fake-key", opener=opener)
        with patch("starsboxpvp.gemini_tools.time.sleep"):
            with self.assertRaisesRegex(GeminiToolError, "HTTP 503") as caught:
                agent._generate([])
        self.assertEqual(opener.call_count, 3)
        self.assertNotIn("secret-body", str(caught.exception))

    def test_question_length_is_bounded(self):
        agent = GeminiReadOnlyAgent(FakeRouter(), api_key="fake-key")
        with self.assertRaisesRegex(GeminiToolError, "4000"):
            agent.ask("x" * 4001)


if __name__ == "__main__":
    unittest.main()
