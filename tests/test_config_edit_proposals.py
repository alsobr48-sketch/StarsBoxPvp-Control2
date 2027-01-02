from __future__ import annotations

import hashlib
import sys
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from starsboxpvp.config_edit_proposals import (
    ConfigEditProposalError,
    build_config_edit_proposal,
    verify_config_edit_proposal,
)
from starsboxpvp.security_gate import SafetyGate
from starsboxpvp.sftp_client import SftpEntry, SftpReader
from starsboxpvp.tool_orchestrator import ReadOnlyToolRouter, ToolDispatchError


class ConfigEditProposalTests(unittest.TestCase):
    def setUp(self) -> None:
        self.now = datetime(2027, 1, 2, 10, 0, tzinfo=timezone.utc)
        self.original = (
            b"combat:\n"
            b"  cooldown: 4\n"
            b"  enabled: true\n"
            b"messages:\n"
            b"  prefix: '[Stars]'\n"
        )
        self.path = "plugins/StarsBoxPvp/config.yml"

    def build(self, **overrides):
        args = {
            "path": self.path,
            "original_content": self.original,
            "key_path": "combat.cooldown",
            "value": 6,
            "now": self.now,
        }
        args.update(overrides)
        return build_config_edit_proposal(**args)

    def test_builds_hash_bound_proposal_without_writing(self):
        proposal = self.build()
        self.assertEqual(proposal["action"], "set_yaml_scalar")
        self.assertEqual(proposal["path"], self.path)
        self.assertEqual(proposal["key_path"], "combat.cooldown")
        self.assertEqual(proposal["original_sha256"], hashlib.sha256(self.original).hexdigest())
        self.assertNotEqual(proposal["original_sha256"], proposal["proposed_sha256"])
        self.assertIn("setting: combat.cooldown", proposal["diff_preview"])\n        self.assertIn("+ proposed: 6", proposal["diff_preview"])\n        self.assertNotIn("messages.prefix", proposal["diff_preview"])
        self.assertTrue(proposal["approval_required"])
        self.assertFalse(proposal["executed"])
        self.assertEqual(proposal["execution_status"], "not_executed")
        self.assertTrue(proposal["formatting_may_change_comments"])
        self.assertTrue(verify_config_edit_proposal(
            proposal, proposal["approval_digest"], proposal["approval_id"], now=self.now
        ))

    def test_proposal_is_bound_to_path_value_hashes_and_diff(self):
        proposal = self.build()
        for field, replacement in (
            ("path", "plugins/Other/config.yml"),
            ("key_path", "combat.enabled"),
            ("value", 8),
            ("original_sha256", "0" * 64),
            ("proposed_sha256", "1" * 64),
            ("diff_preview", "approved-looking but changed diff"),
        ):
            changed = dict(proposal)
            changed[field] = replacement
            with self.subTest(field=field):
                self.assertFalse(verify_config_edit_proposal(
                    changed, proposal["approval_digest"], proposal["approval_id"], now=self.now
                ))

    def test_wrong_digest_or_approval_id_is_rejected(self):
        proposal = self.build()
        self.assertFalse(verify_config_edit_proposal(
            proposal, "0" * 64, proposal["approval_id"], now=self.now
        ))
        self.assertFalse(verify_config_edit_proposal(
            proposal, proposal["approval_digest"], "APR-000000000000", now=self.now
        ))

    def test_expired_and_future_proposals_are_rejected(self):
        proposal = self.build()
        self.assertFalse(verify_config_edit_proposal(
            proposal, proposal["approval_digest"], proposal["approval_id"],
            now=self.now + timedelta(minutes=30),
        ))
        future = self.build(now=self.now + timedelta(minutes=2))
        self.assertFalse(verify_config_edit_proposal(
            future, future["approval_digest"], future["approval_id"], now=self.now
        ))

    def test_path_is_restricted_to_plugin_config_files(self):
        invalid_paths = (
            "logs/latest.log",
            "server.properties",
            "plugins/StarsBoxPvp/plugin.jar",
            "plugins/StarsBoxPvp/other.yml",
            "plugins/StarsBoxPvp/nested/config.yml",
            "plugins/../StarsBoxPvp/config.yml",
            "/plugins/StarsBoxPvp/config.yml",
            "plugins/Geyser/config.yml",
            "plugins/Floodgate/settings.yml",
        )
        for path in invalid_paths:
            with self.subTest(path=path):
                with self.assertRaises(ConfigEditProposalError):
                    self.build(path=path)

    def test_preview_withholds_unrelated_comments_and_other_settings(self):
        source = (
            b"# rcon.password: DO_NOT_EXPOSE_THIS_COMMENT\n"
            b"combat:\n  cooldown: 4\n"
            b"private-note: DO_NOT_EXPOSE_THIS_SETTING\n"
        )
        proposal = self.build(original_content=source)
        self.assertIn("setting: combat.cooldown", proposal["diff_preview"])
        self.assertNotIn("DO_NOT_EXPOSE_THIS_COMMENT", proposal["diff_preview"])
        self.assertNotIn("DO_NOT_EXPOSE_THIS_SETTING", proposal["diff_preview"])
        self.assertNotIn("rcon.password", proposal["diff_preview"])

    def test_sensitive_key_paths_are_rejected(self):
        for key_path in (
            "password",
            "database.password",
            "auth.token",
            "rcon.enabled",
            "webhook.url",
            "credentials.api_key",
        ):
            with self.subTest(key_path=key_path):
                with self.assertRaises(ConfigEditProposalError):
                    self.build(key_path=key_path)

    def test_only_existing_scalar_of_the_same_type_can_change(self):
        cases = (
            ("combat.missing", 1),
            ("combat", 1),
            ("combat.cooldown", "six"),
            ("combat.enabled", 1),
            ("combat.cooldown", True),
            ("combat.cooldown", 4),
        )
        for key_path, value in cases:
            with self.subTest(key_path=key_path, value=value):
                with self.assertRaises(ConfigEditProposalError):
                    self.build(key_path=key_path, value=value)

    def test_rejects_malformed_duplicate_or_non_mapping_yaml(self):
        bad_inputs = (
            b"combat: [broken",
            b"- not-a-mapping\n- second\n",
            b"combat:\n  cooldown: 1\n  cooldown: 2\n",
            b"combat:\n  password: hidden\n",
        )
        for data in bad_inputs:
            with self.subTest(data=data):
                if data.endswith(b"hidden\n"):
                    with self.assertRaises(ConfigEditProposalError):
                        self.build(original_content=data, key_path="combat.password", value="x")
                else:
                    with self.assertRaises(ConfigEditProposalError):
                        self.build(original_content=data)

    def test_rejects_secret_like_new_strings_and_control_characters(self):
        for value in ("Bearer abc.def", "https://user:pass@example.test", "line1\nline2", "x\x00y"):
            with self.subTest(value=value):
                with self.assertRaises(ConfigEditProposalError):
                    self.build(key_path="messages.prefix", value=value)

    def test_rejects_empty_oversized_and_non_utf8_files(self):
        for data in (b"", b"x" * (64 * 1024 + 1), b"\xff"):
            with self.subTest(size=len(data)):
                with self.assertRaises(ConfigEditProposalError):
                    self.build(original_content=data)

    def test_proposal_timestamp_requires_timezone(self):
        with self.assertRaises(ConfigEditProposalError):
            self.build(now=datetime(2027, 1, 2, 10, 0))


class _FakeSftp:
    def __init__(self, content: bytes) -> None:
        self.files = {"plugins/StarsBoxPvp/config.yml": content}
        self.directories = {"plugins", "plugins/StarsBoxPvp"}
        self.write_calls = 0
        self.read_calls: list[str] = []

    def lstat(self, path: str) -> SftpEntry:
        if path in self.directories:
            return SftpEntry(path, size=0, is_directory=True)
        if path in self.files:
            return SftpEntry(path, size=len(self.files[path]), is_directory=False)
        raise FileNotFoundError(path)

    def stat(self, path: str) -> SftpEntry:
        return self.lstat(path)

    def read_bytes(self, path: str, max_bytes: int) -> bytes:
        self.read_calls.append(path)
        data = self.files[path]
        if len(data) > max_bytes:
            raise OSError("too large")
        return data

    def list_dir(self, path: str) -> list[SftpEntry]:
        return []

    def write_bytes(self, path: str, data: bytes) -> None:
        self.write_calls += 1
        self.files[path] = data

    def close(self) -> None:
        return None


class ConfigEditRouterTests(unittest.TestCase):
    def setUp(self) -> None:
        self.content = b"combat:\n  cooldown: 4\n  enabled: true\n"
        self.transport = _FakeSftp(self.content)
        self.reader = SftpReader(self.transport, retries=0)
        self.router = ReadOnlyToolRouter(gate=SafetyGate(), sftp=self.reader)

    def test_gemini_tool_is_available_and_returns_proposal_only(self):
        self.assertIn("server.propose_config_edit", self.router.available_tools())
        result = self.router.dispatch("server.propose_config_edit", {
            "path": "plugins/StarsBoxPvp/config.yml",
            "key_path": "combat.cooldown",
            "value_number": 6,
        })
        self.assertEqual(result["mode"], "proposal-only")
        self.assertRegex(result["data"]["proposed_sha256"], r"^[0-9a-f]{64}$")
        self.assertNotEqual(result["data"]["proposed_sha256"], result["data"]["original_sha256"])
        self.assertFalse(result["data"]["executed"])
        self.assertEqual(self.transport.write_calls, 0)
        self.assertEqual(self.transport.files["plugins/StarsBoxPvp/config.yml"], self.content)

    def test_router_rejects_oversized_config_before_remote_read(self):
        self.transport.files["plugins/StarsBoxPvp/config.yml"] = b"x" * (64 * 1024 + 1)
        with self.assertRaises(ToolDispatchError):
            self.router.dispatch("server.propose_config_edit", {
                "path": "plugins/StarsBoxPvp/config.yml",
                "key_path": "combat.cooldown",
                "value_number": 6,
            })
        self.assertEqual(self.transport.read_calls, [])
        self.assertEqual(self.transport.write_calls, 0)

    def test_router_rejects_bedrock_path_before_any_remote_read(self):
        with self.assertRaises(ToolDispatchError):
            self.router.dispatch("server.propose_config_edit", {
                "path": "plugins/Floodgate/key.pem",
                "key_path": "key",
                "value_string": "replacement",
            })
        self.assertEqual(self.transport.read_calls, [])
        self.assertEqual(self.transport.write_calls, 0)

    def test_router_rejects_missing_extra_and_multiple_typed_values(self):
        base = {"path": "plugins/StarsBoxPvp/config.yml", "key_path": "combat.cooldown"}
        cases = (
            base,
            {**base, "value_number": 5, "value_string": "5"},
            {**base, "value_string": "six", "unexpected": "field"},
        )
        for arguments in cases:
            with self.subTest(arguments=arguments):
                with self.assertRaises(ToolDispatchError):
                    self.router.dispatch("server.propose_config_edit", arguments)
        self.assertEqual(self.transport.write_calls, 0)

    def test_router_cannot_use_proposal_tool_without_sftp(self):
        router = ReadOnlyToolRouter(gate=SafetyGate())
        with self.assertRaises(ToolDispatchError):
            router.dispatch("server.propose_config_edit", {
                "path": "plugins/StarsBoxPvp/config.yml",
                "key_path": "combat.cooldown",
                "value_number": 6,
            })


if __name__ == "__main__":
    unittest.main()
