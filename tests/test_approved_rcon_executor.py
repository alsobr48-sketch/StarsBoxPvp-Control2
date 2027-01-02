from __future__ import annotations

import sys
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from starsboxpvp.action_proposals import build_action_proposal
from starsboxpvp.approved_rcon_executor import (
    ApprovedRconExecutionError,
    ApprovedRconExecutor,
)
from starsboxpvp.security_gate import PermissionLevel, SafetyGate


class FakeRconClient:
    def __init__(self, response="Command accepted") -> None:
        self.response = response
        self.connected = False
        self.connect_calls = 0
        self.close_calls = 0
        self.commands = []

    def connect(self):
        self.connect_calls += 1
        self.connected = True

    def _execute_packet_command(self, command):
        if not self.connected:
            raise AssertionError("command sent before connect")
        self.commands.append(command)
        return self.response

    def close(self):
        self.close_calls += 1
        self.connected = False


class ApprovedRconExecutorTests(unittest.TestCase):
    def setUp(self):
        self.now = datetime(2027, 1, 2, 10, 0, tzinfo=timezone.utc)

    def proposal(self):
        return build_action_proposal(
            "set_weather", {"value": "rain"}, now=self.now
        ).to_dict()

    def gate(self, approval_id):
        return SafetyGate(
            level=PermissionLevel.APPLY,
            enable_apply=True,
            manual_approval_id=approval_id,
        )

    def run_valid(self):
        proposal = self.proposal()
        client = FakeRconClient("secret response content")
        result = ApprovedRconExecutor(
            client, self.gate(proposal["approval_id"])
        ).execute_proposal(
            proposal,
            typed_digest=proposal["approval_digest"],
            typed_approval_id=proposal["approval_id"],
            now=self.now,
        )
        return proposal, client, result

    def test_exact_approved_typed_proposal_executes_and_withholds_response(self):
        proposal, client, result = self.run_valid()
        self.assertEqual(client.connect_calls, 1)
        self.assertEqual(client.commands, ["weather rain"])
        self.assertEqual(client.close_calls, 1)
        self.assertTrue(result["command_sent"])
        self.assertEqual(result["action"], "set_weather")
        self.assertEqual(result["proposal_id"], proposal["proposal_id"])
        self.assertTrue(result["rcon_response_received"])
        self.assertTrue(result["command_response_content_withheld"])
        self.assertFalse(result["server_state_verified"])
        self.assertNotIn("secret response content", str(result))
        self.assertNotIn("weather rain", str(result))

    def test_wrong_digest_is_rejected_before_connect(self):
        proposal = self.proposal()
        client = FakeRconClient()
        with self.assertRaises(ApprovedRconExecutionError):
            ApprovedRconExecutor(client, self.gate(proposal["approval_id"])).execute_proposal(
                proposal, typed_digest="0" * 64,
                typed_approval_id=proposal["approval_id"], now=self.now,
            )
        self.assertEqual(client.connect_calls, 0)
        self.assertEqual(client.commands, [])

    def test_wrong_approval_id_is_rejected_before_connect(self):
        proposal = self.proposal()
        client = FakeRconClient()
        with self.assertRaises(ApprovedRconExecutionError):
            ApprovedRconExecutor(client, self.gate(proposal["approval_id"])).execute_proposal(
                proposal, typed_digest=proposal["approval_digest"],
                typed_approval_id="APR-000000000000", now=self.now,
            )
        self.assertEqual(client.connect_calls, 0)

    def test_modified_command_preview_is_rejected_before_connect(self):
        proposal = self.proposal()
        proposal["command_preview"] = "weather thunder"
        client = FakeRconClient()
        with self.assertRaises(ApprovedRconExecutionError):
            ApprovedRconExecutor(client, self.gate(proposal["approval_id"])).execute_proposal(
                proposal, typed_digest=proposal["approval_digest"],
                typed_approval_id=proposal["approval_id"], now=self.now,
            )
        self.assertEqual(client.connect_calls, 0)

    def test_modified_arguments_are_rejected_before_connect(self):
        proposal = self.proposal()
        proposal["arguments"] = {"value": "thunder"}
        client = FakeRconClient()
        with self.assertRaises(ApprovedRconExecutionError):
            ApprovedRconExecutor(client, self.gate(proposal["approval_id"])).execute_proposal(
                proposal, typed_digest=proposal["approval_digest"],
                typed_approval_id=proposal["approval_id"], now=self.now,
            )
        self.assertEqual(client.connect_calls, 0)

    def test_expired_proposal_is_rejected_before_connect(self):
        proposal = self.proposal()
        client = FakeRconClient()
        with self.assertRaises(ApprovedRconExecutionError):
            ApprovedRconExecutor(client, self.gate(proposal["approval_id"])).execute_proposal(
                proposal, typed_digest=proposal["approval_digest"],
                typed_approval_id=proposal["approval_id"],
                now=self.now + timedelta(minutes=31),
            )
        self.assertEqual(client.connect_calls, 0)

    def test_executed_or_modified_status_proposal_is_rejected(self):
        for field, value in (("executed", True), ("execution_status", "executed")):
            proposal = self.proposal()
            proposal[field] = value
            client = FakeRconClient()
            with self.subTest(field=field):
                with self.assertRaises(ApprovedRconExecutionError):
                    ApprovedRconExecutor(client, self.gate(proposal["approval_id"])).execute_proposal(
                        proposal, typed_digest=proposal["approval_digest"],
                        typed_approval_id=proposal["approval_id"], now=self.now,
                    )
                self.assertEqual(client.connect_calls, 0)

    def test_default_read_only_gate_denies_execution_before_network(self):
        proposal = self.proposal()
        client = FakeRconClient()
        with self.assertRaises(PermissionError):
            ApprovedRconExecutor(client, SafetyGate()).execute_proposal(
                proposal,
                typed_digest=proposal["approval_digest"],
                typed_approval_id=proposal["approval_id"],
                now=self.now,
            )
        self.assertEqual(client.connect_calls, 0)

    def test_rcon_action_gate_does_not_require_file_backup_but_requires_typed_preflight(self):
        from starsboxpvp.security_gate import OperationRequest

        gate = self.gate("APR-ABCDEF123456")
        base = dict(
            operation="execute_rcon_command",
            level=PermissionLevel.APPLY,
            path="rcon/set_weather",
            path_allowed=True,
            content_verified=True,
            manual_approval_id="APR-ABCDEF123456",
            post_check="verify with read-only diagnostic",
            rcon_action_verified=True,
        )
        self.assertTrue(gate.evaluate(OperationRequest(**base)).allowed)
        invalid = dict(base)
        invalid["path"] = "rcon/stop"
        self.assertFalse(gate.evaluate(OperationRequest(**invalid)).allowed)
        invalid = dict(base)
        invalid["rcon_action_verified"] = False
        self.assertFalse(gate.evaluate(OperationRequest(**invalid)).allowed)
        invalid = dict(base)
        invalid["manual_approval_id"] = "APR-OTHER000000"
        self.assertFalse(gate.evaluate(OperationRequest(**invalid)).allowed)


if __name__ == "__main__":
    unittest.main()
