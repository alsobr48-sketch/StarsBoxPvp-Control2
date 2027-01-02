from __future__ import annotations

import json
import os
import sys
import tempfile
import unittest
from unittest.mock import patch
from datetime import datetime, timezone
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from starsboxpvp.action_proposals import build_action_proposal
from starsboxpvp.approved_rcon_action import (
    ApprovedActionConfigError,
    run_from_env,
)


class FakeClient:
    def __init__(self, host, port, password, timeout):
        self.host = host
        self.port = port
        self.password = password
        self.timeout = timeout
        self.connect_calls = 0
        self.close_calls = 0
        self.commands = []

    def connect(self):
        self.connect_calls += 1

    def _execute_packet_command(self, command):
        self.commands.append(command)
        return "accepted"

    def close(self):
        self.close_calls += 1


class ApprovedRconActionCliTests(unittest.TestCase):
    def setUp(self):
        self.now = datetime(2027, 1, 2, 10, 0, tzinfo=timezone.utc)
        self.proposal = build_action_proposal(
            "set_time", {"value": "night"}, now=self.now
        ).to_dict()

    def env(self, **overrides):
        values = {
            "STARSBOX_CONFIRM_APPLY": "true",
            "STARSBOX_PROPOSAL_JSON": json.dumps(self.proposal),
            "STARSBOX_TYPED_APPROVAL_DIGEST": self.proposal["approval_digest"],
            "STARSBOX_MANUAL_APPROVAL_ID": self.proposal["approval_id"],
            "STARSBOX_REVIEWED_COMMAND": self.proposal["command_preview"],
            "MC_RCON_HOST": "mc.example.invalid",
            "MC_RCON_PORT": "10034",
            "MC_RCON_PASSWORD": "local-test-password",
        }
        values.update(overrides)
        return values

    def test_confirmation_false_returns_without_constructing_rcon_client(self):
        constructed = []
        result = run_from_env(
            self.env(STARSBOX_CONFIRM_APPLY="false"),
            client_factory=lambda *args, **kwargs: constructed.append(args),
            now=self.now,
        )
        self.assertFalse(result["executed"])
        self.assertEqual(constructed, [])

    def test_valid_manual_inputs_execute_exact_proposal(self):
        clients = []

        def factory(*args, **kwargs):
            client = FakeClient(*args, **kwargs)
            clients.append(client)
            return client

        result = run_from_env(self.env(), client_factory=factory, now=self.now)
        self.assertTrue(result["ok"])
        self.assertTrue(result["result"]["command_sent"])
        self.assertEqual(clients[0].commands, ["time set night"])
        self.assertEqual(clients[0].connect_calls, 1)
        self.assertEqual(clients[0].close_calls, 1)

    def test_invalid_digest_does_not_construct_rcon_client(self):
        constructed = []
        with self.assertRaises(ApprovedActionConfigError):
            run_from_env(
                self.env(STARSBOX_TYPED_APPROVAL_DIGEST="invalid"),
                client_factory=lambda *args, **kwargs: constructed.append(args),
                now=self.now,
            )
        self.assertEqual(constructed, [])

    def test_reviewed_command_must_match_proposal_preview_before_client_creation(self):
        constructed = []
        with self.assertRaises(ApprovedActionConfigError):
            run_from_env(
                self.env(STARSBOX_REVIEWED_COMMAND="weather thunder"),
                client_factory=lambda *args, **kwargs: constructed.append(args),
                now=self.now,
            )
        self.assertEqual(constructed, [])

    def test_duplicate_json_keys_are_rejected(self):
        constructed = []
        duplicate = '{"action":"set_time","action":"stop"}'
        with self.assertRaises(ApprovedActionConfigError):
            run_from_env(
                self.env(STARSBOX_PROPOSAL_JSON=duplicate),
                client_factory=lambda *args, **kwargs: constructed.append(args),
                now=self.now,
            )
        self.assertEqual(constructed, [])

    def test_cli_reads_proposal_from_github_event_file_not_environment_values(self):
        event = {
            "inputs": {
                "proposal_json": json.dumps(self.proposal),
                "approval_digest": self.proposal["approval_digest"],
                "approval_id": self.proposal["approval_id"],
                "reviewed_command": self.proposal["command_preview"],
                "confirm_apply": True,
            }
        }
        with tempfile.NamedTemporaryFile("w", encoding="utf-8", delete=False) as handle:
            json.dump(event, handle)
            event_path = handle.name
        clients = []
        def factory(*args, **kwargs):
            client = FakeClient(*args, **kwargs)
            clients.append(client)
            return client
        try:
            with patch.dict(os.environ, {
                "GITHUB_EVENT_PATH": event_path,
                "MC_RCON_HOST": "mc.example.invalid",
                "MC_RCON_PORT": "10034",
                "MC_RCON_PASSWORD": "local-test-password",
            }, clear=True):
                result = run_from_env(client_factory=factory, now=self.now)
        finally:
            os.unlink(event_path)
        self.assertTrue(result["result"]["command_sent"])
        self.assertEqual(clients[0].commands, ["time set night"])

    def test_missing_confirmation_never_constructs_rcon_client(self):
        constructed = []
        values = self.env()
        values.pop("STARSBOX_CONFIRM_APPLY")
        result = run_from_env(
            values,
            client_factory=lambda *args, **kwargs: constructed.append(args),
            now=self.now,
        )
        self.assertFalse(result["executed"])
        self.assertEqual(constructed, [])


if __name__ == "__main__":
    unittest.main()
