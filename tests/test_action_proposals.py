from __future__ import annotations

import sys
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from starsboxpvp.action_proposals import (
    ProposalError,
    build_action_proposal,
    verify_proposal_approval,
)


class ActionProposalTests(unittest.TestCase):
    def setUp(self):
        self.now = datetime(2027, 1, 2, 10, 0, tzinfo=timezone.utc)

    def test_broadcast_proposal_is_bound_to_exact_message_and_not_executed(self):
        proposal = build_action_proposal(
            "broadcast", {"message": "Server maintenance at 18:00"}, now=self.now
        )
        data = proposal.to_dict()
        self.assertEqual(data["command_preview"], "say Server maintenance at 18:00")
        self.assertEqual(data["action"], "broadcast")
        self.assertEqual(data["approval_id"], "APR-" + data["approval_digest"][:12].upper())
        self.assertTrue(data["approval_required"])
        self.assertFalse(data["executed"])
        self.assertEqual(data["execution_status"], "not_executed")
        self.assertTrue(verify_proposal_approval(proposal, proposal.approval_digest, now=self.now))
        self.assertFalse(verify_proposal_approval(proposal, "0" * 64, now=self.now))

    def test_fixed_admin_catalog_builds_only_exact_commands(self):
        cases = [
            ("set_difficulty", {"value": "hard"}, "difficulty hard"),
            ("set_weather", {"value": "clear"}, "weather clear"),
            ("set_time", {"value": "night"}, "time set night"),
            ("set_gamerule", {"rule": "keepInventory", "value": True},
             "gamerule keepInventory true"),
            ("whitelist_add", {"player": "Player_01"}, "whitelist add Player_01"),
            ("whitelist_remove", {"player": "Player_01"}, "whitelist remove Player_01"),
        ]
        for action, args, command in cases:
            with self.subTest(action=action):
                proposal = build_action_proposal(action, args, now=self.now)
                self.assertEqual(proposal.command_preview, command)

    def test_unknown_actions_and_dangerous_console_verbs_are_rejected(self):
        for action in ("ban", "op", "deop", "kick", "stop", "restart", "raw_command"):
            with self.subTest(action=action):
                with self.assertRaises(ProposalError):
                    build_action_proposal(action, {"player": "Player_01"}, now=self.now)

    def test_command_text_cannot_inject_extra_commands(self):
        for message in ("hello\\nstop", "hello;stop", "hello\\\\stop"):
            with self.subTest(message=message):
                with self.assertRaises(ProposalError):
                    build_action_proposal("broadcast", {"message": message}, now=self.now)

    def test_broadcast_is_bounded_and_requires_exact_arguments(self):
        with self.assertRaises(ProposalError):
            build_action_proposal("broadcast", {"message": "x" * 241}, now=self.now)
        with self.assertRaises(ProposalError):
            build_action_proposal("broadcast", {"message": "😀" * 200}, now=self.now)
        with self.assertRaises(ProposalError):
            build_action_proposal(
                "broadcast", {"message": "hello", "extra": "unexpected"}, now=self.now
            )

    def test_difficulty_weather_and_time_accept_only_enumerated_values(self):
        invalid = [
            ("set_difficulty", {"value": "god"}),
            ("set_weather", {"value": "storm"}),
            ("set_time", {"value": "12000"}),
            ("set_difficulty", {"value": ["hard"]}),
            ("set_weather", {"value": {"weather": "rain"}}),
        ]
        for action, args in invalid:
            with self.subTest(action=action, args=args):
                with self.assertRaises(ProposalError):
                    build_action_proposal(action, args, now=self.now)

    def test_gamerule_requires_allowlisted_name_and_boolean(self):
        for args in (
            {"rule": "doAnything", "value": True},
            {"rule": "keepInventory", "value": "true"},
            {"rule": ["keepInventory"], "value": True},
        ):
            with self.subTest(args=args):
                with self.assertRaises(ProposalError):
                    build_action_proposal("set_gamerule", args, now=self.now)

    def test_whitelist_username_is_validated(self):
        for player in ("ab", "player with spaces", "name;stop", "../path", "x" * 17):
            with self.subTest(player=player):
                with self.assertRaises(ProposalError):
                    build_action_proposal("whitelist_add", {"player": player}, now=self.now)

    def test_approval_fails_for_modified_proposal_or_expired_proposal(self):
        proposal = build_action_proposal("set_weather", {"value": "rain"}, now=self.now)
        changed = proposal.to_dict()
        changed["arguments"] = {"value": "thunder"}
        self.assertFalse(verify_proposal_approval(changed, proposal.approval_digest, now=self.now))
        self.assertFalse(verify_proposal_approval(
            proposal, proposal.approval_digest, now=self.now + timedelta(minutes=31)
        ))

    def test_approval_rejects_future_or_extended_expiry(self):
        proposal = build_action_proposal("set_time", {"value": "day"}, now=self.now)
        future = proposal.to_dict()
        future["created_at"] = (self.now + timedelta(minutes=2)).isoformat().replace("+00:00", "Z")
        future["approval_digest"] = proposal.approval_digest
        self.assertFalse(verify_proposal_approval(future, proposal.approval_digest, now=self.now))
        extended = proposal.to_dict()
        extended["expires_at"] = (self.now + timedelta(days=1)).isoformat().replace("+00:00", "Z")
        self.assertFalse(verify_proposal_approval(extended, proposal.approval_digest, now=self.now))


if __name__ == "__main__":
    unittest.main()
