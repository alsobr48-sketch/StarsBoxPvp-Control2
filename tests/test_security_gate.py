import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from starsboxpvp.security_gate import (  # noqa: E402
    OperationRequest,
    PermissionDeniedError,
    PermissionLevel,
    SafetyGate,
)


def req(operation, level, **kwargs):
    return OperationRequest(operation=operation, level=level, **kwargs)


class SecurityGateTests(unittest.TestCase):
    def test_default_gate_is_read_only(self):
        gate = SafetyGate()
        self.assertEqual(gate.level, PermissionLevel.READ)
        decision = gate.evaluate(req("read_file", PermissionLevel.READ, path="logs/latest.log", path_allowed=True))
        self.assertTrue(decision.allowed)
        denied = gate.evaluate(req("stage_edit", PermissionLevel.STAGE, path="x", path_allowed=True, content_verified=True))
        self.assertFalse(denied.allowed)

    def test_non_executing_action_proposals_are_allowed_in_read_mode(self):
        gate = SafetyGate()
        decision = gate.evaluate(req("propose_action", PermissionLevel.READ))
        self.assertTrue(decision.allowed)
        self.assertFalse(gate.apply_unlocked_in_code)

    def test_env_cannot_enable_apply(self):
        gate = SafetyGate.from_env({
            "STARSBOXPVP_PERMISSION_LEVEL": "APPLY",
            "STARSBOXPVP_ALLOW_APPLY": "true",
        })
        self.assertEqual(gate.level, PermissionLevel.READ)
        self.assertFalse(gate.apply_unlocked_in_code)
        self.assertTrue(any("refused" in w for w in gate.warnings))
        self.assertTrue(any("ignored" in w for w in gate.warnings))

    def test_env_stage_is_honored_but_capped(self):
        gate = SafetyGate.from_env({"STARSBOXPVP_PERMISSION_LEVEL": "STAGE"})
        self.assertEqual(gate.level, PermissionLevel.STAGE)
        decision = gate.evaluate(req(
            "stage_edit", PermissionLevel.STAGE, path="plugins/x/config.yml",
            path_allowed=True, content_verified=True,
        ))
        self.assertTrue(decision.allowed)

    def test_stage_requires_path_and_verified_content(self):
        gate = SafetyGate(level=PermissionLevel.STAGE)
        self.assertFalse(gate.evaluate(req("stage_edit", PermissionLevel.STAGE)).allowed)
        self.assertFalse(gate.evaluate(req(
            "stage_edit", PermissionLevel.STAGE, path="x", path_allowed=True,
        )).allowed)
        self.assertFalse(gate.evaluate(req(
            "stage_edit", PermissionLevel.STAGE, path="x", path_allowed=False,
            content_verified=True,
        )).allowed)

    def test_apply_locked_without_in_code_unlock(self):
        gate = SafetyGate(level=PermissionLevel.APPLY)  # enable_apply defaults False
        decision = gate.evaluate(req(
            "apply_edit", PermissionLevel.APPLY, path="plugins/x/config.yml",
            path_allowed=True, backup_verified=True, content_verified=True,
            manual_approval_id="APR-TEST-123", post_check="restart and check logs",
        ))
        self.assertFalse(decision.allowed)
        self.assertTrue(any("disabled in code" in r for r in decision.reasons))

    def test_apply_denied_without_trusted_gate_approval_id(self):
        gate = SafetyGate(level=PermissionLevel.APPLY, enable_apply=True)
        decision = gate.evaluate(req(
            "apply_edit", PermissionLevel.APPLY, path="plugins/x/config.yml",
            path_allowed=True, backup_verified=True, content_verified=True,
            manual_approval_id="APR-FAKE-123", post_check="verify startup",
        ))
        self.assertFalse(decision.allowed)
        self.assertTrue(any("gate-level approval id" in reason for reason in decision.reasons))

    def test_rcon_apply_requires_typed_proposal_exact_path_and_human_approval(self):
        gate = SafetyGate(
            level=PermissionLevel.APPLY,
            enable_apply=True,
            manual_approval_id="APR-ABCDEF123456",
        )
        valid = req(
            "execute_rcon_command", PermissionLevel.APPLY,
            path="rcon/set_weather", path_allowed=True,
            content_verified=True, manual_approval_id="APR-ABCDEF123456",
            post_check="verify using read-only status",
            rcon_action_verified=True,
        )
        self.assertTrue(gate.evaluate(valid).allowed)

        for overrides in (
            {"rcon_action_verified": False},
            {"path": "rcon/stop"},
            {"manual_approval_id": "APR-OTHER000000"},
            {"content_verified": False},
            {"post_check": None},
            {"path_allowed": False},
        ):
            params = dict(
                path="rcon/set_weather", path_allowed=True, content_verified=True,
                manual_approval_id="APR-ABCDEF123456",
                post_check="verify using read-only status",
                rcon_action_verified=True,
            )
            params.update(overrides)
            with self.subTest(overrides=overrides):
                self.assertFalse(gate.evaluate(req(
                    "execute_rcon_command", PermissionLevel.APPLY, **params
                )).allowed)

    def test_rcon_apply_still_denied_without_code_unlock(self):
        gate = SafetyGate(
            level=PermissionLevel.APPLY,
            manual_approval_id="APR-ABCDEF123456",
        )
        decision = gate.evaluate(req(
            "execute_rcon_command", PermissionLevel.APPLY,
            path="rcon/set_weather", path_allowed=True, content_verified=True,
            manual_approval_id="APR-ABCDEF123456",
            post_check="verify using read-only status",
            rcon_action_verified=True,
        ))
        self.assertFalse(decision.allowed)
        self.assertTrue(any("disabled in code" in reason for reason in decision.reasons))

    def test_apply_requires_every_control(self):
        gate = SafetyGate(
            level=PermissionLevel.APPLY, enable_apply=True,
            manual_approval_id="APR-TEST-123",
        )

        def attempt(**overrides):
            params = dict(
                path="plugins/x.jar", path_allowed=True, backup_verified=True,
                content_verified=True, manual_approval_id="APR-TEST-123",
                post_check="verify hash and startup log",
            )
            params.update(overrides)
            return gate.evaluate(req("replace_plugin", PermissionLevel.APPLY, **params))

        self.assertTrue(attempt().allowed)
        self.assertFalse(attempt(manual_approval_id=None).allowed)
        self.assertFalse(attempt(manual_approval_id="not-an-approval").allowed)
        self.assertFalse(attempt(backup_verified=False).allowed)
        self.assertFalse(attempt(content_verified=False).allowed)
        self.assertFalse(attempt(post_check=None).allowed)
        self.assertFalse(attempt(path_allowed=False).allowed)
        self.assertFalse(attempt(path=None).allowed)

    def test_unknown_and_mismatched_operations_denied(self):
        gate = SafetyGate(level=PermissionLevel.STAGE)
        self.assertFalse(gate.evaluate(req("destroy_everything", PermissionLevel.READ)).allowed)
        self.assertFalse(gate.evaluate(req(
            "apply_edit", PermissionLevel.READ, path="x", path_allowed=True,
        )).allowed)

    def test_require_raises_permission_error(self):
        gate = SafetyGate()
        with self.assertRaises(PermissionDeniedError):
            gate.require(req("apply_edit", PermissionLevel.APPLY, path="x", path_allowed=True))


if __name__ == "__main__":
    unittest.main()
