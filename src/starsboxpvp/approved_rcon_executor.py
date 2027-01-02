"""Execute one typed RCON action only after a separate manual approval.

The caller must supply the complete proposal returned by StarsAgent, its full
SHA-256 digest, and the derived approval ID. This executor never accepts raw
console text and returns no raw RCON response content.
"""
from __future__ import annotations

import hashlib
import hmac
import re
from datetime import datetime
from typing import Any

from .action_proposals import (
    ProposalError,
    build_action_proposal,
    verify_proposal_approval,
)
from .rcon_client import RconClient
from .security_gate import (
    OperationRequest,
    PermissionLevel,
    SafetyGate,
)

_PROPOSAL_ID = re.compile(r"^SAP-[A-F0-9]{12}$")
_APPROVAL_ID = re.compile(r"^APR-[A-F0-9]{12}$")
_EXPECTED_FIELDS = frozenset({
    "proposal_id",
    "action",
    "arguments",
    "command_preview",
    "created_at",
    "expires_at",
    "approval_digest",
    "approval_id",
    "approval_required",
    "executed",
    "execution_status",
})


class ApprovedRconExecutionError(RuntimeError):
    """Raised when a proposal or manual approval fails validation."""


class ApprovedRconExecutor:
    """Validate one proposal and issue only the command rebuilt by the catalog."""

    def __init__(self, client: RconClient, gate: SafetyGate) -> None:
        self._client = client
        self._gate = gate

    def execute_proposal(
        self,
        proposal: dict[str, Any],
        *,
        typed_digest: str,
        typed_approval_id: str,
        now: datetime | None = None,
    ) -> dict[str, Any]:
        """Execute one approved proposal, withholding the raw command response."""
        if not isinstance(proposal, dict) or set(proposal) != _EXPECTED_FIELDS:
            raise ApprovedRconExecutionError("proposal shape is invalid")
        if proposal.get("approval_required") is not True:
            raise ApprovedRconExecutionError("proposal is not marked for manual approval")
        if proposal.get("executed") is not False or proposal.get("execution_status") != "not_executed":
            raise ApprovedRconExecutionError("proposal has already been marked as executed")
        if not isinstance(proposal.get("proposal_id"), str) or not _PROPOSAL_ID.fullmatch(proposal["proposal_id"]):
            raise ApprovedRconExecutionError("proposal ID is invalid")
        if not isinstance(proposal.get("approval_digest"), str):
            raise ApprovedRconExecutionError("proposal digest is missing")
        expected_approval_id = "APR-" + proposal["approval_digest"][:12].upper()
        if not _APPROVAL_ID.fullmatch(expected_approval_id):
            raise ApprovedRconExecutionError("proposal approval ID is invalid")
        if not isinstance(typed_approval_id, str) or not hmac.compare_digest(
            typed_approval_id, expected_approval_id
        ):
            raise ApprovedRconExecutionError("manual approval ID does not match the proposal")
        if not isinstance(proposal.get("approval_id"), str) or not hmac.compare_digest(
            proposal["approval_id"], expected_approval_id
        ):
            raise ApprovedRconExecutionError("proposal approval ID was modified")
        if not verify_proposal_approval(proposal, typed_digest, now=now):
            raise ApprovedRconExecutionError("proposal digest is invalid or expired")
        if not isinstance(proposal.get("arguments"), dict):
            raise ApprovedRconExecutionError("proposal arguments are invalid")

        try:
            created = datetime.fromisoformat(
                str(proposal["created_at"]).replace("Z", "+00:00")
            )
            rebuilt = build_action_proposal(
                proposal["action"], proposal["arguments"], now=created
            )
        except (KeyError, TypeError, ValueError, ProposalError):
            raise ApprovedRconExecutionError("proposal action or timestamp is invalid") from None

        command = rebuilt.command_preview
        provided_command = proposal.get("command_preview")
        if not isinstance(provided_command, str) or not hmac.compare_digest(
            provided_command, command
        ):
            raise ApprovedRconExecutionError("command preview does not match the typed action")
        action = rebuilt.action

        # RCON state changes are not file writes: they do not claim a file
        # backup. They do require the full typed proposal, exact digest, a
        # code-unlocked APPLY gate, matching approval ID, and post-check.
        self._gate.require(OperationRequest(
            operation="execute_rcon_command",
            level=PermissionLevel.APPLY,
            path=f"rcon/{action}",
            path_allowed=True,
            content_verified=True,
            manual_approval_id=typed_approval_id,
            post_check="RCON response received; verify resulting server state with a separate read-only diagnostic.",
            rcon_action_verified=True,
        ))

        # Connect only after the complete proposal, digest, approval ID,
        # and in-code SafetyGate have all passed.
        self._client.connect()
        try:
            response = self._client._execute_packet_command(command)
        finally:
            self._client.close()
        response_bytes = response.encode("utf-8", errors="replace")
        return {
            "command_sent": True,
            "proposal_id": proposal["proposal_id"],
            "action": action,
            "rcon_response_received": True,
            "command_response_characters": len(response),
            "command_response_sha256": hashlib.sha256(response_bytes).hexdigest(),
            "command_response_content_withheld": True,
            "post_check_required": True,
            "server_state_verified": False,
        }
