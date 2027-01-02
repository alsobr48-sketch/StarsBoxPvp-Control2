"""Three-level safety gate: READ < STAGE < APPLY.

Design rules enforced here:

- READ is the default level.
- APPLY is disabled by default and can only be unlocked in code by an
  explicit ``enable_apply=True`` constructor argument — never by an
  environment variable. ``STARSBOXPVP_ALLOW_APPLY`` is read only to
  detect and *ignore* attempts to enable APPLY from the environment.
- A request file inside the repository cannot raise the level: the
  level is a runtime object property, not data loaded from any file.
- Every APPLY operation needs a manual approval id, an allowed path,
  a verified backup, verified content, and a post-operation check.
"""

from __future__ import annotations

import hmac
import os
import re
from dataclasses import dataclass
from enum import Enum

_APPROVAL_PATTERN = re.compile(r"^APR-[A-Za-z0-9][A-Za-z0-9-]{5,}$")

READ_OPERATIONS = frozenset(
    {"status", "diagnose", "list", "read_file", "check_connectivity", "inventory", "propose_action", "propose_config_edit"}
)
STAGE_OPERATIONS = frozenset(
    {"stage_edit", "create_backup", "plan_config_change", "rollback_stage"}
)
APPLY_OPERATIONS = frozenset(
    {"apply_edit", "restore_overwrite", "replace_plugin", "execute_rcon_command"}
)


class PermissionLevel(str, Enum):
    READ = "READ"
    STAGE = "STAGE"
    APPLY = "APPLY"

    @property
    def rank(self) -> int:
        return {PermissionLevel.READ: 0, PermissionLevel.STAGE: 1, PermissionLevel.APPLY: 2}[
            self
        ]


class PermissionDeniedError(PermissionError):
    """Raised when the safety gate denies an operation."""


@dataclass(frozen=True)
class OperationRequest:
    operation: str
    level: PermissionLevel
    path: str | None = None
    path_allowed: bool = False
    backup_verified: bool = False
    content_verified: bool = False
    manual_approval_id: str | None = None
    post_check: str | None = None
    rcon_action_verified: bool = False


@dataclass(frozen=True)
class PolicyDecision:
    allowed: bool
    requested_level: PermissionLevel
    effective_level: PermissionLevel
    reasons: tuple[str, ...]
    warnings: tuple[str, ...] = ()


class SafetyGate:
    """Runtime permission object. Defaults to READ with APPLY locked."""

    def __init__(
        self,
        level: PermissionLevel = PermissionLevel.READ,
        *,
        enable_apply: bool = False,
        manual_approval_id: str | None = None,
    ) -> None:
        self._level = level
        # APPLY unlock exists only as an explicit in-code argument.
        # No configuration file or environment variable sets this.
        self._enable_apply_in_code = bool(enable_apply)
        self._manual_approval_id = manual_approval_id
        self._warnings: list[str] = []

    @classmethod
    def from_env(cls, env: dict[str, str] | None = None) -> "SafetyGate":
        """Build a gate from the environment with APPLY hard-capped.

        Recognizes ``STARSBOXPVP_PERMISSION_LEVEL=READ|STAGE`` only.
        ``APPLY`` from the environment is refused and downgraded, and
        ``STARSBOXPVP_ALLOW_APPLY`` is deliberately never honored.
        """
        source = os.environ if env is None else env
        raw_level = str(source.get("STARSBOXPVP_PERMISSION_LEVEL", "READ")).strip().upper()
        warnings: list[str] = []
        if raw_level == PermissionLevel.APPLY.value:
            warnings.append(
                "APPLY was requested via environment and has been refused; "
                "APPLY requires explicit in-code unlocking plus manual approval."
            )
            level = PermissionLevel.READ
        elif raw_level == PermissionLevel.STAGE.value:
            level = PermissionLevel.STAGE
        elif raw_level == PermissionLevel.READ.value or raw_level == "":
            level = PermissionLevel.READ
        else:
            warnings.append("Unknown permission level in environment; defaulting to READ.")
            level = PermissionLevel.READ
        if str(source.get("STARSBOXPVP_ALLOW_APPLY", "")).strip().lower() == "true":
            warnings.append(
                "STARSBOXPVP_ALLOW_APPLY is set but intentionally ignored; "
                "environment variables can never enable APPLY."
            )
        gate = cls(level=level, enable_apply=False)
        gate._warnings.extend(warnings)
        return gate

    @property
    def level(self) -> PermissionLevel:
        return self._level

    @property
    def warnings(self) -> tuple[str, ...]:
        return tuple(self._warnings)

    @property
    def apply_unlocked_in_code(self) -> bool:
        return self._enable_apply_in_code

    def evaluate(self, request: OperationRequest) -> PolicyDecision:
        reasons: list[str] = []
        operation = request.operation.strip().lower()

        allowed_operations = READ_OPERATIONS | STAGE_OPERATIONS | APPLY_OPERATIONS
        if operation not in allowed_operations:
            reasons.append(f"unknown operation: {operation!r}")
        elif request.level == PermissionLevel.READ and operation not in READ_OPERATIONS:
            reasons.append("operation is not a READ operation")
        elif request.level == PermissionLevel.STAGE and operation not in STAGE_OPERATIONS:
            reasons.append("operation is not a STAGE operation")
        elif request.level == PermissionLevel.APPLY and operation not in APPLY_OPERATIONS:
            reasons.append("operation is not an APPLY operation")

        if request.level.rank > self._level.rank:
            reasons.append(
                f"requested level {request.level.value} exceeds gate level {self._level.value}"
            )

        if request.path is not None and not request.path_allowed:
            reasons.append("path is not on the allowlist")

        if request.level == PermissionLevel.STAGE:
            if request.path is None:
                reasons.append("STAGE operations require an explicit path")
            if not request.content_verified:
                reasons.append("STAGE operations require verified proposed content")

        if request.level == PermissionLevel.APPLY:
            if not self._enable_apply_in_code:
                reasons.append(
                    "APPLY is disabled in code; environment variables and repository "
                    "files cannot enable it"
                )
            # The approval must accompany this specific operation. A
            # gate-level approval id, when configured, must match it;
            # a stored gate approval alone never substitutes for the
            # per-operation manual approval.
            approval = request.manual_approval_id
            if self._manual_approval_id is None:
                reasons.append(
                    "APPLY requires a trusted gate-level approval id configured in code"
                )
            if not approval or not _APPROVAL_PATTERN.match(approval):
                reasons.append("APPLY requires a valid manual approval id (APR-...) for this operation")
            elif self._manual_approval_id is not None and not hmac.compare_digest(
                approval, self._manual_approval_id
            ):
                reasons.append("manual approval id does not match the gate approval id")
            if request.path is None:
                reasons.append("APPLY operations require an explicit path")
            if request.operation == "execute_rcon_command":
                allowed_rcon_paths = {
                    "rcon/broadcast",
                    "rcon/set_difficulty",
                    "rcon/set_weather",
                    "rcon/set_time",
                    "rcon/set_gamerule",
                    "rcon/whitelist_add",
                    "rcon/whitelist_remove",
                }
                if request.path not in allowed_rcon_paths:
                    reasons.append("RCON APPLY path is not on the typed action allowlist")
                if not request.rcon_action_verified:
                    reasons.append("RCON APPLY requires a verified typed proposal")
            elif not request.backup_verified:
                reasons.append("APPLY requires a verified backup of the previous state")
            if not request.content_verified:
                reasons.append("APPLY requires verified new content")
            if not request.post_check or not request.post_check.strip():
                reasons.append("APPLY requires a defined post-operation check")

        allowed = not reasons
        if not allowed and not reasons:
            reasons.append("denied by policy")
        return PolicyDecision(
            allowed=allowed,
            requested_level=request.level,
            effective_level=self._level,
            reasons=tuple(reasons),
            warnings=tuple(self._warnings),
        )

    def require(self, request: OperationRequest) -> PolicyDecision:
        decision = self.evaluate(request)
        if not decision.allowed:
            raise PermissionDeniedError("; ".join(decision.reasons))
        return decision
