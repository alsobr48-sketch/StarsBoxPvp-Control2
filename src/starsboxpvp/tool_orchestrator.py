"""Allowlisted, read-only tool router for the StarsBoxPvp control plane.

This layer accepts tool names, never arbitrary Python or shell text. Clients
are injected by the caller; constructing the router performs no I/O.
"""
from __future__ import annotations

from dataclasses import dataclass
import re
import time
from pathlib import PurePosixPath
from typing import Any, Callable

from .diagnostics import diagnose_text
from .security_gate import OperationRequest, PermissionLevel, SafetyGate
from .sftp_client import SftpError, SftpReader
from .redaction import redact_text
from .rcon_client import RconClient
from .action_proposals import ProposalError, build_action_proposal
from .config_edit_proposals import (ConfigEditProposalError, build_config_edit_proposal,
                                    validate_config_edit_path)

_MAX_LOG_BYTES = 2 * 1024 * 1024
_MAX_TOOL_FILE_BYTES = 64 * 1024
_READABLE_SUFFIXES = frozenset({'.log', '.yml', '.yaml', '.json', '.properties', '.txt', '.toml', '.conf', '.cfg'})


class ToolDispatchError(RuntimeError):
    """Raised when a requested tool is unknown or cannot be safely run."""


@dataclass(frozen=True)
class ToolResult:
    tool: str
    data: dict[str, Any]

    def to_dict(self) -> dict[str, Any]:
        return {"tool": self.tool, "mode": "read-only", "data": self.data}


class ReadOnlyToolRouter:
    """Expose a small fixed set of server reads through existing safety layers."""

    def __init__(
        self,
        *,
        gate: SafetyGate,
        rcon: RconClient | None = None,
        sftp: SftpReader | None = None,
        sleep: Callable[[float], None] = time.sleep,
    ) -> None:
        self._gate = gate
        self._rcon = rcon
        self._sftp = sftp
        self._sleep = sleep

    def available_tools(self) -> tuple[str, ...]:
        available = ["server.status", "server.propose_action"]
        if self._rcon is not None:
            available.extend(["server.players", "server.tps", "server.version", "server.plugins", "server.diagnostics"])
        if self._sftp is not None:
            available.extend(["server.latest_log_diagnostics",
                              "server.plugin_files", "server.read_file",
                              "server.bedrock_java_diagnostics",
                              "server.java_warning_diagnostics", "server.propose_config_edit",
                              "server.plugin_inventory"])
        if self._rcon is not None and self._sftp is not None:
            available.append("server.full_diagnostics")
        return tuple(available)

    def dispatch(self, tool: str, arguments: dict[str, Any] | None = None) -> dict[str, Any]:
        """Execute one exact allowlisted read. Unknown fields/tools are rejected."""
        if not isinstance(tool, str):
            raise ToolDispatchError("tool name must be text")
        args = {} if arguments is None else arguments
        if not isinstance(args, dict):
            raise ToolDispatchError("tool arguments must be a JSON object")

        if tool == "server.status":
            if args:
                raise ToolDispatchError("this tool accepts no arguments")
            self._require_read("status")
            return ToolResult(tool, {"rcon_configured": self._rcon is not None,
                                     "sftp_configured": self._sftp is not None}).to_dict()

        if tool == "server.propose_action":
            if "action" not in args or not isinstance(args.get("action"), str):
                raise ToolDispatchError("server.propose_action requires an action name")
            if set(args) - {"action", "message", "value", "rule", "enabled", "player"}:
                raise ToolDispatchError("proposal contains unsupported fields")
            action = args["action"]
            proposal_args = {key: value for key, value in args.items() if key != "action"}
            if action == "set_gamerule":
                if "enabled" not in proposal_args or "value" in proposal_args:
                    raise ToolDispatchError("set_gamerule requires rule and enabled fields")
                proposal_args["value"] = proposal_args.pop("enabled")
            self._require_read("propose_action")
            try:
                proposal = build_action_proposal(action, proposal_args)
            except ProposalError as exc:
                raise ToolDispatchError(str(exc)) from None
            return {
                "tool": tool,
                "mode": "proposal-only",
                "data": proposal.to_dict(),
            }

        if tool == "server.propose_config_edit":
            if self._sftp is None:
                raise ToolDispatchError("SFTP reader is not configured")
            required = {"path", "key_path"}
            value_fields = {"value_string", "value_boolean", "value_number"} & set(args)
            if not required.issubset(args) or set(args) != required | value_fields:
                raise ToolDispatchError(
                    "server.propose_config_edit requires path, key_path, and exactly one typed value field"
                )
            if len(value_fields) != 1:
                raise ToolDispatchError("exactly one typed value field is required")
            if not isinstance(args["path"], str) or not isinstance(args["key_path"], str):
                raise ToolDispatchError("path and key_path must be text")
            value_field = next(iter(value_fields))
            value = args[value_field]
            expected_type = {
                "value_string": str,
                "value_boolean": bool,
                "value_number": (int, float),
            }[value_field]
            if isinstance(expected_type, tuple):
                valid_value = type(value) in expected_type
            else:
                valid_value = type(value) is expected_type
            if not valid_value:
                raise ToolDispatchError("typed value does not match its declared field")
            try:
                # Reject unsupported plugin/path scopes before the SFTP transport
                # reads any bytes (notably Floodgate key files and Bedrock configs).
                normalized_path = validate_config_edit_path(args["path"])
                normalized_path = self._sftp.validate_path(normalized_path).as_posix()
                self._require_read("propose_config_edit", path=normalized_path)
                metadata = self._sftp.stat(normalized_path)
                if metadata.is_directory is not False or metadata.size is None:
                    raise ToolDispatchError("target must be a regular file with a known size")
                if not 1 <= metadata.size <= 64 * 1024:
                    raise ToolDispatchError("plugin config file must be between 1 byte and 64 KiB")
                original_content = self._sftp.read_file(normalized_path)
                proposal = build_config_edit_proposal(
                    normalized_path,
                    original_content,
                    args["key_path"],
                    value,
                )
            except ConfigEditProposalError as exc:
                raise ToolDispatchError(str(exc)) from None
            except SftpError as exc:
                raise ToolDispatchError("SFTP config read was rejected or failed safely") from exc
            return {
                "tool": tool,
                "mode": "proposal-only",
                "data": proposal,
            }

        if tool == "server.diagnostics":
            if args:
                raise ToolDispatchError("this tool accepts no arguments")
            if self._rcon is None:
                raise ToolDispatchError("RCON client is not configured")
            # One bounded function call gathers the four fixed READ commands.
            # Player names/identifiers are withheld by server.players.
            results = {}
            for name in ("server.players", "server.tps"):
                results[name.removeprefix("server.")] = self.dispatch(name)["data"]

            # Paper may initially answer /version with
            # "Checking version, please wait..." while its update check runs.
            # Retry this read-only query at most twice so direct Actions
            # diagnostics can return a completed version without a model delay.
            version_data = self.dispatch("server.version")["data"]
            for _attempt in range(2):
                response = str(version_data.get("response", ""))
                if "checking version, please wait" not in response.lower():
                    break
                self._sleep(1.0)
                version_data = self.dispatch("server.version")["data"]
            results["version"] = version_data
            results["plugins"] = self.dispatch("server.plugins")["data"]
            return ToolResult(tool, results).to_dict()

        rcon_commands = {
            "server.players": ("list", "list"),
            "server.tps": ("tps", "status"),
            "server.version": ("version", "status"),
            "server.plugins": ("plugins", "inventory"),
        }
        if tool in rcon_commands:
            if args:
                raise ToolDispatchError("this tool accepts no arguments")
            if self._rcon is None:
                raise ToolDispatchError("RCON client is not configured")
            command, operation = rcon_commands[tool]
            self._require_read(operation)
            response = self._rcon.execute_readonly(command)
            if tool == "server.players":
                # This repository is public. Never expose player names/identifiers
                # in Actions logs or model prompts; retain only a parsed count.
                match = re.search(
                    r"\bThere are\s+(\d+)\s+(?:of a max of \d+\s+)?players? online\b",
                    response,
                    re.IGNORECASE,
                )
                count = int(match.group(1)) if match else None
                return ToolResult(tool, {
                    "online_player_count": count,
                    "player_names_withheld": True,
                    "count_parsed": count is not None,
                }).to_dict()
            return ToolResult(tool, {"response": response}).to_dict()

        if tool == "server.full_diagnostics":
            if args:
                raise ToolDispatchError("this tool accepts no arguments")
            if self._rcon is None or self._sftp is None:
                raise ToolDispatchError("full diagnostics requires both RCON and SFTP clients")
            self._require_read("diagnose")

            server = self.dispatch("server.diagnostics")["data"]
            log_data = self.dispatch("server.latest_log_diagnostics")["data"]
            java_data = self.dispatch("server.java_warning_diagnostics")["data"]

            # INFO is context, not an incident. Keep only actionable non-Bedrock
            # ERROR/WARN findings and never return raw production log evidence.
            log_findings = [
                item for item in log_data.get("findings", [])
                if isinstance(item, dict)
                and item.get("severity") in {"ERROR", "WARN"}
                and item.get("category") != "geyser_floodgate"
            ]
            safe_log_findings = [{
                key: item.get(key)
                for key in (
                    "severity", "category", "message", "probable_cause",
                    "suggested_fix", "verification", "count", "first_line",
                )
            } for item in log_findings]

            is_bedrock = lambda value: any(
                marker in str(value).casefold() for marker in ("geyser", "floodgate")
            )
            plugin_names = [
                name for name in java_data.get("installed_plugin_names", [])
                if not is_bedrock(name)
            ]
            plugin_versions = [
                item for item in java_data.get("plugin_versions", [])
                if isinstance(item, dict) and not is_bedrock(item.get("plugin_jar", ""))
            ]
            java_findings = []
            for item in java_data.get("findings", []):
                if not isinstance(item, dict) or item.get("category") == "geyser_floodgate":
                    continue
                java_findings.append({
                    "line": item.get("line"),
                    "severity": item.get("severity"),
                    "category": item.get("category"),
                    "patterns": item.get("patterns", []),
                    "context_plugin_names": [
                        name for name in item.get("matched_installed_plugins", [])
                        if not is_bedrock(name)
                    ],
                    "event_class": item.get("event_class"),
                    "exception_types": item.get("exception_types", []),
                    "top_stack_frames": item.get("top_stack_frames", []),
                    "occurrences": item.get("occurrences", 1),
                    "stack_trace_or_exception_identified": bool(
                        item.get("event_class") or item.get("exception_types")
                        or item.get("top_stack_frames")
                    ),
                })

            players = server.get("players", {})
            tps = server.get("tps", {})
            version = server.get("version", {})
            return ToolResult(tool, {
                "server": {
                    "online_player_count": players.get("online_player_count"),
                    "player_names_withheld": True,
                    "tps_response": tps.get("response"),
                    "version_response": version.get("response"),
                },
                "logs": {
                    "total_lines": log_data.get("total_lines"),
                    "log_level_counts": log_data.get("level_counts", {}),
                    "non_bedrock_actionable_findings": safe_log_findings,
                    "non_bedrock_actionable_finding_count": len(safe_log_findings),
                },
                "plugins": {
                    "installed_non_bedrock_plugin_count": len(plugin_names),
                    "installed_non_bedrock_plugin_names": plugin_names,
                    "versions": plugin_versions,
                },
                "java_warning_attribution": {
                    "warning_count": java_data.get("java_warning_count", 0),
                    "error_count": java_data.get("java_error_count", 0),
                    "findings": java_findings,
                    "interpretation": (
                        "A plugin mentioned near a warning is contextual only; root cause is "
                        "unconfirmed unless exception, event, or stack evidence is present."
                    ),
                },
            }).to_dict()

        if tool == "server.plugin_inventory":
            if args:
                raise ToolDispatchError("this tool accepts no arguments")
            if self._sftp is None:
                raise ToolDispatchError("SFTP reader is not configured")
            self._require_read("inventory")
            try:
                return ToolResult(tool, self._build_plugin_inventory()).to_dict()
            except SftpError as exc:
                raise ToolDispatchError("plugin inventory was rejected or failed safely") from exc

        if tool == "server.bedrock_java_diagnostics":
            if args:
                raise ToolDispatchError("this tool accepts no arguments")
            if self._sftp is None:
                raise ToolDispatchError("SFTP reader is not configured")
            self._require_read("diagnose")
            from .bedrock_java_diagnostics import diagnose_bedrock_java
            return ToolResult(tool, diagnose_bedrock_java(self._sftp)).to_dict()

        if tool == "server.java_warning_diagnostics":
            if args:
                raise ToolDispatchError("this tool accepts no arguments")
            if self._sftp is None:
                raise ToolDispatchError("SFTP reader is not configured")
            self._require_read("diagnose")
            from .java_warning_diagnostics import diagnose_java_warnings
            return ToolResult(tool, diagnose_java_warnings(self._sftp)).to_dict()

        if tool not in {"server.latest_log_diagnostics", "server.plugin_files", "server.read_file"}:
            raise ToolDispatchError("tool is not on the read-only allowlist")
        if self._sftp is None:
            raise ToolDispatchError("SFTP reader is not configured")

        try:
            if tool == "server.latest_log_diagnostics":
                if args:
                    raise ToolDispatchError("this tool accepts no arguments")
                self._require_read("diagnose")
                log_text = self._sftp.read_latest_log()
                if len(log_text.encode("utf-8", errors="replace")) > _MAX_LOG_BYTES:
                    raise ToolDispatchError("latest.log exceeds the diagnostics size limit")
                # latest.log can contain player names, IP addresses, and other
                # identifiers. GitHub Actions logs may be visible to repository
                # collaborators; expose static findings/counts only and withhold
                # each raw evidence line from the shared workflow output.
                diagnostics = diagnose_text(log_text).to_dict()
                for finding in diagnostics.get("findings", []):
                    if isinstance(finding, dict):
                        finding["evidence"] = "[original log evidence withheld]"
                return ToolResult(tool, diagnostics).to_dict()

            if tool == "server.plugin_files":
                if args:
                    raise ToolDispatchError("this tool accepts no arguments")
                self._require_read("inventory")
                entries = self._sftp.list_plugin_jars()
                return ToolResult(tool, {"plugins": [entry.to_dict() for entry in entries]}).to_dict()

            if set(args) != {"path"} or not isinstance(args["path"], str):
                raise ToolDispatchError("server.read_file requires exactly one string field: path")
            normalized_path = self._sftp.validate_path(args["path"]).as_posix()
            if PurePosixPath(normalized_path).suffix.lower() not in _READABLE_SUFFIXES:
                raise ToolDispatchError("file type is not on the text/config read allowlist")
            self._require_read("read_file", path=normalized_path)
            content = self._sftp.read_text(normalized_path)
            if len(content.encode("utf-8", errors="replace")) > _MAX_TOOL_FILE_BYTES:
                raise ToolDispatchError("file exceeds the 64 KiB tool-output limit")
            return ToolResult(tool, {"path": normalized_path, "content": redact_text(content)}).to_dict()
        except SftpError as exc:
            raise ToolDispatchError("SFTP read was rejected or failed safely") from exc

    def _build_plugin_inventory(self) -> dict[str, Any]:
        """Return bounded metadata-only counts for plugin files; never expose file paths."""
        assert self._sftp is not None
        max_depth = 6
        max_directories = 300
        max_entries = 2500
        max_total_bytes = 2 * 1024 * 1024 * 1024
        stack: list[tuple[str, int, str]] = []
        root_entries = self._sftp.list_directory("plugins")
        file_count = 0
        total_bytes = 0
        directories_scanned = 0
        symlinks_skipped = 0
        bedrock_entries_skipped = 0
        invalid_names_skipped = 0
        unknown_size_count = 0
        entries_seen = 0
        truncated = False
        extension_counts: dict[str, int] = {}
        extension_bytes: dict[str, int] = {}

        def is_bedrock(value: str) -> bool:
            folded = value.casefold()
            return "geyser" in folded or "floodgate" in folded

        def classify_file(name: str, size: int | None) -> bool:
            nonlocal file_count, total_bytes, unknown_size_count, truncated
            suffix = PurePosixPath(name).suffix.lower() or "[no_extension]"
            if suffix not in {
                ".jar", ".yml", ".yaml", ".json", ".properties", ".toml",
                ".txt", ".db", ".sqlite", ".sqlite3", ".dat", ".zip", ".log",
            }:
                suffix = "[other]"
            safe_size = size if isinstance(size, int) and size >= 0 else None
            if safe_size is None:
                unknown_size_count += 1
            elif total_bytes + safe_size > max_total_bytes:
                truncated = True
                return False
            file_count += 1
            extension_counts[suffix] = extension_counts.get(suffix, 0) + 1
            if safe_size is not None:
                total_bytes += safe_size
                extension_bytes[suffix] = extension_bytes.get(suffix, 0) + safe_size
            return True

        for entry in sorted(root_entries, key=lambda item: item.path.casefold()):
            entries_seen += 1
            if entries_seen > max_entries:
                truncated = True
                break
            name = entry.path
            if entry.is_symlink:
                symlinks_skipped += 1
                continue
            if not name or name in {".", ".."} or "/" in name or "\\" in name or "\x00" in name:
                invalid_names_skipped += 1
                continue
            if is_bedrock(name):
                bedrock_entries_skipped += 1
                continue
            if entry.is_directory:
                stack.append((f"plugins/{name}", 1, name))
            else:
                if not classify_file(name, entry.size):
                    break

        while stack and not truncated:
            directory_path, depth, top_level = stack.pop()
            if directories_scanned >= max_directories or depth > max_depth:
                truncated = True
                break
            directories_scanned += 1
            children = self._sftp.list_directory(directory_path)
            for entry in sorted(children, key=lambda item: item.path.casefold()):
                entries_seen += 1
                if entries_seen > max_entries:
                    truncated = True
                    break
                name = entry.path
                if entry.is_symlink:
                    symlinks_skipped += 1
                    continue
                if not name or name in {".", ".."} or "/" in name or "\\" in name or "\x00" in name:
                    invalid_names_skipped += 1
                    continue
                if is_bedrock(top_level) or is_bedrock(name):
                    bedrock_entries_skipped += 1
                    continue
                if entry.is_directory:
                    if depth >= max_depth:
                        truncated = True
                        break
                    stack.append((f"{directory_path}/{name}", depth + 1, top_level))
                elif not classify_file(name, entry.size):
                    break

        return {
            "scope": "plugins_directory_metadata_only",
            "file_names_withheld": True,
            "directory_names_withheld": True,
            "files_scanned": file_count,
            "directories_scanned": directories_scanned,
            "total_file_bytes": total_bytes,
            "unknown_file_sizes": unknown_size_count,
            "files_by_extension": dict(sorted(extension_counts.items())),
            "bytes_by_extension": dict(sorted(extension_bytes.items())),
            "symlinks_skipped": symlinks_skipped,
            "bedrock_entries_skipped": bedrock_entries_skipped,
            "invalid_names_skipped": invalid_names_skipped,
            "truncated_by_safety_limit": truncated,
            "limits": {
                "max_depth": max_depth,
                "max_directories": max_directories,
                "max_entries": max_entries,
                "max_total_bytes": max_total_bytes,
            },
            "file_contents_read": False,
        }

    def _require_read(self, operation: str, *, path: str | None = None) -> None:
        normalized_path = path
        allowed_path = False
        if path is not None:
            if self._sftp is None:
                raise ToolDispatchError("SFTP reader is not configured")
            try:
                normalized_path = self._sftp.validate_path(path).as_posix()
            except SftpError as exc:
                raise ToolDispatchError("path is not allowed") from exc
            allowed_path = True
        self._gate.require(OperationRequest(
            operation=operation, level=PermissionLevel.READ,
            path=normalized_path, path_allowed=allowed_path,
        ))
