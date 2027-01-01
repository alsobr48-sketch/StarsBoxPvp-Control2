"""Read-only, privacy-preserving Geyser/Floodgate and Java log diagnostics.

Only selected non-secret config metadata and Java class/method identifiers
are returned. Raw YAML, exception messages, file paths, player IDs and IPs
are never included in the result.
"""
from __future__ import annotations

import re
from typing import Any

import yaml

from .sftp_client import SftpError, SftpReader

_MAX_CONFIG_BYTES = 64 * 1024
_MAX_LOG_BYTES = 2 * 1024 * 1024
_FRAME_RE = re.compile(
    r"^\s*at\s+(?:[A-Za-z0-9_.-]+/)?([A-Za-z_$][A-Za-z0-9_.$]*)\.([A-Za-z_$][A-Za-z0-9_$<>]*)\("
)
_EXCEPTION_RE = re.compile(
    r"(?<![A-Za-z0-9_$])"
    r"((?:[A-Za-z_$][A-Za-z0-9_$]*\.)*[A-Za-z_$][A-Za-z0-9_$]*(?:Exception|Error|Throwable)|Exception|Error|Throwable)"
    r"(?=[:\s]|$)",
    re.IGNORECASE,
)
_LEVEL_RE = re.compile(r"\b(ERROR|SEVERE|WARN(?:ING)?|WARNING|INFO)\b", re.IGNORECASE)


def _mapping(value: Any) -> dict[str, Any]:
    return value if isinstance(value, dict) else {}


def _safe_port(value: Any) -> int | None:
    if isinstance(value, bool) or not isinstance(value, int) or not 1 <= value <= 65535:
        return None
    return value


def _address_mode(value: Any) -> str:
    if not isinstance(value, str) or not value.strip():
        return "unset"
    return "auto" if value.strip().lower() == "auto" else "explicitly_configured"


def _auth_type(value: Any) -> str:
    if not isinstance(value, str):
        return "unset"
    normalized = value.strip().lower()
    return normalized if normalized in {"floodgate", "online", "offline"} else "other"


def _read_yaml_config(sftp: SftpReader, directory: str | None) -> tuple[str, dict[str, Any]]:
    if directory is None:
        return "directory_not_found", {}
    try:
        content = sftp.read_text(f"plugins/{directory}/config.yml")
    except SftpError:
        return "config_not_readable", {}
    if len(content.encode("utf-8", errors="replace")) > _MAX_CONFIG_BYTES:
        return "config_too_large", {}
    try:
        parsed = yaml.safe_load(content)
    except yaml.YAMLError as exc:
        mark = getattr(exc, "problem_mark", None)
        line = getattr(mark, "line", None)
        # Return a line number only; YAML exception messages may quote secrets.
        return ("invalid_yaml_line_" + str(line + 1)) if line is not None else "invalid_yaml", {}
    if parsed is None:
        return "empty", {}
    if not isinstance(parsed, dict):
        return "invalid_root_type", {}
    return "ok", parsed


def _first_directory(entries: list[Any], candidates: tuple[str, ...]) -> str | None:
    by_lower = {
        str(entry.path).casefold(): str(entry.path)
        for entry in entries
        if getattr(entry, "is_directory", False) and not getattr(entry, "is_symlink", False)
    }
    for candidate in candidates:
        if candidate.casefold() in by_lower:
            return by_lower[candidate.casefold()]
    return None


def _config_summaries(sftp: SftpReader) -> dict[str, Any]:
    try:
        entries = sftp.list_directory("plugins")
    except SftpError:
        return {
            "geyser": {"status": "plugins_directory_not_readable"},
            "floodgate": {"status": "plugins_directory_not_readable"},
            "assessment": "Unable to inspect plugin configuration directories.",
        }

    geyser_dir = _first_directory(entries, ("Geyser-Spigot", "Geyser"))
    floodgate_dir = _first_directory(entries, ("floodgate", "Floodgate"))
    geyser_status, geyser_root = _read_yaml_config(sftp, geyser_dir)
    floodgate_status, floodgate_root = _read_yaml_config(sftp, floodgate_dir)

    bedrock = _mapping(geyser_root.get("bedrock"))
    java = _mapping(geyser_root.get("java"))
    geyser = {
        "status": geyser_status,
        "top_level_keys": sorted(str(key) for key in geyser_root.keys())[:60],
        "bedrock_section_keys": sorted(str(key) for key in bedrock.keys())[:40],
        "java_section_keys": sorted(str(key) for key in java.keys())[:40],
        "java_section_type": "mapping" if isinstance(geyser_root.get("java"), dict) else ("missing" if "java" not in geyser_root else "other"),
        "bedrock_port": _safe_port(bedrock.get("port")),
        "bedrock_address_mode": _address_mode(bedrock.get("address")),
        "clone_remote_port": bedrock.get("clone-remote-port") if isinstance(bedrock.get("clone-remote-port"), bool) else None,
        "java_port": _safe_port(java.get("port")),
        "java_address_mode": _address_mode(java.get("address")),
        "java_auth_type": _auth_type(java.get("auth-type")),
        "debug_mode": geyser_root.get("debug-mode") if isinstance(geyser_root.get("debug-mode"), bool) else None,
        "floodgate_key_file_explicitly_configured": bool(geyser_root.get("floodgate-key-file")),
    }
    floodgate = {
        "status": floodgate_status,
        "top_level_keys": sorted(str(key) for key in floodgate_root.keys())[:60],
        "key_file_configured": bool(floodgate_root.get("key-file-name")),
        "username_prefix_configured": bool(floodgate_root.get("username-prefix")),
        "replace_spaces": floodgate_root.get("replace-spaces") if isinstance(floodgate_root.get("replace-spaces"), bool) else None,
    }

    if geyser_status != "ok":
        assessment = "Geyser configuration was not available for a complete check."
    elif geyser["java_auth_type"] == "floodgate":
        if floodgate_status == "ok" and floodgate["key_file_configured"]:
            assessment = "Geyser Java authentication is set to Floodgate and the Floodgate plugin config names a key file. On a same-server Geyser-Spigot/Floodgate setup, Geyser can auto-load that plugin key; key contents were not opened or compared."
        else:
            assessment = "Geyser requests Floodgate authentication, but the Floodgate config/key-file indicator is missing or unreadable."
    elif geyser["java_auth_type"] in {"online", "offline"}:
        assessment = "Geyser Java authentication is set to " + geyser["java_auth_type"] + ", not Floodgate. Bedrock users will not use Floodgate authentication with this setting."
    else:
        assessment = "Geyser Java authentication type was not found under the expected java section; inspect the reported schema keys before considering any change."

    return {"geyser": geyser, "floodgate": floodgate, "assessment": assessment}


def _exception_context(
    log_text: str, candidate_line_numbers: list[int] | None = None
) -> list[dict[str, Any]]:
    lines = log_text.splitlines()
    candidate_indices = {number - 1 for number in (candidate_line_numbers or []) if number > 0}
    records: list[dict[str, Any]] = []
    seen: set[tuple[int, str]] = set()
    for index, line in enumerate(lines):
        match = _EXCEPTION_RE.search(line)
        is_exception_candidate = (
            index in candidate_indices
            or match is not None
            or re.search(r"\bException\b|Caused by:", line, re.IGNORECASE) is not None
        )
        if not is_exception_candidate:
            continue
        exception_type = match.group(1) if match else "unclassified_exception"
        key = (index + 1, exception_type)
        if key in seen:
            continue
        seen.add(key)
        frames: list[str] = []
        for following in lines[index + 1 : index + 21]:
            frame = _FRAME_RE.match(following)
            if frame:
                # Keep only class and method identifiers; discard source filenames,
                # line numbers, messages, and everything from the original log.
                frames.append(frame.group(1) + "." + frame.group(2))
                if len(frames) >= 5:
                    break
            elif frames and following.strip() and not following.lstrip().startswith("at "):
                break
        records.append({
            "line": index + 1,
            "exception_type": exception_type,
            "top_stack_frames": frames,
        })
        if len(records) >= 5:
            break
    return records


def diagnose_bedrock_java(sftp: SftpReader) -> dict[str, Any]:
    """Read only the two plugin YAML configs and latest.log, returning safe metadata."""
    config = _config_summaries(sftp)
    try:
        log_text = sftp.read_latest_log()
    except SftpError:
        return {
            "configurations": config,
            "log_context": {"status": "latest_log_not_readable"},
        }
    if len(log_text.encode("utf-8", errors="replace")) > _MAX_LOG_BYTES:
        return {
            "configurations": config,
            "log_context": {"status": "latest_log_too_large"},
        }

    geyser_events = {"ERROR": 0, "WARN": 0, "INFO": 0}
    geyser_warning_lines: list[int] = []
    for number, line in enumerate(log_text.splitlines(), start=1):
        if not re.search(r"(?:Geyser|Floodgate|Bedrock)", line, re.IGNORECASE):
            continue
        level_match = _LEVEL_RE.search(line)
        if not level_match:
            continue
        level = level_match.group(1).upper()
        if level == "WARNING":
            level = "WARN"
        if level == "SEVERE":
            level = "ERROR"
        if level in geyser_events:
            geyser_events[level] += 1
            if level in {"ERROR", "WARN"} and len(geyser_warning_lines) < 20:
                geyser_warning_lines.append(number)

    from .diagnostics import diagnose_text
    classified = diagnose_text(log_text).to_dict()
    java_findings = [
        {
            "severity": item["severity"],
            "category": item["category"],
            "count": item["count"],
            "first_line": item["first_line"],
        }
        for item in classified.get("findings", [])
        if item.get("category") in {"java_generic", "java_runtime", "plugin_load"}
        and item.get("severity") in {"ERROR", "WARN"}
    ]

    return {
        "configurations": config,
        "log_context": {
            "status": "ok",
            "geyser_floodgate_event_counts": geyser_events,
            "geyser_floodgate_warning_line_numbers": geyser_warning_lines,
            "java_related_findings": java_findings,
            "java_exceptions": _exception_context(
                log_text, [item["first_line"] for item in java_findings]
            ),
        },
        "privacy": "Only safe configuration metadata and Java class/method identifiers are returned; raw log lines, exception messages, IPs, player identifiers and key contents are withheld.",
    }
