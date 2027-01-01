"""Safe attribution of Java/Paper log warnings to known plugins.

Returns only matched installed plugin names, Java class/method identifiers,
warning categories and line numbers. Never returns original log messages,
player identities, IPs, paths, or secret values.
"""
from __future__ import annotations

import re
from pathlib import PurePosixPath
from typing import Any

from .diagnostics import diagnose_text
from .sftp_client import SftpError, SftpReader

_MAX_LOG_BYTES = 2 * 1024 * 1024
_FRAME_RE = re.compile(
    r"^\s*at\s+(?:[A-Za-z0-9_.-]+/)?([A-Za-z_$][A-Za-z0-9_.$]*)\.([A-Za-z_$][A-Za-z0-9_$<>]*)\("
)
_EXCEPTION_RE = re.compile(
    r"(?<![A-Za-z0-9_$])((?:[A-Za-z_$][A-Za-z0-9_$]*\.)*[A-Za-z_$][A-Za-z0-9_$]*(?:Exception|Error|Throwable)|Exception|Error|Throwable)(?=[:\s]|$)",
    re.IGNORECASE,
)
_JAVA_CLASS_RE = re.compile(r"\bjava\.(?:lang|util)\.[A-Za-z_$][A-Za-z0-9_.$]*")
_EVENT_RE = re.compile(r"Could not pass event ([A-Za-z0-9_.$]+) to ", re.IGNORECASE)
_TASK_RE = re.compile(r"Task #\d+ for ([A-Za-z0-9_.-]+) v", re.IGNORECASE)
_PLUGIN_FAILURE_RE = re.compile(
    r"(?:error occurred while (?:enabling|disabling)|failed to load plugin|could not load plugin)\s+([A-Za-z0-9_.-]+)",
    re.IGNORECASE,
)


def _installed_plugins(sftp: SftpReader) -> list[str]:
    try:
        entries = sftp.list_plugin_jars()
    except SftpError:
        return []
    names: list[str] = []
    for entry in entries:
        name = PurePosixPath(str(entry.path)).name
        if name.lower().endswith(".jar"):
            names.append(name[:-4])
    return sorted(set(names), key=str.casefold)


def _plugin_versions(installed: list[str], lines: list[str]) -> list[dict[str, Any]]:
    """Infer versions only from a jar filename or an explicit plugin-version log token."""
    results: list[dict[str, Any]] = []
    for filename in installed:
        stem = filename
        match = re.match(r"^(.+?)[-_](\\d+(?:\\.\\d+){1,3})(?:[-_].*)?$", stem)
        alias = match.group(1) if match else stem
        version = match.group(2) if match else None
        source = "jar_filename" if version else None

        if version is None:
            version_pattern = re.compile(
                r"\\b" + re.escape(alias) +
                r"\\b\\s+(?:version\\s*)?v?(\\d+(?:\\.\\d+){1,3}(?:[-+][A-Za-z0-9.-]+)?)",
                re.IGNORECASE,
            )
            for line in lines:
                version_match = version_pattern.search(line)
                if version_match:
                    version = version_match.group(1)
                    source = "explicit_startup_log_token"
                    break

        results.append({
            "plugin_jar": filename,
            "version": version,
            "version_source": source or "not_found",
        })
    return results


def _context_for_line(lines: list[str], line_number: int) -> list[str]:
    index = max(0, line_number - 1)
    start = max(0, index - 8)
    end = min(len(lines), index + 18)
    return lines[start:end]


def _attribute_context(
    lines: list[str], line_number: int, installed: list[str]
) -> dict[str, Any]:
    context = _context_for_line(lines, line_number)
    joined = "\n".join(context)
    lower_context = joined.casefold()

    matched_plugins = [
        plugin for plugin in installed if plugin.casefold() in lower_context
    ]
    for regex in (_TASK_RE, _PLUGIN_FAILURE_RE):
        match = regex.search(joined)
        if match:
            candidate = match.group(1)
            known = next(
                (plugin for plugin in installed if plugin.casefold() == candidate.casefold()),
                None,
            )
            if known and known not in matched_plugins:
                matched_plugins.append(known)

    event_match = _EVENT_RE.search(joined)
    event_type = event_match.group(1) if event_match else None

    exception_types: list[str] = []
    for match in _EXCEPTION_RE.finditer(joined):
        value = match.group(1)
        if value not in exception_types:
            exception_types.append(value)
        if len(exception_types) >= 5:
            break

    java_class_references: list[str] = []
    for match in _JAVA_CLASS_RE.finditer(joined):
        value = match.group(0)
        if value not in java_class_references:
            java_class_references.append(value)
        if len(java_class_references) >= 8:
            break

    stack_frames: list[str] = []
    for line in context:
        frame = _FRAME_RE.match(line)
        if not frame:
            continue
        identifier = frame.group(1) + "." + frame.group(2)
        if identifier not in stack_frames:
            stack_frames.append(identifier)
        if len(stack_frames) >= 8:
            break

    patterns = []
    lowered = joined.casefold()
    if "could not pass event" in lowered:
        patterns.append("bukkit_event_handler_failure")
    if "generated an exception" in lowered:
        patterns.append("scheduled_task_exception")
    if "failed to load plugin" in lowered or "could not load plugin" in lowered:
        patterns.append("plugin_load_failure")
    if "error occurred while enabling" in lowered:
        patterns.append("plugin_enable_failure")
    if "caused by:" in lowered:
        patterns.append("has_caused_by_section")
    current_line = lines[line_number - 1] if 1 <= line_number <= len(lines) else ""
    if (
        not patterns
        and java_class_references
        and not _EXCEPTION_RE.search(current_line)
        and "caused by:" not in current_line.casefold()
    ):
        patterns.append("java_type_reference")
    if not patterns:
        patterns.append("generic_java_warning")

    return {
        "line": line_number,
        "patterns": patterns,
        "matched_installed_plugins": matched_plugins,
        "event_class": event_type,
        "exception_types": exception_types,
        "java_class_references": java_class_references,
        "top_stack_frames": stack_frames,
        "stack_frame_count": len(stack_frames),
    }


def diagnose_java_warnings(sftp: SftpReader) -> dict[str, Any]:
    """Identify likely plugin ownership for Java/Paper warning lines."""
    try:
        log_text = sftp.read_latest_log()
    except SftpError:
        return {"status": "latest_log_not_readable"}
    if len(log_text.encode("utf-8", errors="replace")) > _MAX_LOG_BYTES:
        return {"status": "latest_log_too_large"}

    lines = log_text.splitlines()
    report = diagnose_text(log_text).to_dict()
    candidates = [
        item for item in report.get("findings", [])
        if item.get("severity") in {"ERROR", "WARN"}
        and item.get("category") in {"java_generic", "java_runtime", "plugin_load", "plugin_conflict"}
    ]
    installed = _installed_plugins(sftp)
    selected: list[dict[str, Any]] = []
    for finding in candidates[:8]:
        line_number = finding.get("first_line")
        if not isinstance(line_number, int) or not 1 <= line_number <= len(lines):
            continue
        item = _attribute_context(lines, line_number, installed)
        item["severity"] = finding.get("severity")
        item["category"] = finding.get("category")
        item["occurrences"] = finding.get("count", 1)
        selected.append(item)

    type_references: list[dict[str, Any]] = []
    for number, line in enumerate(lines, start=1):
        level_match = re.search(r"\b(ERROR|SEVERE|WARN(?:ING)?|WARNING)\b", line, re.IGNORECASE)
        if not level_match or not _JAVA_CLASS_RE.search(line):
            continue
        if _EXCEPTION_RE.search(line) or "caused by:" in line.casefold():
            continue
        context = _attribute_context(lines, number, installed)
        type_references.append({
            "line": number,
            "severity": "ERROR" if level_match.group(1).upper() in {"ERROR", "SEVERE"} else "WARN",
            "matched_installed_plugins": context["matched_installed_plugins"],
            "java_class_references": context["java_class_references"],
        })
        if len(type_references) >= 8:
            break

    return {
        "status": "ok",
        "installed_plugin_count": len(installed),
        "installed_plugin_names": installed,
        "plugin_versions": _plugin_versions(installed, lines),
        "java_warning_count": sum(
            item.get("occurrences", 1) for item in selected if item.get("severity") == "WARN"
        ),
        "java_error_count": sum(
            item.get("occurrences", 1) for item in selected if item.get("severity") == "ERROR"
        ),
        "java_type_reference_count": len(type_references),
        "java_type_references": type_references,
        "findings": selected,
        "privacy": "Only installed plugin names, known warning patterns, Java class/method identifiers and line numbers are returned. Original messages and player/network identifiers are withheld.",
    }
