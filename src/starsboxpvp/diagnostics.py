"""Minecraft log diagnostics.

Reads log text supplied by the operator (never fetched from production
by this tool) and classifies lines into structured findings. Every
finding carries evidence, a probable cause, a proposed fix, a severity,
and a verification step. Suggestions are conservative: destructive or
sensitive changes are never proposed on weak evidence.
"""

from __future__ import annotations

import argparse
import json
import re
import sys
from collections import Counter
from dataclasses import dataclass, field
from pathlib import Path

from .redaction import safe_preview

SEVERITY_ORDER = {"ERROR": 0, "WARN": 1, "INFO": 2}

_LEVEL_PATTERN = re.compile(r"\b(ERROR|SEVERE|WARN(?:ING)?|WARNING|INFO|DEBUG)\b")


@dataclass(frozen=True)
class Rule:
    category: str
    pattern: re.Pattern[str]
    error_severity: str
    warn_severity: str
    message: str
    probable_cause: str
    suggested_fix: str
    verification: str


@dataclass
class Finding:
    severity: str
    category: str
    message: str
    evidence: str
    probable_cause: str
    suggested_fix: str
    verification: str
    count: int = 1
    first_line: int = 1

    def to_dict(self) -> dict[str, object]:
        return {
            "severity": self.severity,
            "category": self.category,
            "message": self.message,
            "evidence": self.evidence,
            "probable_cause": self.probable_cause,
            "suggested_fix": self.suggested_fix,
            "verification": self.verification,
            "count": self.count,
            "first_line": self.first_line,
        }


def _rule(
    category: str,
    pattern: str,
    error_severity: str,
    warn_severity: str,
    message: str,
    cause: str,
    fix: str,
    verification: str,
) -> Rule:
    return Rule(
        category=category,
        pattern=re.compile(pattern, re.IGNORECASE),
        error_severity=error_severity,
        warn_severity=warn_severity,
        message=message,
        probable_cause=cause,
        suggested_fix=fix,
        verification=verification,
    )


# Order matters: more specific categories are matched first.
RULES: tuple[Rule, ...] = (
    _rule(
        "memory_performance",
        r"(OutOfMemoryError|GC overhead|Java heap space|Can't keep up|has run "
        r"for .*ms|behind by \d|TPS from|Low memory|memory pressure)",
        "ERROR", "WARN",
        "Memory pressure or server lag detected",
        "RAM exhaustion, a leaking/tick-heavy plugin, or overloaded hardware.",
        "Check the live TPS/heap trend first; review recent plugin changes; "
        "raise memory only within the host plan and restart during maintenance. "
        "Do not delete plugins on this evidence alone.",
        "Restart window: watch `tps` and heap over 15 minutes; confirm the "
        "specific warning line no longer appears.",
    ),
    _rule(
        "java_runtime",
        r"(UnsupportedClassVersionError|class file version|Java version|"
        r"java\.lang\.(?:NoSuchMethodError|NoClassDefFoundError|"
        r"ExceptionInInitializerError)|Error while loading .*\.class)",
        "ERROR", "WARN",
        "Java runtime/class compatibility problem",
        "A jar was compiled for a newer/older Java than the server's Java 21 runtime.",
        "Confirm the jar targets Java 21 and the Paper build in use; replace it "
        "with the matching build only after a backup. Do not change the global Java version blindly.",
        "Full startup log shows the plugin enabling without class errors.",
    ),
    _rule(
        "geyser_floodgate",
        r"(Geyser|Floodgate|Bedrock|bedrock.*(?:error|fail|timeout))",
        "ERROR", "WARN",
        "Geyser/Floodgate (Bedrock) related message",
        "Bedrock handshake, Floodgate key mismatch, or a version-skew between "
        "Geyser/Floodgate and Paper/ViaVersion.",
        "Read the surrounding lines for the exact subsystem; verify the Floodgate "
        "key pair files match and versions are a tested set. Do not regenerate keys "
        "or change AuthMe/Floodgate settings without a backup and review.",
        "Connect once with a Bedrock client and once with Java; both should pass the login flow.",
    ),
    _rule(
        "plugin_load",
        r"(Failed to load plugin|Could not load plugin|Error occurred while "
        r"(?:enabling|disabling)|Error loading plugin|disabling .* due to errors)",
        "ERROR", "WARN",
        "Plugin failed to load, enable, or disable",
        "Broken jar, missing dependency, or an exception during plugin startup.",
        "Identify the named plugin and its first/stack-top exception; check its "
        "dependency list and Paper/Java compatibility before any replacement, "
        "always with a backup first.",
        "Restart (maintenance window) and confirm the plugin shows enabled and "
        "its startup lines are clean.",
    ),
    _rule(
        "plugin_conflict",
        r"(depends on|depend(?:s|ency)?.*not found|missing depend|softdepend|"
        r"conflicting|duplicate plugin|Ambiguous plugin)",
        "ERROR", "WARN",
        "Possible plugin dependency/conflict problem",
        "A hard dependency is absent, two jars provide the same plugin, or "
        "load order creates a conflict.",
        "Inventory installed jars and versions; install/restore the missing "
        "dependency or remove the duplicate only with evidence and a backup. "
        "Evidence here names the plugin(s) involved.",
        "Re-run the plugin inventory; startup log shows no dependency errors.",
    ),
    _rule(
        "version_mismatch",
        r"(api-version|Unsupported API version|requires .*version|"
        r"outdated|incompatible (?:plugin|version)|This plugin was not built for)",
        "ERROR", "WARN",
        "Version compatibility mismatch",
        "Plugin built for a different Minecraft/Paper API than Paper 1.21.11.",
        "Download the build that explicitly supports Paper 1.21.x/Java 21 from the "
        "author's official source; verify its SHA-256; back up before replacing.",
        "Startup log accepts the plugin; `/version` and plugin version line agree.",
    ),
    _rule(
        "permissions",
        r"(LuckPerms|permission denied|doesn'?t have permission|"
        r"no permission|You are not permitted|has no permission)",
        "ERROR", "WARN",
        "Permission-related message",
        "A player/console context lacks a LuckPerms permission node, or a "
        "LuckPerms storage/context error occurred.",
        "Check the exact permission node and group in LuckPerms. Do not grant OP "
        "or edit LuckPerms data as a shortcut; change the minimal node after review.",
        "Re-test the exact action with the affected account/group.",
    ),
    _rule(
        "configuration",
        r"(Invalid configuration|Failed to (?:read|load).*(?:config|configuration)|"
        r"YamlConfiguration|while parsing a block mapping|mapping values are not allowed|"
        r"config(?:uration)? (?:error|exception)|ScannerException)",
        "ERROR", "WARN",
        "Configuration file parsing problem",
        "Malformed YAML/JSON/properties syntax or a value of the wrong type.",
        "Validate the named file with the config manager (dry-run), fix syntax, "
        "keep a backup of the previous version, and diff before applying anything.",
        "Server restart (maintenance) loads the file without parser errors.",
    ),
    _rule(
        "paper_core",
        r"(io\.papermc|Paper (?:error|exception|failed)|Watchdog|"
        r"ServerMain|Console thread.*(?:ERROR|exception))",
        "ERROR", "WARN",
        "Paper core error",
        "Server internals hit an exception or a watchdog timeout.",
        "Capture the full stack trace and Paper version; check whether a plugin "
        "event/task dominates. Escalate with the trace to Paper support if it "
        "reproduces on a clean profile. No /reload shortcuts.",
        "Clean startup + sustained `tps` without watchdog trips.",
    ),
    _rule(
        "connection",
        r"(Connection (?:refused|reset|timed out)|UnknownHost|"
        r"connection (?:closed|error)|handshake (?:fail|error)|"
        r"read timed out|connect timed out)",
        "ERROR", "WARN",
        "Network/connection failure in log",
        "Upstream service down, wrong host/port, firewall, or transient network loss.",
        "Verify host/port from the host panel, then TCP reachability with the "
        "monitor. A single transient line is not proof of a persistent outage.",
        "Monitor reports both ports reachable and the log line stops recurring.",
    ),
    _rule(
        "java_generic",
        r"(\b[A-Za-z_$][A-Za-z0-9_.$]*(?:Exception|Error|Throwable)\b|\b(?:Exception|Error|Throwable)\b|Caused by:)",
        "ERROR", "WARN",
        "Java exception (unclassified)",
        "An exception was thrown; the surrounding stack trace determines ownership.",
        "Read the top frames to identify the owning plugin/library before acting. "
        "Do not remove plugins or edit sensitive settings from this line alone.",
        "The same stack trace no longer appears after the identified fix.",
    ),
)


def _observed_level(line: str) -> str | None:
    match = _LEVEL_PATTERN.search(line)
    if not match:
        return None
    value = match.group(1).upper()
    if value in ("SEVERE", "ERROR"):
        return "ERROR"
    if value in ("WARN", "WARNING"):
        return "WARN"
    if value == "INFO":
        return "INFO"
    return "INFO"


def _normalize(line: str) -> str:
    text = re.sub(r"\d+", "#", line.lower())
    text = re.sub(r"[0-9a-f]{8}-[0-9a-f-]{27,}", "<id>", text)
    text = re.sub(r"\s+", " ", text).strip()
    return text[:160]


@dataclass
class DiagnosticReport:
    total_lines: int
    level_counts: Counter = field(default_factory=Counter)
    findings: list[Finding] = field(default_factory=list)

    def to_dict(self) -> dict[str, object]:
        return {
            "total_lines": self.total_lines,
            "level_counts": dict(sorted(self.level_counts.items())),
            "findings": [f.to_dict() for f in self.findings],
        }

    def to_markdown(self) -> str:
        lines = [
            "# StarsBoxPvp — Log Diagnostic Report",
            "",
            f"- Lines scanned: {self.total_lines}",
            f"- Level counts: {dict(sorted(self.level_counts.items())) or '{}'}",
            f"- Findings: {len(self.findings)}",
            "",
        ]
        if not self.findings:
            lines.append(
                "No categorized findings. This does not prove the server is "
                "healthy; it only means no rule matched the supplied text."
            )
            return "\n".join(lines) + "\n"
        for index, finding in enumerate(self.findings, start=1):
            lines += [
                f"## {index}. [{finding.severity}] {finding.category} — {finding.message}",
                "",
                f"- Evidence (line {finding.first_line}, ×{finding.count}): {finding.evidence}",
                f"- Probable cause: {finding.probable_cause}",
                f"- Suggested fix: {finding.suggested_fix}",
                f"- Verification: {finding.verification}",
                "",
            ]
        return "\n".join(lines)


def diagnose_text(text: str) -> DiagnosticReport:
    lines = text.splitlines()
    report = DiagnosticReport(total_lines=len(lines))
    grouped: dict[tuple[str, str, str], Finding] = {}

    for number, line in enumerate(lines, start=1):
        level = _observed_level(line)
        report.level_counts[level or "UNKNOWN"] += 1
        if level == "DEBUG":
            continue
        for rule in RULES:
            if not rule.pattern.search(line):
                continue
            if level == "ERROR":
                severity = rule.error_severity
            elif level == "WARN":
                severity = rule.warn_severity
            elif level == "INFO":
                # An INFO mention is context, not an incident.
                severity = "INFO"
            else:
                severity = rule.warn_severity
            key = (rule.category, severity, _normalize(line))
            existing = grouped.get(key)
            if existing:
                existing.count += 1
            else:
                grouped[key] = Finding(
                    severity=severity,
                    category=rule.category,
                    message=rule.message,
                    evidence=safe_preview(line),
                    probable_cause=rule.probable_cause,
                    suggested_fix=rule.suggested_fix,
                    verification=rule.verification,
                    count=1,
                    first_line=number,
                )
            break

    report.findings = sorted(
        grouped.values(),
        key=lambda f: (SEVERITY_ORDER.get(f.severity, 3), -f.count, f.first_line),
    )
    return report


def diagnose_file(path: Path) -> DiagnosticReport:
    try:
        text = path.read_text(encoding="utf-8", errors="replace")
    except OSError as exc:
        raise ValueError("could not read the supplied log file") from exc
    return diagnose_text(text)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="starsboxpvp-diagnose",
        description="Classify a Minecraft/Paper log into structured findings.",
    )
    parser.add_argument("input", help="Log file path, or '-' to read stdin.")
    parser.add_argument("--format", choices=("json", "markdown"), default="markdown")
    parser.add_argument("--out", default=None, help="Optional output file path.")
    parser.add_argument(
        "--strict-errors", action="store_true",
        help="Exit 1 when any ERROR finding exists (default: always exit 0).",
    )
    args = parser.parse_args(argv)

    if args.input == "-":
        report = diagnose_text(sys.stdin.read())
    else:
        try:
            report = diagnose_file(Path(args.input))
        except ValueError as exc:
            print(f"diagnostics: {exc}", file=sys.stderr)
            return 2

    rendered = (
        json.dumps(report.to_dict(), ensure_ascii=False, indent=2)
        if args.format == "json"
        else report.to_markdown()
    )
    if args.out:
        Path(args.out).write_text(rendered, encoding="utf-8")
    else:
        print(rendered)
    if args.strict_errors and any(f.severity == "ERROR" for f in report.findings):
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
