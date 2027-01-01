"""Local plugin (jar) inventory and compatibility analysis.

Reads jars supplied locally (never downloads anything, never touches a
server). For each jar it records: file name, plugin name/version from
``plugin.yml``/``paper-plugin.yml`` when present, declared
dependencies, SHA-256, and the highest Java class-file version found.
It then reports duplicates, missing hard dependencies, dependency
cycles, hash mismatches against a supplied expectation file, and
Paper/Java compatibility issues.

Replacement is intentionally *planning only* in this build: replacing
a live jar requires a verified backup and manual approval through the
safety gate, and no server-write path exists here.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import re
import struct
import sys
import zipfile
from dataclasses import dataclass
from pathlib import Path

try:  # PyYAML is a pinned dev/CI dependency; core inventory tolerates absence.
    import yaml  # type: ignore
except ImportError:  # pragma: no cover
    yaml = None  # type: ignore[assignment]

_VERSION_IN_NAME = re.compile(r"^(?P<name>.+?)-(?P<version>\d+\.\d+(?:\.\d+)?(?:[-+][A-Za-z0-9.-]+)?)$")


class PluginError(RuntimeError):
    pass


def sha256_file(path: Path, chunk_size: int = 1024 * 1024) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        while True:
            chunk = handle.read(chunk_size)
            if not chunk:
                break
            digest.update(chunk)
    return digest.hexdigest()


def java_version_for_class_major(major: int) -> int | None:
    """Map a class-file major version to a Java version (65 -> 21)."""
    if major < 45:
        return None
    return major - 44


def _max_java_major(archive: zipfile.ZipFile) -> int | None:
    highest: int | None = None
    for info in archive.infolist():
        if not info.filename.endswith(".class"):
            continue
        try:
            with archive.open(info) as handle:
                header = handle.read(8)
        except (OSError, RuntimeError):
            continue
        if len(header) == 8 and header[:4] == b"\xca\xfe\xba\xbe":
            major = struct.unpack(">H", header[6:8])[0]
            highest = major if highest is None else max(highest, major)
    return highest


def _load_plugin_yml(archive: zipfile.ZipFile) -> tuple[dict, str | None]:
    for candidate in ("paper-plugin.yml", "plugin.yml"):
        try:
            info = archive.getinfo(candidate)
        except KeyError:
            continue
        if info.file_size > 1_000_000:
            return {}, candidate
        try:
            raw = archive.read(candidate)
        except (KeyError, OSError, RuntimeError):
            continue
        if yaml is None:
            return {}, candidate
        try:
            parsed = yaml.safe_load(raw.decode("utf-8", errors="replace"))
        except Exception:
            return {}, candidate
        return (parsed if isinstance(parsed, dict) else {}), candidate
    return {}, None


def _string_list(value: object) -> tuple[str, ...]:
    if isinstance(value, str):
        return (value,)
    if isinstance(value, (list, tuple)):
        return tuple(str(item) for item in value)
    return ()


@dataclass(frozen=True)
class JarInfo:
    file_name: str
    disabled: bool
    plugin_name: str
    version: str | None
    api_version: str | None
    dependencies: tuple[str, ...]
    soft_dependencies: tuple[str, ...]
    provides: tuple[str, ...]
    size: int
    sha256: str
    required_java: int | None

    def to_dict(self) -> dict[str, object]:
        return {
            "file_name": self.file_name,
            "disabled": self.disabled,
            "plugin_name": self.plugin_name,
            "version": self.version,
            "api_version": self.api_version,
            "dependencies": list(self.dependencies),
            "soft_dependencies": list(self.soft_dependencies),
            "provides": list(self.provides),
            "size": self.size,
            "sha256": self.sha256,
            "required_java": self.required_java,
        }


@dataclass
class InventoryReport:
    jars: list[JarInfo]
    issues: list[dict[str, str]]

    def add(self, severity: str, code: str, message: str, subject: str = "") -> None:
        self.issues.append(
            {"severity": severity, "code": code, "message": message, "subject": subject}
        )

    @property
    def ok(self) -> bool:
        return not any(i["severity"] == "ERROR" for i in self.issues)

    def to_dict(self) -> dict[str, object]:
        return {
            "ok": self.ok,
            "jar_count": len(self.jars),
            "jars": [jar.to_dict() for jar in self.jars],
            "issues": self.issues,
        }


def parse_jar(path: Path) -> JarInfo:
    file_name = path.name
    disabled = file_name.lower().endswith(".disabled")
    stem = file_name[:-9] if disabled else path.stem
    guessed_name, guessed_version = stem, None
    match = _VERSION_IN_NAME.match(stem)
    if match:
        guessed_name, guessed_version = match.group("name"), match.group("version")

    plugin_meta: dict = {}
    required_java: int | None = None
    try:
        with zipfile.ZipFile(path) as archive:
            plugin_meta, _ = _load_plugin_yml(archive)
            major = _max_java_major(archive)
            required_java = java_version_for_class_major(major) if major else None
    except (OSError, zipfile.BadZipFile):
        plugin_meta = {}

    name = str(plugin_meta.get("name") or guessed_name)
    version = plugin_meta.get("version")
    version_text = str(version) if version is not None else guessed_version
    api_version = plugin_meta.get("api-version")
    return JarInfo(
        file_name=file_name,
        disabled=disabled,
        plugin_name=name,
        version=version_text,
        api_version=str(api_version) if api_version is not None else None,
        dependencies=_string_list(plugin_meta.get("depend")),
        soft_dependencies=_string_list(plugin_meta.get("softdepend")),
        provides=_string_list(plugin_meta.get("provides")),
        size=path.stat().st_size,
        sha256=sha256_file(path),
        required_java=required_java,
    )


def _parse_version(text: str) -> tuple[int, ...] | None:
    parts = text.strip().split(".")
    numbers: list[int] = []
    for part in parts[:3]:
        digits = re.match(r"\d+", part)
        if not digits:
            return None
        numbers.append(int(digits.group(0)))
    while len(numbers) < 3:
        numbers.append(0)
    return tuple(numbers)


def _find_cycles(graph: dict[str, tuple[str, ...]]) -> list[tuple[str, ...]]:
    cycles: list[tuple[str, ...]] = []
    state: dict[str, int] = {}
    stack: list[str] = []

    def visit(node: str) -> None:
        state[node] = 1
        stack.append(node)
        for dep in graph.get(node, ()):
            if dep not in graph:
                continue
            if state.get(dep) == 1:
                start = stack.index(dep)
                cycles.append(tuple(stack[start:] + [dep]))
            elif state.get(dep, 0) == 0:
                visit(dep)
        stack.pop()
        state[node] = 2

    for node in graph:
        if state.get(node, 0) == 0:
            visit(node)
    return cycles


def inventory_plugins(
    plugins_dir: Path,
    *,
    expected: dict | None = None,
    expected_hashes: dict[str, str] | None = None,
    paper_version: str = "1.21.11",
    java_version: int = 21,
) -> InventoryReport:
    """Inventory a local plugins directory (``*.jar`` / ``*.jar.disabled``)."""
    plugins_dir = Path(plugins_dir)
    report = InventoryReport(jars=[], issues=[])
    if not plugins_dir.is_dir():
        report.add("ERROR", "missing_directory", "plugins directory does not exist")
        return report

    paths = sorted(
        [p for p in plugins_dir.iterdir() if p.is_file() and _is_jar_candidate(p)],
        key=lambda p: p.name.lower(),
    )
    jars: list[JarInfo] = []
    for path in paths:
        try:
            with zipfile.ZipFile(path):
                pass
        except (OSError, zipfile.BadZipFile):
            report.add(
                "ERROR", "invalid_jar",
                "file is not a readable jar/zip archive", path.name,
            )
            continue
        jars.append(parse_jar(path))
    report.jars = jars

    paper_tuple = _parse_version(paper_version)
    active = [j for j in jars if not j.disabled]

    # Duplicate plugin names / provided names among active jars.
    by_name: dict[str, list[JarInfo]] = {}
    provided_by: dict[str, list[JarInfo]] = {}
    for jar in active:
        by_name.setdefault(jar.plugin_name.lower(), []).append(jar)
        for provided in jar.provides:
            provided_by.setdefault(provided.lower(), []).append(jar)
    for key, group in by_name.items():
        if len(group) > 1:
            names = ", ".join(sorted(j.file_name for j in group))
            report.add(
                "ERROR", "duplicate_plugin",
                f"multiple active jars provide plugin '{key}': {names}", key,
            )
    for key, group in provided_by.items():
        if len(group) > 1:
            report.add(
                "ERROR", "duplicate_provides",
                f"multiple active jars provide '{key}'", key,
            )

    available = set(by_name) | set(provided_by)
    graph: dict[str, tuple[str, ...]] = {}
    for jar in active:
        graph[jar.plugin_name.lower()] = tuple(d.lower() for d in jar.dependencies)
        for dep in jar.dependencies:
            if dep.lower() not in available:
                report.add(
                    "ERROR", "missing_dependency",
                    f"plugin '{jar.plugin_name}' hard-depends on missing '{dep}'",
                    jar.file_name,
                )
        if jar.required_java is not None and jar.required_java > java_version:
            report.add(
                "ERROR", "java_too_new",
                f"plugin '{jar.plugin_name}' requires Java {jar.required_java} "
                f"but the server target is Java {java_version}",
                jar.file_name,
            )
        if jar.api_version and paper_tuple is not None:
            api_tuple = _parse_version(jar.api_version)
            if api_tuple is not None and api_tuple[:2] > paper_tuple[:2]:
                report.add(
                    "ERROR", "api_newer_than_paper",
                    f"plugin '{jar.plugin_name}' declares api-version "
                    f"{jar.api_version} newer than Paper {paper_version}",
                    jar.file_name,
                )
            elif api_tuple is not None and api_tuple[:2] < paper_tuple[:2]:
                report.add(
                    "WARN", "api_older_than_paper",
                    f"plugin '{jar.plugin_name}' declares api-version "
                    f"{jar.api_version} older than Paper {paper_version}; verify support",
                    jar.file_name,
                )

    for cycle in _find_cycles(graph):
        report.add(
            "ERROR", "dependency_cycle",
            "dependency cycle: " + " -> ".join(cycle),
        )

    if expected:
        expected_plugins = expected.get("plugins", {}) if isinstance(expected, dict) else {}
        if isinstance(expected_plugins, dict):
            present = {jar.plugin_name.lower(): jar for jar in active}
            disabled = {jar.plugin_name.lower(): jar for jar in jars if jar.disabled}
            for name, spec in expected_plugins.items():
                jar = present.get(str(name).lower())
                if jar is None:
                    if isinstance(spec, dict) and spec.get("required", True):
                        if str(name).lower() in disabled:
                            report.add(
                                "ERROR", "expected_plugin_disabled",
                                f"expected plugin '{name}' is present but disabled", str(name),
                            )
                        else:
                            report.add(
                                "ERROR", "expected_plugin_missing",
                                f"expected plugin '{name}' is not present", str(name),
                            )
                    continue
                expected_version = spec.get("version") if isinstance(spec, dict) else None
                if expected_version and jar.version != str(expected_version):
                    report.add(
                        "WARN", "version_mismatch",
                        f"plugin '{jar.plugin_name}' version {jar.version!r} != "
                        f"documented {str(expected_version)!r}",
                        jar.file_name,
                    )

    if expected_hashes:
        by_file = {jar.file_name: jar for jar in jars}
        for file_name, digest in expected_hashes.items():
            jar = by_file.get(str(file_name))
            if jar is None:
                report.add(
                    "ERROR", "hash_target_missing",
                    "expected-hash file is not present in the inventory",
                    str(file_name),
                )
            elif jar.sha256.lower() != str(digest).lower():
                report.add(
                    "ERROR", "hash_mismatch",
                    f"SHA-256 mismatch for '{file_name}'", str(file_name),
                )

    return report


def _is_jar_candidate(path: Path) -> bool:
    lower = path.name.lower()
    return lower.endswith(".jar") or lower.endswith(".jar.disabled")


def plan_plugin_replace(
    jar_file_name: str,
    *,
    backup_verified: bool = False,
    manual_approval_id: str | None = None,
) -> dict[str, object]:
    """Dry-run replacement plan. Never modifies any file."""
    ready = bool(backup_verified and manual_approval_id)
    blockers: list[str] = []
    if not backup_verified:
        blockers.append("verified backup is required")
    if not manual_approval_id:
        blockers.append("manual approval id is required")
    blockers.append(
        "server-side plugin replacement is not implemented in this build (APPLY locked)"
    )
    return {
        "action": "replace_plugin",
        "file_name": jar_file_name,
        "dry_run": True,
        "applied": False,
        "ready_for_apply_phase": ready,
        "blockers": blockers,
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="starsboxpvp-plugins",
        description="Inventory local plugin jars (read-only, no downloads).",
    )
    parser.add_argument("--plugins-dir", required=True)
    parser.add_argument("--expected", default=None, help="Expected-plugins JSON file.")
    parser.add_argument("--expected-hashes", default=None, help="JSON {file: sha256}.")
    parser.add_argument("--paper-version", default="1.21.11")
    parser.add_argument("--java-version", type=int, default=21)
    parser.add_argument("--out", default=None)
    parser.add_argument(
        "--fail-on-error", action="store_true",
        help="Exit 1 when ERROR issues exist (default: exit 0).",
    )
    args = parser.parse_args(argv)

    expected = None
    if args.expected:
        expected = json.loads(Path(args.expected).read_text(encoding="utf-8"))
    expected_hashes = None
    if args.expected_hashes:
        raw = json.loads(Path(args.expected_hashes).read_text(encoding="utf-8"))
        expected_hashes = raw if isinstance(raw, dict) else {}
    report = inventory_plugins(
        Path(args.plugins_dir),
        expected=expected,
        expected_hashes=expected_hashes,
        paper_version=args.paper_version,
        java_version=args.java_version,
    )
    rendered = json.dumps(report.to_dict(), ensure_ascii=False, indent=2)
    if args.out:
        Path(args.out).write_text(rendered, encoding="utf-8")
    else:
        print(rendered)
    if args.fail_on_error and not report.ok:
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
