"""YAML/JSON/properties handling with mandatory dry-run planning.

This tool works on *local copies supplied by the operator*. It can
parse and validate syntax, diff old vs new (masking secret values),
check keys against a small operator-supplied schema, and stage a
change locally with a backup + rollback manifest. It never connects
to a server and never applies anything to production: staging writes
only inside an explicit local staging directory, and rollback writes
only to a local target after hash checks and explicit confirmation.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import re
import shutil
import sys
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Callable

from .redaction import REDACTED, is_sensitive_key, mask_value_for_key

SENSITIVE_FORBIDDEN_CHANGE_KEYS = frozenset(
    {"online-mode", "rcon.password", "enable-rcon"}
)


class ConfigError(RuntimeError):
    pass


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def sha256_file(path: Path) -> str:
    return sha256_bytes(path.read_bytes())


def detect_format(path: Path) -> str:
    suffix = path.suffix.lower()
    if suffix in (".yml", ".yaml"):
        return "yaml"
    if suffix == ".json":
        return "json"
    if suffix == ".properties":
        return "properties"
    raise ConfigError("unsupported config format (expected .yml/.yaml/.json/.properties)")


def parse_properties(text: str) -> dict[str, str]:
    result: dict[str, str] = {}
    for raw_line in text.splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#") or line.startswith("!"):
            continue
        separator = None
        for candidate in ("=", ":"):
            index = line.find(candidate)
            if index > 0 and (separator is None or index < separator):
                separator = index
        if separator is None:
            raise ConfigError("invalid .properties line (missing separator)")
        key = line[:separator].strip()
        value = line[separator + 1:].strip()
        if not key:
            raise ConfigError("invalid .properties line (empty key)")
        result[key] = value
    return result


def parse_config_text(text: str, fmt: str) -> object:
    if fmt == "json":
        try:
            return json.loads(text)
        except ValueError as exc:
            raise ConfigError("invalid JSON syntax") from exc
    if fmt == "yaml":
        try:
            import yaml
        except ImportError as exc:
            raise ConfigError("PyYAML is required for YAML configs") from exc
        try:
            return yaml.safe_load(text)
        except yaml.YAMLError as exc:
            raise ConfigError("invalid YAML syntax") from exc
    if fmt == "properties":
        return parse_properties(text)
    raise ConfigError("unsupported config format")


def load_config(path: Path) -> object:
    fmt = detect_format(path)
    try:
        text = path.read_text(encoding="utf-8")
    except OSError as exc:
        raise ConfigError("could not read the supplied config file") from exc
    return parse_config_text(text, fmt)


def flatten(data: object, prefix: str = "") -> dict[str, object]:
    flat: dict[str, object] = {}
    if isinstance(data, dict):
        for key, value in data.items():
            child = f"{prefix}.{key}" if prefix else str(key)
            flat.update(flatten(value, child))
    elif isinstance(data, (list, tuple)):
        for index, value in enumerate(data):
            flat.update(flatten(value, f"{prefix}[{index}]"))
    else:
        flat[prefix] = data
    return flat


@dataclass(frozen=True)
class ConfigChange:
    key: str
    change_type: str  # added | removed | modified
    old_display: str | None
    new_display: str | None
    sensitive: bool

    def to_dict(self) -> dict[str, object]:
        return {
            "key": self.key,
            "change_type": self.change_type,
            "old": self.old_display,
            "new": self.new_display,
            "sensitive": self.sensitive,
        }


def _display(key: str, value: object) -> str:
    if is_sensitive_key(key):
        return REDACTED
    return mask_value_for_key(key, value)


def diff_configs(old: object, new: object) -> list[ConfigChange]:
    old_flat = flatten(old)
    new_flat = flatten(new)
    changes: list[ConfigChange] = []
    for key in sorted(set(old_flat) | set(new_flat)):
        sensitive = is_sensitive_key(key)
        if key not in old_flat:
            changes.append(ConfigChange(key, "added", None, _display(key, new_flat[key]), sensitive))
        elif key not in new_flat:
            changes.append(ConfigChange(key, "removed", _display(key, old_flat[key]), None, sensitive))
        elif old_flat[key] != new_flat[key]:
            changes.append(
                ConfigChange(
                    key, "modified",
                    _display(key, old_flat[key]), _display(key, new_flat[key]), sensitive,
                )
            )
    return changes


@dataclass(frozen=True)
class ValidationIssue:
    severity: str  # ERROR | WARN | INFO
    key: str
    message: str

    def to_dict(self) -> dict[str, object]:
        return {"severity": self.severity, "key": self.key, "message": self.message}


def _type_matches(value: object, expected: str) -> bool:
    if expected == "bool":
        return isinstance(value, bool)
    if expected == "int":
        return isinstance(value, int) and not isinstance(value, bool)
    if expected == "number":
        return isinstance(value, (int, float)) and not isinstance(value, bool)
    if expected == "string":
        return isinstance(value, str)
    if expected == "list":
        return isinstance(value, list)
    if expected == "object":
        return isinstance(value, dict)
    return True


_MISSING = object()


def _schema_value(data: object, key: str) -> object:
    value = data
    for part in key.split("."):
        if not isinstance(value, dict) or part not in value:
            return _MISSING
        value = value[part]
    return value


def validate_against_schema(data: object, schema: dict | None) -> list[ValidationIssue]:
    """Validate flattened data against a small operator schema.

    Schema shape::

        {"keys": {"server-port": {"type": "int", "min": 1, "max": 65535,
                                   "required": true}},
         "allow_unknown": true}

    Issue messages name keys and expected shapes only — never values
    of sensitive keys.
    """
    issues: list[ValidationIssue] = []
    if schema is None:
        return issues
    if not isinstance(data, dict):
        issues.append(ValidationIssue("ERROR", "", "top-level config must be a mapping/object"))
        return issues
    flat = flatten(data)
    key_specs = schema.get("keys", {}) if isinstance(schema, dict) else {}
    if not isinstance(key_specs, dict):
        return [ValidationIssue("ERROR", "", "schema 'keys' must be an object")]
    allow_unknown = schema.get("allow_unknown", True) is not False

    for key, spec in key_specs.items():
        if not isinstance(spec, dict):
            continue
        value = flat.get(key, _schema_value(data, str(key)))
        if value is _MISSING:
            if spec.get("required"):
                issues.append(ValidationIssue("ERROR", key, "required key is missing"))
            continue
        expected_type = spec.get("type")
        if expected_type and not _type_matches(value, str(expected_type)):
            issues.append(
                ValidationIssue("ERROR", key, f"value must be of type {expected_type}")
            )
            continue
        if isinstance(value, (int, float)) and not isinstance(value, bool):
            if "min" in spec and value < spec["min"]:  # type: ignore[operator]
                issues.append(ValidationIssue("ERROR", key, "numeric value is below the allowed minimum"))
            if "max" in spec and value > spec["max"]:  # type: ignore[operator]
                issues.append(ValidationIssue("ERROR", key, "numeric value exceeds the allowed maximum"))
        choices = spec.get("choices")
        if isinstance(choices, list) and value not in choices:
            issues.append(ValidationIssue("ERROR", key, "value is not one of the allowed choices"))
        pattern = spec.get("pattern")
        if pattern and isinstance(value, str) and not re.search(str(pattern), value):
            issues.append(ValidationIssue("ERROR", key, "string value does not match the required pattern"))

    if not allow_unknown:
        known = set(key_specs)
        container_keys = {
            str(key)
            for key, spec in key_specs.items()
            if isinstance(spec, dict) and spec.get("type") in {"list", "object"}
        }
        for key in sorted(flat):
            is_known_child = any(
                key.startswith(f"{prefix}.") or key.startswith(f"{prefix}[")
                for prefix in known | container_keys
            )
            if key not in known and not is_known_child:
                issues.append(ValidationIssue("WARN", key, "unknown key (not in schema)"))
    return issues


@dataclass
class ConfigPlan:
    changes: list[ConfigChange] = field(default_factory=list)
    issues: list[ValidationIssue] = field(default_factory=list)
    sensitive_changes: list[str] = field(default_factory=list)
    dry_run: bool = True
    staged_path: str | None = None
    backup_path: str | None = None
    stage_manifest: dict[str, object] | None = None

    def to_dict(self) -> dict[str, object]:
        return {
            "dry_run": self.dry_run,
            "changes": [c.to_dict() for c in self.changes],
            "issues": [i.to_dict() for i in self.issues],
            "sensitive_changes": list(self.sensitive_changes),
            "staged_path": self.staged_path,
            "backup_path": self.backup_path,
            "stage_manifest": self.stage_manifest,
        }


def _sensitive_forbidden(key: str) -> bool:
    leaf = key.rsplit(".", 1)[-1].lower()
    return leaf in SENSITIVE_FORBIDDEN_CHANGE_KEYS or key.lower() in SENSITIVE_FORBIDDEN_CHANGE_KEYS


def plan_change(
    old_path: Path,
    new_path: Path,
    *,
    schema: dict | None = None,
) -> ConfigPlan:
    """Dry-run only: parse, validate, and diff. Writes nothing."""
    old_data = load_config(old_path)
    new_data = load_config(new_path)
    changes = diff_configs(old_data, new_data)
    issues = validate_against_schema(new_data, schema)
    sensitive = [c.key for c in changes if c.sensitive or _sensitive_forbidden(c.key)]
    for key in sensitive:
        if _sensitive_forbidden(key):
            # WARN, not ERROR: a *local staged proposal* may be prepared
            # for review, but it can never be applied to a server in
            # this build (APPLY locked, no server-write path exists).
            issues.append(
                ValidationIssue(
                    "WARN", key,
                    "change touches a sensitive server setting; manual review is "
                    "required and applying it to a server is blocked in this build",
                )
            )
    return ConfigPlan(
        changes=changes,
        issues=issues,
        sensitive_changes=sensitive,
        dry_run=True,
    )


def stage_change(
    old_path: Path,
    new_path: Path,
    stage_dir: Path,
    *,
    schema: dict | None = None,
    clock: Callable[[], datetime] | None = None,
) -> ConfigPlan:
    """Stage a proposed change locally (never on a server).

    Creates ``stage_dir/backups/<timestamp>_<name>.bak`` (copy of the
    current local file) and ``stage_dir/staged/<name>`` (proposed new
    content), plus a manifest with hashes. The original file at
    ``old_path`` is read-only for this operation.
    """
    now = clock or (lambda: datetime.now(timezone.utc))
    plan = plan_change(old_path, new_path, schema=schema)
    errors = [i for i in plan.issues if i.severity == "ERROR"]
    if errors:
        raise ConfigError(
            "staged change refused: validation errors present "
            f"({len(errors)} error(s)); run 'plan' to inspect them"
        )
    stage_dir = Path(stage_dir)
    stamp = now().strftime("%Y%m%dT%H%M%SZ")
    backups_dir = stage_dir / "backups"
    staged_dir = stage_dir / "staged"
    backups_dir.mkdir(parents=True, exist_ok=True)
    staged_dir.mkdir(parents=True, exist_ok=True)
    file_name = Path(old_path).name
    backup_path = backups_dir / f"{stamp}_{file_name}.bak"
    counter = 2
    while backup_path.exists():
        backup_path = backups_dir / f"{stamp}_{file_name}.bak.{counter}"
        counter += 1
    staged_path = staged_dir / file_name
    shutil.copy2(old_path, backup_path)
    shutil.copy2(new_path, staged_path)

    # Verify the staged copy parses and matches the proposed content hash.
    load_config(staged_path)
    if sha256_file(staged_path) != sha256_file(Path(new_path)):
        raise ConfigError("staged copy failed hash verification")

    manifest: dict[str, object] = {
        "format": 1,
        "created_at": now().isoformat(timespec="seconds"),
        "file_name": file_name,
        "backup_file": backup_path.name,
        "staged_file": staged_path.name,
        "backup_sha256": sha256_file(backup_path),
        "staged_sha256": sha256_file(staged_path),
        "sensitive_change_keys": plan.sensitive_changes,
    }
    manifest_path = stage_dir / "stage-manifest.json"
    manifest_path.write_text(
        json.dumps(manifest, ensure_ascii=False, indent=2, sort_keys=True),
        encoding="utf-8",
    )
    plan.dry_run = True
    plan.staged_path = str(staged_path)
    plan.backup_path = str(backup_path)
    plan.stage_manifest = manifest
    return plan


def rollback_stage(
    stage_dir: Path,
    target_path: Path,
    *,
    confirm: bool = False,
) -> dict[str, object]:
    """Restore a local target file from the staged backup copy.

    Requires explicit confirmation and hash verification of both the
    staged target and the backup before anything is written.
    """
    if not confirm:
        raise ConfigError("rollback requires explicit confirmation (--confirm)")
    stage_dir = Path(stage_dir)
    if stage_dir.is_symlink():
        raise ConfigError("stage directory must not be a symlink")
    manifest_path = stage_dir / "stage-manifest.json"
    if manifest_path.is_symlink():
        raise ConfigError("stage manifest must not be a symlink")
    try:
        manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    except (OSError, ValueError) as exc:
        raise ConfigError("stage manifest could not be read") from exc
    backup_name = str(manifest.get("backup_file", ""))
    staged_name = str(manifest.get("staged_file", ""))
    if not backup_name or Path(backup_name).name != backup_name or "/" in backup_name or "\\" in backup_name:
        raise ConfigError("stage manifest backup_file is malformed")
    if not staged_name or Path(staged_name).name != staged_name or "/" in staged_name or "\\" in staged_name:
        raise ConfigError("stage manifest staged_file is malformed")
    backup_path = stage_dir / "backups" / backup_name
    staged_path = stage_dir / "staged" / staged_name
    if backup_path.is_symlink() or staged_path.is_symlink():
        raise ConfigError("staged backup and proposal must not be symlinks")
    if Path(target_path).name != manifest.get("file_name"):
        raise ConfigError("rollback target file name does not match the staged change")
    if not backup_path.is_file() or not staged_path.is_file():
        raise ConfigError("staged backup or staged file is missing")
    if sha256_file(backup_path) != manifest.get("backup_sha256"):
        raise ConfigError("staged backup hash mismatch; rollback refused")
    if sha256_file(staged_path) != manifest.get("staged_sha256"):
        raise ConfigError("staged file hash mismatch; rollback refused")
    target_path = Path(target_path)
    if target_path.is_symlink():
        raise ConfigError("rollback target must not be a symlink")
    if not target_path.is_file() or sha256_file(target_path) != manifest.get("staged_sha256"):
        raise ConfigError("rollback target has changed since staging; rollback refused")
    shutil.copy2(backup_path, target_path)
    if sha256_file(target_path) != manifest.get("backup_sha256"):
        raise ConfigError("rollback verification failed after copy")
    return {
        "rolled_back": True,
        "target_file": Path(target_path).name,
        "backup_sha256": manifest.get("backup_sha256"),
    }


def _load_schema(path: str | None) -> dict | None:
    if not path:
        return None
    parsed = json.loads(Path(path).read_text(encoding="utf-8"))
    return parsed if isinstance(parsed, dict) else None


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="starsboxpvp-config",
        description="Validate/diff/stage local config files (dry-run by default).",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    p_validate = sub.add_parser("validate", help="Syntax + optional schema validation.")
    p_validate.add_argument("file")
    p_validate.add_argument("--schema", default=None)

    p_diff = sub.add_parser("diff", help="Dry-run diff of old vs new (values masked).")
    p_diff.add_argument("old")
    p_diff.add_argument("new")
    p_diff.add_argument("--schema", default=None)

    p_stage = sub.add_parser(
        "stage", help="Stage a proposed change locally with backup (no server writes).",
        description="Stage a proposed change locally with backup. "
                    "PERMISSION must be STAGE (--permission STAGE).",
    )
    p_stage.add_argument("old")
    p_stage.add_argument("new")
    p_stage.add_argument("--stage-dir", required=True)
    p_stage.add_argument("--schema", default=None)
    p_stage.add_argument(
        "--permission", choices=("READ", "STAGE"), default="READ",
        help="Gate level for this CLI (APPLY is unavailable in this build).",
    )

    p_rollback = sub.add_parser("rollback", help="Roll back a staged local change.")
    p_rollback.add_argument("--stage-dir", required=True)
    p_rollback.add_argument("--target", required=True)
    p_rollback.add_argument("--confirm", action="store_true")
    p_rollback.add_argument(
        "--permission", choices=("READ", "STAGE"), default="READ",
    )

    args = parser.parse_args(argv)
    try:
        if args.command == "validate":
            data = load_config(Path(args.file))
            issues = validate_against_schema(data, _load_schema(args.schema))
            print(json.dumps(
                {"valid_syntax": True, "issues": [i.to_dict() for i in issues]},
                ensure_ascii=False, indent=2,
            ))
            return 1 if any(i.severity == "ERROR" for i in issues) else 0
        if args.command == "diff":
            plan = plan_change(Path(args.old), Path(args.new), schema=_load_schema(args.schema))
            print(json.dumps(plan.to_dict(), ensure_ascii=False, indent=2))
            return 1 if any(i.severity == "ERROR" for i in plan.issues) else 0
        if args.command == "stage":
            if args.permission != "STAGE":
                print("staging requires --permission STAGE", file=sys.stderr)
                return 2
            plan = stage_change(
                Path(args.old), Path(args.new), Path(args.stage_dir),
                schema=_load_schema(args.schema),
            )
            print(json.dumps(plan.to_dict(), ensure_ascii=False, indent=2))
            return 0
        if args.command == "rollback":
            if args.permission != "STAGE":
                print("rollback requires --permission STAGE", file=sys.stderr)
                return 2
            result = rollback_stage(
                Path(args.stage_dir), Path(args.target), confirm=args.confirm
            )
            print(json.dumps(result, indent=2))
            return 0
    except ConfigError as exc:
        print(f"config error: {exc}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
