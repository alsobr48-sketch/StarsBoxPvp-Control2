"""Apply/rollback orchestration for the fixed StarsBoxPvp deployment scope."""
from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from . import live_deploy_core as core


def _same_content(old: bytes | None, new: bytes) -> bool:
    """Avoid rewriting live targets whose exact content already matches."""
    return old is not None and core.sha256(old) == core.sha256(new)


def apply(workdir: Path, backup_path: Path) -> dict[str, Any]:
    backup = core._decrypt_backup(backup_path)
    plan, staged = core._load_and_verify_plan(workdir, backup)
    core._verify_backup_binding(backup_path, plan)
    transport, sftp = core._connect_sftp()
    changed: list[tuple[str, bytes | None, bytes]] = []
    try:
        actual_top_level_jars = {entry.filename for entry in sftp.listdir_attr("plugins")
                                 if entry.filename.lower().endswith(".jar")}
        if actual_top_level_jars != set(core.TARGET_JARS) | set(core.RESERVED_JARS):
            raise core.DeployError("live plugin JAR inventory changed after preparation; no write was attempted")
        for path, expected_hash in plan["reserved_unchanged"].items():
            reserved = core._read_remote(sftp, path, True)
            if reserved is None or core.sha256(reserved) != expected_hash:
                raise core.DeployError("a reserved plugin JAR changed after preparation; no write was attempted")
        for path, old in backup.items():
            present, _ = core._check_path(sftp, path, must_exist=old is not None)
            if (old is None and present) or (old is not None and not present):
                raise core.DeployError("a live deployment target changed after backup preparation")
            current = core._read_remote(sftp, path, present)
            if (current is None) != (old is None) or (current is not None and core.sha256(current) != core.sha256(old)):
                raise core.DeployError("a live deployment target hash changed after backup preparation")
        for item in plan["files"]:
            path = item["path"]
            old = backup[path]
            new = staged[path]
            if _same_content(old, new):
                continue
            changed.append((path, old, new))
            core._atomic_write(sftp, path, new, expected_old=old)
        verified = {}
        for path, expected in staged.items():
            actual = core._read_remote(sftp, path, True)
            if actual is None or core.sha256(actual) != core.sha256(expected):
                raise core.DeployError("remote deployment post-check failed")
            verified[path] = core.sha256(actual)
        for path, digest in plan["reserved_unchanged"].items():
            actual = core._read_remote(sftp, path, True)
            if actual is None or core.sha256(actual) != digest:
                raise core.DeployError("a reserved plugin JAR changed unexpectedly")
        jars = [e.filename for e in sftp.listdir_attr("plugins") if e.filename.lower().endswith(".jar")]
        return {
            "status": "deployed_and_hash_verified",
            "deployed_files": len(verified),
            "deployed_plugin_jars": len([p for p in verified if p.startswith("plugins/") and p.endswith(".jar")]),
            "top_level_plugin_jar_count": len(jars),
            "verified_sha256": verified,
            "reserved_jar_count": len(plan["reserved_unchanged"]),
            "rollback_artifact_sha256": plan["rollback"]["sha256"],
            "rollback_artifact_bytes": plan["rollback"]["encrypted_bytes"],
            "required_restart": True,
            "restart_performed": False,
            "worlds_or_databases_touched": False,
        }
    except Exception as exc:
        failures = core._rollback(sftp, changed)
        if failures:
            raise core.DeployError("deployment failed; automatic rollback could not be verified for one or more changed targets; encrypted artifact retained") from None
        if isinstance(exc, core.DeployError):
            detail = str(exc)
        else:
            # Keep the operational exception class visible without leaking connection secrets.
            detail = f"underlying SFTP/runtime exception: {type(exc).__name__}"
        raise core.DeployError(detail + "; previously changed targets were rolled back and hash-verified") from None
    finally:
        transport.close()


def rollback(workdir: Path, backup_path: Path, *, confirm_rollback: bool) -> dict[str, Any]:
    if confirm_rollback is not True:
        raise core.DeployError("explicit rollback confirmation is required")
    backup = core._decrypt_backup(backup_path)
    plan, _staged = core._load_and_verify_plan(workdir, backup, require_payload=False)
    core._verify_backup_binding(backup_path, plan)
    new_hashes = {item["path"]: item["new_sha256"] for item in plan["files"]}
    transport, sftp = core._connect_sftp()
    restored: list[str] = []
    unchanged: list[str] = []
    try:
        states: dict[str, bytes | None] = {}
        for path, old in backup.items():
            present, _ = core._check_path(sftp, path, must_exist=False)
            current = core._read_remote(sftp, path, present)
            if current is None:
                if old is None:
                    states[path] = None
                    unchanged.append(path)
                    continue
                raise core.DeployError("a rollback target unexpectedly disappeared; no restoration was attempted")
            if old is not None and core.sha256(current) == core.sha256(old):
                states[path] = current
                unchanged.append(path)
                continue
            if core.sha256(current) != new_hashes[path]:
                raise core.DeployError("a target differs from both the deployed and original hash; refusing rollback")
            states[path] = current
        for path in reversed([item["path"] for item in plan["files"]]):
            current = states[path]
            old = backup[path]
            if current is None or (old is not None and core.sha256(current) == core.sha256(old)):
                continue
            if old is None:
                core._remove_exact(sftp, path, new_hashes[path])
            else:
                core._atomic_write(sftp, path, old, expected_old=current)
            final = core._read_remote(sftp, path, old is not None)
            if (old is None and final is not None) or (old is not None and (final is None or core.sha256(final) != core.sha256(old))):
                raise core.DeployError("a target did not pass its post-rollback hash check")
            restored.append(path)
        return {
            "status": "targeted_rollback_verified",
            "restored_files": len(restored),
            "already_original_files": len(unchanged),
            "restored_paths": restored,
            "worlds_or_databases_touched": False,
        }
    finally:
        transport.close()


def main() -> int:
    import argparse
    import sys
    parser = argparse.ArgumentParser()
    sub = parser.add_subparsers(dest="command", required=True)
    p = sub.add_parser("prepare")
    p.add_argument("--workdir", required=True)
    p.add_argument("--backup", required=True)
    a = sub.add_parser("apply")
    a.add_argument("--workdir", required=True)
    a.add_argument("--backup", required=True)
    r = sub.add_parser("rollback")
    r.add_argument("--workdir", required=True)
    r.add_argument("--backup", required=True)
    r.add_argument("--confirm-rollback", action="store_true")
    args = parser.parse_args()
    try:
        if args.command == "prepare":
            result = core.prepare(Path(args.workdir), Path(args.backup))
        elif args.command == "apply":
            result = apply(Path(args.workdir), Path(args.backup))
        else:
            result = rollback(Path(args.workdir), Path(args.backup), confirm_rollback=args.confirm_rollback)
        output_path = Path(args.workdir) / ("plan.json" if args.command == "prepare" else "result.json")
        output_path.parent.mkdir(parents=True, exist_ok=True)
        output_path.write_text(json.dumps(result, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
        print(json.dumps({"ok": True, "result": result}, ensure_ascii=False))
        return 0
    except Exception as exc:
        safe = str(exc) if isinstance(exc, core.DeployError) else "live deployment failed safely"
        print(json.dumps({"ok": False, "error": safe}, ensure_ascii=False), file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
