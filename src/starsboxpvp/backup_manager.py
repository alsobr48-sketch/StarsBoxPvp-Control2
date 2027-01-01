"""Local backup creation, SHA-256 verification, and safe restore.

Scope: local files/directories supplied by the operator (the future
SFTP download step is a separate, approved phase). This module never
touches a production server, never overwrites an existing backup,
and its restore only writes into a new/empty destination after the
manifest hash check passes — it never overwrites existing files.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import shutil
import sys
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Callable

MANIFEST_NAME = "manifest.json"
FILES_DIR = "files"


class BackupError(RuntimeError):
    """Base backup error."""


class IntegrityError(BackupError):
    """Raised when a manifest or stored file fails verification."""


class RestoreGateError(BackupError):
    """Raised when a restore request lacks explicit confirmation."""


def sha256_file(path: Path, chunk_size: int = 1024 * 1024) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        while True:
            chunk = handle.read(chunk_size)
            if not chunk:
                break
            digest.update(chunk)
    return digest.hexdigest()


def _sanitize_label(label: str) -> str:
    cleaned = re.sub(r"[^A-Za-z0-9_-]+", "-", label.strip())[:40].strip("-")
    return cleaned or "backup"


@dataclass(frozen=True)
class VerifyReport:
    backup_name: str
    ok: bool
    checked_files: int
    issues: tuple[str, ...]

    def to_dict(self) -> dict[str, object]:
        return {
            "backup_name": self.backup_name,
            "ok": self.ok,
            "checked_files": self.checked_files,
            "issues": list(self.issues),
        }


class BackupManager:
    def __init__(
        self,
        root: Path,
        *,
        clock: Callable[[], datetime] | None = None,
    ) -> None:
        self._root = Path(root)
        self._clock = clock or (lambda: datetime.now(timezone.utc))

    @property
    def root(self) -> Path:
        return self._root

    # -- creation -----------------------------------------------------
    def create_backup(self, source: Path, label: str = "backup") -> Path:
        """Copy ``source`` (file or directory) into a new timestamped backup.

        The new directory is unique; an existing backup is never
        overwritten. On failure the incomplete new directory (created
        by this call, inside our root) is removed and nothing else is
        touched.
        """
        source = Path(source)
        if not source.exists():
            raise BackupError("backup source does not exist")
        if source.is_symlink():
            raise BackupError("refusing to back up a symlink source")
        resolved_source = source.resolve()
        resolved_root = self._root.resolve()
        if resolved_source.is_relative_to(resolved_root) or resolved_root.is_relative_to(resolved_source):
            raise BackupError("backup source must not be inside, or contain, the backup root")

        self._root.mkdir(parents=True, exist_ok=True)
        stamp = self._clock().strftime("%Y%m%dT%H%M%SZ")
        base_name = f"{stamp}_{_sanitize_label(label)}"
        backup_dir = self._root / base_name
        suffix = 2
        while backup_dir.exists():
            backup_dir = self._root / f"{base_name}-{suffix}"
            suffix += 1

        files_root = backup_dir / FILES_DIR
        files_root.mkdir(parents=True)
        try:
            entries: list[dict[str, object]] = []
            directories: list[str] = []
            if source.is_file():
                rel = source.name
                self._copy_verified(source, files_root / rel)
                entries.append(self._entry(rel, files_root / rel))
            else:
                directories.append(".")
                for current_raw, dirnames, filenames in os.walk(source):
                    current = Path(current_raw)
                    dirnames.sort()
                    rel_dir = _relative_posix(current, source)
                    if rel_dir != ".":
                        directories.append(rel_dir)
                        self._assert_no_symlink(source / rel_dir)
                    for name in sorted(filenames):
                        file_path = current / name
                        if file_path.is_symlink():
                            raise BackupError("refusing to back up symlinked files")
                        rel = name if rel_dir == "." else f"{rel_dir}/{name}"
                        target = files_root / Path(*rel.split("/"))
                        target.parent.mkdir(parents=True, exist_ok=True)
                        self._copy_verified(file_path, target)
                        entries.append(self._entry(rel, target))
            manifest: dict[str, object] = {
                "format": 1,
                "created_at": self._clock().isoformat(timespec="seconds"),
                "source_name": source.name,
                "directories": sorted(set(directories)),
                "entries": entries,
                "complete": True,
            }
            tmp_manifest = backup_dir / (MANIFEST_NAME + ".tmp")
            tmp_manifest.write_text(
                json.dumps(manifest, ensure_ascii=False, indent=2, sort_keys=True),
                encoding="utf-8",
            )
            tmp_manifest.replace(backup_dir / MANIFEST_NAME)
        except Exception:
            # Remove only the incomplete directory created above.
            resolved_root = self._root.resolve()
            resolved_backup = backup_dir.resolve()
            if resolved_backup.is_relative_to(resolved_root) and resolved_backup.exists():
                shutil.rmtree(resolved_backup)
            raise
        return backup_dir

    def _assert_no_symlink(self, path: Path) -> None:
        if path.is_symlink():
            raise BackupError("refusing to back up symlinked directories")

    def _copy_verified(self, source: Path, target: Path) -> None:
        target.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(source, target)
        if sha256_file(source) != sha256_file(target):
            raise IntegrityError("copied file hash mismatch during backup")

    @staticmethod
    def _entry(rel_posix: str, stored: Path) -> dict[str, object]:
        return {
            "path": rel_posix,
            "size": stored.stat().st_size,
            "sha256": sha256_file(stored),
        }

    # -- verification ---------------------------------------------------
    def _load_manifest(self, backup_dir: Path) -> dict[str, object]:
        if backup_dir.is_symlink():
            raise IntegrityError("backup directory must not be a symlink")
        manifest_path = backup_dir / MANIFEST_NAME
        if manifest_path.is_symlink():
            raise IntegrityError("backup manifest must not be a symlink")
        if not manifest_path.is_file():
            raise IntegrityError("backup manifest is missing")
        try:
            parsed = json.loads(manifest_path.read_text(encoding="utf-8"))
        except (OSError, ValueError) as exc:
            raise IntegrityError("backup manifest is unreadable") from exc
        if not isinstance(parsed, dict) or parsed.get("format") != 1:
            raise IntegrityError("unsupported or invalid backup manifest")
        if parsed.get("complete") is not True:
            raise IntegrityError("backup is marked incomplete")
        entries = parsed.get("entries")
        if not isinstance(entries, list):
            raise IntegrityError("backup manifest has no entry list")
        for entry in entries:
            if not isinstance(entry, dict):
                raise IntegrityError("backup manifest contains a malformed entry")
            rel = entry.get("path")
            digest = entry.get("sha256")
            if not isinstance(rel, str) or not isinstance(digest, str):
                raise IntegrityError("backup manifest entry is malformed")
            _validate_manifest_relpath(rel)
            if not re.fullmatch(r"[0-9a-f]{64}", digest):
                raise IntegrityError("backup manifest contains an invalid hash")
            size = entry.get("size")
            if not isinstance(size, int) or isinstance(size, bool) or size < 0:
                raise IntegrityError("backup manifest entry has an invalid size")
        directories = parsed.get("directories", [])
        if not isinstance(directories, list) or not all(isinstance(d, str) for d in directories):
            raise IntegrityError("backup manifest directories are malformed")
        for rel_dir in directories:
            if rel_dir != ".":
                _validate_manifest_relpath(rel_dir)
        return parsed

    def verify(self, backup: Path) -> VerifyReport:
        backup_dir = Path(backup)
        manifest = self._load_manifest(backup_dir)
        entries = manifest["entries"]  # type: ignore[assignment]
        files_root = backup_dir / FILES_DIR
        if files_root.is_symlink():
            raise IntegrityError("backup files directory must not be a symlink")
        issues: list[str] = []
        checked = 0
        for entry in entries:  # type: ignore[union-attr]
            rel = entry["path"]
            stored = files_root
            for part in rel.split("/"):
                stored = stored / part
                if stored.is_symlink():
                    raise IntegrityError("backup contains a symlinked file or directory")
            checked += 1
            if not stored.is_file():
                issues.append(f"missing: {rel}")
                continue
            if stored.stat().st_size != entry.get("size"):
                issues.append(f"size mismatch: {rel}")
                continue
            if sha256_file(stored) != entry["sha256"]:
                issues.append(f"hash mismatch: {rel}")
        return VerifyReport(
            backup_name=backup_dir.name,
            ok=not issues,
            checked_files=checked,
            issues=tuple(issues),
        )

    def list_backups(self) -> list[str]:
        if not self._root.exists():
            return []
        return sorted(
            child.name
            for child in self._root.iterdir()
            if child.is_dir() and (child / MANIFEST_NAME).is_file()
        )

    # -- restore ----------------------------------------------------------
    def restore(self, backup: Path, destination: Path, *, confirm: bool = False) -> VerifyReport:
        """Restore into a new/empty destination after hash verification.

        Existing destination content is never overwritten or deleted.
        """
        if not confirm:
            raise RestoreGateError(
                "restore requires explicit confirmation (confirm=True / --confirm)"
            )
        backup_dir = Path(backup)
        report = self.verify(backup_dir)
        if not report.ok:
            raise IntegrityError(
                "backup failed verification; restore refused "
                f"({len(report.issues)} issue(s))"
            )
        manifest = self._load_manifest(backup_dir)
        destination = Path(destination)
        if destination.is_symlink():
            raise RestoreGateError("destination must not be a symlink")
        if destination.exists() and not destination.is_dir():
            raise RestoreGateError("destination exists and is not a directory; refusing to proceed")
        if destination.exists() and any(destination.iterdir()):
            raise RestoreGateError(
                "destination is not empty; this tool never overwrites existing files. "
                "Choose a new empty destination."
            )
        destination.mkdir(parents=True, exist_ok=True)
        if destination.is_symlink():
            raise RestoreGateError("destination became a symlink; refusing to proceed")
        dest_root = destination.resolve()

        for rel_dir in manifest.get("directories", []):  # type: ignore[union-attr]
            if rel_dir == ".":
                continue
            _validate_manifest_relpath(str(rel_dir))
            target_dir = (dest_root / Path(*str(rel_dir).split("/"))).resolve()
            if not target_dir.is_relative_to(dest_root):
                raise IntegrityError("restore directory escapes the destination")
            target_dir.mkdir(parents=True, exist_ok=True)

        for entry in manifest["entries"]:  # type: ignore[union-attr]
            rel = entry["path"]
            target = (dest_root / Path(*rel.split("/"))).resolve()
            if not target.is_relative_to(dest_root):
                raise IntegrityError("restore path escapes the destination")
            target.parent.mkdir(parents=True, exist_ok=True)
            stored = backup_dir / FILES_DIR
            for part in rel.split("/"):
                stored = stored / part
                if stored.is_symlink():
                    raise IntegrityError("backup contains a symlinked file or directory")
            shutil.copy2(stored, target)
            if sha256_file(target) != entry["sha256"]:
                raise IntegrityError("restored file failed post-copy hash verification")
        return report


def _relative_posix(path: Path, base: Path) -> str:
    rel = path.relative_to(base).as_posix()
    return rel if rel else "."


def _validate_manifest_relpath(rel: str) -> None:
    if (
        not rel
        or rel.startswith("/")
        or rel.startswith("~")
        or "\\" in rel
        or "\x00" in rel
        or any(part == ".." for part in rel.split("/"))
    ):
        raise IntegrityError("backup manifest contains an unsafe path")


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="starsboxpvp-backup", description="Local backup/verify/restore tool."
    )
    parser.add_argument("--root", default="backups", help="Backup root (default: backups/).")
    sub = parser.add_subparsers(dest="command", required=True)
    p_create = sub.add_parser("create", help="Create a backup of a local file/directory.")
    p_create.add_argument("source")
    p_create.add_argument("--label", default="backup")
    p_verify = sub.add_parser("verify", help="Verify a backup's SHA-256 manifest.")
    p_verify.add_argument("backup")
    sub.add_parser("list", help="List backups in the root.")
    p_restore = sub.add_parser("restore", help="Restore into a new/empty destination.")
    p_restore.add_argument("backup")
    p_restore.add_argument("destination")
    p_restore.add_argument(
        "--confirm", action="store_true",
        help="Required explicit confirmation. Destination must be new/empty.",
    )
    args = parser.parse_args(argv)
    manager = BackupManager(Path(args.root))

    try:
        if args.command == "create":
            created = manager.create_backup(Path(args.source), label=args.label)
            print(json.dumps({"created": created.name}, indent=2))
        elif args.command == "verify":
            report = manager.verify(Path(args.backup))
            print(json.dumps(report.to_dict(), ensure_ascii=False, indent=2))
            return 0 if report.ok else 1
        elif args.command == "list":
            print(json.dumps(manager.list_backups(), indent=2))
        elif args.command == "restore":
            report = manager.restore(
                Path(args.backup), Path(args.destination), confirm=args.confirm
            )
            print(json.dumps(
                {"restored": True, "checked_files": report.checked_files}, indent=2
            ))
    except BackupError as exc:
        print(f"backup error: {exc}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
