"""Encrypted SFTP backup for a conservative subset of the plugins directory.

Only plugin JARs and static text configuration files are included. Runtime
databases, JSON stores, logs, caches, player data, worlds, and Bedrock bridge
paths are excluded. Plaintext ZIP data exists in memory only; disk output is
an AES-256-GCM encrypted container.
"""

from __future__ import annotations

import argparse
import base64
import hashlib
import io
import json
import os
import re
import sys
import tempfile
import zipfile
from datetime import datetime, timezone
from pathlib import Path, PurePosixPath
from typing import Callable

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from .sftp_client import SftpConfigError, SftpEntry, SftpError, SftpReader
from .sftp_paramiko import ParamikoSftpTransport

KEY_ENV = "STARSBOX_BACKUP_ENCRYPTION_KEY"
MAGIC = b"STARSBOX-PLUGIN-BACKUP\x01"
NONCE_BYTES = 12
KEY_BYTES = 32
MAX_FILE_BYTES = 64 * 1024 * 1024
MAX_TOTAL_BYTES = 256 * 1024 * 1024
MAX_FILES = 1000
MAX_DIRECTORIES = 300
MAX_ENTRIES = 2500
MAX_DEPTH = 6
ALLOWED_EXTENSIONS = frozenset({".jar", ".yml", ".yaml", ".properties", ".toml", ".conf", ".cfg"})
EXCLUDED_DIRECTORY_NAMES = frozenset({
    "cache", "caches", "logs", "log", "userdata", "user-data", "playerdata",
    "player-data", "players", "users", "auths", "sessions", "session",
    "backups", "backup", "world", "worlds", "metrics", "transactions",
    "transaction", "history", "histories", "database", "databases",
})
MANIFEST_NAME = "manifest.json"


class PluginBackupError(RuntimeError):
    """Base error whose message is safe to display in Actions logs."""


class PluginBackupIntegrityError(PluginBackupError):
    """Encrypted container or ZIP manifest failed integrity validation."""


class PluginBackupLimitError(PluginBackupError):
    """A bounded backup limit was reached."""


def decode_encryption_key(value: str) -> bytes:
    if not isinstance(value, str) or not value.strip():
        raise PluginBackupError(f"required encryption secret is missing: {KEY_ENV}")
    try:
        key = base64.b64decode(value.strip(), validate=True)
    except (ValueError, base64.binascii.Error):
        raise PluginBackupError(f"{KEY_ENV} must be base64 for exactly 32 random bytes") from None
    if len(key) != KEY_BYTES:
        raise PluginBackupError(f"{KEY_ENV} must be base64 for exactly 32 random bytes")
    return key


def _safe_component(name: str) -> bool:
    return bool(name) and name not in {".", ".."} and not any(ch in name for ch in ("/", "\\", "\x00"))


def _is_bedrock_path(path: str) -> bool:
    folded = path.casefold()
    return "geyser" in folded or "floodgate" in folded


def _is_excluded_data_path(path: str) -> bool:
    parts = {part.casefold() for part in PurePosixPath(path).parts}
    return bool(parts & EXCLUDED_DIRECTORY_NAMES)


def _validate_archive_path(path: str) -> None:
    pure = PurePosixPath(path)
    if (not path.startswith("plugins/") or pure.is_absolute() or "\\" in path
            or "\x00" in path or any(part in {"", ".", ".."} for part in pure.parts)):
        raise PluginBackupIntegrityError("archive contains an unsafe relative path")


def _collect_candidates(reader: SftpReader) -> tuple[list[tuple[str, int]], dict[str, int]]:
    stack: list[tuple[str, int]] = [("plugins", 0)]
    candidates: list[tuple[str, int]] = []
    counts = {"symlinks_skipped": 0, "policy_skipped": 0, "invalid_names_skipped": 0,
              "unknown_sizes_skipped": 0, "directories_scanned": 0, "entries_seen": 0}
    total_bytes = 0
    while stack:
        directory, depth = stack.pop()
        if counts["directories_scanned"] >= MAX_DIRECTORIES:
            raise PluginBackupLimitError("plugin backup reached the directory safety limit")
        counts["directories_scanned"] += 1
        entries = reader.list_directory(directory)
        for entry in sorted(entries, key=lambda item: item.path.casefold()):
            counts["entries_seen"] += 1
            if counts["entries_seen"] > MAX_ENTRIES:
                raise PluginBackupLimitError("plugin backup reached the entry safety limit")
            name = entry.path
            if entry.is_symlink:
                counts["symlinks_skipped"] += 1
                continue
            if not _safe_component(name):
                counts["invalid_names_skipped"] += 1
                continue
            remote_path = f"{directory}/{name}"
            if _is_bedrock_path(remote_path) or _is_excluded_data_path(remote_path):
                counts["policy_skipped"] += 1
                continue
            if entry.is_directory:
                if depth >= MAX_DEPTH:
                    raise PluginBackupLimitError("plugin backup reached the directory depth limit")
                stack.append((remote_path, depth + 1))
                continue
            suffix = PurePosixPath(name).suffix.casefold()
            if suffix not in ALLOWED_EXTENSIONS:
                counts["policy_skipped"] += 1
                continue
            if not isinstance(entry.size, int) or isinstance(entry.size, bool) or entry.size < 0:
                counts["unknown_sizes_skipped"] += 1
                continue
            if entry.size > MAX_FILE_BYTES:
                raise PluginBackupLimitError("a selected plugin file exceeds the per-file backup limit")
            if total_bytes + entry.size > MAX_TOTAL_BYTES:
                raise PluginBackupLimitError("plugin backup exceeds the aggregate byte limit")
            candidates.append((remote_path, entry.size))
            total_bytes += entry.size
            if len(candidates) > MAX_FILES:
                raise PluginBackupLimitError("plugin backup reached the file count safety limit")
    if not candidates:
        raise PluginBackupError("no eligible plugin JAR/configuration files were found")
    candidates.sort(key=lambda item: item[0].casefold())
    return candidates, counts


def _build_zip(reader: SftpReader, candidates: list[tuple[str, int]],
               counts: dict[str, int], clock: Callable[[], datetime]) -> tuple[bytes, dict[str, object]]:
    manifest_entries: list[dict[str, object]] = []
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w", compression=zipfile.ZIP_DEFLATED, compresslevel=6) as archive:
        for remote_path, expected_size in candidates:
            before = reader.stat(remote_path)
            if before.is_directory or before.is_symlink or before.size != expected_size:
                raise PluginBackupError("a plugin file changed after inventory; backup aborted")
            data = reader.read_file(remote_path)
            after = reader.stat(remote_path)
            if (len(data) != expected_size or after.size != expected_size
                    or after.is_directory or after.is_symlink):
                raise PluginBackupError("a plugin file changed during backup; backup aborted")
            digest = hashlib.sha256(data).hexdigest()
            archive.writestr(remote_path, data)
            manifest_entries.append({"path": remote_path, "size": len(data), "sha256": digest})
        manifest: dict[str, object] = {
            "format": 1, "scope": "plugins_static_files",
            "created_at": clock().astimezone(timezone.utc).isoformat(timespec="seconds"),
            "complete": True, "file_count": len(manifest_entries),
            "total_file_bytes": sum(int(item["size"]) for item in manifest_entries),
            "selection": "JAR and static text configuration extensions only",
            "excluded": ["database files", "JSON stores", "logs", "cache/session/player-data directories",
                        "worlds", "Geyser/Floodgate paths", "all other file types"],
            "entries": manifest_entries,
        }
        archive.writestr(MANIFEST_NAME, json.dumps(manifest, ensure_ascii=False,
                                                     sort_keys=True, separators=(",", ":")).encode("utf-8"))
    return buffer.getvalue(), manifest


def verify_encrypted_container(container: bytes, key: bytes) -> dict[str, object]:
    if len(key) != KEY_BYTES or not container.startswith(MAGIC) or len(container) <= len(MAGIC) + NONCE_BYTES:
        raise PluginBackupIntegrityError("encrypted backup header or key is invalid")
    nonce_start = len(MAGIC)
    nonce = container[nonce_start:nonce_start + NONCE_BYTES]
    ciphertext = container[nonce_start + NONCE_BYTES:]
    try:
        plaintext = AESGCM(key).decrypt(nonce, ciphertext, MAGIC)
    except InvalidTag:
        raise PluginBackupIntegrityError("encrypted backup authentication failed") from None
    try:
        with zipfile.ZipFile(io.BytesIO(plaintext), "r") as archive:
            names = archive.namelist()
            if len(names) != len(set(names)) or MANIFEST_NAME not in names:
                raise PluginBackupIntegrityError("encrypted backup ZIP structure is invalid")
            if archive.testzip() is not None:
                raise PluginBackupIntegrityError("encrypted backup ZIP CRC check failed")
            manifest = json.loads(archive.read(MANIFEST_NAME).decode("utf-8"))
            if not isinstance(manifest, dict) or manifest.get("format") != 1 or manifest.get("complete") is not True:
                raise PluginBackupIntegrityError("encrypted backup manifest is invalid")
            entries = manifest.get("entries")
            if not isinstance(entries, list) or len(entries) != manifest.get("file_count"):
                raise PluginBackupIntegrityError("encrypted backup manifest entry count is invalid")
            expected_names = {MANIFEST_NAME}
            checked = 0
            total_bytes = 0
            for item in entries:
                if not isinstance(item, dict) or not isinstance(item.get("path"), str):
                    raise PluginBackupIntegrityError("encrypted backup manifest entry is malformed")
                path = item["path"]
                _validate_archive_path(path)
                expected_names.add(path)
                data = archive.read(path)
                if len(data) != item.get("size") or hashlib.sha256(data).hexdigest() != item.get("sha256"):
                    raise PluginBackupIntegrityError("encrypted backup file hash verification failed")
                checked += 1
                total_bytes += len(data)
            if set(names) != expected_names:
                raise PluginBackupIntegrityError("encrypted backup contains unexpected ZIP entries")
            if total_bytes != manifest.get("total_file_bytes"):
                raise PluginBackupIntegrityError("encrypted backup total size does not match manifest")
            return {"verified": True, "checked_files": checked, "total_file_bytes": total_bytes}
    except PluginBackupIntegrityError:
        raise
    except (OSError, ValueError, KeyError, TypeError, zipfile.BadZipFile, UnicodeDecodeError):
        raise PluginBackupIntegrityError("encrypted backup structure or manifest is invalid") from None


def create_encrypted_plugin_backup(reader: SftpReader, output_path: Path, key_value: str,
                                  *, clock: Callable[[], datetime] | None = None) -> dict[str, object]:
    key = decode_encryption_key(key_value)
    clock_fn = clock or (lambda: datetime.now(timezone.utc))
    candidates, counts = _collect_candidates(reader)
    plaintext_zip, manifest = _build_zip(reader, candidates, counts, clock_fn)
    nonce = os.urandom(NONCE_BYTES)
    encrypted = MAGIC + nonce + AESGCM(key).encrypt(nonce, plaintext_zip, MAGIC)
    verification = verify_encrypted_container(encrypted, key)
    destination = Path(output_path)
    destination.parent.mkdir(parents=True, exist_ok=True)
    if destination.exists() or destination.is_symlink():
        raise PluginBackupError("refusing to overwrite an existing backup container")
    fd, temporary_name = tempfile.mkstemp(prefix=".starsbox-backup-", suffix=".tmp", dir=destination.parent)
    try:
        os.fchmod(fd, 0o600)
        with os.fdopen(fd, "wb") as handle:
            handle.write(encrypted)
            handle.flush()
            os.fsync(handle.fileno())
        # A same-directory hard link creates the final path atomically and fails if it exists.
        os.link(temporary_name, destination)
    except Exception:
        try:
            os.close(fd)
        except OSError:
            pass
        try:
            os.unlink(temporary_name)
        except FileNotFoundError:
            pass
        raise
    else:
        os.unlink(temporary_name)
    return {
        "status": "encrypted_backup_created_and_verified",
        "container_name": destination.name,
        "file_count": verification["checked_files"],
        "source_bytes": verification["total_file_bytes"],
        "encrypted_bytes": len(encrypted),
        "encrypted_sha256": hashlib.sha256(encrypted).hexdigest(),
        "encryption": "AES-256-GCM",
        "encryption_verified": True,
        "plaintext_archive_written_to_disk": False,
        "directories_scanned": counts["directories_scanned"],
        "entries_seen": counts["entries_seen"],
        "symlinks_skipped": counts["symlinks_skipped"],
        "policy_excluded_entries": counts["policy_skipped"],
        "invalid_names_skipped": counts["invalid_names_skipped"],
        "unknown_sizes_skipped": counts["unknown_sizes_skipped"],
        "scope": "plugins static files only; no world/player database/log backup",
    }


def run_remote_backup(output_path: Path) -> dict[str, object]:
    required = ("MC_SFTP_HOST", "MC_SFTP_PORT", "MC_SFTP_USERNAME",
                "MC_SFTP_HOST_KEY_SHA256", "MC_SFTP_PASSWORD", KEY_ENV)
    values = {name: os.environ.get(name, "").strip() for name in required}
    missing = [name for name, value in values.items() if not value]
    if missing:
        raise PluginBackupError("missing required configuration: " + ", ".join(missing))
    try:
        port = int(values["MC_SFTP_PORT"])
    except ValueError:
        raise PluginBackupError("invalid SFTP port configuration") from None
    transport = ParamikoSftpTransport(
        host=values["MC_SFTP_HOST"], port=port, username=values["MC_SFTP_USERNAME"],
        password=values["MC_SFTP_PASSWORD"],
        expected_host_key_fingerprint=values["MC_SFTP_HOST_KEY_SHA256"], timeout=20,
    )
    try:
        transport.connect()
        reader = SftpReader(transport, max_file_bytes=MAX_FILE_BYTES, max_list_entries=MAX_ENTRIES)
        return create_encrypted_plugin_backup(reader, output_path, values[KEY_ENV])
    finally:
        transport.close()


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Create a metadata-scoped AES-GCM encrypted plugin backup.")
    parser.add_argument("--output", required=True, help="Destination for the encrypted container only.")
    args = parser.parse_args(argv)
    try:
        result = run_remote_backup(Path(args.output))
    except (PluginBackupError, SftpError, SftpConfigError) as exc:
        print(json.dumps({"ok": False, "error": str(exc)}, ensure_ascii=False), file=sys.stderr)
        return 2
    except Exception:
        print(json.dumps({"ok": False, "error": "encrypted plugin backup failed safely"}), file=sys.stderr)
        return 2
    print(json.dumps({"ok": True, "result": result}, ensure_ascii=False))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())