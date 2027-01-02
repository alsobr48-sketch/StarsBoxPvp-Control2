"""Offline, local-staging restore for an encrypted static plugin backup.

This command never connects to SFTP/RCON and never writes to a server.
It decrypts in memory, verifies the complete container, then extracts only
validated plugin JAR/config files into a new, private local directory.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import shutil
import stat
import sys
import zipfile
from io import BytesIO
from pathlib import Path, PurePosixPath

from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from .remote_plugin_backup import (
    ALLOWED_EXTENSIONS,
    EXCLUDED_DIRECTORY_NAMES,
    KEY_ENV,
    MAGIC,
    MANIFEST_NAME,
    MAX_DEPTH,
    MAX_FILES,
    MAX_FILE_BYTES,
    MAX_TOTAL_BYTES,
    NONCE_BYTES,
    PluginBackupError,
    PluginBackupIntegrityError,
    decode_encryption_key,
    verify_encrypted_container,
)

MAX_CONTAINER_BYTES = MAX_TOTAL_BYTES + 8 * 1024 * 1024


def _validated_relative_path(raw: object) -> PurePosixPath:
    if not isinstance(raw, str) or not raw.startswith("plugins/"):
        raise PluginBackupIntegrityError("backup contains an invalid plugin path")
    if "\\" in raw or "\x00" in raw:
        raise PluginBackupIntegrityError("backup contains an invalid plugin path")
    parts = raw.split("/")
    if (len(parts) < 2 or any(part in ("", ".", "..") for part in parts)
            or PurePosixPath(raw).as_posix() != raw):
        raise PluginBackupIntegrityError("backup contains an unsafe plugin path")
    if len(parts) - 2 > MAX_DEPTH:
        raise PluginBackupIntegrityError("backup plugin path exceeds the restore depth limit")
    if parts[-1].rsplit(".", 1)[-1].lower() not in {
        extension.lstrip(".") for extension in ALLOWED_EXTENSIONS
    }:
        raise PluginBackupIntegrityError("backup contains a disallowed plugin file type")
    directories = {part.casefold() for part in parts[1:-1]}
    if directories & EXCLUDED_DIRECTORY_NAMES:
        raise PluginBackupIntegrityError("backup contains an excluded data directory")
    folded = raw.casefold()
    if "geyser" in folded or "floodgate" in folded:
        raise PluginBackupIntegrityError("backup contains an excluded Bedrock bridge path")
    return PurePosixPath(*parts)


def _read_and_validate_archive(container: bytes, key: bytes) -> tuple[bytes, list[tuple[PurePosixPath, zipfile.ZipInfo]]]:
    verify_encrypted_container(container, key)
    if len(container) <= len(MAGIC) + NONCE_BYTES:
        raise PluginBackupIntegrityError("encrypted backup container is truncated")
    nonce_offset = len(MAGIC)
    nonce = container[nonce_offset:nonce_offset + NONCE_BYTES]
    plaintext = AESGCM(key).decrypt(
        nonce, container[nonce_offset + NONCE_BYTES:], MAGIC
    )

    try:
        archive = zipfile.ZipFile(BytesIO(plaintext), "r")
    except (OSError, zipfile.BadZipFile):
        raise PluginBackupIntegrityError("decrypted backup ZIP is invalid") from None

    with archive:
        infos = archive.infolist()
        names = [info.filename for info in infos]
        if len(names) != len(set(names)) or MANIFEST_NAME not in names:
            raise PluginBackupIntegrityError("backup ZIP contains duplicate or missing entries")
        if archive.testzip() is not None:
            raise PluginBackupIntegrityError("backup ZIP CRC check failed")

        try:
            manifest = json.loads(archive.read(MANIFEST_NAME).decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError, KeyError):
            raise PluginBackupIntegrityError("backup manifest is invalid") from None

        if (not isinstance(manifest, dict) or manifest.get("format") != 1
                or manifest.get("scope") != "plugins_static_files"
                or manifest.get("complete") is not True):
            raise PluginBackupIntegrityError("backup manifest is not a complete plugin backup")

        entries = manifest.get("entries")
        if not isinstance(entries, list) or not entries or len(entries) > MAX_FILES:
            raise PluginBackupIntegrityError("backup manifest file list is invalid")
        if manifest.get("file_count") != len(entries):
            raise PluginBackupIntegrityError("backup manifest file count is invalid")

        validated: list[tuple[PurePosixPath, zipfile.ZipInfo]] = []
        expected_names = {MANIFEST_NAME}
        seen_paths: set[str] = set()
        total_size = 0
        info_by_name = {info.filename: info for info in infos}

        for entry in entries:
            if not isinstance(entry, dict):
                raise PluginBackupIntegrityError("backup manifest entry is malformed")
            relative = _validated_relative_path(entry.get("path"))
            path_text = relative.as_posix()
            if path_text in seen_paths:
                raise PluginBackupIntegrityError("backup manifest contains duplicate paths")
            seen_paths.add(path_text)

            size = entry.get("size")
            digest = entry.get("sha256")
            if (not isinstance(size, int) or isinstance(size, bool)
                    or size < 0 or size > MAX_FILE_BYTES
                    or not isinstance(digest, str)
                    or re.fullmatch(r"[0-9a-f]{64}", digest) is None):
                raise PluginBackupIntegrityError("backup manifest metadata is invalid")

            info = info_by_name.get(path_text)
            if info is None or info.is_dir():
                raise PluginBackupIntegrityError("backup ZIP entry is missing or is not a file")
            mode = info.external_attr >> 16
            kind = stat.S_IFMT(mode)
            if kind not in (0, stat.S_IFREG):
                raise PluginBackupIntegrityError("backup ZIP contains a non-regular file entry")
            if info.file_size != size:
                raise PluginBackupIntegrityError("backup ZIP file size differs from its manifest")

            total_size += size
            if total_size > MAX_TOTAL_BYTES:
                raise PluginBackupIntegrityError("backup exceeds the restore size limit")
            expected_names.add(path_text)
            validated.append((relative, info))

        if total_size != manifest.get("total_file_bytes"):
            raise PluginBackupIntegrityError("backup manifest total size is invalid")
        if set(names) != expected_names:
            raise PluginBackupIntegrityError("backup ZIP contains undeclared entries")

        return plaintext, validated


def restore_encrypted_plugin_backup(
    container_path: Path, destination: Path, key_value: str
) -> dict[str, object]:
    """Restore verified files into a new local staging directory only."""
    source = Path(container_path)
    if source.is_symlink() or not source.is_file():
        raise PluginBackupError("encrypted backup input must be a regular non-symlink file")
    source_size = source.stat().st_size
    if source_size <= 0 or source_size > MAX_CONTAINER_BYTES:
        raise PluginBackupError("encrypted backup input exceeds the allowed container size")

    key = decode_encryption_key(key_value)
    container = source.read_bytes()
    plaintext, validated_entries = _read_and_validate_archive(container, key)

    requested_destination = Path(destination)
    if requested_destination.name in ("", ".", ".."):
        raise PluginBackupError("a new local staging directory path is required")
    requested_destination.parent.mkdir(parents=True, exist_ok=True)
    parent = requested_destination.parent.resolve(strict=True)
    target_root = parent / requested_destination.name
    if target_root.exists() or target_root.is_symlink():
        raise PluginBackupError("refusing to overwrite an existing restore destination")

    target_root.mkdir(mode=0o700, exist_ok=False)
    created_destination = True
    total_written = 0
    try:
        with zipfile.ZipFile(BytesIO(plaintext), "r") as archive:
            for relative, info in validated_entries:
                target = target_root.joinpath(*relative.parts)
                target.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
                resolved_parent = target.parent.resolve(strict=True)
                if not resolved_parent.is_relative_to(target_root.resolve()):
                    raise PluginBackupIntegrityError("restore path escapes its staging directory")

                data = archive.read(info)
                if len(data) != info.file_size:
                    raise PluginBackupIntegrityError("restored file size changed during extraction")

                fd = os.open(
                    target,
                    os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0),
                    0o600,
                )
                try:
                    with os.fdopen(fd, "wb") as output:
                        output.write(data)
                        output.flush()
                        os.fsync(output.fileno())
                except Exception:
                    try:
                        os.close(fd)
                    except OSError:
                        pass
                    raise
                total_written += len(data)

        return {
            "status": "restored_to_local_staging",
            "file_count": len(validated_entries),
            "total_file_bytes": total_written,
            "destination": str(target_root),
            "file_permissions": "0600",
            "directory_permissions": "0700",
            "server_modified": False,
            "server_connection_opened": False,
        }
    except Exception:
        if created_destination:
            shutil.rmtree(target_root, ignore_errors=True)
        raise


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Verify and extract an encrypted plugin backup to local staging only."
    )
    parser.add_argument("--input", required=True, help="Path to StarsBoxPvp-plugins.sbx")
    parser.add_argument("--destination", required=True, help="New local staging directory; must not exist")
    parser.add_argument("--confirm", action="store_true", help="Confirm local extraction to the new staging directory")
    args = parser.parse_args(argv)

    if not args.confirm:
        print(json.dumps({
            "ok": False,
            "error": "pass --confirm to extract the encrypted backup to a new local staging directory",
        }, ensure_ascii=False), file=sys.stderr)
        return 2

    try:
        key_value = os.environ.get(KEY_ENV, "")
        result = restore_encrypted_plugin_backup(
            Path(args.input), Path(args.destination), key_value
        )
    except (PluginBackupError, PluginBackupIntegrityError) as exc:
        print(json.dumps({"ok": False, "error": str(exc)}, ensure_ascii=False), file=sys.stderr)
        return 2
    except Exception:
        print(json.dumps({
            "ok": False,
            "error": "local plugin restore staging failed safely",
        }, ensure_ascii=False), file=sys.stderr)
        return 2

    print(json.dumps({"ok": True, "result": result}, ensure_ascii=False))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
