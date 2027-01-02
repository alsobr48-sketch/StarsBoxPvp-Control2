#!/usr/bin/env python3
"""Pinned, non-destructive StarsBoxPvp live plugin deployment.

Only these objects are changed:
- ten explicitly pinned third-party plugin JARs already present at exact names;
- AuthMe config.yml (four narrowly scoped security settings);
- one Geyser Bedrock pack and one Geyser custom mapping.

StarsBoxPvp.jar, Geyser, Floodgate, StarsGuardAI, worlds, databases, player data,
server.properties and logs are never written. A targeted AES-256-GCM rollback
container is prepared and verified before any remote write.
"""
from __future__ import annotations

import argparse
import base64
import hashlib
import io
import json
import os
import re
import secrets
import stat
import sys
import urllib.parse
import urllib.request
import zipfile
from pathlib import Path, PurePosixPath
from typing import Any

import yaml
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from starsboxpvp.sftp_paramiko import ParamikoSftpTransport

ROOT = Path(__file__).resolve().parents[2]
ASSET_DIR = ROOT / "deployment" / "assets"
PIN_FILE = ROOT / "deployment" / "modrinth-pinned.json"
PLUGIN_ONLY_HASH = "725bce11063eae9f2e640ded691d7858a08664132ad707db9514d0e74d47a2b4"
TARGET_JARS = (
    "AuthMe-6.1.0-Paper.jar",
    "FloodPass-1.0.6.jar",
    "LuckPerms-Bukkit-5.5.95.jar",
    "ViaBackwards.jar",
    "ViaRewind-4.2.1.jar",
    "ViaVersion.jar",
    "grimac-bukkit-2.3.74.jar",
    "packetevents-spigot-2.15.1.jar",
    "worldedit-bukkit-7.3.19.jar",
    "worldguard-bukkit-7.0.15.jar",
)
RESERVED_JARS = ("StarsBoxPvp-2.2.0.jar", "Geyser-Spigot.jar", "floodgate-spigot.jar", "StarsGuardAI-1.0.1.jar")
RESOURCE_FILES = (
    "plugins/Geyser-Spigot/packs/StarsBoxPvp_Winter_Bedrock.mcpack",
    "plugins/Geyser-Spigot/custom_mappings/starsboxpvp_winter.json",
)
AUTHME_PATH = "plugins/AuthMe/config.yml"
DEPLOY_TARGET_PATHS = frozenset({*("plugins/" + name for name in TARGET_JARS), AUTHME_PATH})
MAGIC = b"STARSBOX-LIVE-PLUGIN-ROLLBACK\x01"
KEY_ENV = "STARSBOX_BACKUP_ENCRYPTION_KEY"
MAX_TARGET_FILE = 64 * 1024 * 1024
MAX_TOTAL_BACKUP = 160 * 1024 * 1024
ALLOWED_CDN = {"cdn.modrinth.com", "cdn2.modrinth.com", "cdn3.modrinth.com"}


class DeployError(RuntimeError):
    """Sanitized deployment error."""


def sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _read_local(path: Path, max_bytes: int = MAX_TARGET_FILE) -> bytes:
    if not path.is_file() or path.is_symlink():
        raise DeployError("a required deployment asset is missing or is a symlink")
    data = path.read_bytes()
    if not data or len(data) > max_bytes:
        raise DeployError("a deployment asset is empty or exceeds its safety limit")
    return data


def _validate_jar(data: bytes, expected_name: str) -> None:
    try:
        with zipfile.ZipFile(io.BytesIO(data)) as jar:
            if jar.testzip() is not None:
                raise DeployError("a plugin JAR failed its ZIP CRC check")
            names = set(jar.namelist())
            if not ({"plugin.yml", "paper-plugin.yml"} & names):
                raise DeployError("a plugin JAR has no Bukkit/Paper descriptor")
            if expected_name == "StarsBoxPvp-2.2.0.jar" and "net/starsboxpvp/core/StarsBoxPvpPlugin.class" not in names:
                raise DeployError("the existing StarsBoxPvp JAR is not the expected 2.2.0 build")
    except zipfile.BadZipFile:
        raise DeployError("a plugin JAR is not a valid ZIP/JAR") from None


def _http_get(url: str, timeout: int = 60) -> bytes:
    req = urllib.request.Request(
        url,
        headers={"User-Agent": "StarsBoxPvp-Control2/1.0 (pinned deployment)",
                 "Accept": "application/json, application/octet-stream"},
    )
    with urllib.request.urlopen(req, timeout=timeout) as response:
        final = urllib.parse.urlparse(response.geturl())
        initial = urllib.parse.urlparse(url)
        if final.scheme != "https":
            raise DeployError("a plugin download redirected away from HTTPS")
        allowed_final_hosts = ALLOWED_CDN | {"api.modrinth.com"}
        if initial.hostname not in allowed_final_hosts or final.hostname not in allowed_final_hosts:
            raise DeployError("a plugin download redirected outside the approved Modrinth HTTPS hosts")
        return response.read(MAX_TARGET_FILE + 1)


def download_pinned_plugins(stage: Path) -> dict[str, bytes]:
    try:
        pin = json.loads(PIN_FILE.read_text(encoding="utf-8"))
    except Exception:
        raise DeployError("the pinned Modrinth manifest could not be read") from None
    entries = pin.get("plugins") if isinstance(pin, dict) else None
    if not isinstance(entries, list) or len(entries) != len(TARGET_JARS):
        raise DeployError("the pinned Modrinth manifest does not contain the exact ten JARs")
    if {x.get("filename") for x in entries if isinstance(x, dict)} != set(TARGET_JARS):
        raise DeployError("the pinned Modrinth filenames differ from the live update allowlist")
    downloaded: dict[str, bytes] = {}
    total = 0
    for item in entries:
        version_id = item.get("version_id")
        filename = item.get("filename")
        source_filename = item.get("source_filename", filename)
        if (not isinstance(filename, str) or filename not in TARGET_JARS
                or not isinstance(source_filename, str) or not source_filename.lower().endswith(".jar")):
            raise DeployError("a pinned Modrinth source or destination filename is invalid")
        if not isinstance(version_id, str) or not re.fullmatch(r"[A-Za-z0-9]{8}", version_id):
            raise DeployError("a Modrinth version ID is invalid")
        details = json.loads(_http_get("https://api.modrinth.com/v2/version/" + version_id).decode("utf-8"))
        if not isinstance(details, dict) or details.get("id") != version_id:
            raise DeployError("Modrinth returned a different version than the pinned ID")
        files = details.get("files")
        matches = [f for f in (files or []) if isinstance(f, dict) and f.get("filename") == source_filename]
        if len(matches) != 1:
            raise DeployError("the pinned Modrinth source filename is not present in its exact version")
        file_info = matches[0]
        url = file_info.get("url")
        parsed = urllib.parse.urlparse(url or "")
        if parsed.scheme != "https" or parsed.hostname not in ALLOWED_CDN:
            raise DeployError("a Modrinth JAR URL is outside the approved HTTPS CDN")
        data = _http_get(url)
        expected_size = item.get("size_bytes")
        expected_sha512 = str(item.get("sha512", "")).lower()
        if len(data) != expected_size or hashlib.sha512(data).hexdigest() != expected_sha512:
            raise DeployError("a downloaded JAR failed its pinned size or SHA-512 check")
        _validate_jar(data, filename)
        total += len(data)
        if total > MAX_TOTAL_BACKUP:
            raise DeployError("the total pinned plugin download exceeds its safety limit")
        downloaded[filename] = data
        (stage / filename).write_bytes(data)
    return downloaded


def _set_yaml_value(lines: list[str], path: tuple[str, ...], value: Any) -> None:
    stack: list[tuple[int, str]] = []
    found = []
    pattern = re.compile(r"^( *)([A-Za-z0-9_.-]+)\s*:\s*(.*?)\s*$")
    scalar = yaml.safe_dump(value, default_flow_style=True, allow_unicode=True).splitlines()[0].strip()
    for i, line in enumerate(lines):
        if not line.strip() or line.lstrip().startswith("#"):
            continue
        match = pattern.match(line)
        if not match:
            continue
        indent, key, current = len(match.group(1)), match.group(2), match.group(3)
        while stack and stack[-1][0] >= indent:
            stack.pop()
        current_path = tuple(k for _, k in stack) + (key,)
        if current_path == path:
            found.append((i, indent, key, current))
        if current == "" or current.startswith("#"):
            stack.append((indent, key))
    if len(found) != 1:
        raise DeployError("AuthMe config does not contain exactly one expected security setting")
    index, indent, key, old = found[0]
    lines[index] = " " * indent + key + ": " + scalar


def patch_authme_config(original: bytes) -> bytes:
    if not 1 <= len(original) <= 64 * 1024:
        raise DeployError("AuthMe config is outside the 64 KiB safety limit")
    try:
        decoded = original.decode("utf-8")
        parsed = yaml.safe_load(decoded)
    except Exception:
        raise DeployError("AuthMe config is not valid UTF-8 YAML") from None
    try:
        settings = parsed["settings"]
        restrictions = settings["restrictions"]
        security = settings["security"]
        deny = restrictions["DenyTabCompleteBeforeLogin"]
        min_len = security["minPasswordLength"]
        max_len = security["passwordMaxLength"]
        algorithm = security["passwordHash"]
        legacy = security["legacyHashes"]
    except (KeyError, TypeError):
        raise DeployError("AuthMe config schema differs from the verified 6.1.0 layout") from None
    if type(deny) is not bool or type(min_len) is not int or type(max_len) is not int:
        raise DeployError("AuthMe security setting types are unexpected")
    if algorithm not in {"SHA256", "ARGON2ID"}:
        raise DeployError("AuthMe uses an unrecognized password hash; refusing to migrate it blindly")
    if not isinstance(legacy, list) or not all(isinstance(x, str) for x in legacy):
        raise DeployError("AuthMe legacyHashes setting is not a simple string list")
    if max_len < 1:
        raise DeployError("AuthMe password maximum is not a valid positive length")
    desired = {
        ("settings", "restrictions", "DenyTabCompleteBeforeLogin"): True,
        ("settings", "security", "minPasswordLength"): max(min_len, 10),
        ("settings", "security", "passwordMaxLength"): max(max_len, 64),
        ("settings", "security", "passwordHash"): "ARGON2ID",
        ("settings", "security", "legacyHashes"): list(dict.fromkeys([*legacy, "SHA256"])),
    }
    lines = decoded.splitlines()
    for path, value in desired.items():
        _set_yaml_value(lines, path, value)
    patched = ("\n".join(lines) + ("\n" if decoded.endswith("\n") else "")).encode("utf-8")
    try:
        after = yaml.safe_load(patched.decode("utf-8"))
        s = after["settings"]
        assert s["restrictions"]["DenyTabCompleteBeforeLogin"] is True
        assert s["security"]["minPasswordLength"] >= 10
        assert s["security"]["passwordMaxLength"] >= 64
        assert s["security"]["passwordHash"] == "ARGON2ID"
        assert "SHA256" in s["security"]["legacyHashes"]
    except Exception:
        raise DeployError("AuthMe security merge failed its post-parse validation") from None
    return patched


def _key() -> bytes:
    raw = os.environ.get(KEY_ENV, "").strip()
    try:
        key = base64.b64decode(raw, validate=True)
    except Exception:
        raise DeployError("rollback encryption secret is missing or invalid") from None
    if len(key) != 32:
        raise DeployError("rollback encryption secret must decode to 32 bytes")
    return key


def _encrypt_backup(entries: dict[str, bytes | None], destination: Path) -> dict[str, Any]:
    manifest = {"format": 1, "scope": "exact-live-deployment-target-files", "entries": []}
    buf = io.BytesIO()
    total = 0
    with zipfile.ZipFile(buf, "w", compression=zipfile.ZIP_DEFLATED, compresslevel=1) as z:
        for path, data in sorted(entries.items()):
            item = {"path": path, "present": data is not None,
                    "size": len(data) if data is not None else 0,
                    "sha256": sha256(data) if data is not None else None}
            manifest["entries"].append(item)
            if data is not None:
                total += len(data)
                if total > MAX_TOTAL_BACKUP:
                    raise DeployError("targeted rollback files exceed the 160 MiB limit")
                z.writestr(path, data)
        z.writestr("manifest.json", json.dumps(manifest, sort_keys=True, separators=(",", ":")))
    key = _key()
    nonce = secrets.token_bytes(12)
    container = MAGIC + nonce + AESGCM(key).encrypt(nonce, buf.getvalue(), MAGIC)
    if len(container) > MAX_TOTAL_BACKUP + 1024 * 1024:
        raise DeployError("encrypted rollback container exceeds the safety limit")
    # Authenticate the exact container before making it available as an artifact.
    plaintext = AESGCM(key).decrypt(nonce, container[len(MAGIC) + 12:], MAGIC)
    with zipfile.ZipFile(io.BytesIO(plaintext)) as z:
        if z.testzip() is not None:
            raise DeployError("rollback archive failed its CRC check")
        check = json.loads(z.read("manifest.json"))
        if check != manifest:
            raise DeployError("rollback manifest verification failed")
        for item in manifest["entries"]:
            if item["present"]:
                raw = z.read(item["path"])
                if len(raw) != item["size"] or sha256(raw) != item["sha256"]:
                    raise DeployError("rollback file hash verification failed")
    destination.parent.mkdir(parents=True, exist_ok=True)
    destination.write_bytes(container)
    os.chmod(destination, 0o600)
    return {"files": len(manifest["entries"]), "source_bytes": total,
            "encrypted_bytes": len(container), "sha256": sha256(container)}
