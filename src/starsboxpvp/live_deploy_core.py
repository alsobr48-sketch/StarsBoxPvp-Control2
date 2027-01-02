"""SFTP-side transaction and deployment planning for StarsBoxPvp."""
from __future__ import annotations

from . import live_deploy_assets as _assets

globals().update({name: getattr(_assets, name) for name in dir(_assets) if not name.startswith("__")})

def _connect_sftp():
    required = ("MC_SFTP_HOST", "MC_SFTP_PORT", "MC_SFTP_USERNAME", "MC_SFTP_PASSWORD", "MC_SFTP_HOST_KEY_SHA256")
    env = {k: os.environ.get(k, "").strip() for k in required}
    missing = [k for k, v in env.items() if not v]
    if missing:
        raise DeployError("missing SFTP settings: " + ", ".join(missing))
    try:
        port = int(env["MC_SFTP_PORT"])
    except ValueError:
        raise DeployError("SFTP port is invalid") from None
    transport = ParamikoSftpTransport(host=env["MC_SFTP_HOST"], port=port,
        username=env["MC_SFTP_USERNAME"], **{"password": env["MC_SFTP_PASSWORD"]},
        expected_host_key_fingerprint=env["MC_SFTP_HOST_KEY_SHA256"], timeout=20)
    transport.connect()
    return transport, transport._require_sftp()


def _check_path(sftp, path: str, must_exist: bool = True) -> tuple[bool, int | None]:
    pure = PurePosixPath(path)
    if pure.is_absolute() or ".." in pure.parts or not pure.parts or pure.parts[0] != "plugins":
        raise DeployError("deployment path failed its allowlist check")
    current = PurePosixPath()
    for i, part in enumerate(pure.parts):
        current = current / part
        p = current.as_posix()
        try:
            attrs = sftp.lstat(p)
        except OSError:
            if i == len(pure.parts) - 1 and not must_exist:
                return False, None
            raise DeployError("a required remote path or parent directory is missing") from None
        mode = getattr(attrs, "st_mode", None)
        if not isinstance(mode, int) or stat.S_ISLNK(mode):
            raise DeployError("a deployment path contains a symbolic link or invalid metadata")
        if i < len(pure.parts) - 1 and not stat.S_ISDIR(mode):
            raise DeployError("a deployment parent is not a directory")
        if i == len(pure.parts) - 1:
            if stat.S_ISDIR(mode) or not stat.S_ISREG(mode):
                raise DeployError("a deployment target is not a regular file")
            return True, getattr(attrs, "st_mode", None)
    raise DeployError("remote path check did not complete")


def _read_remote(sftp, path: str, present: bool) -> bytes | None:
    if not present:
        return None
    _check_path(sftp, path, True)
    with sftp.open(path, "rb") as handle:
        data = handle.read(MAX_TARGET_FILE + 1)
    if len(data) > MAX_TARGET_FILE:
        raise DeployError("a remote target exceeds the file-size limit")
    return data


def _atomic_write(sftp, path: str, data: bytes, expected_old: bytes | None) -> None:
    phase = "check destination"
    present, mode = _check_path(sftp, path, must_exist=expected_old is not None)
    if expected_old is None and present:
        raise DeployError("a new deployment target unexpectedly appeared during preflight")
    if expected_old is not None:
        phase = "verify original file before staging"
        with sftp.open(path, "rb") as handle:
            current = handle.read(MAX_TARGET_FILE + 1)
        if sha256(current) != sha256(expected_old):
            raise DeployError("a remote target changed after the encrypted backup was prepared")
    rename = getattr(sftp, "posix_rename", None)
    if not callable(rename):
        raise DeployError("the SFTP server lacks POSIX atomic rename; no deployment write was attempted")
    parent = PurePosixPath(path).parent.as_posix()
    temp = (PurePosixPath(parent) / (".starsbox-deploy-" + secrets.token_hex(12) + ".tmp")).as_posix()
    try:
        phase = "open sibling temporary file (exclusive write)"
        with sftp.open(temp, "wx") as handle:
            phase = "write temporary file bytes"
            handle.write(data)
            phase = "flush temporary file"
            handle.flush()
        chmod = getattr(sftp, "chmod", None)
        if mode is not None and callable(chmod):
            phase = "preserve original file permissions on temporary file"
            chmod(temp, stat.S_IMODE(mode))
        phase = "read back temporary file"
        with sftp.open(temp, "rb") as handle:
            staged = handle.read(MAX_TARGET_FILE + 1)
        if sha256(staged) != sha256(data):
            raise DeployError("temporary remote file failed its SHA-256 verification")
        # Re-check the original precondition immediately before replacing.
        phase = "re-check original file before atomic replacement"
        present_now, _ = _check_path(sftp, path, must_exist=expected_old is not None)
        if expected_old is None and present_now:
            raise DeployError("a new target appeared during staging; refusing replacement")
        if expected_old is not None:
            with sftp.open(path, "rb") as handle:
                current_now = handle.read(MAX_TARGET_FILE + 1)
            if sha256(current_now) != sha256(expected_old):
                raise DeployError("a remote target changed during staging; refusing replacement")
        phase = "POSIX atomic rename temporary file over target"
        rename(temp, path)
        phase = "verify final target after atomic rename"
        with sftp.open(path, "rb") as handle:
            verify = handle.read(MAX_TARGET_FILE + 1)
        if sha256(verify) != sha256(data):
            raise DeployError("remote deployment target failed its post-rename hash check")
    except Exception as exc:
        try:
            sftp.remove(temp)
        except Exception:
            pass
        if isinstance(exc, DeployError):
            raise
        raise DeployError(
            f"SFTP atomic write failed during '{phase}' for {path}: "
            f"{type(exc).__name__}: {str(exc)[:180]}"
        ) from None

def _asset_targets(stage: Path, downloaded: dict[str, bytes]) -> dict[str, bytes]:
    """Map the ten pinned third-party JARs to their exact live destination names."""
    if set(downloaded) != set(TARGET_JARS):
        raise DeployError("the staged plugin JAR set differs from the fixed ten-file allowlist")
    return {f"plugins/{name}": data for name, data in downloaded.items()}


def prepare(workdir: Path, backup_path: Path) -> dict[str, Any]:
    workdir.mkdir(parents=True, exist_ok=True)
    stage = workdir / "staged"
    stage.mkdir(parents=True, exist_ok=True)
    downloaded = download_pinned_plugins(stage)
    desired = _asset_targets(stage, downloaded)
    transport, sftp = _connect_sftp()
    try:
        # The existing StarsBoxPvp plugin is same-version and remains untouched.
        for directory in ("plugins",):
            attrs = sftp.lstat(directory)
            if not stat.S_ISDIR(attrs.st_mode) or stat.S_ISLNK(attrs.st_mode):
                raise DeployError("the live plugins directory is not a safe directory")
        actual_top_level_jars = {entry.filename for entry in sftp.listdir_attr("plugins")
                                 if entry.filename.lower().endswith(".jar")}
        expected_top_level_jars = set(TARGET_JARS) | set(RESERVED_JARS)
        if actual_top_level_jars != expected_top_level_jars:
            raise DeployError("live plugin JAR inventory differs from the audited 14-file layout; refusing to risk duplicate or unexpected plugins")
        preserved = {}
        for name in RESERVED_JARS:
            path = "plugins/" + name
            _check_path(sftp, path, True)
            data = _read_remote(sftp, path, True)
            if data is None:
                raise DeployError("a required reserved plugin JAR is missing")
            preserved[path] = sha256(data)
            if name == "StarsBoxPvp-2.2.0.jar" and sha256(data) != PLUGIN_ONLY_HASH:
                raise DeployError("live StarsBoxPvp-2.2.0.jar differs from the audited binary; refusing to replace it")
        existing = {}
        for path in list(desired) + [AUTHME_PATH]:
            is_present, _ = _check_path(sftp, path, must_exist=True)
            data = _read_remote(sftp, path, is_present)
            existing[path] = data
        if existing[AUTHME_PATH] is None:
            raise DeployError("AuthMe config is missing; refusing a blind configuration creation")
        patched_authme = patch_authme_config(existing[AUTHME_PATH])
        desired[AUTHME_PATH] = patched_authme
        # All ten current JAR targets must already exist; otherwise stop before writing.
        for name in TARGET_JARS:
            if existing.get("plugins/" + name) is None:
                raise DeployError("one of the ten expected live plugin JARs is missing; refusing possible duplication")
        for path, data in desired.items():
            (stage / (sha256(path.encode()) + ".bin")).write_bytes(data)
        backup_info = _encrypt_backup(existing, backup_path)
        old_hashes = {p: sha256(v) if v is not None else None for p, v in existing.items()}
        plan = {
            "files": [{"path": p, "old_sha256": old_hashes[p], "new_sha256": sha256(v), "old_present": existing[p] is not None, "new_size": len(v)}
                      for p, v in sorted(desired.items())],
            "reserved_unchanged": preserved,
            "rollback": backup_info,
            "required_restart": True,
            "restart_issued": False,
            "scope": "10 plugin JARs + AuthMe config only",
        }
        (workdir / "plan.json").write_text(json.dumps(plan, indent=2) + "\n", encoding="utf-8")
        # Store new file payloads by digest-indexed names so the apply step is deterministic.
        (workdir / "new-files.json").write_text(json.dumps({p: base64.b64encode(v).decode("ascii") for p, v in desired.items()}, separators=(",", ":")), encoding="utf-8")
        return plan
    finally:
        transport.close()


def _decrypt_backup(path: Path) -> dict[str, Any]:
    try:
        container = path.read_bytes()
    except OSError:
        raise DeployError("targeted rollback artifact is missing or unreadable") from None
    if not container.startswith(MAGIC) or len(container) < len(MAGIC) + 12 + 16 or len(container) > MAX_TOTAL_BACKUP + 1024 * 1024:
        raise DeployError("rollback artifact header or size is invalid")
    nonce_start = len(MAGIC)
    nonce = container[nonce_start:nonce_start + 12]
    try:
        raw = AESGCM(_key()).decrypt(nonce, container[nonce_start + 12:], MAGIC)
        with zipfile.ZipFile(io.BytesIO(raw)) as z:
            if z.testzip() is not None:
                raise DeployError("rollback artifact failed its CRC check")
            names = z.namelist()
            if len(names) != len(set(names)) or "manifest.json" not in names:
                raise DeployError("rollback archive structure is invalid")
            manifest = json.loads(z.read("manifest.json"))
            if (not isinstance(manifest, dict) or manifest.get("format") != 1
                    or manifest.get("scope") != "exact-live-deployment-target-files"
                    or not isinstance(manifest.get("entries"), list)):
                raise DeployError("rollback manifest format or scope is invalid")
            entries: dict[str, bytes | None] = {}
            expected_zip_names = {"manifest.json"}
            for item in manifest["entries"]:
                if not isinstance(item, dict) or set(item) != {"path", "present", "size", "sha256"}:
                    raise DeployError("rollback manifest entry is malformed")
                path_text = item.get("path")
                if not isinstance(path_text, str) or path_text not in DEPLOY_TARGET_PATHS or path_text in entries:
                    raise DeployError("rollback manifest contains an unexpected or duplicate path")
                present = item.get("present")
                if type(present) is not bool:
                    raise DeployError("rollback presence flag is invalid")
                if not present:
                    if item.get("size") != 0 or item.get("sha256") is not None:
                        raise DeployError("rollback absent-file entry is malformed")
                    data = None
                else:
                    if (type(item.get("size")) is not int or not 1 <= item["size"] <= MAX_TARGET_FILE
                            or not isinstance(item.get("sha256"), str)
                            or not re.fullmatch(r"[0-9a-f]{64}", item["sha256"])):
                        raise DeployError("rollback file metadata is invalid")
                    expected_zip_names.add(path_text)
                    data = z.read(path_text)
                    if len(data) != item["size"] or sha256(data) != item["sha256"]:
                        raise DeployError("rollback file hash verification failed")
                entries[path_text] = data
            if set(entries) != DEPLOY_TARGET_PATHS or set(names) != expected_zip_names:
                raise DeployError("rollback artifact does not cover exactly the fixed deployment scope")
            return entries
    except DeployError:
        raise
    except Exception:
        raise DeployError("rollback artifact authentication or validation failed") from None


def _remove_exact(sftp, path: str, expected_hash: str) -> None:
    """Remove only a file whose exact content still matches the deployment hash."""
    _check_path(sftp, path, must_exist=True)
    with sftp.open(path, "rb") as handle:
        current = handle.read(MAX_TARGET_FILE + 1)
    if len(current) > MAX_TARGET_FILE or sha256(current) != expected_hash:
        raise DeployError("a newly created resource changed before rollback removal")
    sftp.remove(path)
    try:
        sftp.lstat(path)
    except OSError:
        return
    raise DeployError("a rolled-back new resource still exists")


def _rollback(sftp, changed: list[tuple[str, bytes | None, bytes]]) -> list[str]:
    failures = []
    for path, old, new in reversed(changed):
        try:
            present, _ = _check_path(sftp, path, must_exist=False)
            if not present and old is None:
                continue
            if not present and old is not None:
                raise DeployError("an original file disappeared during rollback")
            now = _read_remote(sftp, path, True)
            assert now is not None
            current_hash = sha256(now)
            if old is not None and current_hash == sha256(old):
                continue
            if current_hash != sha256(new):
                raise DeployError("remote target is not the exact deployed or original content")
            if old is None:
                _remove_exact(sftp, path, sha256(new))
            else:
                _atomic_write(sftp, path, old, expected_old=new)
        except Exception:
            failures.append(path)
    return failures


def _verify_backup_binding(backup_path: Path, plan: dict[str, Any]) -> None:
    try:
        data = backup_path.read_bytes()
    except OSError:
        raise DeployError("encrypted rollback artifact is missing or unreadable") from None
    meta = plan["rollback"]
    if len(data) != meta["encrypted_bytes"] or sha256(data) != meta["sha256"]:
        raise DeployError("encrypted rollback artifact does not match the immutable deployment plan")


def _load_and_verify_plan(workdir: Path, backup: dict[str, bytes | None], *, require_payload: bool = True) -> tuple[dict[str, Any], dict[str, bytes]]:
    try:
        plan = json.loads((workdir / "plan.json").read_text(encoding="utf-8"))
        new_data = json.loads((workdir / "new-files.json").read_text(encoding="utf-8")) if require_payload else {}
    except Exception:
        raise DeployError("deployment plan or staged payload is missing or invalid") from None
    if (not isinstance(plan, dict) or plan.get("scope") != "10 plugin JARs + AuthMe config only"
            or not isinstance(plan.get("files"), list) or not isinstance(new_data, dict)):
        raise DeployError("deployment plan metadata is invalid")
    staged: dict[str, bytes] = {}
    try:
        for path, encoded in new_data.items():
            if path not in DEPLOY_TARGET_PATHS or not isinstance(encoded, str):
                raise DeployError("staged payload includes an unexpected path")
            staged[path] = base64.b64decode(encoded, validate=True)
    except (ValueError, TypeError):
        raise DeployError("staged payload encoding is invalid") from None
    if (require_payload and set(staged) != set(backup)) or set(backup) != DEPLOY_TARGET_PATHS:
        raise DeployError("staged deployment and rollback scope differ")
    plan_by_path = {}
    for item in plan["files"]:
        if not isinstance(item, dict) or item.get("path") not in DEPLOY_TARGET_PATHS or item["path"] in plan_by_path:
            raise DeployError("deployment plan contains an unexpected or duplicate target")
        plan_by_path[item["path"]] = item
    if set(plan_by_path) != DEPLOY_TARGET_PATHS:
        raise DeployError("deployment plan does not cover the exact approved target set")
    for path, old in backup.items():
        item = plan_by_path[path]
        old_digest = sha256(old) if old is not None else None
        if item.get("old_sha256") != old_digest or item.get("old_present") is not (old is not None):
            raise DeployError("deployment plan is not bound to the encrypted rollback original")
        if not isinstance(item.get("new_sha256"), str) or not re.fullmatch(r"[0-9a-f]{64}", item["new_sha256"]):
            raise DeployError("deployment plan new hash is invalid")
        if require_payload and sha256(staged[path]) != item["new_sha256"]:
            raise DeployError("staged deployment payload hash differs from the prepared plan")
    rollback_meta = plan.get("rollback")
    if (not isinstance(rollback_meta, dict) or type(rollback_meta.get("encrypted_bytes")) is not int
            or not isinstance(rollback_meta.get("sha256"), str)
            or not re.fullmatch(r"[0-9a-f]{64}", rollback_meta["sha256"])):
        raise DeployError("encrypted rollback binding in the deployment plan is invalid")
    if plan.get("reserved_unchanged") is None or not isinstance(plan["reserved_unchanged"], dict):
        raise DeployError("reserved plugin verification manifest is invalid")
    if set(plan["reserved_unchanged"]) != {"plugins/" + name for name in RESERVED_JARS}:
        raise DeployError("reserved plugin allowlist is invalid")
    if not all(isinstance(x, str) and re.fullmatch(r"[0-9a-f]{64}", x) for x in plan["reserved_unchanged"].values()):
        raise DeployError("reserved plugin hashes are invalid")
    return plan, staged
