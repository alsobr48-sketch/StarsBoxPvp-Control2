"""Contract and unit tests for the non-destructive live deployment."""
from __future__ import annotations

import base64
import hashlib
import json
import os
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

import yaml

from starsboxpvp import live_deploy_assets as assets
from starsboxpvp.live_deploy_assets import (
    AUTHME_PATH,
    DEPLOY_TARGET_PATHS,
    TARGET_JARS,
    DeployError,
    _encrypt_backup,
    download_pinned_plugins,
    patch_authme_config,
)
from starsboxpvp.live_deploy_core import _decrypt_backup
from starsboxpvp.live_deploy_ops import _same_content


class LiveDeploymentContractTests(unittest.TestCase):
    def test_apply_skips_byte_identical_targets(self):
        self.assertTrue(_same_content(b"same bytes", b"same bytes"))
        self.assertFalse(_same_content(b"old bytes", b"new bytes"))
        self.assertFalse(_same_content(None, b"new bytes"))

    def test_scope_is_exactly_ten_existing_plugin_jars_and_authme_config(self):
        self.assertEqual(len(TARGET_JARS), 10)
        self.assertEqual(len(DEPLOY_TARGET_PATHS), 11)
        self.assertEqual(
            DEPLOY_TARGET_PATHS,
            {*(f"plugins/{name}" for name in TARGET_JARS), AUTHME_PATH},
        )
        for forbidden in (
            "plugins/StarsBoxPvp-2.2.0.jar",
            "plugins/Geyser-Spigot.jar",
            "plugins/floodgate-spigot.jar",
            "plugins/StarsGuardAI-1.0.1.jar",
            "plugins/Geyser-Spigot/packs/StarsBoxPvp_Winter_Bedrock.mcpack",
            "server.properties",
            "world/level.dat",
        ):
            self.assertNotIn(forbidden, DEPLOY_TARGET_PATHS)

    def test_authme_security_merge_preserves_legacy_verification(self):
        source = b"""settings:
  restrictions:
    DenyTabCompleteBeforeLogin: false
  security:
    minPasswordLength: 5
    passwordMaxLength: 30
    passwordHash: SHA256
    legacyHashes: []
"""
        result = yaml.safe_load(patch_authme_config(source))
        self.assertIs(result["settings"]["restrictions"]["DenyTabCompleteBeforeLogin"], True)
        self.assertGreaterEqual(result["settings"]["security"]["minPasswordLength"], 10)
        self.assertGreaterEqual(result["settings"]["security"]["passwordMaxLength"], 64)
        self.assertEqual(result["settings"]["security"]["passwordHash"], "ARGON2ID")
        self.assertIn("SHA256", result["settings"]["security"]["legacyHashes"])

    def test_authme_security_merge_rejects_unknown_hash_algorithms(self):
        source = b"""settings:
  restrictions:
    DenyTabCompleteBeforeLogin: false
  security:
    minPasswordLength: 5
    passwordMaxLength: 30
    passwordHash: UNKNOWN
    legacyHashes: []
"""
        with self.assertRaises(DeployError):
            patch_authme_config(source)

    def test_manifest_separates_modrinth_names_from_live_aliases(self):
        manifest = json.loads(
            (Path(__file__).resolve().parents[1] / "deployment" / "modrinth-pinned.json")
            .read_text(encoding="utf-8")
        )
        files = {item["filename"]: item for item in manifest["plugins"]}
        self.assertEqual(set(files), set(TARGET_JARS))
        self.assertEqual(files["ViaVersion.jar"]["source_filename"], "ViaVersion-5.13.2.jar")
        self.assertEqual(
            files["worldedit-bukkit-7.3.19.jar"]["source_filename"],
            "worldedit-bukkit-7.4.6.jar",
        )
        self.assertEqual(
            files["worldguard-bukkit-7.0.15.jar"]["source_filename"],
            "worldguard-bukkit-7.0.17.jar",
        )
        for item in files.values():
            self.assertEqual(len(item["sha512"]), 128)
            self.assertTrue(all(ch in "0123456789abcdef" for ch in item["sha512"]))

    def test_modrinth_upstream_filename_is_staged_under_live_alias(self):
        payload = b"mock-jar"
        version_id = "AbCd1234"
        upstream = "ViaVersion-5.13.2.jar"
        live_alias = "ViaVersion.jar"
        manifest = {
            "plugins": [{
                "filename": live_alias,
                "source_filename": upstream,
                "version_id": version_id,
                "size_bytes": len(payload),
                "sha512": hashlib.sha512(payload).hexdigest(),
            }]
        }
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            pin = root / "pinned.json"
            pin.write_text(json.dumps(manifest), encoding="utf-8")
            stage = root / "staged"
            stage.mkdir()
            def fake_get(url: str) -> bytes:
                if url.endswith("/" + version_id):
                    return json.dumps({
                        "id": version_id,
                        "files": [{
                            "filename": upstream,
                            "url": "https://cdn.modrinth.com/data/test.jar",
                        }],
                    }).encode("utf-8")
                if url == "https://cdn.modrinth.com/data/test.jar":
                    return payload
                raise AssertionError("unexpected URL")
            with patch.object(assets, "PIN_FILE", pin), \
                 patch.object(assets, "TARGET_JARS", (live_alias,)), \
                 patch.object(assets, "_http_get", side_effect=fake_get), \
                 patch.object(assets, "_validate_jar"):
                downloaded = download_pinned_plugins(stage)
            self.assertEqual(downloaded, {live_alias: payload})
            self.assertEqual((stage / live_alias).read_bytes(), payload)
            self.assertFalse((stage / upstream).exists())

    def test_encrypted_rollback_round_trips_exact_eleven_files(self):
        key = base64.b64encode(bytes(range(32))).decode("ascii")
        entries = {path: (b"original:" + path.encode("utf-8")) for path in DEPLOY_TARGET_PATHS}
        entries["plugins/AuthMe/config.yml"] = b"settings:\n  security:\n    passwordHash: SHA256\n"
        with tempfile.TemporaryDirectory() as temp, patch.dict(os.environ, {assets.KEY_ENV: key}):
            target = Path(temp) / "rollback.sbx"
            info = _encrypt_backup(entries, target)
            restored = _decrypt_backup(target)
            self.assertEqual(restored, entries)
            self.assertEqual(info["files"], 11)
            self.assertGreater(info["encrypted_bytes"], 0)

    def test_encrypted_rollback_rejects_tampering(self):
        key = base64.b64encode(bytes(range(32))).decode("ascii")
        entries = {path: b"x" for path in DEPLOY_TARGET_PATHS}
        with tempfile.TemporaryDirectory() as temp, patch.dict(os.environ, {assets.KEY_ENV: key}):
            target = Path(temp) / "rollback.sbx"
            _encrypt_backup(entries, target)
            target.write_bytes(target.read_bytes()[:-1] + bytes([target.read_bytes()[-1] ^ 1]))
            with self.assertRaises(DeployError):
                _decrypt_backup(target)

    def test_deployment_workflow_has_no_server_restart_or_world_write(self):
        workflow = (Path(__file__).resolve().parents[1]
                    / ".github" / "workflows" / "approved-live-deploy.yml").read_text(encoding="utf-8")
        self.assertIn("target_file_count", workflow)
        self.assertIn("exact 11-file rollback", workflow)
        self.assertIn("confirm_rollback", workflow)
        self.assertNotIn("server.stop", workflow)
        self.assertNotIn("server.restart", workflow)
        self.assertNotIn("world/level.dat", workflow)
        self.assertNotIn("latest.log", workflow)


if __name__ == "__main__":
    unittest.main()
