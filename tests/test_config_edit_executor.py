from __future__ import annotations

import base64
import hashlib
import sys
import unittest
from datetime import datetime, timezone
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from starsboxpvp.config_edit_executor import (
    ConfigApplyError,
    ConfigRollbackError,
    apply_config_edit,
    decrypt_config_rollback_container,
    prepare_config_edit,
    rollback_config_edit,
)
from starsboxpvp.config_edit_proposals import build_config_edit_proposal
from starsboxpvp.sftp_client import SftpEntry, SftpWriter

NOW = datetime(2027, 1, 2, 10, 0, tzinfo=timezone.utc)
PATH = "plugins/StarsBoxPvp/config.yml"
ORIGINAL = b"combat:\n  cooldown: 4\n  enabled: true\n"
KEY = base64.b64encode(b"K" * 32).decode("ascii")


class MemorySftp:
    def __init__(self, content: bytes = ORIGINAL) -> None:
        self.files = {PATH: content}
        self.directories = {"plugins", "plugins/StarsBoxPvp"}
        self.atomic_calls: list[dict[str, str]] = []
        self.fail_after_apply_once = False

    def lstat(self, path: str) -> SftpEntry:
        if path in self.directories:
            return SftpEntry(path, size=0, is_directory=True)
        if path in self.files:
            return SftpEntry(path, size=len(self.files[path]), is_directory=False)
        raise FileNotFoundError(path)

    def stat(self, path: str) -> SftpEntry:
        return self.lstat(path)

    def read_bytes(self, path: str, max_bytes: int) -> bytes:
        data = self.files[path]
        if len(data) > max_bytes:
            raise OSError("file too large")
        return data

    def list_dir(self, path: str) -> list[SftpEntry]:
        return []

    def write_bytes(self, path: str, data: bytes) -> None:
        raise AssertionError("general SFTP write API must not be used")

    def atomic_replace_config(
        self,
        path: str,
        data: bytes,
        *,
        expected_current_sha256: str,
        expected_new_sha256: str,
        manual_approval_id: str,
        backup_verified: bool,
        confirmation: bool,
        operation: str,
    ) -> dict[str, str]:
        self.assertions = (
            manual_approval_id.startswith("APR-"),
            backup_verified is True,
            confirmation is True,
        )
        current = self.files[path]
        if hashlib.sha256(current).hexdigest() != expected_current_sha256:
            raise RuntimeError("precondition mismatch")
        if hashlib.sha256(data).hexdigest() != expected_new_sha256:
            raise RuntimeError("content mismatch")
        self.atomic_calls.append({"operation": operation, "path": path})
        self.files[path] = data
        if operation == "apply_edit" and self.fail_after_apply_once:
            self.fail_after_apply_once = False
            raise RuntimeError("simulated failure after atomic rename")
        return {"path": path, "written_sha256": expected_new_sha256}

    def close(self) -> None:
        pass


class ConfigEditExecutorTests(unittest.TestCase):
    def setUp(self) -> None:
        self.transport = MemorySftp()
        self.proposal = build_config_edit_proposal(
            PATH, ORIGINAL, "combat.cooldown", 6, now=NOW
        )
        self.digest = self.proposal["approval_digest"]
        self.approval_id = self.proposal["approval_id"]

    def prepare(self) -> bytes:
        return prepare_config_edit(
            self.transport, self.proposal,
            typed_digest=self.digest,
            typed_approval_id=self.approval_id,
            encryption_key=KEY,
            now=NOW,
        )

    def apply(self, container: bytes) -> dict:
        return apply_config_edit(
            self.transport, self.proposal, container,
            typed_digest=self.digest,
            typed_approval_id=self.approval_id,
            encryption_key=KEY,
            confirm_apply=True,
            now=NOW,
        )

    def test_prepare_creates_encrypted_file_backup_without_writing(self):
        container = self.prepare()
        self.assertNotIn(ORIGINAL, container)
        decoded = decrypt_config_rollback_container(container, KEY)
        self.assertEqual(decoded["path"], PATH)
        self.assertEqual(decoded["original_content"], ORIGINAL)
        self.assertEqual(decoded["proposal_id"], self.proposal["proposal_id"])
        self.assertEqual(self.transport.files[PATH], ORIGINAL)
        self.assertEqual(self.transport.atomic_calls, [])

    def test_apply_changes_one_file_and_verifies_exact_hash(self):
        container = self.prepare()
        result = self.apply(container)
        self.assertEqual(result["status"], "applied_and_verified")
        self.assertEqual(
            hashlib.sha256(self.transport.files[PATH]).hexdigest(),
            self.proposal["proposed_sha256"],
        )
        self.assertEqual(len(self.transport.atomic_calls), 1)
        self.assertEqual(self.transport.atomic_calls[0]["operation"], "apply_edit")
        self.assertEqual(SftpWriter.SERVER_WRITES_ENABLED, False)

    def test_changed_file_after_preparation_is_never_overwritten(self):
        container = self.prepare()
        self.transport.files[PATH] = b"combat:\n  cooldown: 99\n  enabled: true\n"
        with self.assertRaises(ConfigApplyError):
            self.apply(container)
        self.assertEqual(self.transport.files[PATH], b"combat:\n  cooldown: 99\n  enabled: true\n")
        self.assertEqual(self.transport.atomic_calls, [])

    def test_atomic_apply_failure_after_rename_triggers_verified_rollback(self):
        container = self.prepare()
        self.transport.fail_after_apply_once = True
        with self.assertRaisesRegex(ConfigApplyError, "automatically restored"):
            self.apply(container)
        self.assertEqual(self.transport.files[PATH], ORIGINAL)
        self.assertEqual(
            [call["operation"] for call in self.transport.atomic_calls],
            ["apply_edit", "restore_overwrite"],
        )

    def test_manual_rollback_restores_only_the_file_bound_to_artifact(self):
        container = self.prepare()
        self.apply(container)
        result = rollback_config_edit(
            self.transport, container,
            encryption_key=KEY,
            typed_approval_id=self.approval_id,
            confirm_rollback=True,
        )
        self.assertEqual(result["status"], "restored_and_verified")
        self.assertEqual(self.transport.files[PATH], ORIGINAL)
        self.assertEqual(self.transport.atomic_calls[-1]["operation"], "restore_overwrite")

    def test_manual_rollback_refuses_newer_unrelated_remote_content(self):
        container = self.prepare()
        self.apply(container)
        self.transport.files[PATH] = b"combat:\n  cooldown: 9\n  enabled: true\n"
        with self.assertRaises(ConfigRollbackError):
            rollback_config_edit(
                self.transport, container,
                encryption_key=KEY,
                typed_approval_id=self.approval_id,
                confirm_rollback=True,
            )
        self.assertEqual(self.transport.files[PATH], b"combat:\n  cooldown: 9\n  enabled: true\n")

    def test_rollback_requires_exact_manual_approval_id(self):
        container = self.prepare()
        self.apply(container)
        with self.assertRaises(ConfigRollbackError):
            rollback_config_edit(
                self.transport, container,
                encryption_key=KEY,
                typed_approval_id="APR-000000000000",
                confirm_rollback=True,
            )
        self.assertNotEqual(self.transport.files[PATH], ORIGINAL)

    def test_rollback_requires_explicit_confirmation(self):
        container = self.prepare()
        self.apply(container)
        with self.assertRaises(ConfigRollbackError):
            rollback_config_edit(
                self.transport, container,
                encryption_key=KEY,
                typed_approval_id=self.approval_id,
                confirm_rollback=False,
            )
        self.assertNotEqual(self.transport.files[PATH], ORIGINAL)

    def test_tampered_or_wrong_key_artifact_is_rejected(self):
        container = self.prepare()
        tampered = container[:-1] + bytes([container[-1] ^ 1])
        with self.assertRaises(ConfigRollbackError):
            decrypt_config_rollback_container(tampered, KEY)
        with self.assertRaises(ConfigRollbackError):
            decrypt_config_rollback_container(container, base64.b64encode(b"Z" * 32).decode("ascii"))

    def test_apply_requires_confirm_even_when_approval_is_valid(self):
        container = self.prepare()
        with self.assertRaises(ConfigApplyError):
            apply_config_edit(
                self.transport, self.proposal, container,
                typed_digest=self.digest,
                typed_approval_id=self.approval_id,
                encryption_key=KEY,
                confirm_apply=False,
                now=NOW,
            )
        self.assertEqual(self.transport.files[PATH], ORIGINAL)
        self.assertEqual(self.transport.atomic_calls, [])


if __name__ == "__main__":
    unittest.main()
