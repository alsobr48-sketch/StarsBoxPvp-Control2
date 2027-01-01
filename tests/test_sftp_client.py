import base64
import hashlib
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from starsboxpvp.security_gate import PermissionLevel, SafetyGate  # noqa: E402
from starsboxpvp.sftp_client import (  # noqa: E402
    SftpEntry,
    SftpError,
    SftpGateError,
    SftpReader,
    SftpWriter,
    host_key_fingerprint_sha256,
    validate_fingerprint_format,
    verify_host_key_fingerprint,
)
from starsboxpvp.sftp_paramiko import ParamikoSftpTransport  # noqa: E402


class FakeTransport:
    def __init__(self, files=None, dirs=None, failures_before_success=0, symlinks=None):
        self.files = files or {}
        self.dirs = dirs or {}
        self.symlinks = set(symlinks or ())
        self.failures = failures_before_success
        self.calls = 0

    def _maybe_fail(self):
        self.calls += 1
        if self.failures > 0:
            self.failures -= 1
            raise OSError("transient failure mentioning internal-host:2222")

    def read_bytes(self, path, max_bytes):
        self._maybe_fail()
        return self.files[path]

    def list_dir(self, path):
        self._maybe_fail()
        return self.dirs[path]

    def stat(self, path):
        self._maybe_fail()
        return SftpEntry(path=path, size=len(self.files.get(path, b"")), is_directory=False)

    def lstat(self, path):
        if path in self.symlinks:
            return SftpEntry(path, is_symlink=True)
        if path in self.files:
            return SftpEntry(path, size=len(self.files[path]), is_directory=False)
        if path in self.dirs or any(name.startswith(path.rstrip("/") + "/") for name in self.files):
            return SftpEntry(path, is_directory=True)
        if any(name.startswith(path.rstrip("/") + "/") for name in self.dirs):
            return SftpEntry(path, is_directory=True)
        raise FileNotFoundError(path)

    def write_bytes(self, path, data):
        self.files[path] = data

    def close(self):
        pass


def reader_for(transport, **kwargs):
    kwargs.setdefault("sleep", lambda seconds: None)
    return SftpReader(transport, **kwargs)


class PathPolicyTests(unittest.TestCase):
    def setUp(self):
        self.transport = FakeTransport(files={
            "logs/latest.log": b"log-line",
            "plugins/AuthMe/config.yml": b"settings: true\n",
            "server.properties": b"motd=test\n",
        })
        self.reader = reader_for(self.transport)

    def test_allowed_reads(self):
        self.assertEqual(self.reader.read_file("logs/latest.log"), b"log-line")
        self.assertEqual(self.reader.read_text("plugins/AuthMe/config.yml"), "settings: true\n")
        self.assertEqual(self.reader.read_latest_log(), "log-line")
        self.assertEqual(self.reader.read_file("server.properties"), b"motd=test\n")

    def test_traversal_and_absolute_paths_rejected(self):
        bad_paths = [
            "../logs/latest.log",
            "logs/../../etc/passwd",
            "logs/../server.properties",
            "/etc/passwd",
            "~/logs/latest.log",
            "C:/windows/win.ini",
            "logs\\..\\..\\secret.txt",
            "..",
            "",
            "logs//../plugins/x.jar",
        ]
        for bad in bad_paths:
            with self.assertRaises(SftpError, msg=bad):
                self.reader.read_file(bad)

    def test_unapproved_roots_rejected(self):
        for bad in ("world/level.dat", "AuthMe/config.yml", "plugins2/x.jar", "cache/x.bin"):
            with self.assertRaises(SftpError, msg=bad):
                self.reader.read_file(bad)

    def test_symlinked_file_and_parent_directory_are_rejected(self):
        file_link = FakeTransport(
            files={"logs/latest.log": b"secret"}, symlinks={"logs/latest.log"}
        )
        with self.assertRaisesRegex(SftpError, "symbolic links"):
            reader_for(file_link).read_latest_log()

        parent_link = FakeTransport(
            files={"logs/latest.log": b"secret"}, symlinks={"logs"}
        )
        with self.assertRaisesRegex(SftpError, "symbolic links"):
            reader_for(parent_link).read_latest_log()

    def test_transport_without_lstat_fails_closed(self):
        class NoLstatTransport:
            def read_bytes(self, path, max_bytes):
                return b"unsafe"

        with self.assertRaisesRegex(SftpError, "lacks required symlink inspection"):
            reader_for(NoLstatTransport()).read_file("logs/latest.log")

    def test_nul_byte_rejected(self):
        with self.assertRaises(SftpError):
            self.reader.read_file("logs/latest\x00.log")


class ReaderBehaviourTests(unittest.TestCase):
    def test_size_cap_enforced(self):
        transport = FakeTransport(files={"logs/latest.log": b"x" * 100})
        reader = reader_for(transport, max_file_bytes=10)
        with self.assertRaises(SftpError):
            reader.read_file("logs/latest.log")

    def test_bounded_retries_then_success(self):
        transport = FakeTransport(
            files={"logs/latest.log": b"ok"}, failures_before_success=2
        )
        sleeps = []
        reader = SftpReader(transport, retries=2, backoff_seconds=0.01, sleep=sleeps.append)
        self.assertEqual(reader.read_file("logs/latest.log"), b"ok")
        self.assertEqual(transport.calls, 3)
        self.assertEqual(sleeps, [0.01, 0.02])

    def test_retries_exhausted_generic_error_no_leak(self):
        transport = FakeTransport(files={"logs/latest.log": b"ok"}, failures_before_success=99)
        reader = reader_for(transport, retries=2)
        with self.assertRaises(SftpError) as ctx:
            reader.read_file("logs/latest.log")
        self.assertNotIn("internal-host", str(ctx.exception))
        self.assertNotIn("2222", str(ctx.exception))
        self.assertEqual(transport.calls, 3)

    def test_list_plugin_jars_filters_and_caps(self):
        transport = FakeTransport(dirs={"plugins": [
            SftpEntry("Alpha.jar", 10, False),
            SftpEntry("Beta.jar", 20, False),
            SftpEntry("notes.txt", 1, False),
            SftpEntry("subdir", None, True),
            SftpEntry("linked.jar", 10, False, is_symlink=True),
        ]})
        reader = reader_for(transport)
        jars = reader.list_plugin_jars()
        self.assertEqual([j.path for j in jars], ["Alpha.jar", "Beta.jar"])

        many = FakeTransport(dirs={"plugins": [SftpEntry(f"p{i}.jar") for i in range(10)]})
        with self.assertRaises(SftpError):
            reader_for(many, max_list_entries=5).list_directory("plugins")


class WriterGateTests(unittest.TestCase):
    def test_writer_disabled_even_with_unlocked_gate(self):
        transport = FakeTransport()
        reader = reader_for(transport)
        writer = SftpWriter(transport, reader)
        gate = SafetyGate(
            level=PermissionLevel.APPLY, enable_apply=True,
            manual_approval_id="APR-TEST-123",
        )
        with self.assertRaises(SftpGateError) as ctx:
            writer.write_file(
                "plugins/Foo/config.yml", b"x", gate=gate,
                manual_approval_id="APR-TEST-123", backup_verified=True,
                post_check="check startup log",
            )
        self.assertIn("disabled in this build", str(ctx.exception))
        self.assertEqual(transport.files, {})

    def test_writer_denied_with_default_gate(self):
        transport = FakeTransport()
        writer = SftpWriter(transport, reader_for(transport))
        with self.assertRaises(SftpGateError):
            writer.write_file(
                "plugins/Foo/config.yml", b"x", gate=SafetyGate(),
                manual_approval_id="APR-TEST-123", backup_verified=True,
                post_check="check",
            )


class HostKeyTests(unittest.TestCase):
    def test_fingerprint_matches_openssh_format(self):
        blob = b"fake-host-key-blob"
        expected = "SHA256:" + base64.b64encode(hashlib.sha256(blob).digest()).decode().rstrip("=")
        self.assertEqual(host_key_fingerprint_sha256(blob), expected)
        verify_host_key_fingerprint(blob, expected)  # no raise

    def test_rsa_sha2_blob_matches_ssh_rsa_fingerprint(self):
        import struct as _struct

        def _blob(alg: bytes) -> bytes:
            out = _struct.pack(">I", len(alg)) + alg
            for value in (65537, 12345678901234567890):
                raw = value.to_bytes((value.bit_length() + 7) // 8, "big")
                if raw[0] & 0x80:
                    raw = b"\x00" + raw
                out += _struct.pack(">I", len(raw)) + raw
            return out

        self.assertEqual(
            host_key_fingerprint_sha256(_blob(b"rsa-sha2-512")),
            host_key_fingerprint_sha256(_blob(b"ssh-rsa")),
        )
        self.assertEqual(
            host_key_fingerprint_sha256(_blob(b"rsa-sha2-256")),
            host_key_fingerprint_sha256(_blob(b"ssh-rsa")),
        )

    def test_fingerprint_mismatch_and_bad_format_rejected(self):
        with self.assertRaises(SftpError):
            verify_host_key_fingerprint(b"blob-a", host_key_fingerprint_sha256(b"blob-b"))
        with self.assertRaises(SftpError):
            validate_fingerprint_format("not-a-fingerprint")

    def test_paramiko_transport_requires_host_verification(self):
        with self.assertRaises(SftpError):
            ParamikoSftpTransport(
                host="sftp.example.invalid", port=22, username="someone",
                password="unused-value",
            )

    def test_paramiko_transport_requires_credential_source(self):
        with self.assertRaises(SftpError):
            ParamikoSftpTransport(
                host="sftp.example.invalid", port=22, username="someone",
                expected_host_key_fingerprint=host_key_fingerprint_sha256(b"k"),
            )

    def test_paramiko_transport_repr_redacts(self):
        transport = ParamikoSftpTransport(
            host="hidden-host.example", port=2222, username="hidden-user",
            password="hidden-password-value",
            expected_host_key_fingerprint=host_key_fingerprint_sha256(b"k"),
        )
        text = repr(transport)
        self.assertNotIn("hidden-host.example", text)
        self.assertNotIn("hidden-user", text)
        self.assertNotIn("hidden-password-value", text)


if __name__ == "__main__":
    unittest.main()
