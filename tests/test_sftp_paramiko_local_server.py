"""Loopback integration test: real Paramiko SFTP client vs a local
in-process Paramiko SSH/SFTP server rooted in a temp directory.

This validates the actual wire protocol and the pinned host-key
policy. It binds only to 127.0.0.1 and uses an ephemeral RSA host key
generated for the test run (never committed, never reused).
"""

import logging
import os
import socket
import sys
import tempfile
import threading
import unittest
from pathlib import Path, PurePosixPath

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

try:
    import paramiko
except ImportError:  # pragma: no cover
    paramiko = None  # type: ignore[assignment]

TEST_USER = "sftp-test-user"
TEST_PASSWORD = "local-sftp-mock-password"


def _map_to_root(root: Path, raw_path: str) -> Path | None:
    path = raw_path.strip()
    if path in ("", ".", "/"):
        return root
    normalized = path.lstrip("/")
    parts = [part for part in normalized.split("/") if part not in ("", ".")]
    if any(part == ".." for part in parts):
        return None
    candidate = (root / Path(*parts)).resolve()
    if not candidate.is_relative_to(root.resolve()):
        return None
    return candidate


class _FileHandle(paramiko.SFTPHandle):
    def __init__(self, path: Path, flags: int):
        super().__init__(flags)
        writable = bool(flags & (os.O_WRONLY | os.O_RDWR))
        append = bool(flags & os.O_APPEND)
        if writable:
            mode = "ab" if append else "r+b"
            if flags & os.O_CREAT and not path.exists():
                path.touch()
        else:
            mode = "rb"
        self.file = open(path, mode)
        self.filename = path.name
        # SFTPHandle's default read/write use these file-object attrs
        # with SFTP (offset, length) semantics.
        self.readfile = self.file
        if writable:
            self.writefile = self.file

    def chattr(self, attr):
        return 0

    def stat(self):
        return paramiko.SFTPAttributes.from_stat(os.fstat(self.file.fileno()))

    def close(self):
        try:
            self.file.close()
        finally:
            super().close()


class _LocalSftpInterface(paramiko.SFTPServerInterface):
    def __init__(self, server=None):  # noqa: ANN001 - paramiko passes ServerInterface
        super().__init__(server)
        self.root = Path(server.root)

    def _candidate(self, path):
        return _map_to_root(self.root, path)

    def list_folder(self, path):
        candidate = self._candidate(path)
        if candidate is None or not candidate.is_dir():
            return paramiko.SFTP_NO_SUCH_FILE
        entries = []
        for child in sorted(candidate.iterdir(), key=lambda p: p.name):
            attrs = paramiko.SFTPAttributes.from_stat(child.stat())
            attrs.filename = child.name
            entries.append(attrs)
        return entries

    def stat(self, path, *_args):
        candidate = self._candidate(path)
        if candidate is None or not candidate.exists():
            return paramiko.SFTP_NO_SUCH_FILE if candidate is not None else paramiko.SFTP_PERMISSION_DENIED
        return paramiko.SFTPAttributes.from_stat(candidate.stat())

    def lstat(self, path, *_args):
        return self.stat(path)

    def open(self, path, flags, attr):
        candidate = self._candidate(path)
        if candidate is None:
            return paramiko.SFTP_PERMISSION_DENIED
        try:
            return _FileHandle(candidate, flags)
        except FileNotFoundError:
            return paramiko.SFTP_NO_SUCH_FILE
        except OSError:
            return paramiko.SFTP_PERMISSION_DENIED

    def realpath(self, path):
        candidate = self._candidate(path)
        if candidate is None:
            return paramiko.SFTP_PERMISSION_DENIED
        return candidate.relative_to(self.root.resolve()).as_posix() or "."


class _LocalServer(paramiko.ServerInterface):
    def __init__(self, root: Path):
        self.root = root

    def check_auth_password(self, username, password):
        if username == TEST_USER and password == TEST_PASSWORD:
            return paramiko.AUTH_SUCCESSFUL
        return paramiko.AUTH_FAILED

    def get_allowed_auths(self, username):
        return "password"

    def check_channel_request(self, kind, chanid):
        if kind == "session":
            return paramiko.OPEN_SUCCEEDED
        return paramiko.OPEN_FAILED_ADMINISTRATIVELY_PROHIBITED


@unittest.skipIf(paramiko is None, "paramiko not installed")
class ParamikoLocalServerTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        logging.getLogger("paramiko.transport").setLevel(logging.CRITICAL)
        cls._tmp = tempfile.TemporaryDirectory()
        cls.root = Path(cls._tmp.name)
        (cls.root / "logs").mkdir()
        (cls.root / "logs" / "latest.log").write_text("local mock log line\n", encoding="utf-8")
        (cls.root / "plugins").mkdir()
        (cls.root / "plugins" / "Alpha.jar").write_bytes(b"jar-alpha")
        (cls.root / "plugins" / "notes.txt").write_text("note", encoding="utf-8")

        cls.host_key = paramiko.RSAKey.generate(2048)
        from starsboxpvp.sftp_client import host_key_fingerprint_sha256

        cls.fingerprint = host_key_fingerprint_sha256(cls.host_key.asbytes())

        cls.sock = socket.socket()
        cls.sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        cls.sock.bind(("127.0.0.1", 0))
        cls.sock.listen(5)
        cls.sock.settimeout(30)
        cls.port = cls.sock.getsockname()[1]
        cls._thread = threading.Thread(target=cls._accept_loop, daemon=True)
        cls._thread.start()

    @classmethod
    def tearDownClass(cls):
        cls.sock.close()
        cls._tmp.cleanup()

    @classmethod
    def _accept_loop(cls):
        while True:
            try:
                conn, _addr = cls.sock.accept()
            except OSError:
                return

            def handle(c=conn):
                transport = paramiko.Transport(c)
                transport.add_server_key(cls.host_key)
                transport.set_subsystem_handler(
                    "sftp", paramiko.SFTPServer, sftp_si=_LocalSftpInterface
                )
                try:
                    transport.start_server(server=_LocalServer(cls.root))
                    # start_server returns after key exchange, before auth;
                    # keep the transport alive until the client disconnects.
                    while transport.is_active():
                        import time as _time

                        _time.sleep(0.05)
                except Exception:
                    pass
                finally:
                    transport.close()

            threading.Thread(target=handle, daemon=True).start()

    def _transport(self, fingerprint=None, password=TEST_PASSWORD):
        from starsboxpvp.sftp_paramiko import ParamikoSftpTransport

        return ParamikoSftpTransport(
            host="127.0.0.1",
            port=self.port,
            username=TEST_USER,
            password=password,
            expected_host_key_fingerprint=fingerprint or self.fingerprint,
            timeout=10.0,
        )

    def test_real_sftp_read_list_stat(self):
        from starsboxpvp.sftp_client import SftpReader

        transport = self._transport()
        try:
            transport.connect()
            reader = SftpReader(transport, sleep=lambda seconds: None)
            self.assertEqual(reader.read_latest_log(), "local mock log line\n")
            jars = [entry.path for entry in reader.list_plugin_jars()]
            self.assertEqual(jars, ["Alpha.jar"])
            info = reader.stat("logs/latest.log")
            self.assertEqual(info.path, "logs/latest.log")
            self.assertEqual(info.size, len("local mock log line\n"))
        finally:
            transport.close()

    def test_wrong_pinned_fingerprint_rejected(self):
        from starsboxpvp.sftp_client import SftpError, host_key_fingerprint_sha256

        other = host_key_fingerprint_sha256(b"a-different-host-key")
        transport = self._transport(fingerprint=other)
        with self.assertRaises(SftpError):
            transport.connect()
        transport.close()

    def test_wrong_password_rejected_without_leak(self):
        from starsboxpvp.sftp_client import SftpError

        wrong = "wrong-sftp-password-value"
        transport = self._transport(password=wrong)
        with self.assertRaises(SftpError) as ctx:
            transport.connect()
        self.assertNotIn(wrong, str(ctx.exception))
        transport.close()


if __name__ == "__main__":
    unittest.main()
