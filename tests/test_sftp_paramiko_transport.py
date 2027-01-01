"""Lifecycle tests for the Paramiko-backed SFTP transport."""

from __future__ import annotations

import sys
import unittest
from pathlib import Path
from unittest.mock import Mock, patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from starsboxpvp.sftp_client import SftpError
from starsboxpvp.sftp_paramiko import ParamikoSftpTransport


class ParamikoTransportLifecycleTests(unittest.TestCase):
    def test_ssh_client_is_closed_when_open_sftp_fails(self):
        client = Mock()
        client.open_sftp.side_effect = RuntimeError("do not expose this detail")
        with patch("paramiko.SSHClient", return_value=client):
            transport = ParamikoSftpTransport(
                host="sftp.example.invalid",
                port=2222,
                username="mock-user",
                password="mock-password",
                expected_host_key_fingerprint="SHA256:" + ("A" * 43),
            )
            with self.assertRaisesRegex(SftpError, "SSH/SFTP session setup failed") as caught:
                transport.connect()

        client.connect.assert_called_once()
        client.open_sftp.assert_called_once()
        client.close.assert_called_once()
        self.assertIsNone(transport._client)
        self.assertIsNone(transport._sftp)
        self.assertNotIn("do not expose this detail", str(caught.exception))


if __name__ == "__main__":
    unittest.main()
