import os
import socket
import subprocess
import sys
import threading
import unittest
from pathlib import Path

REPO = Path(__file__).resolve().parents[1]
SCRIPT = REPO / "scripts" / "phase1" / "test_connectivity.py"


def run_script(env):
    return subprocess.run(
        [sys.executable, str(SCRIPT)],
        cwd=REPO,
        env=env,
        capture_output=True,
        text=True,
        timeout=30,
    )


def listener(banner=None):
    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind(("127.0.0.1", 0))
    srv.listen(5)
    srv.settimeout(20)
    port = srv.getsockname()[1]

    def serve():
        try:
            while True:
                conn, _ = srv.accept()
                with conn:
                    if banner:
                        conn.sendall(banner)
        except (socket.timeout, OSError):
            pass
        finally:
            srv.close()

    threading.Thread(target=serve, daemon=True).start()
    return port


class Phase1ScriptTests(unittest.TestCase):
    def test_missing_variables_fail_without_values(self):
        result = run_script({"PATH": os.environ.get("PATH", ""), "TEST_TARGET": "both"})
        self.assertEqual(result.returncode, 1)
        self.assertIn("MC_SFTP_HOST", result.stdout)
        self.assertIn("MC_RCON_HOST", result.stdout)

    def test_open_local_ports_succeed_and_leak_nothing(self):
        sftp_port = listener(b"SSH-2.0-LocalBanner\r\n")
        rcon_port = listener(None)
        summary = REPO / ".tmp-phase1-summary.md"
        env = {
            "PATH": os.environ.get("PATH", ""),
            "TEST_TARGET": "both",
            "CONNECT_TIMEOUT": "5",
            "MC_SFTP_HOST": "127.0.0.1",
            "MC_SFTP_PORT": str(sftp_port),
            "MC_RCON_HOST": "127.0.0.1",
            "MC_RCON_PORT": str(rcon_port),
            "GITHUB_STEP_SUMMARY": str(summary),
        }
        try:
            result = run_script(env)
            self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
            self.assertIn("[SFTP] ✓", result.stdout)
            self.assertIn("[RCON] ✓", result.stdout)
            self.assertNotIn("127.0.0.1", result.stdout)
            self.assertNotIn(str(sftp_port), result.stdout)
            self.assertNotIn(str(rcon_port), result.stdout)
            self.assertNotIn("LocalBanner", result.stdout)
            summary_text = summary.read_text(encoding="utf-8")
            self.assertNotIn("127.0.0.1", summary_text)
        finally:
            summary.unlink(missing_ok=True)

    def test_closed_port_fails_and_rcon_only_skips_sftp(self):
        probe = socket.socket()
        probe.bind(("127.0.0.1", 0))
        closed_port = probe.getsockname()[1]
        probe.close()
        env = {
            "PATH": os.environ.get("PATH", ""),
            "TEST_TARGET": "rcon_only",
            "CONNECT_TIMEOUT": "3",
            "MC_RCON_HOST": "127.0.0.1",
            "MC_RCON_PORT": str(closed_port),
        }
        result = run_script(env)
        self.assertEqual(result.returncode, 1)
        self.assertIn("[RCON] ✗", result.stdout)
        self.assertNotIn("[SFTP]", result.stdout)
        self.assertNotIn("127.0.0.1", result.stdout)


if __name__ == "__main__":
    unittest.main()
