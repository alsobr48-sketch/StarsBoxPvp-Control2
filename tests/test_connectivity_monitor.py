import io
import json
import socket
import sys
import tempfile
import threading
import unittest
from contextlib import redirect_stdout
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from starsboxpvp.connectivity import (  # noqa: E402
    AlertState,
    CheckHistory,
    CheckResult,
    CheckStatus,
    TargetConfig,
    build_target,
    check_tcp,
)
from starsboxpvp.monitor import run_monitor  # noqa: E402


def result(label="SFTP", status=CheckStatus.CONNECTION_REFUSED):
    return CheckResult(
        label=label,
        status=status,
        latency_ms=None,
        banner_received=None,
        checked_at="2026-01-01T00:00:00+00:00",
        message="generic",
    )


class FakeSocket:
    def __init__(self, banner=b"SSH-2.0-Fake\r\n"):
        self._banner = banner

    def __enter__(self):
        return self

    def __exit__(self, *args):
        return False

    def settimeout(self, value):
        pass

    def recv(self, count):
        return self._banner


class BuildTargetTests(unittest.TestCase):
    def test_missing_host_is_config_error(self):
        built = build_target("SFTP", {}, host_var="MC_SFTP_HOST", port_var="MC_SFTP_PORT", default_port=22)
        self.assertIsInstance(built, CheckResult)
        self.assertEqual(built.status, CheckStatus.CONFIG_ERROR)
        self.assertEqual(built.config_var, "MC_SFTP_HOST")

    def test_scheme_host_and_bad_ports_rejected(self):
        env = {"MC_SFTP_HOST": "http://example.invalid", "MC_SFTP_PORT": "22"}
        built = build_target("SFTP", env, host_var="MC_SFTP_HOST", port_var="MC_SFTP_PORT", default_port=22)
        self.assertIsInstance(built, CheckResult)
        for bad in ("abc", "0", "65536", "-1"):
            env = {"MC_SFTP_HOST": "example.invalid", "MC_SFTP_PORT": bad}
            built = build_target("SFTP", env, host_var="MC_SFTP_HOST", port_var="MC_SFTP_PORT", default_port=22)
            self.assertIsInstance(built, CheckResult, bad)

    def test_target_repr_redacts_host_and_port(self):
        env = {"MC_SFTP_HOST": "secret-host.example", "MC_SFTP_PORT": "54321"}
        built = build_target("SFTP", env, host_var="MC_SFTP_HOST", port_var="MC_SFTP_PORT", default_port=22)
        self.assertIsInstance(built, TargetConfig)
        text = repr(built)
        self.assertNotIn("secret-host.example", text)
        self.assertNotIn("54321", text)


class CheckTcpClassificationTests(unittest.TestCase):
    def setUp(self):
        self.target = TargetConfig("SFTP", "idrac-host.invalid", 22, "H", "P", True)

    def _check_with(self, connector):
        ticks = iter([100.0, 100.012])
        return check_tcp(
            self.target, timeout=2,
            connector=connector, monotonic=lambda: next(ticks, 100.012),
        )

    def test_success_with_banner_and_latency(self):
        res = self._check_with(lambda addr, timeout: FakeSocket())
        self.assertEqual(res.status, CheckStatus.OK)
        self.assertAlmostEqual(res.latency_ms, 12.0, places=3)
        self.assertTrue(res.banner_received)
        self.assertNotIn("idrac-host.invalid", res.message)

    def test_dns_failure(self):
        def boom(addr, timeout):
            raise socket.gaierror("name or service not known idrac-host.invalid:22")
        res = self._check_with(boom)
        self.assertEqual(res.status, CheckStatus.DNS_FAILURE)
        self.assertNotIn("idrac-host.invalid", res.message)

    def test_refused_timeout_and_generic_oserror(self):
        def refused(addr, timeout):
            raise ConnectionRefusedError("refused idrac-host.invalid:22")

        def timed(addr, timeout):
            raise TimeoutError("timed out")

        def other(addr, timeout):
            raise OSError("network unreachable idrac-host.invalid:22")

        self.assertEqual(self._check_with(refused).status, CheckStatus.CONNECTION_REFUSED)
        timed_res = self._check_with(timed)
        self.assertEqual(timed_res.status, CheckStatus.TIMEOUT)
        other_res = self._check_with(other)
        self.assertEqual(other_res.status, CheckStatus.UNREACHABLE)
        self.assertNotIn("idrac-host.invalid", other_res.message)
        self.assertNotIn(":22", other_res.message)


class HistoryAndAlertTests(unittest.TestCase):
    def test_history_is_bounded_and_parseable(self):
        with tempfile.TemporaryDirectory() as tmp:
            history = CheckHistory(Path(tmp) / "h.jsonl", max_bytes=250, max_records=3)
            for index in range(6):
                history.append(result(status=CheckStatus.OK))
            records = history.recent(50)
            self.assertLessEqual(len(records), 3)
            self.assertGreaterEqual(len(records), 1)
            for record in records:
                json.dumps(record)

    def test_alert_dedupe_within_cooldown(self):
        with tempfile.TemporaryDirectory() as tmp:
            alerts = AlertState(Path(tmp) / "state.json", cooldown_seconds=1800)
            failure = result(status=CheckStatus.TIMEOUT)
            self.assertTrue(alerts.record(failure, now_epoch=1000.0))
            self.assertFalse(alerts.record(failure, now_epoch=1500.0))
            self.assertTrue(alerts.record(failure, now_epoch=3000.0))
            changed = result(status=CheckStatus.CONNECTION_REFUSED)
            self.assertTrue(alerts.record(changed, now_epoch=3100.0))
            ok = result(status=CheckStatus.OK)
            self.assertFalse(alerts.record(ok, now_epoch=3200.0))
            self.assertTrue(alerts.record(changed, now_epoch=3300.0))


class MonitorCliTests(unittest.TestCase):
    def test_scheduled_mode_refuses_without_explicit_true(self):
        with tempfile.TemporaryDirectory() as tmp:
            history_path = Path(tmp) / "history.jsonl"
            out = io.StringIO()
            with redirect_stdout(out):
                code = run_monitor(
                    scheduled=True,
                    env={"ENABLE_SCHEDULED_CHECKS": "false", "TEST_TARGET": "both"},
                    history_path=history_path,
                    state_path=Path(tmp) / "state.json",
                )
            self.assertEqual(code, 0)
            self.assertIn("disabled", out.getvalue())
            self.assertFalse(history_path.exists())

    def test_manual_missing_config_returns_1_and_records(self):
        with tempfile.TemporaryDirectory() as tmp:
            history_path = Path(tmp) / "history.jsonl"
            out = io.StringIO()
            with redirect_stdout(out):
                code = run_monitor(
                    target="both",
                    env={},
                    history_path=history_path,
                    state_path=Path(tmp) / "state.json",
                )
            self.assertEqual(code, 1)
            records = CheckHistory(history_path).recent(10)
            self.assertEqual(len(records), 2)
            self.assertTrue(all(r["status"] == "CONFIG_ERROR" for r in records))

    def test_manual_local_listeners_succeed_without_leaking(self):
        def serve_once(banner=None):
            srv = socket.socket()
            srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            srv.bind(("127.0.0.1", 0))
            srv.listen(1)
            srv.settimeout(15)
            port = srv.getsockname()[1]

            def run():
                try:
                    conn, _ = srv.accept()
                    with conn:
                        if banner:
                            conn.sendall(banner)
                except OSError:
                    pass
                finally:
                    srv.close()

            threading.Thread(target=run, daemon=True).start()
            return port

        sftp_port = serve_once(b"SSH-2.0-MockBanner\r\n")
        rcon_port = serve_once(None)
        with tempfile.TemporaryDirectory() as tmp:
            out = io.StringIO()
            env = {
                "MC_SFTP_HOST": "127.0.0.1", "MC_SFTP_PORT": str(sftp_port),
                "MC_RCON_HOST": "127.0.0.1", "MC_RCON_PORT": str(rcon_port),
            }
            with redirect_stdout(out):
                code = run_monitor(
                    target="both", timeout=5, env=env,
                    history_path=Path(tmp) / "h.jsonl",
                    state_path=Path(tmp) / "s.json",
                )
            self.assertEqual(code, 0)
            text = out.getvalue()
            self.assertNotIn("127.0.0.1", text)
            self.assertNotIn("MockBanner", text)


if __name__ == "__main__":
    unittest.main()
