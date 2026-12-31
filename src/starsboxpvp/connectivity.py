"""TCP connectivity checks with classified failure reasons.

Results never contain the host, port, or any credential: the internal
target representation redacts itself in ``repr`` and the serialized
result carries only a label, a status category, a latency, and a
generic human-readable message.
"""

from __future__ import annotations

import json
import os
import socket
import time
from dataclasses import dataclass
from datetime import datetime, timezone
from enum import Enum
from pathlib import Path
from typing import Callable


class CheckStatus(str, Enum):
    OK = "OK"
    DNS_FAILURE = "DNS_FAILURE"
    CONNECTION_REFUSED = "CONNECTION_REFUSED"
    TIMEOUT = "TIMEOUT"
    UNREACHABLE = "UNREACHABLE"
    CONFIG_ERROR = "CONFIG_ERROR"


@dataclass(frozen=True)
class TargetConfig:
    label: str
    host: str
    port: int
    host_var: str
    port_var: str
    read_banner: bool = False

    def __repr__(self) -> str:
        # Deliberately redacted: targets must be safe to log accidentally.
        return f"TargetConfig(label={self.label!r}, host=<redacted>, port=<redacted>)"


@dataclass(frozen=True)
class CheckResult:
    label: str
    status: CheckStatus
    latency_ms: float | None
    banner_received: bool | None
    checked_at: str
    message: str
    config_var: str | None = None

    @property
    def ok(self) -> bool:
        return self.status == CheckStatus.OK

    def to_dict(self) -> dict[str, object]:
        """Log-safe serialization (no connection values, by design)."""
        return {
            "label": self.label,
            "status": self.status.value,
            "ok": self.ok,
            "latency_ms": None if self.latency_ms is None else round(self.latency_ms, 3),
            "banner_received": self.banner_received,
            "checked_at": self.checked_at,
            "message": self.message,
            "config_var": self.config_var,
        }


def _now_iso() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def _config_result(label: str, message: str, var: str | None) -> CheckResult:
    return CheckResult(
        label=label,
        status=CheckStatus.CONFIG_ERROR,
        latency_ms=None,
        banner_received=None,
        checked_at=_now_iso(),
        message=message,
        config_var=var,
    )


def check_tcp(
    target: TargetConfig,
    timeout: float = 10.0,
    *,
    connector: Callable[..., object] = socket.create_connection,
    monotonic: Callable[[], float] = time.perf_counter,
    banner_wait: float = 3.0,
) -> CheckResult:
    """Run one TCP reachability check. Never sends application data.

    For SSH/SFTP targets the server greeting is read passively; nothing
    is transmitted. For RCON the socket is closed immediately.
    """
    started = monotonic()
    banner_received: bool | None = None
    try:
        with connector((target.host, target.port), timeout=timeout) as sock:
            if target.read_banner:
                banner_received = False
                try:
                    sock.settimeout(min(banner_wait, timeout))  # type: ignore[attr-defined]
                    data = sock.recv(64)  # type: ignore[attr-defined]
                    banner_received = data.startswith(b"SSH-")
                except OSError:
                    banner_received = False
    except socket.gaierror:
        return CheckResult(
            target.label, CheckStatus.DNS_FAILURE, None, None, _now_iso(),
            "DNS resolution failed for the configured host variable.",
        )
    except ConnectionRefusedError:
        return CheckResult(
            target.label, CheckStatus.CONNECTION_REFUSED, None, None, _now_iso(),
            "Connection refused: nothing is listening on the configured port, "
            "or the server/service is stopped.",
        )
    except TimeoutError:
        return CheckResult(
            target.label, CheckStatus.TIMEOUT, None, None, _now_iso(),
            "Connection timed out before the configured deadline.",
        )
    except OSError:
        # Exception text may embed host/port; it is intentionally dropped.
        return CheckResult(
            target.label, CheckStatus.UNREACHABLE, None, None, _now_iso(),
            "Network error while connecting (details intentionally omitted).",
        )

    latency_ms = (monotonic() - started) * 1000.0
    if target.read_banner:
        detail = (
            "An SSH greeting was received passively; no login data was sent."
            if banner_received
            else "No SSH greeting arrived during the short passive wait; "
                 "this alone does not mean the port is unreachable."
        )
        message = f"TCP reachable in {latency_ms:.1f} ms. {detail}"
    else:
        message = (
            f"TCP reachable in {latency_ms:.1f} ms. "
            "Socket closed immediately; no packet was sent."
        )
    return CheckResult(target.label, CheckStatus.OK, latency_ms, banner_received, _now_iso(), message)


def build_target(
    label: str,
    env: dict[str, str],
    *,
    host_var: str,
    port_var: str,
    default_port: int,
    read_banner: bool = False,
) -> TargetConfig | CheckResult:
    """Build a target from env vars, or return a CONFIG_ERROR result."""
    host = str(env.get(host_var, "")).strip()
    if not host:
        return _config_result(
            label,
            f"Configuration missing: GitHub Variable {host_var} is not set.",
            host_var,
        )
    if "://" in host or "/" in host or "\\" in host or any(c.isspace() for c in host):
        return _config_result(
            label,
            f"Configuration invalid: {host_var} must be a bare host name "
            "(no scheme, path, or whitespace).",
            host_var,
        )
    raw_port = str(env.get(port_var, "")).strip()
    if raw_port:
        try:
            port = int(raw_port)
        except ValueError:
            return _config_result(
                label,
                f"Configuration invalid: {port_var} must contain a port number only.",
                port_var,
            )
        if not 1 <= port <= 65535:
            return _config_result(
                label,
                f"Configuration invalid: {port_var} is outside the valid port range.",
                port_var,
            )
    else:
        port = default_port
    return TargetConfig(
        label=label, host=host, port=port,
        host_var=host_var, port_var=port_var, read_banner=read_banner,
    )


def targets_from_env(
    names: list[str], env: dict[str, str]
) -> tuple[list[TargetConfig], list[CheckResult]]:
    """Map logical names ('sftp'/'rcon') to env configuration."""
    specs = {
        "sftp": ("SFTP", "MC_SFTP_HOST", "MC_SFTP_PORT", 22, True),
        "rcon": ("RCON", "MC_RCON_HOST", "MC_RCON_PORT", 25575, False),
    }
    targets: list[TargetConfig] = []
    errors: list[CheckResult] = []
    for name in names:
        label, host_var, port_var, default_port, banner = specs[name]
        built = build_target(
            label, env, host_var=host_var, port_var=port_var,
            default_port=default_port, read_banner=banner,
        )
        if isinstance(built, CheckResult):
            errors.append(built)
        else:
            targets.append(built)
    return targets, errors


class CheckHistory:
    """Bounded JSONL history. Records contain no connection values."""

    def __init__(self, path: Path, max_bytes: int = 262_144, max_records: int = 500) -> None:
        self._path = path
        self._max_bytes = max_bytes
        self._max_records = max_records

    @property
    def path(self) -> Path:
        return self._path

    def append(self, result: CheckResult) -> None:
        self._path.parent.mkdir(parents=True, exist_ok=True)
        line = json.dumps(result.to_dict(), ensure_ascii=False, sort_keys=True) + "\n"
        encoded = line.encode("utf-8")
        if self._path.exists() and self._path.stat().st_size + len(encoded) > self._max_bytes:
            self._trim()
        with self._path.open("a", encoding="utf-8") as handle:
            handle.write(line)

    def _trim(self) -> None:
        try:
            lines = self._path.read_text(encoding="utf-8", errors="ignore").splitlines()
        except OSError:
            return
        keep = lines[-(self._max_records - 1):] if self._max_records > 1 else []
        tmp = self._path.with_suffix(self._path.suffix + ".tmp")
        tmp.write_text("".join(entry + "\n" for entry in keep), encoding="utf-8")
        tmp.replace(self._path)

    def recent(self, limit: int = 50) -> list[dict[str, object]]:
        if not self._path.exists():
            return []
        records: list[dict[str, object]] = []
        try:
            for raw in self._path.read_text(encoding="utf-8", errors="ignore").splitlines():
                try:
                    parsed = json.loads(raw)
                except (ValueError, TypeError):
                    continue
                if isinstance(parsed, dict):
                    records.append(parsed)
        except OSError:
            return []
        return records[-limit:] if limit > 0 else []


class AlertState:
    """Cooldown-based alert deduplication, persisted next to history."""

    def __init__(self, path: Path, cooldown_seconds: float = 1800.0) -> None:
        self._path = path
        self._cooldown = cooldown_seconds

    def record(self, result: CheckResult, *, now_epoch: float | None = None) -> bool:
        """Return True when the operator should be alerted for this result.

        Success clears the failure state. Repeated identical failures
        inside the cooldown window return False (suppressed).
        """
        now = time.time() if now_epoch is None else now_epoch
        state = self._load()
        key = result.label
        if result.ok:
            if key in state:
                del state[key]
                self._save(state)
            return False
        fingerprint = result.status.value
        previous = state.get(key)
        if (
            isinstance(previous, dict)
            and previous.get("fingerprint") == fingerprint
            and now - float(previous.get("last_alert_epoch", 0.0)) < self._cooldown
        ):
            return False
        state[key] = {"fingerprint": fingerprint, "last_alert_epoch": now}
        self._save(state)
        return True

    def _load(self) -> dict[str, object]:
        try:
            parsed = json.loads(self._path.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            return {}
        return parsed if isinstance(parsed, dict) else {}

    def _save(self, state: dict[str, object]) -> None:
        self._path.parent.mkdir(parents=True, exist_ok=True)
        self._path.write_text(json.dumps(state, sort_keys=True), encoding="utf-8")


def summarize(results: list[CheckResult]) -> str:
    lines = [
        "## StarsBoxPvp — connectivity monitor",
        "",
        "- TCP reachability only — no login attempted, no commands sent, no files changed.",
        "- Connection values are not shown by design.",
        "",
    ]
    for result in results:
        mark = "✓" if result.ok else "✗"
        lines.append(f"- [{result.label}] {mark} {result.status.value}: {result.message}")
    return "\n".join(lines) + "\n"


def write_github_summary(text: str, env: dict[str, str] | None = None) -> None:
    source = os.environ if env is None else env
    path = str(source.get("GITHUB_STEP_SUMMARY", "")).strip()
    if not path:
        return
    try:
        with open(path, "a", encoding="utf-8") as handle:
            handle.write(text)
    except OSError:
        pass
