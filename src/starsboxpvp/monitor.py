"""Connectivity monitor CLI (manual and scheduled modes).

Scheduled mode is doubly gated: the workflow checks the
``ENABLE_SCHEDULED_CHECKS`` repository variable, and this CLI refuses
to connect unless that variable is exactly ``true`` when invoked
with ``--scheduled``. Manual mode is an explicit operator action.
"""

from __future__ import annotations

import argparse
import os
import sys
from pathlib import Path

from .connectivity import (
    AlertState,
    CheckHistory,
    CheckResult,
    check_tcp,
    summarize,
    targets_from_env,
    write_github_summary,
)

_TARGET_MAP = {
    "both": ["sftp", "rcon"],
    "sftp_only": ["sftp"],
    "rcon_only": ["rcon"],
}


def run_monitor(
    *,
    target: str = "both",
    timeout: float = 10.0,
    scheduled: bool = False,
    env: dict[str, str] | None = None,
    history_path: Path | None = None,
    state_path: Path | None = None,
    cooldown_seconds: float = 1800.0,
) -> int:
    source = os.environ if env is None else env

    if scheduled and str(source.get("ENABLE_SCHEDULED_CHECKS", "")).strip().lower() != "true":
        message = (
            "Scheduled checks are disabled (ENABLE_SCHEDULED_CHECKS is not 'true'). "
            "Skipped; no connection was attempted."
        )
        print(message)
        write_github_summary(f"## StarsBoxPvp — connectivity monitor\n\n- {message}\n", source)
        return 0

    names = _TARGET_MAP.get(target)
    if names is None:
        print("[CONFIG] Unknown target; expected both, sftp_only, or rcon_only.")
        return 2

    targets, config_errors = targets_from_env(names, source)

    history = CheckHistory(
        history_path or Path(source.get("MONITOR_HISTORY_PATH", "logs/connectivity-history.jsonl"))
    )
    alerts = AlertState(
        state_path or Path(source.get("MONITOR_STATE_PATH", "logs/connectivity-alert-state.json")),
        cooldown_seconds=cooldown_seconds,
    )

    results: list[CheckResult] = list(config_errors)
    for target_cfg in targets:
        results.append(check_tcp(target_cfg, timeout=timeout))

    print("StarsBoxPvp — connectivity monitor (TCP reachability only)")
    print("")

    exit_code = 0
    ordered: list[CheckResult] = []
    # Preserve requested order (sftp before rcon) in the output.
    by_label = {r.label: r for r in results}
    for name in names:
        label = "SFTP" if name == "sftp" else "RCON"
        result = by_label[label]
        ordered.append(result)
        mark = "✓" if result.ok else "✗"
        alert = alerts.record(result)
        suffix = " [تنبيه جديد]" if alert else (" [تم كبت تنبيه مكرر]" if not result.ok else "")
        print(f"[{result.label}] {mark} {result.status.value}: {result.message}{suffix}")
        history.append(result)
        if not result.ok:
            exit_code = 1

    write_github_summary(summarize(ordered), source)
    return exit_code


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="starsboxpvp-monitor",
        description="StarsBoxPvp TCP connectivity monitor (no login, no commands).",
    )
    parser.add_argument(
        "--target", choices=sorted(_TARGET_MAP), default=None,
        help="Default: $TEST_TARGET or 'both'.",
    )
    parser.add_argument("--timeout", type=float, default=None, help="Seconds, 1..30 (default 10).")
    parser.add_argument(
        "--scheduled", action="store_true",
        help="Require ENABLE_SCHEDULED_CHECKS=true before connecting.",
    )
    parser.add_argument("--history", default=None, help="Bounded JSONL history path.")
    parser.add_argument("--state", default=None, help="Alert-state JSON path.")
    args = parser.parse_args(argv)

    env = dict(os.environ)
    target = args.target or env.get("TEST_TARGET", "both").strip().lower() or "both"
    raw_timeout = args.timeout
    if raw_timeout is None:
        try:
            raw_timeout = float(env.get("CONNECT_TIMEOUT", "10"))
        except ValueError:
            raw_timeout = 10.0
    timeout = min(max(raw_timeout, 1.0), 30.0)
    return run_monitor(
        target=target,
        timeout=timeout,
        scheduled=args.scheduled,
        env=env,
        history_path=Path(args.history) if args.history else None,
        state_path=Path(args.state) if args.state else None,
    )


if __name__ == "__main__":
    sys.exit(main())
