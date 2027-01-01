"""Manual, read-only MCServerHost tool entry point.

Credentials are read only from process environment (GitHub Actions Secrets
in the hosted workflow). No writes, shell execution, artifacts, or file uploads.
"""
from __future__ import annotations

import argparse
import json
import os
import sys

from .rcon_client import RconClient
from .security_gate import SafetyGate
from .sftp_client import SftpReader
from .sftp_paramiko import ParamikoSftpTransport
from .tool_orchestrator import ReadOnlyToolRouter


def _required(name: str) -> str:
    value = os.environ.get(name, "").strip()
    if not value:
        raise ValueError(f"required configuration is missing: {name}")
    return value


def _port(name: str) -> int:
    raw = _required(name)
    try:
        value = int(raw)
    except ValueError:
        raise ValueError(f"invalid port configuration: {name}") from None
    if not 1 <= value <= 65535:
        raise ValueError(f"invalid port configuration: {name}")
    return value


def run_tool(tool: str, path: str | None = None) -> dict[str, object]:
    rcon_tools = {"server.players", "server.tps", "server.version", "server.plugins"}
    sftp_tools = {"server.latest_log_diagnostics", "server.plugin_files", "server.read_file"}
    rcon = None
    sftp_transport = None
    try:
        if tool in rcon_tools:
            rcon = RconClient(
                _required("MC_RCON_HOST"), _port("MC_RCON_PORT"),
                _required("MC_RCON_PASSWORD"), timeout=10,
            )
            rcon.connect()

        sftp_reader = None
        if tool in sftp_tools:
            sftp_transport = ParamikoSftpTransport(
                host=_required("MC_SFTP_HOST"),
                port=_port("MC_SFTP_PORT"),
                username=_required("MC_SFTP_USERNAME"),
                password=_required("MC_SFTP_PASSWORD"),
                expected_host_key_fingerprint=_required("MC_SFTP_HOST_KEY_SHA256"),
                timeout=10,
            )
            sftp_transport.connect()
            sftp_reader = SftpReader(sftp_transport)

        router = ReadOnlyToolRouter(gate=SafetyGate.from_env(), rcon=rcon, sftp=sftp_reader)
        arguments = {"path": path} if tool == "server.read_file" else {}
        return router.dispatch(tool, arguments)
    finally:
        if rcon is not None:
            rcon.close()
        if sftp_transport is not None:
            sftp_transport.close()


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Run one allowlisted read-only StarsBoxPvp tool.")
    parser.add_argument("--tool", required=True, choices=[
        "server.players", "server.tps", "server.version", "server.plugins",
        "server.latest_log_diagnostics", "server.plugin_files", "server.read_file",
    ])
    parser.add_argument("--path", default=None, help="Required only for server.read_file.")
    args = parser.parse_args(argv)
    if (args.tool == "server.read_file") != (args.path is not None):
        parser.error("--path is required only with server.read_file")
    try:
        result = run_tool(args.tool, args.path)
    except Exception as exc:
        # Deliberately omit exception text: network libraries may include
        # hostnames, usernames, paths, or credential-adjacent details.
        print(json.dumps({"ok": False, "error_type": type(exc).__name__}), file=sys.stderr)
        return 2
    print(json.dumps({"ok": True, "result": result}, ensure_ascii=False))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
