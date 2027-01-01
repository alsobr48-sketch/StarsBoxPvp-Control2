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
from .gemini_tools import GeminiReadOnlyAgent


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



def run_question(question: str) -> dict[str, object]:
    """Run Gemini with only whichever read-only service clients are configured."""
    gemini_key = _required("GEMINI_API_KEY")
    rcon = None
    sftp_transport = None
    try:
        rcon_names = ("MC_RCON_HOST", "MC_RCON_PORT", "MC_RCON_PASSWORD")
        rcon_values = [os.environ.get(name, "").strip() for name in rcon_names]
        if any(rcon_values) and not all(rcon_values):
            raise ValueError("RCON configuration is incomplete.")
        if all(rcon_values):
            rcon = RconClient(rcon_values[0], _port("MC_RCON_PORT"), rcon_values[2], timeout=10)
            rcon.connect()

        sftp_names = ("MC_SFTP_HOST", "MC_SFTP_PORT", "MC_SFTP_USERNAME",
                      "MC_SFTP_HOST_KEY_SHA256", "MC_SFTP_PASSWORD")
        sftp_values = [os.environ.get(name, "").strip() for name in sftp_names]
        if any(sftp_values) and not all(sftp_values):
            raise ValueError("SFTP configuration is incomplete.")
        sftp_reader = None
        if all(sftp_values):
            sftp_transport = ParamikoSftpTransport(
                host=sftp_values[0], port=_port("MC_SFTP_PORT"),
                username=sftp_values[2], password=sftp_values[4],
                expected_host_key_fingerprint=sftp_values[3], timeout=10,
            )
            sftp_transport.connect()
            sftp_reader = SftpReader(sftp_transport)

        if rcon is None and sftp_reader is None:
            raise ValueError("At least one read-only server connection must be configured.")
        router = ReadOnlyToolRouter(gate=SafetyGate.from_env(), rcon=rcon, sftp=sftp_reader)
        agent = GeminiReadOnlyAgent(router, api_key=gemini_key)
        return agent.ask(question)
    finally:
        if rcon is not None:
            rcon.close()
        if sftp_transport is not None:
            sftp_transport.close()


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Run one read-only StarsBoxPvp tool or ask Gemini.")
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument("--tool", choices=[
        "server.players", "server.tps", "server.version", "server.plugins",
        "server.latest_log_diagnostics", "server.plugin_files", "server.read_file",
    ])
    mode.add_argument("--ask", default=None, help="Natural-language question for the read-only Gemini agent.")
    parser.add_argument("--path", default=None, help="Required only for server.read_file.")
    args = parser.parse_args(argv)
    if args.ask is not None and args.path is not None:
        parser.error("--path cannot be combined with --ask")
    if args.tool == "server.read_file" and args.path is None:
        parser.error("--path is required with server.read_file")
    if args.tool is not None and args.tool != "server.read_file" and args.path is not None:
        parser.error("--path is accepted only with server.read_file")
    try:
        result = run_question(args.ask) if args.ask is not None else run_tool(args.tool, args.path)
    except Exception as exc:
        # Deliberately omit exception text: network libraries may include
        # hostnames, usernames, paths, or credential-adjacent details.
        print(json.dumps({"ok": False, "error_type": type(exc).__name__}), file=sys.stderr)
        return 2
    print(json.dumps({"ok": True, "result": result}, ensure_ascii=False))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
