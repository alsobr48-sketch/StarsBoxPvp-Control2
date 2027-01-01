"""Manual, read-only MCServerHost tool entry point.

Credentials are read only from process environment (GitHub Actions Secrets
in the hosted workflow). No writes, shell execution, artifacts, or file uploads.
"""
from __future__ import annotations

import argparse
import json
import os
import sys

from .rcon_client import RconClient, RconError
from .security_gate import SafetyGate
from .sftp_client import SftpReader
from .sftp_paramiko import ParamikoSftpTransport
from .tool_orchestrator import ReadOnlyToolRouter
from .gemini_tools import GeminiReadOnlyAgent, GeminiToolError


class ReadOnlyConfigError(ValueError):
    """Safe configuration error containing setting names only."""


def _required(name: str) -> str:
    value = os.environ.get(name, "").strip()
    if not value:
        raise ReadOnlyConfigError(f"required configuration is missing: {name}")
    return value


def _port(name: str) -> int:
    raw = _required(name)
    try:
        value = int(raw)
    except ValueError:
        raise ReadOnlyConfigError(f"invalid port configuration: {name}") from None
    if not 1 <= value <= 65535:
        raise ReadOnlyConfigError(f"invalid port configuration: {name}")
    return value


def run_tool(tool: str, path: str | None = None) -> dict[str, object]:
    rcon_tools = {"server.players", "server.tps", "server.version", "server.plugins", "server.diagnostics", "server.full_diagnostics"}
    sftp_tools = {"server.latest_log_diagnostics", "server.plugin_files", "server.read_file", "server.bedrock_java_diagnostics", "server.java_warning_diagnostics", "server.plugin_inventory", "server.full_diagnostics"}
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
            required_sftp = (
                "MC_SFTP_HOST",
                "MC_SFTP_PORT",
                "MC_SFTP_USERNAME",
                "MC_SFTP_HOST_KEY_SHA256",
                "MC_SFTP_PASSWORD",
            )
            missing_sftp = [
                name for name in required_sftp if not os.environ.get(name, "").strip()
            ]
            if missing_sftp:
                raise ReadOnlyConfigError(
                    "missing required SFTP configuration: " + ", ".join(missing_sftp)
                )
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
    if not (os.environ.get("GEMINI_API_KEY", "").strip() or os.environ.get("GEMINI_API_KEY_FILE", "").strip()):
        raise ValueError("GEMINI_API_KEY or GEMINI_API_KEY_FILE must be configured.")
    rcon = None
    sftp_transport = None
    try:
        rcon_names = ("MC_RCON_HOST", "MC_RCON_PORT", "MC_RCON_PASSWORD")
        rcon_values = [os.environ.get(name, "").strip() for name in rcon_names]
        if rcon_values[2] and not all(rcon_values):
            raise ValueError("RCON configuration is incomplete.")
        if rcon_values[2]:
            rcon = RconClient(rcon_values[0], _port("MC_RCON_PORT"), rcon_values[2], timeout=10)
            rcon.connect()

        sftp_names = ("MC_SFTP_HOST", "MC_SFTP_PORT", "MC_SFTP_USERNAME",
                      "MC_SFTP_HOST_KEY_SHA256", "MC_SFTP_PASSWORD")
        sftp_values = [os.environ.get(name, "").strip() for name in sftp_names]
        if sftp_values[4] and not all(sftp_values):
            raise ValueError("SFTP configuration is incomplete.")
        sftp_reader = None
        if sftp_values[4]:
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
        agent = GeminiReadOnlyAgent(router)
        return agent.ask(question)
    finally:
        if rcon is not None:
            rcon.close()
        if sftp_transport is not None:
            sftp_transport.close()


def run_gemini_health_check() -> dict[str, object]:
    """Verify Gemini API access and function-calling without connecting to MCServerHost."""
    if not (os.environ.get("GEMINI_API_KEY", "").strip()
            or os.environ.get("GEMINI_API_KEY_FILE", "").strip()):
        raise ValueError("GEMINI_API_KEY or GEMINI_API_KEY_FILE must be configured.")
    router = ReadOnlyToolRouter(gate=SafetyGate())
    agent = GeminiReadOnlyAgent(router)
    result = agent.ask(
        "For this connectivity test, call get_server_status exactly once. "
        "Then report that the Gemini API and read-only function-calling test completed. "
        "Do not attempt to access a Minecraft server."
    )
    successful_calls = [
        call for call in result.get("tool_calls", [])
        if call.get("function") == "get_server_status" and call.get("ok") is True
    ]
    if not successful_calls:
        raise GeminiToolError(
            "Gemini API responded but the read-only function-calling test did not complete."
        )
    return {
        "provider": result.get("provider"),
        "model": result.get("model"),
        "mode": result.get("mode"),
        "api_reachable": True,
        "function_calling_verified": True,
        "server_connections_used": False,
        "tool_calls": result.get("tool_calls", []),
        "answer": result.get("answer", ""),
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Run one read-only StarsBoxPvp tool or ask Gemini.")
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument("--tool", choices=[
        "server.players", "server.tps", "server.version", "server.plugins", "server.diagnostics",
        "server.latest_log_diagnostics", "server.plugin_files", "server.read_file",
        "server.bedrock_java_diagnostics", "server.java_warning_diagnostics",
        "server.full_diagnostics", "server.plugin_inventory",
    ])
    mode.add_argument("--ask", default=None, help="Natural-language question for the read-only Gemini agent.")
    mode.add_argument("--gemini-health-check", action="store_true",
                      help="Verify Gemini API and read-only function calling without server access.")
    parser.add_argument("--path", default=None, help="Required only for server.read_file.")
    args = parser.parse_args(argv)
    if args.ask is not None and args.path is not None:
        parser.error("--path cannot be combined with --ask")
    if args.tool == "server.read_file" and args.path is None:
        parser.error("--path is required with server.read_file")
    if args.tool is not None and args.tool != "server.read_file" and args.path is not None:
        parser.error("--path is accepted only with server.read_file")
    try:
        if args.gemini_health_check:
            result = run_gemini_health_check()
        elif args.ask is not None:
            result = run_question(args.ask)
        else:
            result = run_tool(args.tool, args.path)
    except Exception as exc:
        # GeminiToolError messages are deliberately sanitized in gemini_tools.py:
        # they contain only safe status/category details, never response bodies
        # or credentials. Other exception text remains suppressed.
        error = {"ok": False, "error_type": type(exc).__name__}
        # RconError messages are explicitly credential-free; GeminiToolError
        # messages expose only sanitized HTTP/status categories, never bodies.
        if isinstance(exc, (RconError, GeminiToolError, ReadOnlyConfigError)):
            error["error"] = str(exc)
        print(json.dumps(error, ensure_ascii=False), file=sys.stderr)
        return 2
    print(json.dumps({"ok": True, "result": result}, ensure_ascii=False))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
