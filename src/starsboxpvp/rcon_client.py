"""Source-RCON client with a strict read-only command allowlist.

Protocol (little-endian): ``int32 size | int32 id | int32 type |
payload bytes + NUL + empty-string NUL``. Auth uses type 3, commands
type 2, a trailing empty command packet acts as an end-of-response
sentinel so multi-packet replies terminate deterministically.

Only exact, argument-free commands from :data:`ALLOWED_COMMANDS` are
accepted. Everything else — including dangerous verbs, unknown
commands, arguments, chaining characters, and control characters —
is rejected *before* any network traffic.

Paper 1.21.11 basis for the allowlist: ``list``, ``tps``, ``version``
and ``plugins`` are standard Bukkit/Paper console commands. They have
not been exercised against the production server in this mission (by
design); the local mock server verifies protocol handling instead.
"""

from __future__ import annotations

import argparse
import os
import socket
import struct
import sys
from types import TracebackType
from typing import Callable, Optional

ALLOWED_COMMANDS: frozenset[str] = frozenset({"list", "tps", "version", "plugins"})

# Explicitly denied verbs (also denied implicitly as "not allowlisted";
# listed here for documentation, tests, and operator clarity).
DENIED_COMMANDS: frozenset[str] = frozenset(
    {
        "stop", "restart", "reload", "op", "deop", "ban", "pardon", "kick",
        "kill", "clear", "execute", "tp", "teleport", "gamemode", "give",
        "setworldspawn", "save-all", "save-off", "save-on", "whitelist",
        "seed", "setblock", "fill", "clone", "data", "weather", "time",
        "difficulty", "gamerule", "effect", "enchant", "summon",
    }
)

_PACKET_AUTH = 3
_PACKET_COMMAND = 2
_PACKET_AUTH_RESPONSE = 2  # SERVERDATA_AUTH_RESPONSE
_MIN_PACKET_SIZE = 10
_MAX_PACKET_SIZE = 8192
_MAX_RESPONSE_PACKETS = 64
_MAX_RESPONSE_BYTES = 256 * 1024


class RconError(RuntimeError):
    """Base RCON error (messages never contain credentials)."""


class RconConfigError(RconError):
    """Raised for invalid connection configuration."""


class RconAuthError(RconError):
    """Raised when the server rejects authentication."""


class RconProtocolError(RconError):
    """Raised when the peer sends malformed packets."""


class CommandNotAllowedError(RconError):
    """Raised before any network I/O for non-allowlisted commands."""


def validate_command(command: str) -> str:
    """Return the normalized allowlisted command or raise.

    Only the exact bare command name is accepted (no arguments), which
    keeps this initial version safely inside read-only territory.
    """
    if not isinstance(command, str):
        raise CommandNotAllowedError("command must be text")
    normalized = command.strip().lower()
    if not normalized:
        raise CommandNotAllowedError("command must not be empty")
    if any(ord(ch) < 0x20 or ord(ch) == 0x7F for ch in normalized):
        raise CommandNotAllowedError("command contains control characters")
    if normalized in DENIED_COMMANDS:
        raise CommandNotAllowedError("command is explicitly denied")
    if normalized not in ALLOWED_COMMANDS:
        raise CommandNotAllowedError(
            "command is not on the read-only allowlist "
            f"({', '.join(sorted(ALLOWED_COMMANDS))}); arguments are not accepted"
        )
    return normalized


def encode_packet(packet_id: int, packet_type: int, payload: str) -> bytes:
    body = struct.pack("<ii", packet_id, packet_type) + payload.encode("utf-8") + b"\x00\x00"
    return struct.pack("<i", len(body)) + body


# (packet encoding helpers above; reader below)


class _PacketReader:
    """Buffered exact-read packet decoder over a socket file object."""

    def __init__(self, stream) -> None:  # noqa: ANN001 - socket file
        self._stream = stream

    def _read_exact(self, count: int) -> bytes:
        data = b""
        while len(data) < count:
            chunk = self._stream.read(count - len(data))
            if not chunk:
                raise RconProtocolError("connection closed while receiving a packet")
            data += chunk
        return data

    def read_packet(self) -> tuple[int, int, str]:
        (size,) = struct.unpack("<i", self._read_exact(4))
        if size < _MIN_PACKET_SIZE or size > _MAX_PACKET_SIZE:
            raise RconProtocolError("invalid RCON packet size")
        raw = self._read_exact(size)
        packet_id, packet_type = struct.unpack_from("<ii", raw, 0)
        payload_raw = raw[8:]
        # Strip the trailing NUL + empty-string NUL (and any padding NULs).
        payload_bytes = payload_raw.rstrip(b"\x00")
        return packet_id, packet_type, payload_bytes.decode("utf-8", errors="replace")

    def close(self) -> None:
        """Close the buffered stream and release its reference to the socket."""
        try:
            self._stream.close()
        except OSError:
            pass


SocketFactory = Callable[..., socket.socket]


class RconClient:
    """Read-only RCON client. Password is held privately, never logged."""

    def __init__(
        self,
        host: str,
        port: int,
        password: str,
        *,
        timeout: float = 10.0,
        socket_factory: SocketFactory = socket.create_connection,
    ) -> None:
        if not host or not host.strip() or "://" in host or any(c.isspace() for c in host):
            raise RconConfigError("a bare RCON host name is required")
        if not 1 <= int(port) <= 65535:
            raise RconConfigError("port must be between 1 and 65535")
        if not password:
            raise RconConfigError("an RCON password (from a secret store) is required")
        if not (0 < float(timeout) <= 30):
            raise RconConfigError("timeout must be between 1 and 30 seconds")
        self._host = host
        self._port = int(port)
        self._password = password
        self._timeout = float(timeout)
        self._socket_factory = socket_factory
        self._sock: Optional[socket.socket] = None
        self._reader: Optional[_PacketReader] = None
        self._next_id = 1

    def __repr__(self) -> str:
        return "RconClient(host=<redacted>, password=<redacted>)"

    def _new_id(self) -> int:
        packet_id = self._next_id
        self._next_id += 1
        if self._next_id > 2_000_000_000:
            self._next_id = 1
        return packet_id

    def connect(self) -> None:
        if self._sock is not None:
            raise RconError("already connected")
        try:
            sock = self._socket_factory((self._host, self._port), timeout=self._timeout)
        except socket.gaierror as exc:
            raise RconError("DNS resolution failed for the configured RCON host") from exc
        except TimeoutError as exc:
            raise RconError("connection to RCON timed out") from exc
        except ConnectionRefusedError as exc:
            raise RconError("connection to RCON was refused") from exc
        except OSError as exc:
            raise RconError("network error while connecting to RCON") from exc
        try:
            sock.settimeout(self._timeout)
            stream = sock.makefile("rb")
        except Exception as exc:
            try:
                sock.close()
            except OSError:
                pass
            raise RconError("RCON socket initialization failed") from exc
        self._sock = sock
        self._reader = _PacketReader(stream)
        try:
            self._authenticate()
        except Exception:
            self.close()
            raise

    def _authenticate(self) -> None:
        assert self._sock is not None and self._reader is not None
        auth_id = self._new_id()
        self._sock.sendall(encode_packet(auth_id, _PACKET_AUTH, self._password))
        for _ in range(5):
            packet_id, packet_type, _payload = self._reader.read_packet()
            if packet_type != _PACKET_AUTH_RESPONSE:
                continue
            if packet_id == -1:
                raise RconAuthError("RCON authentication failed")
            if packet_id == auth_id:
                return
            # Intermediate packets with other ids are ignored (bounded).
        raise RconAuthError("RCON authentication did not complete")

    def execute_readonly(self, command: str) -> str:
        """Validate, then run one allowlisted command. No args allowed."""
        normalized = validate_command(command)  # before any network use
        return self._execute_packet_command(normalized)

    def _execute_packet_command(self, command: str) -> str:
        """Send one already-validated command through the Source-RCON packet layer.

        This private primitive is shared only with the separately gated typed
        admin executor. It is not exposed through the read-only CLI or Gemini
        tool declarations.
        """
        if not isinstance(command, str) or not command or len(command.encode("utf-8")) > 512:
            raise CommandNotAllowedError("validated RCON command is invalid")
        if any(ord(ch) < 0x20 or ord(ch) == 0x7F for ch in command):
            raise CommandNotAllowedError("RCON command contains control characters")
        if any(ch in command for ch in (";", "\\", "`", "\x00")):
            raise CommandNotAllowedError("RCON command contains a command separator")
        if self._sock is None or self._reader is None:
            raise RconError("client is not connected")
        command_id = self._new_id()
        sentinel_id = self._new_id()
        self._sock.sendall(encode_packet(command_id, _PACKET_COMMAND, command))
        self._sock.sendall(encode_packet(sentinel_id, _PACKET_COMMAND, ""))
        parts: list[str] = []
        total = 0
        for _ in range(_MAX_RESPONSE_PACKETS):
            packet_id, packet_type, payload = self._reader.read_packet()
            if packet_type != 0:  # SERVERDATA_RESPONSE_VALUE
                continue
            if packet_id == sentinel_id:
                return "".join(parts).strip("\x00").strip()
            if packet_id == command_id:
                total += len(payload.encode("utf-8", errors="ignore"))
                if total > _MAX_RESPONSE_BYTES:
                    raise RconProtocolError("RCON response exceeded the size limit")
                parts.append(payload)
        raise RconProtocolError("RCON response did not terminate within packet bounds")

    def close(self) -> None:
        reader, sock = self._reader, self._sock
        self._reader = None
        self._sock = None
        try:
            if reader is not None:
                reader.close()
        finally:
            if sock is not None:
                try:
                    sock.close()
                except OSError:
                    pass

    def __enter__(self) -> "RconClient":
        self.connect()
        return self

    def __exit__(
        self,
        exc_type: Optional[type[BaseException]],
        exc: Optional[BaseException],
        tb: Optional[TracebackType],
    ) -> None:
        self.close()


def execute_readonly_command(
    host: str,
    port: int,
    password: str,
    command: str,
    *,
    timeout: float = 10.0,
) -> str:
    """One-shot helper for a future approved phase. Connects, runs, closes."""
    validate_command(command)
    with RconClient(host, port, password, timeout=timeout) as client:
        return client.execute_readonly(command)


def main(argv: list[str] | None = None) -> int:
    """CLI for a future approved phase. Password comes from the env only."""
    parser = argparse.ArgumentParser(
        prog="starsboxpvp-rcon",
        description="Run one allowlisted read-only RCON command.",
    )
    parser.add_argument(
        "--command", required=True, choices=sorted(ALLOWED_COMMANDS),
        help="Allowlisted read-only command (no arguments).",
    )
    parser.add_argument("--timeout", type=float, default=10.0)
    args = parser.parse_args(argv)

    host = os.getenv("MC_RCON_HOST", "").strip()
    raw_port = os.getenv("MC_RCON_PORT", "25575").strip()
    password = os.getenv("MC_RCON_PASSWORD", "")
    if not host or not password:
        print("RCON configuration is incomplete in the environment.", file=sys.stderr)
        return 2
    try:
        port = int(raw_port)
    except ValueError:
        print("MC_RCON_PORT must be a number.", file=sys.stderr)
        return 2
    try:
        result = execute_readonly_command(
            host, port, password, args.command, timeout=args.timeout
        )
    except RconError as exc:
        print(f"RCON error: {exc}", file=sys.stderr)
        return 1
    print(result)
    return 0


if __name__ == "__main__":
    sys.exit(main())
