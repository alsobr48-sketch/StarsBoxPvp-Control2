import socket
import struct
import sys
import threading
import unittest
from unittest import mock
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from starsboxpvp.rcon_client import (  # noqa: E402
    ALLOWED_COMMANDS,
    CommandNotAllowedError,
    RconAuthError,
    RconClient,
    RconConfigError,
    RconError,
    validate_command,
)

TEST_PASSWORD = "local-mock-password-for-tests"
RESPONSES = {
    "list": "There are 2 of a max of 20 players online: alex, sam",
    "tps": "TPS from last 1m, 5m, 15m: 20.0, 19.9, 20.0",
    "version": "Paper 1.21.11 (mock)",
    "plugins": "Plugins (2): AuthMe, LuckPerms (mock)",
}


def read_exact(stream, count):
    data = b""
    while len(data) < count:
        chunk = stream.read(count - len(data))
        if not chunk:
            raise ConnectionError("closed")
        data += chunk
    return data


def read_packet(stream):
    (size,) = struct.unpack("<i", read_exact(stream, 4))
    raw = read_exact(stream, size)
    packet_id, packet_type = struct.unpack_from("<ii", raw, 0)
    payload = raw[8:].rstrip(b"\x00").decode("utf-8", errors="replace")
    return packet_id, packet_type, payload


def encode(packet_id, packet_type, payload):
    body = struct.pack("<ii", packet_id, packet_type) + payload.encode() + b"\x00\x00"
    return struct.pack("<i", len(body)) + body


class MockRconServer:
    def __init__(self):
        self.received_commands = []
        self._srv = socket.socket()
        self._srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self._srv.bind(("127.0.0.1", 0))
        self._srv.listen(5)
        self._srv.settimeout(30)
        self.port = self._srv.getsockname()[1]
        self._thread = threading.Thread(target=self._serve, daemon=True)
        self._thread.start()

    def _serve(self):
        try:
            while True:
                conn, _ = self._srv.accept()
                threading.Thread(target=self._handle, args=(conn,), daemon=True).start()
        except OSError:
            pass

    def _handle(self, conn):
        stream = conn.makefile("rb")
        try:
            while True:
                packet_id, packet_type, payload = read_packet(stream)
                if packet_type == 3:  # auth
                    if payload == TEST_PASSWORD:
                        conn.sendall(encode(packet_id, 2, ""))
                    else:
                        conn.sendall(encode(-1, 2, ""))
                        return
                elif packet_type == 2:  # command
                    if payload == "":
                        conn.sendall(encode(packet_id, 0, ""))
                    else:
                        self.received_commands.append(payload)
                        conn.sendall(encode(packet_id, 0, RESPONSES.get(payload, "mock-ok")))
        except (ConnectionError, OSError):
            pass
        finally:
            conn.close()

    def close(self):
        self._srv.close()


class ValidateCommandTests(unittest.TestCase):
    def test_allowlist_exact_only(self):
        for command in sorted(ALLOWED_COMMANDS):
            self.assertEqual(validate_command(command), command)
            self.assertEqual(validate_command(f"  {command.upper()} "), command)

    def test_dangerous_commands_rejected(self):
        dangerous = [
            "stop", "restart", "reload", "op steve", "deop steve", "ban steve",
            "pardon steve", "kick steve", "kill @e", "clear steve", "execute as @a run say x",
            "tp steve world", "gamemode creative steve", "give steve diamond",
            "setworldspawn", "save-all", "whitelist add steve", "fill 0 0 0 1 1 1 stone",
            "data get entity @e", "gamerule keepInventory true",
        ]
        for command in dangerous:
            with self.assertRaises(CommandNotAllowedError, msg=command):
                validate_command(command)

    def test_unknown_args_and_injection_rejected(self):
        bad = ["", "   ", "list extra", "tps 1m", "version --verbose", "plugins list",
               "list;stop", "list\nstop", "say hello", "help", "seed"]
        for command in bad:
            with self.assertRaises(CommandNotAllowedError, msg=repr(command)):
                validate_command(command)


class RconClientLocalMockTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.server = MockRconServer()

    @classmethod
    def tearDownClass(cls):
        cls.server.close()

    def client(self, password=TEST_PASSWORD):
        return RconClient("127.0.0.1", self.server.port, password, timeout=5)

    def test_list_success(self):
        with self.client() as client:
            result = client.execute_readonly("list")
        self.assertIn("2 of a max of 20", result)
        self.assertIn("list", self.server.received_commands)

    def test_all_allowlisted_commands_roundtrip(self):
        with self.client() as client:
            for command in sorted(ALLOWED_COMMANDS):
                self.assertTrue(client.execute_readonly(command))
        for command in ALLOWED_COMMANDS:
            self.assertIn(command, self.server.received_commands)

    def test_wrong_password_auth_fails_without_leaking(self):
        wrong = "wrong-local-password-value"
        with self.assertRaises(RconAuthError) as ctx:
            with self.client(password=wrong):
                pass
        self.assertNotIn(wrong, str(ctx.exception))
        self.assertNotIn(TEST_PASSWORD, str(ctx.exception))

    def test_private_packet_sender_supports_only_executor_supplied_safe_payload(self):
        before = list(self.server.received_commands)
        with self.client() as client:
            response = client._execute_packet_command("weather rain")
        self.assertEqual(response, "mock-ok")
        self.assertEqual(self.server.received_commands, before + ["weather rain"])

    def test_private_packet_sender_rejects_command_separators_before_network(self):
        before = list(self.server.received_commands)
        with self.client() as client:
            for command in ("say hi;stop", "say hi\\nstop", "say hi\\\\stop"):
                with self.assertRaises(CommandNotAllowedError):
                    client._execute_packet_command(command)
        self.assertEqual(self.server.received_commands, before)

    def test_dangerous_command_never_reaches_server(self):
        before = list(self.server.received_commands)
        with self.client() as client:
            with self.assertRaises(CommandNotAllowedError):
                client.execute_readonly("stop")
            with self.assertRaises(CommandNotAllowedError):
                client.execute_readonly("op steve")
        self.assertEqual(self.server.received_commands, before)

    def test_constructor_validation_and_repr(self):
        with self.assertRaises(RconConfigError):
            RconClient("127.0.0.1", 0, TEST_PASSWORD)
        with self.assertRaises(RconConfigError):
            RconClient("http://127.0.0.1", 25575, TEST_PASSWORD)
        with self.assertRaises(RconConfigError):
            RconClient("127.0.0.1", 25575, "")
        text = repr(self.client())
        self.assertNotIn(TEST_PASSWORD, text)
        self.assertNotIn("127.0.0.1", text)

    def test_socket_initialization_failure_closes_unowned_socket(self):
        fake_socket = mock.Mock()
        fake_socket.settimeout.side_effect = OSError("hidden-endpoint.invalid:12345")
        client = RconClient(
            "hidden-endpoint.invalid", 12345, TEST_PASSWORD,
            socket_factory=lambda *_args, **_kwargs: fake_socket,
        )
        with self.assertRaisesRegex(RconError, "socket initialization failed") as caught:
            client.connect()
        fake_socket.close.assert_called_once()
        self.assertNotIn("hidden-endpoint.invalid", str(caught.exception))
        self.assertNotIn("12345", str(caught.exception))

    def test_close_releases_socket_stream_before_socket(self):
        fake_socket = mock.Mock()
        stream = unittest.mock.Mock()
        fake_socket.makefile.return_value = stream
        client = RconClient("example.invalid", 25575, TEST_PASSWORD)
        client._sock = fake_socket
        from starsboxpvp.rcon_client import _PacketReader
        client._reader = _PacketReader(stream)

        client.close()

        stream.close.assert_called_once()
        fake_socket.close.assert_called_once()
        self.assertIsNone(client._sock)
        self.assertIsNone(client._reader)

    def test_dns_failure_is_generic(self):
        def boom(addr, timeout):
            raise socket.gaierror("Name or service not known: hidden-hostname.invalid:25575")

        client = RconClient("hidden-hostname.invalid", 25575, TEST_PASSWORD, socket_factory=boom)
        with self.assertRaises(RconError) as ctx:
            client.connect()
        self.assertNotIn("hidden-hostname.invalid", str(ctx.exception))


if __name__ == "__main__":
    unittest.main()
