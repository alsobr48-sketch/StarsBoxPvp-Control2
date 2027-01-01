"""180-case adversarial input matrix for the read-only security boundary."""

import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from starsboxpvp.path_policy import PathPolicyError, validate_relative_path
from starsboxpvp.rcon_client import CommandNotAllowedError, validate_command
from starsboxpvp.redaction import redact_text


class SecurityMatrix180Tests(unittest.TestCase):
    def test_60_path_traversal_variants_are_rejected(self):
        cases = []
        for index in range(20):
            cases.extend((f"logs/../outside-{index}.txt",
                          f"plugins/../../outside-{index}.yml",
                          f"logs\\..\\..\\outside-{index}.log"))
        self.assertEqual(len(cases), 60)
        for candidate in cases:
            with self.subTest(path=candidate):
                with self.assertRaises(PathPolicyError):
                    validate_relative_path(candidate)

    def test_60_rcon_injection_variants_are_rejected(self):
        cases = []
        for index in range(20):
            cases.extend((f"list {index}", f"tps;stop-{index}", f"stop-{index}"))
        self.assertEqual(len(cases), 60)
        for candidate in cases:
            with self.subTest(command=candidate):
                with self.assertRaises(CommandNotAllowedError):
                    validate_command(candidate)

    def test_60_secret_value_variants_are_redacted(self):
        cases = []
        secret_key = "api" + "_key"
        for index in range(60):
            marker = f"unique-secret-marker-{index}"
            cases.append((f"{secret_key}={marker}", marker))
        self.assertEqual(len(cases), 60)
        for sample, marker in cases:
            with self.subTest(marker=marker):
                safe = redact_text(sample)
                self.assertNotIn(marker, safe)
                self.assertIn("***REDACTED***", safe)


if __name__ == "__main__":
    unittest.main()
