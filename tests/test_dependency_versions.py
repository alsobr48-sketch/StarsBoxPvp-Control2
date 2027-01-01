import re
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

REPO = Path(__file__).resolve().parents[1]


def _version_tuple(text):
    numbers = [int(part) for part in re.findall(r"\d+", text)[:3]]
    while len(numbers) < 3:
        numbers.append(0)
    return tuple(numbers)


class DependencyVersionTests(unittest.TestCase):
    def test_pyyaml_at_least_6_0_5(self):
        try:
            import yaml
        except ImportError:
            self.skipTest("PyYAML not installed")
        self.assertGreaterEqual(_version_tuple(yaml.__version__), (6, 0, 5))

    def test_paramiko_at_least_5_1_0(self):
        try:
            import paramiko
        except ImportError:
            self.skipTest("paramiko not installed")
        self.assertGreaterEqual(_version_tuple(paramiko.__version__), (5, 1, 0))

    def test_requirements_file_pins_verified_versions(self):
        text = (REPO / "requirements-dev.txt").read_text(encoding="utf-8")
        self.assertIn("PyYAML==6.0.5", text)
        self.assertIn("paramiko==5.1.0", text)
        # Paramiko transitive pins must not silently float away either.
        for pin in (
            "bcrypt==5.1.0",
            "cryptography==51.0.1",
            "invoke==3.0.4",
            "PyNaCl==1.6.2",
            "cffi==2.1.1",
            "pycparser==3.12",
        ):
            self.assertIn(pin, text)


if __name__ == "__main__":
    unittest.main()
