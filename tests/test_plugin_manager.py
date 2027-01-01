import sys
import tempfile
import unittest
import zipfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from starsboxpvp.plugin_manager import (  # noqa: E402
    inventory_plugins,
    java_version_for_class_major,
    parse_jar,
    plan_plugin_replace,
    sha256_file,
)


def make_jar(directory: Path, file_name: str, *, name=None, version="1.0.0",
             api="1.21", depend=(), softdepend=(), provides=(), java_major=None):
    meta = []
    meta.append(f"name: {name or Path(file_name).stem}")
    meta.append(f"version: {version}")
    if api:
        meta.append(f"api-version: '{api}'")
    if depend:
        meta.append("depend: [" + ", ".join(depend) + "]")
    if softdepend:
        meta.append("softdepend: [" + ", ".join(softdepend) + "]")
    if provides:
        meta.append("provides: [" + ", ".join(provides) + "]")
    jar_path = directory / file_name
    with zipfile.ZipFile(jar_path, "w") as archive:
        archive.writestr("plugin.yml", "\n".join(meta) + "\n")
        if java_major is not None:
            class_bytes = b"\xca\xfe\xba\xbe" + (0).to_bytes(2, "big") + int(java_major).to_bytes(2, "big") + b"\x00" * 8
            archive.writestr("com/example/Dummy.class", class_bytes)
    return jar_path


def codes(report):
    return {issue["code"] for issue in report.issues}


class PluginManagerTests(unittest.TestCase):
    def test_healthy_inventory(self):
        with tempfile.TemporaryDirectory() as tmp:
            directory = Path(tmp)
            make_jar(directory, "LuckPerms.jar", name="LuckPerms", version="5.4", java_major=65)
            make_jar(directory, "AuthMe.jar", name="AuthMe", version="5.0", depend=("LuckPerms",), java_major=61)
            lp = directory / "LuckPerms.jar"
            report = inventory_plugins(
                directory,
                expected={"plugins": {"LuckPerms": {"version": "5.4"}, "AuthMe": {"version": "5.0"}}},
                expected_hashes={"LuckPerms.jar": sha256_file(lp)},
            )
            self.assertTrue(report.ok, report.issues)
            self.assertEqual(report.issues, [])
            names = {jar.plugin_name for jar in report.jars}
            self.assertEqual(names, {"LuckPerms", "AuthMe"})
            by_name = {jar.plugin_name: jar for jar in report.jars}
            self.assertEqual(by_name["LuckPerms"].required_java, 21)
            self.assertEqual(by_name["AuthMe"].required_java, 17)

    def test_duplicate_plugin_detected(self):
        with tempfile.TemporaryDirectory() as tmp:
            directory = Path(tmp)
            make_jar(directory, "AuthMe-1.jar", name="AuthMe")
            make_jar(directory, "AuthMe-2.jar", name="AuthMe")
            report = inventory_plugins(directory)
            self.assertIn("duplicate_plugin", codes(report))
            self.assertFalse(report.ok)

    def test_disabled_duplicate_not_active(self):
        with tempfile.TemporaryDirectory() as tmp:
            directory = Path(tmp)
            make_jar(directory, "AuthMe.jar", name="AuthMe")
            make_jar(directory, "AuthMe.jar.disabled", name="AuthMe")
            report = inventory_plugins(directory)
            self.assertNotIn("duplicate_plugin", codes(report))

    def test_missing_dependency_and_cycle(self):
        with tempfile.TemporaryDirectory() as tmp:
            directory = Path(tmp)
            make_jar(directory, "Needs.jar", name="Needs", depend=("MissingDep",))
            report = inventory_plugins(directory)
            self.assertIn("missing_dependency", codes(report))

        with tempfile.TemporaryDirectory() as tmp:
            directory = Path(tmp)
            make_jar(directory, "A.jar", name="Alpha", depend=("Beta",))
            make_jar(directory, "B.jar", name="Beta", depend=("Alpha",))
            report = inventory_plugins(directory)
            self.assertIn("dependency_cycle", codes(report))

    def test_invalid_jar_reported_not_crashing(self):
        with tempfile.TemporaryDirectory() as tmp:
            directory = Path(tmp)
            (directory / "Broken.jar").write_text("not a zip", encoding="utf-8")
            report = inventory_plugins(directory)
            self.assertIn("invalid_jar", codes(report))
            self.assertEqual(report.jars, [])

    def test_version_and_hash_mismatch(self):
        with tempfile.TemporaryDirectory() as tmp:
            directory = Path(tmp)
            make_jar(directory, "Foo.jar", name="Foo", version="1.2.3")
            report = inventory_plugins(
                directory,
                expected={"plugins": {"Foo": {"version": "9.9.9"}}},
                expected_hashes={"Foo.jar": "0" * 64},
            )
            self.assertIn("version_mismatch", codes(report))
            self.assertIn("hash_mismatch", codes(report))

    def test_expected_missing_plugin(self):
        with tempfile.TemporaryDirectory() as tmp:
            directory = Path(tmp)
            make_jar(directory, "Only.jar", name="Only")
            report = inventory_plugins(
                directory,
                expected={"plugins": {"Geyser-Spigot": {"version": None, "required": True}}},
            )
            self.assertIn("expected_plugin_missing", codes(report))

    def test_required_disabled_plugin_is_not_satisfied(self):
        with tempfile.TemporaryDirectory() as tmp:
            directory = Path(tmp)
            make_jar(directory, "Required.jar.disabled", name="Required")
            report = inventory_plugins(
                directory,
                expected={"plugins": {"Required": {"required": True}}},
            )
            self.assertIn("expected_plugin_disabled", codes(report))

    def test_java_and_api_compatibility(self):
        with tempfile.TemporaryDirectory() as tmp:
            directory = Path(tmp)
            make_jar(directory, "Future.jar", name="Future", api="1.22", java_major=67)
            report = inventory_plugins(directory, paper_version="1.21.11", java_version=21)
            self.assertIn("java_too_new", codes(report))
            self.assertIn("api_newer_than_paper", codes(report))
            jar = parse_jar(directory / "Future.jar")
            self.assertEqual(jar.required_java, 23)
        self.assertEqual(java_version_for_class_major(65), 21)

    def test_replace_plan_is_dry_run_only(self):
        plan = plan_plugin_replace("Foo.jar")
        self.assertTrue(plan["dry_run"])
        self.assertFalse(plan["applied"])
        self.assertFalse(plan["ready_for_apply_phase"])


if __name__ == "__main__":
    unittest.main()
