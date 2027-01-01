import hashlib
import json
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from starsboxpvp.config_manager import (  # noqa: E402
    ConfigError,
    diff_configs,
    load_config,
    parse_config_text,
    plan_change,
    rollback_stage,
    sha256_file,
    stage_change,
    validate_against_schema,
)

OLD_YAML = "motd: old\nmax-players: 20\nrcon:\n  password: old-secret-value\n"
NEW_YAML = "motd: new\nmax-players: 30\nrcon:\n  password: new-secret-value\n"
SCHEMA = {
    "allow_unknown": False,
    "keys": {
        "motd": {"type": "string", "required": True},
        "max-players": {"type": "int", "min": 1, "required": True},
        "rcon.password": {"type": "string"},
    },
}


class ParseTests(unittest.TestCase):
    def test_yaml_json_properties_valid(self):
        self.assertEqual(parse_config_text("a: 1\n", "yaml"), {"a": 1})
        self.assertEqual(parse_config_text('{"a": 1}', "json"), {"a": 1})
        self.assertEqual(
            parse_config_text("a=1\nb: two\n# comment\n", "properties"),
            {"a": "1", "b": "two"},
        )

    def test_invalid_syntax_rejected(self):
        with self.assertRaises(ConfigError):
            parse_config_text("a: [1,\n", "yaml")
        with self.assertRaises(ConfigError):
            parse_config_text("{not json", "json")
        with self.assertRaises(ConfigError):
            parse_config_text("no-separator-line", "properties")


class DiffAndValidateTests(unittest.TestCase):
    def test_diff_masks_secret_values(self):
        changes = diff_configs(
            {"rcon": {"password": "old-secret-value"}, "motd": "a"},
            {"rcon": {"password": "new-secret-value"}, "motd": "b", "extra": 1},
        )
        rendered = json.dumps([c.to_dict() for c in changes], ensure_ascii=False)
        self.assertNotIn("old-secret-value", rendered)
        self.assertNotIn("new-secret-value", rendered)
        by_key = {c.key: c for c in changes}
        self.assertTrue(by_key["rcon.password"].sensitive)
        self.assertEqual(by_key["extra"].change_type, "added")
        self.assertEqual(by_key["motd"].new_display, "b")

    def test_schema_missing_type_range_choices_unknown(self):
        data = {"max-players": "many", "view-distance": 99, "mystery": 1}
        schema = {
            "allow_unknown": False,
            "keys": {
                "motd": {"type": "string", "required": True},
                "max-players": {"type": "int", "min": 1},
                "view-distance": {"type": "int", "max": 32},
                "mode": {"choices": ["a", "b"]},
            },
        }
        issues = validate_against_schema(data, schema)
        messages = {(i.key, i.severity) for i in issues}
        self.assertIn(("motd", "ERROR"), messages)
        self.assertIn(("max-players", "ERROR"), messages)
        self.assertIn(("view-distance", "ERROR"), messages)
        self.assertIn(("mystery", "WARN"), messages)

    def test_bool_is_not_int(self):
        issues = validate_against_schema(
            {"enabled": True}, {"keys": {"enabled": {"type": "int"}}}
        )
        self.assertTrue(any(i.severity == "ERROR" for i in issues))

    def test_schema_validates_list_and_object_values(self):
        data = {"server": {"motd": "hello"}, "modes": ["survival", "creative"]}
        schema = {
            "allow_unknown": False,
            "keys": {
                "server": {"type": "object", "required": True},
                "server.motd": {"type": "string", "required": True},
                "modes": {"type": "list", "required": True},
            },
        }
        self.assertEqual(validate_against_schema(data, schema), [])

        invalid = validate_against_schema(
            {"server": [], "modes": "survival"},
            {"keys": {"server": {"type": "object"}, "modes": {"type": "list"}}},
        )
        self.assertEqual({issue.key for issue in invalid if issue.severity == "ERROR"},
                         {"server", "modes"})


class PlanStageRollbackTests(unittest.TestCase):
    def test_plan_is_dry_run_and_sensitive_online_mode_flagged(self):
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            old = base / "server.properties"
            new = base / "server.new.properties"
            old.write_text("online-mode=true\nmotd=old\n", encoding="utf-8")
            new.write_text("online-mode=false\nmotd=new\n", encoding="utf-8")
            old_hash = sha256_file(old)
            new_hash = sha256_file(new)
            plan = plan_change(old, new)
            self.assertTrue(plan.dry_run)
            self.assertEqual(sha256_file(old), old_hash)
            self.assertEqual(sha256_file(new), new_hash)
            self.assertIn("online-mode", plan.sensitive_changes)
            self.assertTrue(any(
                i.key == "online-mode" and i.severity == "WARN" for i in plan.issues
            ))

    def test_stage_then_rollback_restores_original(self):
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            old = base / "config.yml"
            new = base / "config.new.yml"
            old.write_text(OLD_YAML, encoding="utf-8")
            new.write_text(NEW_YAML, encoding="utf-8")
            original_hash = sha256_file(old)
            stage_dir = base / "stage"

            plan = stage_change(old, new, stage_dir, schema=SCHEMA)
            self.assertTrue(plan.dry_run)
            self.assertEqual(sha256_file(old), original_hash)  # untouched

            staged = stage_dir / "staged" / "config.yml"
            backup = Path(plan.backup_path)
            self.assertEqual(staged.read_text(encoding="utf-8"), NEW_YAML)
            self.assertEqual(backup.read_text(encoding="utf-8"), OLD_YAML)
            manifest = plan.stage_manifest
            self.assertEqual(manifest["backup_sha256"], hashlib.sha256(OLD_YAML.encode()).hexdigest())
            rendered = json.dumps(plan.to_dict(), ensure_ascii=False)
            self.assertNotIn("new-secret-value", rendered)
            self.assertNotIn("old-secret-value", rendered)

            # Simulate a local apply to the target, then roll back.
            old.write_text(NEW_YAML, encoding="utf-8")
            with self.assertRaises(ConfigError):
                rollback_stage(stage_dir, old)  # confirmation required
            result = rollback_stage(stage_dir, old, confirm=True)
            self.assertTrue(result["rolled_back"])
            self.assertEqual(sha256_file(old), original_hash)

    def test_rollback_refuses_target_changed_after_staging(self):
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            old = base / "config.yml"
            new = base / "config.new.yml"
            old.write_text(OLD_YAML, encoding="utf-8")
            new.write_text(NEW_YAML, encoding="utf-8")
            stage_dir = base / "stage"
            stage_change(old, new, stage_dir, schema=SCHEMA)

            changed_content = "operator change\n"
            old.write_text(changed_content, encoding="utf-8")
            with self.assertRaises(ConfigError):
                rollback_stage(stage_dir, old, confirm=True)
            self.assertEqual(old.read_text(encoding="utf-8"), changed_content)

    def test_stage_refuses_validation_errors_without_writing(self):
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            old = base / "config.yml"
            new = base / "config.new.yml"
            old.write_text(OLD_YAML, encoding="utf-8")
            new.write_text("max-players: not-a-number\n", encoding="utf-8")  # motd missing + bad type
            with self.assertRaises(ConfigError):
                stage_change(old, new, base / "stage", schema=SCHEMA)
            self.assertFalse((base / "stage" / "staged" / "config.yml").exists())

    def test_load_yaml_file(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "x.yml"
            path.write_text("a: 1\n", encoding="utf-8")
            self.assertEqual(load_config(path), {"a": 1})


    def test_rollback_refuses_symlink_target_without_touching_external_file(self):
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            old = base / "config.yml"
            new = base / "config.new.yml"
            external = base / "external.yml"
            old.write_text(OLD_YAML, encoding="utf-8")
            new.write_text(NEW_YAML, encoding="utf-8")
            stage_dir = base / "stage"
            stage_change(old, new, stage_dir)

            external.write_text(NEW_YAML, encoding="utf-8")
            old.unlink()
            old.symlink_to(external)

            with self.assertRaises(ConfigError):
                rollback_stage(stage_dir, old, confirm=True)
            self.assertEqual(external.read_text(encoding="utf-8"), NEW_YAML)

if __name__ == "__main__":
    unittest.main()
