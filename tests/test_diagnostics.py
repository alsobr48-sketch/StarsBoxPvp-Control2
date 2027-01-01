import json
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from starsboxpvp.diagnostics import diagnose_file, diagnose_text  # noqa: E402

SAMPLE = """\
[00:00:01 ERROR]: java.lang.UnsupportedClassVersionError: Foo compiled by class file version 67
[00:00:02 WARN]: [Geyser] Bedrock handshake timed out for a pending player
[00:00:03 ERROR]: Could not load plugin 'BrokenThings' - password=hunter2supersecret cannot continue
[00:00:04 ERROR]: Invalid configuration in plugins/Example/config.yml: mapping values are not allowed here
[00:00:05 WARN]: Connection timed out while contacting upstream service
[00:00:06 WARN]: Connection timed out while contacting upstream service
[00:00:07 ERROR]: java.lang.OutOfMemoryError: Java heap space
[00:00:08 INFO]: AuthMe is running normally, no action needed
[00:00:09 WARN]: LuckPerms: player has no permission node example.test
[00:00:10 ERROR]: Error occurred while enabling WorldThing due to errors
"""


def by_category(report, category):
    return [f for f in report.findings if f.category == category]


class DiagnosticsTests(unittest.TestCase):
    def setUp(self):
        self.report = diagnose_text(SAMPLE)

    def test_categories_classified(self):
        categories = {f.category for f in self.report.findings}
        self.assertTrue(categories >= {
            "java_runtime", "plugin_load", "configuration",
            "connection", "memory_performance", "permissions",
        })

    def test_severity_distinguishes_error_warn_info(self):
        java = by_category(self.report, "java_runtime")
        self.assertTrue(java and java[0].severity == "ERROR")
        geyser = by_category(self.report, "geyser_floodgate")
        self.assertTrue(geyser and geyser[0].severity == "WARN")
        self.assertTrue(all(f.severity != "INFO" or f.category == "geyser_floodgate"
                            for f in self.report.findings))

    def test_repeated_lines_dedupe_with_count(self):
        connection = by_category(self.report, "connection")
        self.assertEqual(len(connection), 1)
        self.assertEqual(connection[0].count, 2)
        self.assertEqual(connection[0].severity, "WARN")

    def test_secret_in_evidence_is_redacted(self):
        rendered = json.dumps(self.report.to_dict(), ensure_ascii=False)
        self.assertNotIn("hunter2supersecret", rendered)
        markdown = self.report.to_markdown()
        self.assertNotIn("hunter2supersecret", markdown)
        self.assertIn("Probable cause", markdown)
        self.assertIn("Verification", markdown)

    def test_benign_info_line_produces_no_error_finding(self):
        for finding in self.report.findings:
            self.assertNotIn("running normally", finding.message.lower())

    def test_plain_java_class_reference_is_not_misclassified_as_exception(self):
        report = diagnose_text("[00:00:11 WARN]: ViaVersion references java.lang.String")
        self.assertNotIn("java_generic", {finding.category for finding in report.findings})

    def test_java_exception_class_is_still_classified(self):
        report = diagnose_text(
            "[00:00:12 WARN]: java.lang.IllegalStateException was raised"
        )
        java = by_category(report, "java_generic")
        self.assertEqual(len(java), 1)
        self.assertEqual(java[0].severity, "WARN")

    def test_diagnose_file_roundtrip(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "latest.log"
            path.write_text(SAMPLE, encoding="utf-8")
            report = diagnose_file(path)
            self.assertEqual(report.total_lines, 10)
            self.assertGreater(report.level_counts["ERROR"], 0)

    def test_empty_text_has_no_findings(self):
        report = diagnose_text("")
        self.assertEqual(report.findings, [])


if __name__ == "__main__":
    unittest.main()
