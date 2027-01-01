"""Tests for the advisory-only Gemini diagnostic planner."""

from __future__ import annotations

import io
import json
import unittest
from unittest.mock import patch

from starsboxpvp.ai_agent import GeminiError, GeminiPlanner


class GeminiPlannerTests(unittest.TestCase):
    def setUp(self) -> None:
        self.report = {
            "total_lines": 3,
            "level_counts": {"ERROR": 1},
            "findings": [{
                "category": "plugin_load",
                "severity": "ERROR",
                "evidence": "Failed to load plugin ExamplePlugin",
                "probable_cause": "Plugin startup failure",
                "suggested_fix": "Review the plugin exception before changing files.",
                "verification": "Confirm clean startup.",
                "count": 1,
            }],
        }
        self.plan = {
            "summary": "A plugin failed to load; review its startup exception.",
            "recommendations": [{
                "category": "plugin_load",
                "evidence": "Failed to load plugin ExamplePlugin",
                "recommendation": "Inspect the first exception and verify the plugin's supported Paper build.",
                "verification": "Confirm the plugin enables cleanly on a maintenance restart.",
                "priority": "high",
            }],
            "needs_operator_review": True,
        }

    def test_requires_api_key(self) -> None:
        with self.assertRaisesRegex(GeminiError, "GEMINI_API_KEY"):
            GeminiPlanner(api_key="")

    def test_default_model_uses_supported_gemini_3_8_flash(self) -> None:
        with patch.dict("os.environ", {}, clear=True):
            planner = GeminiPlanner(api_key="fake-test-key")
        self.assertEqual(planner.model, "gemini-3.8-flash")

    def test_rejects_missing_findings(self) -> None:
        planner = GeminiPlanner(api_key="fake-test-key")
        with self.assertRaisesRegex(GeminiError, "findings"):
            planner.plan({"findings": None})

    def test_validates_model_output_against_report_evidence(self) -> None:
        planner = GeminiPlanner(api_key="fake-test-key")
        result = planner._validate_plan(self.plan, {
            "Failed to load plugin ExamplePlugin": "plugin_load"
        })
        self.assertEqual(result["mode"], "advisory-only")
        self.assertEqual(result["executed_actions"], [])
        self.assertEqual(len(result["recommendations"]), 1)

    def test_rejects_hallucinated_evidence(self) -> None:
        planner = GeminiPlanner(api_key="fake-test-key")
        altered = json.loads(json.dumps(self.plan))
        altered["recommendations"][0]["evidence"] = "The server is compromised"
        with self.assertRaisesRegex(GeminiError, "evidence"):
            planner._validate_plan(altered, {
                "Failed to load plugin ExamplePlugin": "plugin_load"
            })

    def test_rejects_category_mismatch(self) -> None:
        planner = GeminiPlanner(api_key="fake-test-key")
        altered = json.loads(json.dumps(self.plan))
        altered["recommendations"][0]["category"] = "connection"
        with self.assertRaisesRegex(GeminiError, "evidence"):
            planner._validate_plan(altered, {
                "Failed to load plugin ExamplePlugin": "plugin_load"
            })

    def test_rejects_extra_fields_and_unbounded_recommendations(self) -> None:
        planner = GeminiPlanner(api_key="fake-test-key")
        altered = dict(self.plan, command="op")
        with self.assertRaisesRegex(GeminiError, "schema"):
            planner._validate_plan(altered, {})
        altered = json.loads(json.dumps(self.plan))
        altered["recommendations"] = altered["recommendations"] * 13
        with self.assertRaisesRegex(GeminiError, "too many"):
            planner._validate_plan(altered, {
                "Failed to load plugin ExamplePlugin": "plugin_load"
            })

    def test_sends_key_in_header_not_url_and_parses_response(self) -> None:
        api_payload = {
            "candidates": [{
                "content": {"parts": [{"text": json.dumps(self.plan)}]}
            }]
        }
        response = io.BytesIO(json.dumps(api_payload).encode("utf-8"))
        planner = GeminiPlanner(api_key="fake-test-key", model="gemini-test")
        with patch("starsboxpvp.ai_agent.urlopen", return_value=response) as mocked:
            result = planner.plan(self.report)
        request = mocked.call_args.args[0]
        self.assertNotIn("fake-test-key", request.full_url)
        self.assertEqual(request.get_header("X-goog-api-key"), "fake-test-key")
        self.assertEqual(result["summary"], self.plan["summary"])
        self.assertEqual(result["executed_actions"], [])

    def test_does_not_leak_http_response_body(self) -> None:
        from urllib.error import HTTPError

        planner = GeminiPlanner(api_key="fake-test-key")
        error = HTTPError("https://example.invalid", 403, "denied", {}, io.BytesIO(b"secret"))
        with patch("starsboxpvp.ai_agent.urlopen", side_effect=error):
            with self.assertRaisesRegex(GeminiError, "HTTP 403") as caught:
                planner.plan(self.report)
        self.assertNotIn("secret", str(caught.exception))


if __name__ == "__main__":
    unittest.main()
