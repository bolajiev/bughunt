"""Tests for offline HAR analysis and redaction."""

from __future__ import annotations

import copy
import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from _helpers import SCRIPTS_DIR  # noqa: E402

import har_analyzer  # noqa: E402

FAKE_JWT = "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJmaWN0aW9uYWwifQ.c2lnbmF0dXJl"
FAKE_BEARER = "harFixtureBearer1234567890"
FAKE_SESSION = "har-fixture-session-value"
FAKE_PASSWORD = "har-fixture-password"


def sample_har() -> dict:
    return {
        "log": {
            "version": "1.2",
            "creator": {"name": "Fictional Browser", "version": "1.0"},
            "pages": [{"id": "page_1", "title": "Fictional app"}],
            "entries": [
                {
                    "pageref": "page_1",
                    "startedDateTime": "2026-01-01T12:00:00.000Z",
                    "time": 42.5,
                    "request": {
                        "method": "GET",
                        "url": "https://api.example.com/v1/users/me?include=profile&access_token=har-query-secret&page=2",
                        "httpVersion": "HTTP/2",
                        "cookies": [{"name": "sid", "value": FAKE_SESSION}],
                        "headers": [
                            {"name": "Authorization", "value": "Bearer " + FAKE_BEARER},
                            {"name": "Cookie", "value": "sid=" + FAKE_SESSION},
                            {"name": "Accept", "value": "application/json"},
                            {"name": "Referer", "value": "https://app.example.com/page?code=har-referer-code&tab=1"},
                        ],
                        "queryString": [
                            {"name": "include", "value": "profile"},
                            {"name": "access_token", "value": "har-query-secret"},
                            {"name": "page", "value": "2"},
                        ],
                    },
                    "response": {
                        "status": 200,
                        "headers": [{"name": "Content-Type", "value": "application/json"}, {"name": "Set-Cookie", "value": "sid=" + FAKE_SESSION}],
                        "cookies": [{"name": "sid", "value": FAKE_SESSION, "httpOnly": True}],
                        "content": {"size": 123, "mimeType": "application/json", "text": "{\"email\":\"private@example.test\"}"},
                    },
                },
                {
                    "pageref": "page_1",
                    "startedDateTime": "2026-01-01T12:00:01.000Z",
                    "time": 55,
                    "request": {
                        "method": "POST",
                        "url": "https://api.example.com/v1/login?next=%2Fhome",
                        "headers": [{"name": "Content-Type", "value": "application/x-www-form-urlencoded"}],
                        "queryString": [{"name": "next", "value": "/home"}],
                        "postData": {
                            "mimeType": "application/x-www-form-urlencoded",
                            "params": [
                                {"name": "email", "value": "researcher@example.test"},
                                {"name": "password", "value": FAKE_PASSWORD},
                            ],
                            "text": "email=researcher%40example.test&password=" + FAKE_PASSWORD,
                        },
                    },
                    "response": {"status": 302, "headers": [{"name": "Location", "value": "https://app.example.com/home?code=har-redirect-code"}], "content": {"size": 0}},
                },
                {
                    "startedDateTime": "2026-01-01T12:00:02.000Z",
                    "time": 10,
                    "request": {
                        "method": "POST",
                        "url": "https://api.example.com/v1/items",
                        "headers": [{"name": "Content-Type", "value": "application/json"}],
                        "postData": {
                            "mimeType": "application/json",
                            "text": json.dumps({"name": "fixture item", "secret": "har-body-secret", "nested": {"note": "kept"}}),
                        },
                    },
                    "response": {"status": 201},
                },
                {
                    "startedDateTime": "2026-01-01T12:00:03.000Z",
                    "time": 5,
                    "request": {
                        "method": "GET",
                        "url": "https://fixture-user:fixture-pass@api.example.com/v1/users/me?jwt=" + FAKE_JWT,
                        "headers": [],
                    },
                    "response": {"status": 200, "redirectURL": "https://app.example.com/?token=har-redirect-token"},
                },
            ],
        }
    }


class HarAnalysisTests(unittest.TestCase):
    def test_extracts_endpoints_methods_parameters_and_counts(self) -> None:
        summary = har_analyzer.analyze_har(sample_har(), source_name="/secret/path/capture.har")
        self.assertEqual(summary["source_file"], "capture.har")
        self.assertEqual(summary["entry_count"], 4)
        self.assertEqual(summary["page_count"], 1)
        endpoints = summary["endpoints"]
        self.assertEqual(len(endpoints), 3)
        me = next(item for item in endpoints if item["path"] == "/v1/users/me")
        self.assertEqual(me["request_count"], 2)
        self.assertEqual(me["methods"], ["GET"])
        self.assertEqual(me["query_parameters"], ["access_token", "include", "jwt", "page"])
        self.assertEqual(me["statuses"], [200])
        login = next(item for item in endpoints if item["path"] == "/v1/login")
        self.assertEqual(login["methods"], ["POST"])
        self.assertEqual(login["statuses"], [302])
        self.assertEqual(login["query_parameters"], ["next"])
        self.assertEqual(summary["redaction"]["query_values"], "sensitive-parameters")

    def test_redacts_sensitive_values_by_default(self) -> None:
        summary = har_analyzer.analyze_har(sample_har(), source_name="capture.har")
        rendered = json.dumps(summary)
        for secret in (
            FAKE_SESSION,
            FAKE_BEARER,
            FAKE_PASSWORD,
            "har-query-secret",
            "har-referer-code",
            "har-redirect-code",
            "har-redirect-token",
            "har-body-secret",
            "private@example.test",
            "fixture-pass",
            FAKE_JWT,
        ):
            self.assertNotIn(secret, rendered)
        self.assertNotIn("postData", rendered)
        self.assertNotIn("fixture item", rendered)
        first = summary["entries"][0]
        self.assertEqual(first["request"]["query"], [
            {"name": "include", "value": "profile"},
            {"name": "access_token", "value": "[REDACTED]"},
            {"name": "page", "value": "2"},
        ])
        self.assertEqual(first["request"]["cookies"], [{"name": "sid", "value": "[REDACTED]"}])
        self.assertEqual(first["response"]["cookies"][0]["value"], "[REDACTED]")
        self.assertEqual(first["request"]["headers"][0], {"name": "Authorization", "value": "[REDACTED]"})
        self.assertEqual(first["request"]["headers"][1], {"name": "Cookie", "value": "[REDACTED]"})
        self.assertEqual(first["request"]["headers"][2], {"name": "Accept", "value": "application/json"})
        self.assertIn("code=[REDACTED]", first["request"]["headers"][3]["value"])
        first_url = first["request"]["url"]
        self.assertIn("access_token=[REDACTED]", first_url)
        self.assertIn("include=profile", first_url)
        self.assertIn("page=2", first_url)

    def test_body_metadata_never_includes_raw_body_or_values(self) -> None:
        summary = har_analyzer.analyze_har(sample_har(), source_name="capture.har")
        login_body = summary["entries"][1]["request"]["body"]
        self.assertEqual(
            login_body["params"],
            [
                {"name": "email", "value": "[REDACTED]"},
                {"name": "password", "value": "[REDACTED]"},
            ],
        )
        self.assertTrue(login_body["raw_body_omitted"])
        json_body = summary["entries"][2]["request"]["body"]
        names = [param["name"] for param in json_body["params"]]
        self.assertIn("nested.note", names)
        self.assertIn("secret", names)
        self.assertTrue(all(param["value"] == "[REDACTED]" for param in json_body["params"]))
        self.assertEqual(json_body["text_length"], len(json.dumps({"name": "fixture item", "secret": "har-body-secret", "nested": {"note": "kept"}})))

    def test_query_fallback_from_url_when_list_missing(self) -> None:
        har = sample_har()
        entry = har["log"]["entries"][0]
        del entry["request"]["queryString"]
        summary = har_analyzer.analyze_har(har, source_name="capture.har")
        query = summary["entries"][0]["request"]["query"]
        self.assertEqual([item["name"] for item in query], ["include", "access_token", "page"])
        self.assertEqual(query[1]["value"], "[REDACTED]")

    def test_redact_all_values_still_keeps_metadata_and_omits_secrets(self) -> None:
        summary = har_analyzer.analyze_har(sample_har(), source_name="capture.har", redact_all_values=True)
        self.assertEqual(summary["redaction"]["query_values"], "all")
        first_query = summary["entries"][0]["request"]["query"]
        self.assertTrue(all(item["value"] == "[REDACTED]" for item in first_query))
        login_query = summary["entries"][1]["request"]["query"]
        self.assertEqual(login_query, [{"name": "next", "value": "[REDACTED]"}])
        rendered = json.dumps(summary)
        self.assertNotIn("profile", rendered)
        self.assertNotIn("researcher@example.test", rendered)

    def test_analysis_does_not_mutate_input(self) -> None:
        har = sample_har()
        before = copy.deepcopy(har)
        har_analyzer.analyze_har(har, source_name="capture.har")
        self.assertEqual(har, before)

    def test_creator_and_redirect_are_sanitized(self) -> None:
        har = sample_har()
        har["log"]["creator"]["name"] = "Tool Bearer " + FAKE_BEARER
        summary = har_analyzer.analyze_har(har, source_name="capture.har")
        self.assertNotIn(FAKE_BEARER, json.dumps(summary))
        self.assertIn("code=[REDACTED]", summary["entries"][1]["response"]["headers"][0]["value"])
        self.assertIn("token=[REDACTED]", summary["entries"][3]["response"]["redirect_url"])

    def test_malformed_har_is_rejected(self) -> None:
        bad_documents = [
            [],
            {},
            {"log": {}},
            {"log": {"entries": {}}},
            {"log": {"entries": ["not-an-object"]}},
            {"log": {"entries": [{"request": "not-an-object", "response": {}}]}},
            {"log": {"entries": [{"request": {"url": 42}, "response": {}}]}},
        ]
        for document in bad_documents:
            with self.subTest(document=document):
                with self.assertRaises(har_analyzer.HarError):
                    har_analyzer.analyze_har(document, source_name="bad.har")

    def test_entry_limit_is_enforced(self) -> None:
        har = {"log": {"entries": [{}] * (har_analyzer.MAX_ENTRIES + 1)}}
        with self.assertRaises(har_analyzer.HarError):
            har_analyzer.analyze_har(har, source_name="huge.har")


class HarMarkdownAndCliTests(unittest.TestCase):
    def run_cli(self, *args: str) -> subprocess.CompletedProcess[str]:
        return subprocess.run(
            [sys.executable, str(SCRIPTS_DIR / "har_analyzer.py"), *args],
            capture_output=True,
            text=True,
            check=False,
        )

    def test_markdown_render_contains_endpoints_and_no_secrets(self) -> None:
        summary = har_analyzer.analyze_har(sample_har(), source_name="capture.har")
        markdown = har_analyzer.render_markdown(summary)
        self.assertIn("# HAR analysis", markdown)
        self.assertIn("`/v1/users/me`", markdown)
        self.assertIn("`access_token`", markdown)
        for secret in (FAKE_SESSION, FAKE_BEARER, FAKE_PASSWORD, "har-body-secret", "har-query-secret"):
            self.assertNotIn(secret, markdown)

    def test_cli_stdout_file_overwrite_and_errors(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            har_path = Path(tmp) / "capture.har"
            har_path.write_text(json.dumps(sample_har()), encoding="utf-8")
            stdout_result = self.run_cli(str(har_path))
            self.assertEqual(stdout_result.returncode, 0, stdout_result.stderr)
            payload = json.loads(stdout_result.stdout)
            self.assertEqual(payload["entry_count"], 4)
            self.assertNotIn(FAKE_SESSION, stdout_result.stdout)
            self.assertNotIn(FAKE_BEARER, stdout_result.stdout)
            output = Path(tmp) / "out" / "summary.json"
            file_result = self.run_cli(str(har_path), "--output", str(output))
            self.assertEqual(file_result.returncode, 0, file_result.stderr)
            self.assertTrue(output.is_file())
            refused = self.run_cli(str(har_path), "--output", str(output))
            self.assertEqual(refused.returncode, 1)
            forced = self.run_cli(str(har_path), "--output", str(output), "--force", "--format", "markdown")
            self.assertEqual(forced.returncode, 0, forced.stderr)
            self.assertIn("# HAR analysis", output.read_text(encoding="utf-8"))
            malformed = Path(tmp) / "broken.har"
            malformed.write_text("{broken", encoding="utf-8")
            self.assertEqual(self.run_cli(str(malformed)).returncode, 2)
            self.assertEqual(self.run_cli(str(Path(tmp) / "missing.har")).returncode, 2)
            self.assertEqual(self.run_cli("--help").returncode, 0)


if __name__ == "__main__":
    unittest.main()
