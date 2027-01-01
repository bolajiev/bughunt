"""Tests for local secret redaction."""

from __future__ import annotations

import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from _helpers import SCRIPTS_DIR  # noqa: E402

import redact_secrets  # noqa: E402

# Obviously synthetic fixture values. None of these is a live credential.
FAKE_JWT = "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJmaWN0aW9uYWwifQ.c2lnbmF0dXJl"
FAKE_BEARER = "fixtureBearerValue1234567890"
FAKE_AWS = "AKIA" + "FIXTURE000000000"
FAKE_GITHUB = "ghp_" + "F" * 36
FAKE_STRIPE = "sk_live_" + "F" * 24
FAKE_PRIVATE_KEY = "-----BEGIN PRIVATE KEY-----\nMIIFakeKeyMaterial\n-----END PRIVATE KEY-----"


class TextRedactionTests(unittest.TestCase):
    def test_redacts_headers_cookies_and_fields(self) -> None:
        text = (
            "Authorization: Bearer " + FAKE_BEARER + "\n"
            "Proxy-Authorization: Basic dXNlcjpwYXNz\n"
            "Cookie: session=fake-session-value; theme=dark\n"
            "Set-Cookie: sid=fake-set-cookie; HttpOnly\n"
            "password = \"fake password with spaces\"\n"
            "api_key: fake-api-key\n"
            "client_secret='fake-client-secret'\n"
            "HTTP_AUTHORIZATION=Bearer fake-env-bearer-token\n"
            "x-auth-token: fake-x-auth-token\n"
            "x = 1\n"
        )
        output, counts = redact_secrets.redact_text(text)
        for secret in ("fixtureBearerValue", "dXNlcjpwYXNz", "fake-session-value", "fake-set-cookie", "fake password", "fake-api-key", "fake-client-secret", "fake-env-bearer-token", "fake-x-auth-token"):
            self.assertNotIn(secret, output)
        self.assertIn("Authorization: [REDACTED]", output)
        self.assertIn("Cookie: [REDACTED]", output)
        self.assertIn("password = \"[REDACTED]\"", output)
        self.assertIn("x = 1", output)
        self.assertGreaterEqual(sum(counts.values()), 9)
        self.assertEqual(redact_secrets.redact_text(output)[1], {})

    def test_redacts_tokens_credentials_and_keys(self) -> None:
        text = "\n".join(
            [
                "Bearer " + FAKE_BEARER,
                "Basic dXNlcjpwYXNz",
                "jwt=" + FAKE_JWT,
                "aws=" + FAKE_AWS,
                "github=" + FAKE_GITHUB,
                "stripe=" + FAKE_STRIPE,
                "url=https://fixture-user:fixture-pass@example.test/path",
                "query=https://example.test/cb?code=fake-code&state=fake-state&ok=1",
                FAKE_PRIVATE_KEY,
            ]
        )
        output, counts = redact_secrets.redact_text(text)
        for secret in (FAKE_BEARER, "dXNlcjpwYXNz", FAKE_JWT, FAKE_AWS, FAKE_GITHUB, FAKE_STRIPE, "fixture-pass", "fake-code", "fake-state", "MIIFakeKeyMaterial"):
            self.assertNotIn(secret, output)
        self.assertIn("https://[REDACTED]@example.test/path", output)
        self.assertIn("code=[REDACTED]", output)
        self.assertIn("state=[REDACTED]", output)
        self.assertIn("ok=1", output)
        self.assertEqual(redact_secrets.redact_text(output)[1], {})
        self.assertIn("provider_token", counts)
        self.assertIn("private_key", counts)

    def test_does_not_over_redact_normal_content(self) -> None:
        text = (
            "token_count: 42\n"
            "status_code: 200\n"
            "monkey=banana\n"
            "authorization is required for this endpoint.\n"
            "The state machine accepts pending and paid states.\n"
        )
        output, counts = redact_secrets.redact_text(text)
        self.assertEqual(output, text)
        self.assertEqual(counts, {})
        self.assertEqual(redact_secrets.detect_secrets(text), [])

    def test_redaction_is_idempotent_and_detection_ignores_markers(self) -> None:
        output, _ = redact_secrets.redact_text("Authorization: Bearer " + FAKE_BEARER + "\npassword=[REDACTED]\n")
        second, counts = redact_secrets.redact_text(output)
        self.assertEqual(second, output)
        self.assertEqual(counts, {})
        self.assertEqual(redact_secrets.detect_secrets(output), [])
        for marker in (
            "Authorization: [REDACTED]",
            "Cookie: [REDACTED]",
            "Bearer [REDACTED]",
            "password=[REDACTED]",
            "\"password\": \"[REDACTED]\"",
            "https://[REDACTED]@example.test/?code=[REDACTED]",
        ):
            with self.subTest(marker=marker):
                self.assertEqual(redact_secrets.detect_secrets(marker), [])


class StructureRedactionTests(unittest.TestCase):
    def test_json_headers_cookies_and_nested_fields(self) -> None:
        data = {
            "headers": [
                {"name": "Authorization", "value": "Bearer " + FAKE_BEARER},
                {"name": "X-Api-Key", "value": "fake-header-key"},
                {"name": "Accept", "value": "application/json"},
                {"name": "Referer", "value": "https://example.test/?token=fake-query-token"},
            ],
            "cookies": [
                {"name": "theme", "value": "dark", "path": "/", "httpOnly": False},
                {"name": "session", "value": "fake-cookie-value"},
            ],
            "url": "https://example.test/callback?code=fake-code&page=2",
            "body": {"password": "fake-password", "note": "keep me", "nested": {"apiKey": "fake-camel-key"}},
            "queryString": [{"name": "access_token", "value": "fake-query-token"}, {"name": "page", "value": "2"}],
            "status_code": 200,
            "state": "CA",
        }
        output, counts = redact_secrets.redact_data(data)
        rendered = json.dumps(output)
        for secret in ("fixtureBearerValue", "fake-header-key", "fake-query-token", "dark", "fake-cookie-value", "fake-code", "fake-password", "fake-camel-key"):
            self.assertNotIn(secret, rendered)
        self.assertEqual(output["headers"][2]["value"], "application/json")
        self.assertEqual(output["cookies"][0]["path"], "/")
        self.assertFalse(output["cookies"][0]["httpOnly"])
        self.assertEqual(output["body"]["note"], "keep me")
        self.assertEqual(output["queryString"][1]["value"], "2")
        self.assertEqual(output["status_code"], 200)
        self.assertEqual(output["state"], "[REDACTED]")
        # The input object is not modified.
        self.assertEqual(data["body"]["password"], "fake-password")
        self.assertGreaterEqual(sum(counts.values()), 5)

    def test_json_pair_forms(self) -> None:
        data = {"name": "Authorization", "value": "Bearer " + FAKE_BEARER, "comment": "keep"}
        output, _ = redact_secrets.redact_data(data)
        self.assertEqual(output["value"], "[REDACTED]")
        self.assertEqual(output["comment"], "keep")
        data = {"name": "session", "value": "fake"}
        output, _ = redact_secrets.redact_data(data)
        self.assertEqual(output["value"], "[REDACTED]")


class FileRedactionTests(unittest.TestCase):
    def test_redacts_to_new_file_and_preserves_original(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            source = Path(tmp) / "raw.txt"
            original = "Authorization: Bearer " + FAKE_BEARER + "\n"
            source.write_text(original, encoding="utf-8")
            destination = Path(tmp) / "clean.txt"
            counts = redact_secrets.redact_file(source, destination)
            self.assertEqual(source.read_text(encoding="utf-8"), original)
            self.assertIn("[REDACTED]", destination.read_text(encoding="utf-8"))
            self.assertNotIn(FAKE_BEARER, destination.read_text(encoding="utf-8"))
            self.assertGreater(sum(counts.values()), 0)
            with self.assertRaises(FileExistsError):
                redact_secrets.redact_file(source, destination)
            redact_secrets.redact_file(source, destination, force=True)

    def test_refuses_to_overwrite_input(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            source = Path(tmp) / "raw.txt"
            source.write_text("Authorization: Bearer " + FAKE_BEARER, encoding="utf-8")
            with self.assertRaises(ValueError):
                redact_secrets.redact_file(source, source)
            self.assertIn(FAKE_BEARER, source.read_text(encoding="utf-8"))

    def test_json_mode_validates_and_redacts(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            source = Path(tmp) / "data.json"
            source.write_text(json.dumps({"api_key": "fake-json-key", "ok": True}), encoding="utf-8")
            destination = Path(tmp) / "out.json"
            redact_secrets.redact_file(source, destination)
            self.assertEqual(json.loads(destination.read_text(encoding="utf-8")), {"api_key": "[REDACTED]", "ok": True})
            broken = Path(tmp) / "broken.json"
            broken.write_text("{broken", encoding="utf-8")
            with self.assertRaises(ValueError):
                redact_secrets.redact_file(broken, Path(tmp) / "broken-out.json")
            with self.assertRaises(ValueError):
                redact_secrets.redact_file(Path(tmp) / "missing.txt", Path(tmp) / "out2.txt")


class RedactCliTests(unittest.TestCase):
    def run_cli(self, *args: str) -> subprocess.CompletedProcess[str]:
        return subprocess.run(
            [sys.executable, str(SCRIPTS_DIR / "redact_secrets.py"), *args],
            capture_output=True,
            text=True,
            check=False,
        )

    def test_cli_exit_codes_and_no_secret_in_stdout(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            source = Path(tmp) / "raw.txt"
            source.write_text("Authorization: Bearer " + FAKE_BEARER + "\n", encoding="utf-8")
            output = Path(tmp) / "clean.txt"
            result = self.run_cli(str(source), "--output", str(output))
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertNotIn(FAKE_BEARER, result.stdout + result.stderr)
            self.assertIn("Redacted", result.stdout)
            refused = self.run_cli(str(source), "--output", str(output))
            self.assertEqual(refused.returncode, 1)
            same = self.run_cli(str(source), "--output", str(source), "--force")
            self.assertEqual(same.returncode, 2)
            self.assertIn(FAKE_BEARER, source.read_text(encoding="utf-8"))
            missing = self.run_cli(str(Path(tmp) / "missing.txt"), "--output", str(Path(tmp) / "x"))
            self.assertEqual(missing.returncode, 2)
            help_result = self.run_cli("--help")
            self.assertEqual(help_result.returncode, 0)


if __name__ == "__main__":
    unittest.main()
