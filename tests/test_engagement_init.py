"""Tests for engagement workspace initialization."""

from __future__ import annotations

import json
import sys
import tempfile
import unittest
from datetime import datetime, timezone
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from _helpers import active_scope, write_json  # noqa: E402

import engagement_init  # noqa: E402
from scope_guard import ScopePolicy  # noqa: E402


class EngagementInitTests(unittest.TestCase):
    def test_creates_workspace_with_unconfirmed_scope(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            workspace = Path(tmp) / "acme"
            result = engagement_init.initialize_engagement(
                workspace,
                name="Acme Public Program",
                researcher="Alex Example",
                platform="HackerOne",
                timestamp=datetime(2026, 1, 2, 3, 4, 5, tzinfo=timezone.utc),
            )
            self.assertEqual(result["slug"], "acme-public-program")
            self.assertFalse(result["scope_authorization_confirmed"])
            for relative in (
                "engagement.json",
                "scope.json",
                "README.md",
                "testing-checklist.md",
                "evidence-log.md",
                "notes/research-log.md",
                "evidence/raw",
                "findings",
                "reports",
                "notes",
            ):
                self.assertTrue((workspace / relative).exists(), relative)
            engagement = json.loads((workspace / "engagement.json").read_text(encoding="utf-8"))
            self.assertEqual(engagement["name"], "Acme Public Program")
            self.assertEqual(engagement["status"], "intake")
            scope = json.loads((workspace / "scope.json").read_text(encoding="utf-8"))
            self.assertFalse(scope["authorization"]["confirmed"])
            self.assertEqual(scope["engagement"]["name"], "Acme Public Program")
            ScopePolicy(scope)  # generated scope remains structurally valid

    def test_refuses_existing_workspace_without_modifying_it(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            workspace = Path(tmp) / "acme"
            workspace.mkdir()
            marker = workspace / "keep.txt"
            marker.write_text("user data", encoding="utf-8")
            with self.assertRaises(engagement_init.InitError):
                engagement_init.initialize_engagement(workspace, name="Acme")
            self.assertEqual(marker.read_text(encoding="utf-8"), "user data")
            self.assertFalse((workspace / "scope.json").exists())

    def test_copies_and_validates_existing_scope(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            scope_path = Path(tmp) / "source-scope.json"
            write_json(scope_path, active_scope())
            workspace = Path(tmp) / "engagement"
            result = engagement_init.initialize_engagement(
                workspace,
                name="Fictional Example",
                slug="fictional-example",
                engagement_type="private-program",
                scope_file=scope_path,
            )
            self.assertTrue(result["scope_authorization_confirmed"])
            copied = json.loads((workspace / "scope.json").read_text(encoding="utf-8"))
            self.assertEqual(copied["engagement"]["name"], "Fictional Example")
            self.assertEqual(copied["engagement"]["type"], "private-program")

    def test_rejects_invalid_scope_before_creating_workspace(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            scope_path = Path(tmp) / "bad-scope.json"
            bad = active_scope()
            bad["targets"]["wildcard_domains"] = ["*"]
            write_json(scope_path, bad)
            workspace = Path(tmp) / "engagement"
            with self.assertRaises(engagement_init.InitError):
                engagement_init.initialize_engagement(workspace, name="Bad", scope_file=scope_path)
            self.assertFalse(workspace.exists())

    def test_slugify_and_validation(self) -> None:
        self.assertEqual(engagement_init.slugify("  Example Program!! 2027 "), "example-program-2027")
        self.assertEqual(engagement_init.slugify("***"), "engagement")
        with tempfile.TemporaryDirectory() as tmp:
            with self.assertRaises(engagement_init.InitError):
                engagement_init.initialize_engagement(Path(tmp) / "x", name="Valid", slug="Bad Slug")


if __name__ == "__main__":
    unittest.main()
