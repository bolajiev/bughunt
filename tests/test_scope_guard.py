"""Tests for the fail-closed scope and authorization engine."""

from __future__ import annotations

import copy
import json
import subprocess
import sys
import tempfile
import unittest
from datetime import datetime, timezone
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from _helpers import SCRIPTS_DIR, active_scope, blank_scope, write_json  # noqa: E402

import scope_guard  # noqa: E402
from scope_guard import ScopeError, ScopePolicy, normalize_path, parse_target  # noqa: E402

NOW = datetime(2026, 1, 1, 12, 0, 0, tzinfo=timezone.utc)


def policy(scope: dict | None = None) -> ScopePolicy:
    return ScopePolicy(scope if scope is not None else active_scope())


class ScopeMatchingTests(unittest.TestCase):
    def assertDecision(self, url: str, expected: bool, **kwargs) -> scope_guard.Decision:
        decision = policy().evaluate(url, mode="passive", category="reconnaissance", now=NOW, **kwargs)
        self.assertEqual(decision.in_scope, expected, f"{url}: {decision.reasons}")
        self.assertEqual(decision.permitted, expected, f"{url}: {decision.reasons}")
        return decision

    def test_exact_domain_and_explicit_subdomain(self) -> None:
        self.assertDecision("https://example.com/", True)
        self.assertDecision("https://api.example.com/v1/me", True)
        self.assertDecision("http://example.com:80/", True)

    def test_unlisted_subdomain_is_not_covered_by_apex(self) -> None:
        self.assertDecision("https://app.example.com/", False)
        self.assertDecision("https://deep.api.example.com/", False)

    def test_wildcard_matches_subdomains_but_not_apex(self) -> None:
        self.assertDecision("https://dev.example.com/", False)
        self.assertDecision("https://beta.dev.example.com/", True)
        self.assertDecision("https://a.b.dev.example.com/", True)

    def test_misleading_suffixes_and_lookalikes_are_rejected(self) -> None:
        for url in (
            "https://example.com.attacker.test/",
            "https://notexample.com/",
            "https://example.com.evil.test/",
            "https://api.example.com.attacker.test/",
            "https://example.com./",
            "https://example.com.evil.test./",
            "https://evil-dev.example.com/",
            "https://fakedev.example.com/",
            "https://dev.example.com.attacker.test/",
        ):
            with self.subTest(url=url):
                if url == "https://example.com./":
                    # A trailing root dot is a canonical spelling of the same host.
                    self.assertDecision(url, True)
                else:
                    self.assertDecision(url, False)

    def test_exclusions_take_precedence(self) -> None:
        self.assertDecision("https://admin.example.com/", False)
        self.assertDecision("https://x.internal.dev.example.com/", False)
        self.assertDecision("https://example.com/admin", False)
        self.assertDecision("https://example.com/admin/users", False)
        self.assertDecision("https://example.com/api/internal/health", False)
        # Segment boundary: /administrator is not under excluded /admin.
        self.assertDecision("https://example.com/administrator", True)
        self.assertDecision("https://example.com/api/internalish", True)

    def test_path_traversal_and_encoding_are_normalized(self) -> None:
        self.assertEqual(normalize_path("/a/./b/../c"), "/a/c")
        self.assertEqual(normalize_path("//api///users/"), "/api/users")
        self.assertEqual(normalize_path("/api/%2e%2e/admin"), "/admin")
        self.assertEqual(normalize_path("/api/%252e%252e/admin"), "/admin")
        for url in (
            "https://example.com/api/../admin",
            "https://example.com/api/%2e%2e/admin",
            "https://example.com/api/%252e%252e/admin",
            "https://example.com/api/%2E%2E/admin",
            "https://example.com/api/%2e%2e%2fadmin",
            "https://example.com/api/..%5cadmin",
            "https://example.com/api/%252e%252e%252fadmin",
        ):
            with self.subTest(url=url):
                self.assertDecision(url, False)

    def test_backslash_is_not_a_path_normalizer(self) -> None:
        with self.assertRaises(ScopeError):
            parse_target("https://example.com\\@attacker.test/")

    def test_ip_and_cidr_matching(self) -> None:
        self.assertDecision("https://203.0.113.10/", True)
        self.assertDecision("https://203.0.113.11/", False)
        self.assertDecision("https://198.51.100.1/", True)
        self.assertDecision("https://198.51.100.20/", False)
        self.assertDecision("https://198.51.100.2/", False)  # excluded IP
        self.assertDecision("https://198.51.100.9/", False)  # excluded CIDR
        self.assertDecision("https://[2001:db8:10::1]/", True)
        self.assertDecision("https://[2001:db8:11::1]/", False)
        self.assertDecision("https://[::ffff:203.0.113.10]/", True)
        self.assertDecision("https://[::ffff:203.0.113.11]/", False)

    def test_protocol_port_and_path_restrictions(self) -> None:
        self.assertDecision("https://example.com:8443/", True)
        self.assertDecision("https://example.com:9443/", False)
        with self.assertRaises(ScopeError):
            parse_target("ftp://example.com/")
        scope = active_scope()
        scope["targets"]["protocols"] = ["https"]
        scope["targets"]["ports"] = [443]
        self.assertFalse(ScopePolicy(scope).evaluate("http://example.com/", mode="passive", now=NOW).permitted)
        self.assertFalse(ScopePolicy(scope).evaluate("https://example.com:8443/", mode="passive", now=NOW).permitted)
        scope = active_scope()
        scope["targets"]["paths"] = ["/api"]
        self.assertTrue(ScopePolicy(scope).evaluate("https://example.com/api", mode="passive", now=NOW).permitted)
        self.assertTrue(ScopePolicy(scope).evaluate("https://example.com/api/v1", mode="passive", now=NOW).permitted)
        self.assertFalse(ScopePolicy(scope).evaluate("https://example.com/apix", mode="passive", now=NOW).permitted)
        self.assertFalse(ScopePolicy(scope).evaluate("https://example.com/other", mode="passive", now=NOW).permitted)

    def test_unicode_idn_hosts_are_normalized(self) -> None:
        scope = active_scope()
        scope["targets"]["domains"].append("xn--bcher-kva.example")
        result = ScopePolicy(scope).evaluate("https://bücher.example/", mode="passive", now=NOW)
        self.assertTrue(result.permitted, result.reasons)
        self.assertEqual(result.target.host, "xn--bcher-kva.example")

    def test_url_normalization_case_default_port_and_fragment(self) -> None:
        target = parse_target("HTTPS://EXAMPLE.COM.:443/a/../b?x=1#frag")
        self.assertEqual(target.normalized_url, "https://example.com/b?x=1")
        self.assertEqual(target.port, 443)
        self.assertEqual(target.path, "/b")

    def test_malformed_targets_raise_scope_error(self) -> None:
        targets = [
            "",
            "   ",
            "example.com",
            "ftp://example.com/",
            "https:///nohost",
            "https://user:pass@example.com/",
            "https://example.com@attacker.test/",
            "https://example.com:99999/",
            "https://example.com:notaport/",
            "https://exa mple.com/",
            "https://example.com/path with space",
            "https://example.com../",
            "https://example.com/%ZZ",
            "https://example.com/%",
            "https://[2001:db8::1/",
            "https://127.1/",
            "https://2130706433/",
            "https://example.com/\x00",
            " https://example.com/",
            "https://example.com/ ",
            "https://example.com\\@attacker.test/",
            "javascript:alert(1)",
            "https://example..com/",
            "https://-bad.example.com/",
        ]
        for url in targets:
            with self.subTest(url=url):
                with self.assertRaises(ScopeError):
                    parse_target(url)

    def test_normalize_path_rejects_nonconvergent_encoding(self) -> None:
        with self.assertRaises(ScopeError):
            normalize_path("/" + "%25" * 10 + "2e%252e/admin")


class RedirectTests(unittest.TestCase):
    def test_relative_redirect_in_scope(self) -> None:
        result = policy().evaluate_redirect(
            "https://example.com/login", "/account/settings", mode="passive", now=NOW
        )
        self.assertTrue(result.permitted, result.reasons)
        self.assertEqual(result.target.normalized_url, "https://example.com/account/settings")

    def test_absolute_redirect_to_unlisted_host_is_denied(self) -> None:
        result = policy().evaluate_redirect(
            "https://example.com/login", "https://attacker.test/collect", mode="passive", now=NOW
        )
        self.assertFalse(result.permitted)
        self.assertTrue(any("redirect from" in reason for reason in result.reasons))

    def test_protocol_relative_and_excluded_redirects_are_denied(self) -> None:
        for location in ("//attacker.test/x", "https://admin.example.com/", "/admin", "http://example.com/"):
            with self.subTest(location=location):
                scope = active_scope()
                if location == "http://example.com/":
                    scope["targets"]["protocols"] = ["https"]
                result = ScopePolicy(scope).evaluate_redirect(
                    "https://example.com/start", location, mode="passive", now=NOW
                )
                self.assertFalse(result.permitted, result.reasons)

    def test_redirect_to_raw_ip_outside_cidr_is_denied(self) -> None:
        result = policy().evaluate_redirect(
            "https://example.com/start", "http://169.254.169.254/latest/meta-data/", mode="passive", now=NOW
        )
        self.assertFalse(result.permitted)

    def test_relative_redirect_path_traversal_to_excluded_path(self) -> None:
        result = policy().evaluate_redirect(
            "https://example.com/api/x", "../admin", mode="passive", now=NOW
        )
        self.assertFalse(result.permitted)


class AuthorizationAndModeTests(unittest.TestCase):
    def test_offline_is_never_permitted_even_in_scope(self) -> None:
        result = policy().evaluate("https://example.com/", mode="offline")
        self.assertTrue(result.in_scope)
        self.assertFalse(result.permitted)
        self.assertIn("offline mode forbids network activity", result.reasons[0])

    def test_unknown_authorization_disables_active_testing(self) -> None:
        scope = active_scope()
        scope["authorization"].update({"confirmed": False, "confirmed_by": "", "confirmed_at": "", "evidence": ""})
        result = ScopePolicy(scope).evaluate(
            "https://example.com/",
            mode="active-safe",
            category="authorization",
            operation="Check object ownership",
            operation_confirmed=True,
            now=NOW,
        )
        self.assertFalse(result.permitted)
        self.assertTrue(any("authorization.confirmed" in reason for reason in result.reasons))

    def test_passive_does_not_require_authorization_record(self) -> None:
        scope = active_scope()
        scope["authorization"].update({"confirmed": False, "confirmed_by": "", "confirmed_at": "", "evidence": ""})
        result = ScopePolicy(scope).evaluate("https://example.com/", mode="passive", now=NOW)
        self.assertTrue(result.permitted, result.reasons)
        self.assertEqual(result.category, "reconnaissance")

    def test_active_safe_requires_every_confirmation(self) -> None:
        good = policy().evaluate(
            "https://example.com/",
            mode="active-safe",
            category="authorization",
            operation="Compare researcher-owned objects",
            operation_confirmed=True,
            now=NOW,
        )
        self.assertTrue(good.permitted, good.reasons)
        cases = [
            {"operation": None, "operation_confirmed": True},
            {"operation": "Check ownership", "operation_confirmed": False},
            {"operation": "   ", "operation_confirmed": True},
            {"operation": "Check ownership", "operation_confirmed": True, "category": None},
            {"operation": "Check ownership", "operation_confirmed": True, "category": "unknown-category"},
            {"operation": "Check ownership", "operation_confirmed": True, "category": "denial-of-service"},
        ]
        for overrides in cases:
            kwargs = {
                "mode": "active-safe",
                "category": "authorization",
                "operation": "Check ownership",
                "operation_confirmed": True,
                "now": NOW,
            }
            kwargs.update(overrides)
            with self.subTest(overrides=overrides):
                result = policy().evaluate("https://example.com/", **kwargs)
                self.assertFalse(result.permitted, result.reasons)

    def test_incomplete_confirmed_authorization_is_rejected(self) -> None:
        for field, value in (
            ("confirmed_by", ""),
            ("confirmed_at", ""),
            ("contributing_evidence", None),
            ("confirmed_at", "2026-01-01T00:00:00"),
            ("confirmed_at", "not-a-date"),
        ):
            scope = active_scope()
            if field == "contributing_evidence":
                scope["authorization"]["evidence"] = ""
            else:
                scope["authorization"][field] = value
            with self.subTest(field=field, value=value):
                result = ScopePolicy(scope).evaluate(
                    "https://example.com/",
                    mode="active-safe",
                    category="authorization",
                    operation="Check ownership",
                    operation_confirmed=True,
                    now=NOW,
                )
                self.assertFalse(result.permitted)

    def test_lab_mode_requires_designated_lab_environment(self) -> None:
        scope = active_scope()
        scope["authorization"]["lab_environment"] = False
        result = ScopePolicy(scope).evaluate(
            "https://example.com/",
            mode="lab",
            category="authorization",
            operation="Run lab exercise",
            operation_confirmed=True,
            now=NOW,
        )
        self.assertFalse(result.permitted)
        self.assertTrue(any("lab_environment" in reason for reason in result.reasons))

    def test_forbidden_and_unlisted_categories(self) -> None:
        scope = active_scope()
        scope["testing"]["forbidden_categories"] = ["business-logic"]
        result = ScopePolicy(scope).evaluate(
            "https://example.com/",
            mode="active-safe",
            category="business-logic",
            operation="Check coupon reuse",
            operation_confirmed=True,
            now=NOW,
        )
        self.assertFalse(result.permitted)
        self.assertIn("testing category is explicitly forbidden", result.reasons)

    def test_testing_windows(self) -> None:
        before = datetime(2026, 1, 1, 8, 59, 59, tzinfo=timezone.utc)
        inside = datetime(2026, 1, 1, 12, 0, tzinfo=timezone.utc)
        after = datetime(2026, 1, 1, 17, 0, 1, tzinfo=timezone.utc)
        self.assertFalse(policy().evaluate("https://example.com/", mode="passive", now=before).permitted)
        self.assertTrue(policy().evaluate("https://example.com/", mode="passive", now=inside).permitted)
        self.assertFalse(policy().evaluate("https://example.com/", mode="passive", now=after).permitted)

    def test_no_testing_windows_means_no_schedule_restriction(self) -> None:
        scope = active_scope()
        scope["targets"]["testing_windows"] = []
        result = ScopePolicy(scope).evaluate("https://example.com/", mode="passive", now=NOW)
        self.assertTrue(result.permitted, result.reasons)

    def test_category_is_case_insensitive(self) -> None:
        result = policy().evaluate(
            "https://example.com/",
            mode="active-safe",
            category=" Authorization ",
            operation="Check ownership",
            operation_confirmed=True,
            now=NOW,
        )
        self.assertTrue(result.permitted, result.reasons)
        self.assertEqual(result.category, "authorization")


class ScopeDocumentValidationTests(unittest.TestCase):
    def test_blank_template_loads_and_denies_everything(self) -> None:
        scope_policy = ScopePolicy(blank_scope())
        self.assertFalse(scope_policy.evaluate("https://example.com/", mode="passive", now=NOW).permitted)
        self.assertFalse(scope_policy.authorization_problems() == [])  # unconfirmed

    def test_invalid_schema_and_fields_raise(self) -> None:
        mutations = [
            lambda s: s.update({"schema_version": "2.0"}),
            lambda s: s.pop("authorization"),
            lambda s: s["authorization"].update({"confirmed": "yes"}),
            lambda s: s["targets"].pop("protocols"),
            lambda s: s["targets"].update({"protocols": ["gopher"]}),
            lambda s: s["targets"].update({"ports": []}),
            lambda s: s["targets"].update({"ports": [0]}),
            lambda s: s["targets"].update({"paths": []}),
            lambda s: s["targets"].update({"paths": ["no-leading-slash"]}),
            lambda s: s["targets"].update({"wildcard_domains": ["*"]}),
            lambda s: s["targets"].update({"wildcard_domains": ["*."]}),
            lambda s: s["targets"].update({"wildcard_domains": ["*.com"]}),
            lambda s: s["targets"].update({"domains": ["https://example.com"]}),
            lambda s: s["targets"].update({"domains": ["*.example.com"]}),
            lambda s: s["targets"].update({"domains": ["example.com/path"]}),
            lambda s: s["targets"].update({"cidr_ranges": ["198.51.100.1/24"]}),
            lambda s: s["targets"].update({"testing_windows": [{"start": "2026-01-01T10:00:00", "end": "2026-01-01T11:00:00Z"}]}),
            lambda s: s["targets"].update({"testing_windows": [{"start": "2026-01-01T12:00:00Z", "end": "2026-01-01T11:00:00Z"}]}),
            lambda s: s["testing"].update({"allowed_categories": ["Bad Category!"]}),
            lambda s: s["targets"].update({"ports": [True]}),
        ]
        for index, mutate in enumerate(mutations):
            scope = active_scope()
            mutate(scope)
            with self.subTest(index=index):
                with self.assertRaises(ScopeError):
                    ScopePolicy(scope)

    def test_parser_handles_unicode_and_trailing_dot_hosts(self) -> None:
        target = parse_target("https://BÜCHER.example.:443/")
        self.assertEqual(target.host, "xn--bcher-kva.example")
        self.assertEqual(target.normalized_url, "https://xn--bcher-kva.example/")


class ScopeGuardCliTests(unittest.TestCase):
    def run_cli(self, *args: str) -> subprocess.CompletedProcess[str]:
        return subprocess.run(
            [sys.executable, str(SCRIPTS_DIR / "scope_guard.py"), *args],
            capture_output=True,
            text=True,
            check=False,
        )

    def test_cli_help_and_denied_default(self) -> None:
        help_result = self.run_cli("--help")
        self.assertEqual(help_result.returncode, 0)
        with tempfile.TemporaryDirectory() as tmp:
            scope_path = Path(tmp) / "scope.json"
            write_json(scope_path, blank_scope())
            result = self.run_cli("--scope", str(scope_path), "--url", "https://example.com/", "--mode", "passive")
            self.assertEqual(result.returncode, 1, result.stderr)
            payload = json.loads(result.stdout)
            self.assertFalse(payload["permitted"])

    def test_cli_active_safe_success_and_denial(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            scope_path = Path(tmp) / "scope.json"
            write_json(scope_path, active_scope())
            # The helper scope has a 2026 window; use a fresh window for the current clock.
            scope = active_scope()
            now = datetime.now(timezone.utc)
            scope["targets"]["testing_windows"] = []
            write_json(scope_path, scope)
            base_args = [
                "--scope", str(scope_path),
                "--mode", "active-safe",
                "--category", "authorization",
                "--operation", "Compare researcher-owned test objects",
                "--url", "https://example.com/api/orders/1",
            ]
            missing_confirmation = self.run_cli(*base_args)
            self.assertEqual(missing_confirmation.returncode, 1)
            permitted = self.run_cli(*base_args, "--operation-confirmed", "--format", "text")
            self.assertEqual(permitted.returncode, 0, permitted.stdout + permitted.stderr)
            self.assertIn("PERMITTED", permitted.stdout)
            out_of_scope = self.run_cli(
                "--scope", str(scope_path),
                "--mode", "active-safe",
                "--category", "authorization",
                "--operation", "Compare researcher-owned test objects",
                "--operation-confirmed",
                "--url", "https://example.com.attacker.test/",
            )
            self.assertEqual(out_of_scope.returncode, 1)

    def test_cli_redirect_check(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            scope_path = Path(tmp) / "scope.json"
            scope = active_scope()
            scope["targets"]["testing_windows"] = []
            write_json(scope_path, scope)
            result = self.run_cli(
                "--scope", str(scope_path),
                "--mode", "passive",
                "--url", "https://example.com/login",
                "--location", "https://attacker.test/",
            )
            self.assertEqual(result.returncode, 1)
            payload = json.loads(result.stdout)
            self.assertEqual(payload["check"], "redirect")
            self.assertFalse(payload["decision"]["in_scope"])

    def test_cli_errors_have_exit_code_two(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            bad_scope = Path(tmp) / "bad.json"
            bad_scope.write_text("{not json", encoding="utf-8")
            result = self.run_cli("--scope", str(bad_scope), "--url", "https://example.com/")
            self.assertEqual(result.returncode, 2)
            missing = self.run_cli("--scope", str(Path(tmp) / "missing.json"), "--url", "https://example.com/")
            self.assertEqual(missing.returncode, 2)
            scope_path = Path(tmp) / "good.json"
            write_json(scope_path, active_scope())
            malformed = self.run_cli("--scope", str(scope_path), "--url", "https://example.com:bad/")
            self.assertEqual(malformed.returncode, 2)
            no_url = self.run_cli("--scope", str(scope_path))
            self.assertEqual(no_url.returncode, 2)


if __name__ == "__main__":
    unittest.main()
