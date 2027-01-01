"""Tests for finding and consolidated report validation."""

from __future__ import annotations

import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from typing import Any

sys.path.insert(0, str(Path(__file__).resolve().parent))
from _helpers import SCRIPTS_DIR, active_scope, write_json  # noqa: E402

import evidence_manifest  # noqa: E402
import report_validator  # noqa: E402

BASE_TIME = "2026-01-01T12:00:00Z"
FAKE_TOKEN = "fixtureBearerToken1234567890"


def default_meta() -> dict[str, Any]:
    return {
        "record_type": "finding",
        "finding_id": "BF-001",
        "title": "Order lookup crosses a tenant boundary",
        "target": "https://example.com/api/orders/1001",
        "category": "authorization",
        "status": "verified",
        "confidence": "high",
        "severity": "high",
        "discovered_at": "2026-01-01T10:00:00Z",
        "validated_at": BASE_TIME,
        "scope_reference": "scope.json",
        "evidence_refs": ["evidence/response.txt"],
        "evidence_manifest": "manifest.json",
        "cvss": "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:N/A:N",
    }


def default_sections() -> list[tuple[str, str]]:
    return [
        ("Summary", "A researcher-owned account can read another tenant's order by changing the numeric identifier."),
        ("Affected asset", "`https://example.com/api/orders/1001` on the in-scope API."),
        ("Weakness", "The handler authenticates the caller but does not verify that the order belongs to the caller's tenant."),
        ("Preconditions", "Two researcher-controlled accounts in separate tenants and one order owned by each."),
        ("Reproduction steps", "1. Sign in as the first researcher-owned account.\n2. Request the order owned by the second account."),
        ("Expected result", "The API returns HTTP 403 or 404 and no order data."),
        ("Actual result", "The API returns HTTP 200 with the second order's identifier and status."),
        ("Security impact", "An authenticated user can read order metadata belonging to another tenant. No modification was attempted."),
        ("Evidence", "The redacted response in `evidence/response.txt` shows the cross-tenant object."),
        ("Severity", "The program classifies cross-tenant read access as high. CVSS reflects high confidentiality impact with low privileges."),
        ("Remediation", "Authorize every object lookup against the caller's tenant before loading or serializing the object."),
        ("Limitations", "Only two researcher-owned objects were compared; bulk enumeration was not tested."),
    ]


def finding_text(meta: dict[str, Any] | None = None, sections: list[tuple[str, str]] | None = None, title_override: str | None = None) -> str:
    meta = default_meta() if meta is None else meta
    sections = default_sections() if sections is None else sections
    lines = ["---"]
    for key, value in meta.items():
        lines.append(f"{key}: {json.dumps(value)}")
    lines.extend(["---", "", f"# {title_override if title_override is not None else meta.get('title', '')}", ""])
    for heading, body in sections:
        lines.extend([f"## {heading}", "", body, ""])
    return "\n".join(lines)


def report_text(meta: dict[str, Any], sections: list[tuple[str, str]] | None = None) -> str:
    if sections is None:
        sections = [
            ("Executive summary", "One verified finding shows a cross-tenant read issue in the order API."),
            ("Scope and authorization", "The API host is in scope under the fictional program's written authorization."),
            ("Methodology", "Manual review of two researcher-owned tenants with the API documentation."),
            ("Findings summary", "| Finding | Title | Status | Severity |\n| --- | --- | --- | --- |\n| BF-001 | Order lookup crosses a tenant boundary | verified | high |"),
            ("Limitations", "Bulk enumeration and write operations were not tested."),
        ]
    lines = ["---"]
    for key, value in meta.items():
        lines.append(f"{key}: {json.dumps(value)}")
    lines.extend(["---", "", f"# {meta.get('title', '')}", ""])
    for heading, body in sections:
        lines.extend([f"## {heading}", "", body, ""])
    return "\n".join(lines)


def default_report_meta(**overrides: Any) -> dict[str, Any]:
    meta = {
        "record_type": "report",
        "report_id": "REPORT-001",
        "title": "Fictional Example Program Security Assessment",
        "engagement": "Fictional Example Program",
        "prepared_at": BASE_TIME,
        "report_status": "final",
        "finding_files": ["findings/BF-001.md"],
    }
    meta.update(overrides)
    return meta


class WorkspaceMixin:
    def setUp(self) -> None:  # noqa: D401
        self._tmp = tempfile.TemporaryDirectory()
        self.base = Path(self._tmp.name)
        self.addCleanup(self._tmp.cleanup)
        scope = active_scope()
        scope["targets"]["testing_windows"] = []
        write_json(self.base / "scope.json", scope)
        (self.base / "evidence").mkdir()
        self.evidence_file = self.base / "evidence" / "response.txt"
        self.evidence_file.write_text(
            "GET /api/orders/1001 HTTP/2\nHost: example.com\nAuthorization: [REDACTED]\n\nHTTP/2 200\n{\"id\":1001,\"status\":\"paid\"}\n",
            encoding="utf-8",
        )
        (self.base / "findings").mkdir()
        (self.base / "reports").mkdir()
        manifest = evidence_manifest.build_manifest(["evidence"], self.base)
        evidence_manifest._write_manifest(manifest, self.base / "manifest.json", force=True)
        self.finding_path = self.base / "findings" / "BF-001.md"
        self.write_finding(finding_text())

    def write_finding(self, text: str, name: str = "BF-001.md") -> Path:
        path = self.base / "findings" / name
        path.write_text(text, encoding="utf-8")
        return path

    def validate(self, path: Path, *, final: bool = False) -> dict[str, Any]:
        return report_validator.validate_document(path, self.base, final=final)

    def assertErrorContains(self, result: dict[str, Any], fragment: str) -> None:
        joined = " | ".join(result["errors"])
        self.assertFalse(result["valid"], joined)
        self.assertIn(fragment, joined)


class FindingValidationTests(WorkspaceMixin, unittest.TestCase):
    def test_valid_verified_finding_passes_including_final(self) -> None:
        result = self.validate(self.finding_path, final=True)
        self.assertTrue(result["valid"], result["errors"])
        self.assertEqual(result["id"], "BF-001")
        self.assertEqual(result["record_type"], "finding")
        self.assertEqual(result["status"], "verified")
        self.assertEqual(result["warnings"], [])

    def test_candidate_is_valid_draft_but_not_final(self) -> None:
        meta = default_meta()
        meta.update({"status": "candidate", "confidence": "medium", "severity": "unrated", "validated_at": None})
        meta.pop("cvss")
        meta.pop("evidence_manifest")
        path = self.write_finding(finding_text(meta), "candidate.md")
        draft = self.validate(path, final=False)
        self.assertTrue(draft["valid"], draft["errors"])
        final = self.validate(path, final=True)
        self.assertErrorContains(final, "final reports accept only verified findings")

    def test_theoretical_unrated_without_evidence_is_valid(self) -> None:
        meta = default_meta()
        meta.update(
            {
                "status": "theoretical",
                "confidence": "low",
                "severity": "unrated",
                "validated_at": None,
                "evidence_refs": [],
            }
        )
        meta.pop("cvss")
        meta.pop("evidence_manifest")
        path = self.write_finding(finding_text(meta), "theory.md")
        result = self.validate(path)
        self.assertTrue(result["valid"], result["errors"])

    def test_status_consistency_rules(self) -> None:
        cases: list[tuple[dict[str, Any], str]] = []
        meta = default_meta(); meta["status"] = "candidate"; cases.append((meta, "must leave validated_at null"))
        meta = default_meta(); meta["status"] = "candidate"; meta["severity"] = "high"; meta["validated_at"] = None; cases.append((meta, "cannot carry a severity rating"))
        meta = default_meta(); meta["status"] = "suspected"; meta["severity"] = "low"; meta["validated_at"] = None; cases.append((meta, "cannot carry a severity rating"))
        meta = default_meta(); meta["status"] = "suspected"; meta["validated_at"] = BASE_TIME; cases.append((meta, "must not have a validated_at"))
        meta = default_meta(); meta["status"] = "verified"; meta["validated_at"] = None; cases.append((meta, "requires validated_at"))
        meta = default_meta(); meta["validated_at"] = "2025-12-31T23:59:59Z"; cases.append((meta, "must not be earlier"))
        meta = default_meta(); meta["severity"] = "unrated"; cases.append((meta, "verified findings require a rated severity"))
        meta = default_meta(); meta["confidence"] = "low"; cases.append((meta, "medium or high confidence"))
        meta = default_meta(); meta["status"] = "reproduced"; cases.append((meta, "final reports accept only verified findings"))
        for index, (meta, fragment) in enumerate(cases):
            with self.subTest(index=index, fragment=fragment):
                path = self.write_finding(finding_text(meta), f"case-{index}.md")
                final = fragment == "final reports accept only verified findings"
                result = self.validate(path, final=final)
                self.assertErrorContains(result, fragment)

    def test_evidence_rules(self) -> None:
        meta = default_meta(); meta["evidence_refs"] = []; path = self.write_finding(finding_text(meta), "no-evidence.md")
        self.assertErrorContains(self.validate(path), "requires at least one evidence reference")

        meta = default_meta(); meta["evidence_refs"] = ["evidence/missing.txt"]; path = self.write_finding(finding_text(meta), "missing-evidence.md")
        self.assertErrorContains(self.validate(path), "evidence file does not exist")

        empty = self.base / "evidence" / "empty.txt"; empty.write_text("", encoding="utf-8")
        meta = default_meta(); meta["evidence_refs"] = ["evidence/empty.txt"]; meta.pop("evidence_manifest")
        path = self.write_finding(finding_text(meta), "empty-evidence.md")
        self.assertErrorContains(self.validate(path), "evidence file is empty")

        meta = default_meta(); meta["evidence_refs"] = ["../outside.txt"]; meta.pop("evidence_manifest")
        path = self.write_finding(finding_text(meta), "traversal-evidence.md")
        self.assertErrorContains(self.validate(path), "must stay inside the engagement base directory")

        meta = default_meta(); meta["evidence_refs"] = ["/etc/hosts"]; meta.pop("evidence_manifest")
        path = self.write_finding(finding_text(meta), "absolute-evidence.md")
        self.assertErrorContains(self.validate(path), "must stay inside the engagement base directory")

        meta = default_meta(); meta["evidence_refs"] = ["evidence/response.txt", "evidence/response.txt"]; meta.pop("evidence_manifest")
        path = self.write_finding(finding_text(meta), "duplicate-evidence.md")
        self.assertErrorContains(self.validate(path), "duplicate evidence reference")

        extra = self.base / "evidence" / "extra.txt"; extra.write_text("not in manifest\n", encoding="utf-8")
        meta = default_meta(); meta["evidence_refs"] = ["evidence/extra.txt"]
        path = self.write_finding(finding_text(meta), "unlisted-manifest.md")
        self.assertErrorContains(self.validate(path), "not listed in evidence_manifest")

        meta = default_meta(); meta["evidence_manifest"] = "missing-manifest.json"
        path = self.write_finding(finding_text(meta), "missing-manifest.md")
        self.assertErrorContains(self.validate(path), "evidence_manifest does not exist")

        outside = self.base.parent / (self.base.name + "-outside.txt")
        outside.write_text("outside base\n", encoding="utf-8")
        self.addCleanup(lambda: outside.unlink(missing_ok=True))
        link = self.base / "evidence" / "link.txt"
        try:
            link.symlink_to(outside)
        except (OSError, NotImplementedError):
            return
        meta = default_meta(); meta["evidence_refs"] = ["evidence/link.txt"]; meta.pop("evidence_manifest")
        path = self.write_finding(finding_text(meta), "symlink-evidence.md")
        self.assertErrorContains(self.validate(path), "resolves outside the engagement base directory")

    def test_manifest_hash_mismatch_and_redaction_regression_are_detected(self) -> None:
        self.evidence_file.write_text("changed after manifest\n", encoding="utf-8")
        result = self.validate(self.finding_path)
        self.assertErrorContains(result, "does not match evidence_manifest")

        # Rebuild the manifest so only the secret scan fails.
        manifest = evidence_manifest.build_manifest(["evidence"], self.base)
        evidence_manifest._write_manifest(manifest, self.base / "manifest.json", force=True)
        self.evidence_file.write_text("Cookie: sid=unredacted-fixture-cookie\nAuthorization: Bearer " + FAKE_TOKEN + "\n", encoding="utf-8")
        manifest = evidence_manifest.build_manifest(["evidence"], self.base)
        evidence_manifest._write_manifest(manifest, self.base / "manifest.json", force=True)
        result = self.validate(self.finding_path)
        self.assertErrorContains(result, "possible unredacted secret material in evidence file")

    def test_sections_title_and_placeholders(self) -> None:
        sections = default_sections()
        path = self.write_finding(finding_text(sections=sections[:-1]), "missing-section.md")
        self.assertErrorContains(self.validate(path), "missing required section: ## Limitations")

        sections = [(name, "<!-- comment only -->" if name == "Summary" else body) for name, body in default_sections()]
        path = self.write_finding(finding_text(sections=sections), "empty-section.md")
        self.assertErrorContains(self.validate(path), "section is empty: ## Summary")

        path = self.write_finding(finding_text(title_override="Different title"), "title-mismatch.md")
        self.assertErrorContains(self.validate(path), "H1 title must exactly match")

        sections = [(name, ("TODO: finish this" if name == "Security impact" else body)) for name, body in default_sections()]
        path = self.write_finding(finding_text(sections=sections), "placeholder.md")
        self.assertErrorContains(self.validate(path), "unresolved placeholder text")

        sections = default_sections()
        sections[-1] = ("Limitations", "{{UNFINISHED}}")
        path = self.write_finding(finding_text(sections=sections), "brace-placeholder.md")
        self.assertErrorContains(self.validate(path), "unresolved placeholder text")

    def test_secret_in_report_body_is_detected_but_redacted_marker_passes(self) -> None:
        sections = [(name, ("Authorization: Bearer " + FAKE_TOKEN if name == "Summary" else body)) for name, body in default_sections()]
        path = self.write_finding(finding_text(sections=sections), "secret.md")
        result = self.validate(path)
        self.assertErrorContains(result, "possible unredacted secret material in document body")
        sections = [(name, ("Authorization: [REDACTED]" if name == "Summary" else body)) for name, body in default_sections()]
        path = self.write_finding(finding_text(sections=sections), "redacted.md")
        self.assertTrue(self.validate(path)["valid"])

    def test_secret_in_metadata_is_detected(self) -> None:
        meta = default_meta()
        meta["title"] = "Authorization: Bearer " + FAKE_TOKEN
        path = self.write_finding(finding_text(meta), "secret-title.md")
        result = self.validate(path)
        joined = " | ".join(result["errors"])
        self.assertFalse(result["valid"])
        self.assertIn("frontmatter title", joined)
        self.assertIn("unredacted secret material", joined)

    def test_metadata_validation(self) -> None:
        meta = default_meta(); meta["cvss"] = "CVSS:3.1/AV:N"; path = self.write_finding(finding_text(meta), "bad-cvss.md")
        self.assertErrorContains(self.validate(path), "cvss vector is missing metric components")

        meta = default_meta(); meta["cvss"] = "AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:N/A:N"; path = self.write_finding(finding_text(meta), "bad-cvss-prefix.md")
        self.assertErrorContains(self.validate(path), "cvss must start with")

        meta = default_meta(); meta["cvss"] = "CVSS:4.0/AV:N/AC:L/AT:N/PR:L/UI:N/VC:H/VI:N/VA:N/SC:N/SI:N/SA:N"; path = self.write_finding(finding_text(meta), "cvss4.md")
        self.assertTrue(self.validate(path)["valid"], self.validate(path)["errors"])

        meta = default_meta(); meta["extra_field"] = "unexpected"; path = self.write_finding(finding_text(meta), "extra.md")
        self.assertErrorContains(self.validate(path), "unexpected frontmatter field: extra_field")

        meta = default_meta(); meta["status"] = "candidate"; meta["validated_at"] = None; meta["severity"] = "unrated"; path = self.write_finding(finding_text(meta), "cvss-unverified.md")
        self.assertErrorContains(self.validate(path), "cvss must not be supplied for an unverified finding")

        meta = default_meta(); meta["category"] = "Not A Slug"; path = self.write_finding(finding_text(meta), "bad-category.md")
        self.assertErrorContains(self.validate(path), "category must be a lowercase category slug")

        meta = default_meta(); meta["finding_id"] = "x"; path = self.write_finding(finding_text(meta), "bad-id.md")
        self.assertErrorContains(self.validate(path), "finding_id must match")

        meta = default_meta(); meta["discovered_at"] = "yesterday"; path = self.write_finding(finding_text(meta), "bad-date.md")
        self.assertErrorContains(self.validate(path), "discovered_at is not a valid ISO-8601 timestamp")

    def test_scope_membership_is_checked_for_url_targets(self) -> None:
        meta = default_meta(); meta["target"] = "https://not-in-scope.test/api/orders/1001"; path = self.write_finding(finding_text(meta), "out-of-scope.md")
        self.assertErrorContains(self.validate(path), "target is not in scope")

        meta = default_meta(); meta["scope_reference"] = "missing-scope.json"; path = self.write_finding(finding_text(meta), "missing-scope.md")
        self.assertErrorContains(self.validate(path), "scope_reference does not exist")

        meta = default_meta(); meta["target"] = "src/orders/handler.py"; path = self.write_finding(finding_text(meta), "local-target.md")
        self.assertTrue(self.validate(path)["valid"], self.validate(path)["errors"])

    def test_malformed_frontmatter_is_a_validation_error(self) -> None:
        bad = "---\nrecord_type: finding\ntitle: unquoted value\n---\n# Title\n"
        path = self.write_finding(bad, "bad-meta.md")
        result = self.validate(path)
        self.assertFalse(result["valid"])
        self.assertTrue(any("JSON literal" in error for error in result["errors"]))
        no_frontmatter = self.write_finding("# Just a heading\n", "no-meta.md")
        self.assertErrorContains(self.validate(no_frontmatter), "must start with YAML frontmatter")


class ReportValidationTests(WorkspaceMixin, unittest.TestCase):
    def write_candidate(self, finding_id: str = "BF-002") -> Path:
        meta = default_meta()
        meta.update({"finding_id": finding_id, "status": "candidate", "severity": "unrated", "validated_at": None})
        meta.pop("cvss")
        meta.pop("evidence_manifest")
        return self.write_finding(finding_text(meta), f"{finding_id}.md")

    def test_draft_report_can_include_candidates_and_final_report_cannot(self) -> None:
        self.write_candidate()
        draft_meta = default_report_meta(report_status="draft", finding_files=["findings/BF-001.md", "findings/BF-002.md"])
        report = self.base / "reports" / "report.md"
        report.write_text(report_text(draft_meta), encoding="utf-8")
        draft = self.validate(report)
        self.assertTrue(draft["valid"], draft["errors"])
        self.assertEqual(len(draft["findings"]), 2)

        final_attempt = self.validate(report, final=True)
        self.assertErrorContains(final_attempt, "--final requires report_status to be \"final\"")

        final_meta = default_report_meta(report_status="final", finding_files=["findings/BF-001.md", "findings/BF-002.md"])
        report.write_text(report_text(final_meta), encoding="utf-8")
        self.assertErrorContains(self.validate(report, final=True), "final reports accept only verified findings")

    def test_final_report_with_only_verified_findings_passes(self) -> None:
        report = self.base / "reports" / "report.md"
        report.write_text(report_text(default_report_meta()), encoding="utf-8")
        result = self.validate(report, final=True)
        self.assertTrue(result["valid"], result["errors"])
        self.assertEqual(result["record_type"], "report")
        self.assertEqual(result["findings"][0]["id"], "BF-001")

    def test_report_reference_errors_duplicates_and_recursive_report(self) -> None:
        report = self.base / "reports" / "report.md"
        report.write_text(report_text(default_report_meta(finding_files=["findings/missing.md"])), encoding="utf-8")
        self.assertErrorContains(self.validate(report), "finding file does not exist")

        duplicate = self.write_finding(finding_text(), "duplicate.md")
        report.write_text(report_text(default_report_meta(finding_files=["findings/BF-001.md", "findings/duplicate.md"])), encoding="utf-8")
        self.assertErrorContains(self.validate(report), "duplicate finding_id in report")

        report.write_text(report_text(default_report_meta(finding_files=["findings/BF-001.md", "findings/BF-001.md"])), encoding="utf-8")
        self.assertErrorContains(self.validate(report), "finding file is referenced more than once")

        report.write_text(report_text(default_report_meta(finding_files=["reports/report.md"])), encoding="utf-8")
        self.assertErrorContains(self.validate(report), "recursive")

        report.write_text(report_text(default_report_meta(finding_files=["../outside.md"])), encoding="utf-8")
        self.assertErrorContains(self.validate(report), "must stay inside")

        report.write_text(report_text(default_report_meta(finding_files=[])), encoding="utf-8")
        self.assertErrorContains(self.validate(report), "finding_files must be a non-empty list")

        report.write_text(report_text(default_report_meta(report_status="published")), encoding="utf-8")
        self.assertErrorContains(self.validate(report), "report_status must be one of")

        report.write_text(report_text(default_report_meta(report_status="draft")), encoding="utf-8")
        self.assertErrorContains(self.validate(report, final=True), "--final requires report_status")

    def test_report_metadata_sections_secrets_and_placeholders(self) -> None:
        meta = default_report_meta()
        meta["unexpected"] = "field"
        report = self.base / "reports" / "report.md"
        report.write_text(report_text(meta), encoding="utf-8")
        self.assertErrorContains(self.validate(report), "unexpected frontmatter field: unexpected")

        report.write_text(report_text(default_report_meta(), sections=[("Executive summary", "only one")]), encoding="utf-8")
        self.assertErrorContains(self.validate(report), "missing required section: ## Methodology")

        sections = [
            ("Executive summary", "Secret: Authorization: Bearer " + FAKE_TOKEN),
            ("Scope and authorization", "Fictional authorization."),
            ("Methodology", "Manual review."),
            ("Findings summary", "See BF-001."),
            ("Limitations", "TBD"),
        ]
        report.write_text(report_text(default_report_meta(), sections=sections), encoding="utf-8")
        result = self.validate(report)
        self.assertErrorContains(result, "possible unredacted secret material in document body")
        self.assertErrorContains(result, "unresolved placeholder text")


class ReportValidatorCliTests(WorkspaceMixin, unittest.TestCase):
    def run_cli(self, *args: str) -> subprocess.CompletedProcess[str]:
        return subprocess.run(
            [sys.executable, str(SCRIPTS_DIR / "report_validator.py"), *args],
            capture_output=True,
            text=True,
            check=False,
        )

    def test_cli_exit_codes_and_json_shape(self) -> None:
        valid = self.run_cli(str(self.finding_path), "--base-dir", str(self.base), "--final", "--format", "json")
        self.assertEqual(valid.returncode, 0, valid.stdout + valid.stderr)
        payload = json.loads(valid.stdout)
        self.assertTrue(payload["valid"])
        self.assertEqual(payload["finding_count"], 1)
        self.assertEqual(payload["results"][0]["id"], "BF-001")

        meta = default_meta(); meta.update({"status": "candidate", "severity": "unrated", "validated_at": None}); meta.pop("cvss"); meta.pop("evidence_manifest")
        candidate = self.write_finding(finding_text(meta), "candidate.md")
        draft = self.run_cli(str(candidate), "--base-dir", str(self.base))
        self.assertEqual(draft.returncode, 0, draft.stdout)
        final = self.run_cli(str(candidate), "--base-dir", str(self.base), "--final", "--format", "json")
        self.assertEqual(final.returncode, 1)
        self.assertFalse(json.loads(final.stdout)["valid"])

        missing = self.run_cli(str(self.base / "missing.md"), "--base-dir", str(self.base))
        self.assertEqual(missing.returncode, 2)
        bad_base = self.run_cli(str(self.finding_path), "--base-dir", str(self.base / "no-dir"))
        self.assertEqual(bad_base.returncode, 2)
        self.assertEqual(self.run_cli("--help").returncode, 0)

    def test_cli_validates_consolidated_report(self) -> None:
        report = self.base / "reports" / "report.md"
        report.write_text(report_text(default_report_meta()), encoding="utf-8")
        result = self.run_cli(str(report), "--base-dir", str(self.base), "--final", "--format", "json")
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        payload = json.loads(result.stdout)
        self.assertEqual(payload["finding_count"], 1)
        self.assertEqual(payload["results"][0]["findings"][0]["id"], "BF-001")
        text_result = self.run_cli(str(report), "--base-dir", str(self.base), "--final")
        self.assertEqual(text_result.returncode, 0)
        self.assertIn("VALID [report REPORT-001]", text_result.stdout)
        self.assertIn("VALID [finding BF-001]", text_result.stdout)


if __name__ == "__main__":
    unittest.main()
