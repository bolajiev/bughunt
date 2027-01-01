#!/usr/bin/env python3
"""Validate bughunt finding and consolidated report Markdown files.

Metadata lives in YAML frontmatter. To keep this tool dependency-free, every
frontmatter value is a JSON literal (quoted strings, arrays, null), which is
also valid YAML.

Checks include required sections, status/timestamp/evidence consistency,
referenced file existence, scope membership, evidence manifest hashes,
placeholder text, accidental secret disclosure, and final-report gating.

Exit codes:
    0  all documents are valid
    1  one or more validation errors were found
    2  usage, missing-document, or top-level read error
"""

from __future__ import annotations

import argparse
import json
import re
import sys
from datetime import datetime, timezone
from pathlib import Path, PurePosixPath
from typing import Any, Sequence

try:  # Support direct script and package-style imports.
    from .evidence_manifest import ManifestError, load_manifest, sha256_file
    from .redact_secrets import detect_secrets
    from .scope_guard import ScopeError, ScopePolicy
except ImportError:  # pragma: no cover - exercised by direct CLI execution
    from evidence_manifest import ManifestError, load_manifest, sha256_file
    from redact_secrets import detect_secrets
    from scope_guard import ScopeError, ScopePolicy

ALLOWED_STATUSES = ("theoretical", "suspected", "candidate", "reproduced", "verified")
ALLOWED_CONFIDENCE = ("low", "medium", "high")
ALLOWED_SEVERITIES = ("unrated", "info", "low", "medium", "high", "critical")
RATED_SEVERITIES = ("info", "low", "medium", "high", "critical")
REPORT_STATUSES = ("draft", "final")

FINDING_SECTIONS = (
    "Summary",
    "Affected asset",
    "Weakness",
    "Preconditions",
    "Reproduction steps",
    "Expected result",
    "Actual result",
    "Security impact",
    "Evidence",
    "Severity",
    "Remediation",
    "Limitations",
)
REPORT_SECTIONS = (
    "Executive summary",
    "Scope and authorization",
    "Methodology",
    "Findings summary",
    "Limitations",
)

FINDING_REQUIRED_META = (
    "record_type",
    "finding_id",
    "title",
    "target",
    "category",
    "status",
    "confidence",
    "severity",
    "discovered_at",
    "validated_at",
    "scope_reference",
    "evidence_refs",
)
FINDING_OPTIONAL_META = ("cvss", "evidence_manifest")
REPORT_REQUIRED_META = (
    "record_type",
    "report_id",
    "title",
    "engagement",
    "prepared_at",
    "report_status",
    "finding_files",
)
REPORT_OPTIONAL_META: tuple[str, ...] = ()

FINDING_ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{2,63}$")
REPORT_ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{2,63}$")
CATEGORY_RE = re.compile(r"^[a-z0-9][a-z0-9-]{0,63}$")
PLACEHOLDER_RE = re.compile(r"(?i)\b(?:TODO|TBD|TBA|FIXME|lorem ipsum)\b|\{\{[A-Z][A-Z0-9_]*\}\}|<insert\b|\[insert\b|replace[- ]me")
FENCE_RE = re.compile(r"^\s*(```|~~~)")
HEADING_RE = re.compile(r"^(#{1,6})\s+(.*?)\s*#*\s*$")
META_LINE_RE = re.compile(r"^([a-z_][a-z0-9_]*):\s*(.+?)\s*$")
CVSS_PREFIXES = ("CVSS:4.0/", "CVSS:3.1/", "CVSS:3.0/")
MAX_EVIDENCE_SCAN_BYTES = 5 * 1024 * 1024


class DocumentParseError(ValueError):
    """Raised for malformed frontmatter or top-level file problems."""


class MarkdownDocument:
    """Parsed frontmatter, headings, and H2 sections of a Markdown file."""

    def __init__(self, meta: dict[str, Any], body: str, title: str | None, sections: dict[str, str], duplicate_sections: list[str]):
        self.meta = meta
        self.body = body
        self.title = title
        self.sections = sections
        self.duplicate_sections = duplicate_sections


def split_frontmatter(text: str) -> tuple[dict[str, Any], str]:
    """Parse JSON-literal frontmatter from a Markdown document."""
    lines = text.splitlines(keepends=True)
    if not lines or lines[0].strip() != "---":
        raise DocumentParseError("document must start with YAML frontmatter delimited by ---")
    end_index: int | None = None
    for index in range(1, len(lines)):
        if lines[index].strip() == "---":
            end_index = index
            break
    if end_index is None:
        raise DocumentParseError("frontmatter is missing its closing --- delimiter")
    meta: dict[str, Any] = {}
    for line_no, raw_line in enumerate(lines[1:end_index], start=2):
        line = raw_line.rstrip("\r\n")
        if not line.strip() or line.lstrip().startswith("#"):
            continue
        match = META_LINE_RE.match(line)
        if not match:
            raise DocumentParseError(
                f"frontmatter line {line_no} is not 'key: JSON-value' (nested YAML is not supported)"
            )
        key, raw_value = match.groups()
        if key in meta:
            raise DocumentParseError(f"duplicate frontmatter key: {key}")
        try:
            value = json.loads(raw_value)
        except json.JSONDecodeError as exc:
            raise DocumentParseError(
                f"frontmatter value for {key} must be a JSON literal (for example \"text\", [], or null): {exc}"
            ) from exc
        meta[key] = value
    body = "".join(lines[end_index + 1 :])
    return meta, body


def parse_markdown(text: str) -> MarkdownDocument:
    """Parse frontmatter, the single H1 title, and H2 sections outside code fences."""
    meta, body = split_frontmatter(text)
    headings: list[tuple[int, str, int]] = []
    in_fence = False
    offset = 0
    for line in body.splitlines(keepends=True):
        if FENCE_RE.match(line):
            in_fence = not in_fence
            offset += len(line)
            continue
        if not in_fence:
            match = HEADING_RE.match(line.rstrip("\r\n"))
            if match:
                headings.append((len(match.group(1)), match.group(2).strip(), offset))
        offset += len(line)

    h1 = [heading for heading in headings if heading[0] == 1]
    sections: dict[str, str] = {}
    duplicates: list[str] = []
    h2_positions = [index for index, heading in enumerate(headings) if heading[0] == 2]
    for position in h2_positions:
        level, label, start = headings[position]
        end = headings[position + 1][2] if position + 1 < len(headings) else len(body)
        # Stop at the next H1 as well, if one exists later in an unusual file.
        for next_index in range(position + 1, len(headings)):
            if headings[next_index][0] in (1, 2):
                end = headings[next_index][2]
                break
        content = body[start:end]
        content = content.split("\n", 1)[1] if "\n" in content else ""
        key = label.strip()
        if key in sections:
            duplicates.append(key)
        else:
            sections[key] = content.strip()

    title = h1[0][1] if len(h1) == 1 else None
    return MarkdownDocument(meta, body, title, sections, duplicates)


def _parse_timestamp(value: Any, field: str, errors: list[str]) -> datetime | None:
    if not isinstance(value, str) or not value.strip():
        errors.append(f"{field} must be a non-empty ISO-8601 timestamp")
        return None
    text = value.strip()
    if text.endswith("Z"):
        text = text[:-1] + "+00:00"
    try:
        parsed = datetime.fromisoformat(text)
    except ValueError:
        errors.append(f"{field} is not a valid ISO-8601 timestamp")
        return None
    if parsed.tzinfo is None:
        errors.append(f"{field} must include a timezone")
        return None
    return parsed.astimezone(timezone.utc)


def _nonempty_string(value: Any) -> bool:
    return isinstance(value, str) and bool(value.strip())


def _validate_relative_ref(value: Any, field: str, errors: list[str]) -> str | None:
    if not isinstance(value, str) or not value.strip():
        errors.append(f"{field} must be a non-empty relative path")
        return None
    if "\\" in value:
        errors.append(f"{field} must use POSIX-style '/' separators")
        return None
    pure = PurePosixPath(value)
    if pure.is_absolute() or ".." in pure.parts:
        errors.append(f"{field} must stay inside the engagement base directory")
        return None
    normalized = pure.as_posix()
    if normalized in ("", "."):
        errors.append(f"{field} must name a file")
        return None
    return normalized


def _resolve_ref(base_dir: Path, relative: str, field: str, errors: list[str]) -> Path | None:
    """Return a referenced path if it resolves inside base_dir, including through symlinks."""
    candidate = base_dir.joinpath(*PurePosixPath(relative).parts)
    try:
        candidate.resolve().relative_to(base_dir.resolve())
    except (OSError, ValueError):
        errors.append(f"{field} resolves outside the engagement base directory: {relative}")
        return None
    return candidate


def _strip_comments(text: str) -> str:
    return re.sub(r"<!--.*?-->", "", text, flags=re.DOTALL).strip()


def _section_errors(document: MarkdownDocument, required: Sequence[str], errors: list[str]) -> None:
    for duplicate in sorted(set(document.duplicate_sections)):
        errors.append(f"duplicate section heading: {duplicate}")
    for name in required:
        if name not in document.sections:
            errors.append(f"missing required section: ## {name}")
        elif not _strip_comments(document.sections[name]):
            errors.append(f"section is empty: ## {name}")


def _placeholder_errors(text: str, where: str, errors: list[str]) -> None:
    matches = sorted({match.group(0) for match in PLACEHOLDER_RE.finditer(text)})
    if matches:
        errors.append(f"unresolved placeholder text in {where}: {', '.join(matches)}")


def _secret_errors(text: str, where: str, errors: list[str]) -> None:
    labels = detect_secrets(text)
    if labels:
        errors.append(f"possible unredacted secret material in {where} ({', '.join(labels)})")


def _validate_cvss(value: Any, errors: list[str]) -> None:
    if not isinstance(value, str) or not value.strip():
        errors.append("cvss must be a non-empty vector string when present")
        return
    text = value.strip()
    if not text.startswith(CVSS_PREFIXES):
        errors.append("cvss must start with CVSS:4.0/, CVSS:3.1/, or CVSS:3.0/")
        return
    metrics = text.split("/", 1)[1].split("/") if "/" in text else []
    if len(metrics) < 4:
        errors.append("cvss vector is missing metric components")
        return
    seen: set[str] = set()
    for metric in metrics:
        if ":" not in metric:
            errors.append(f"cvss metric is malformed: {metric!r}")
            return
        key, metric_value = metric.split(":", 1)
        if not key or not metric_value or key in seen:
            errors.append(f"cvss metric is duplicated or empty: {metric!r}")
            return
        seen.add(key)


def _metadata_placeholder_errors(meta: dict[str, Any], errors: list[str]) -> None:
    for key, value in meta.items():
        if isinstance(value, str):
            _placeholder_errors(value, f"frontmatter {key}", errors)
            _secret_errors(value, f"frontmatter {key}", errors)
        elif isinstance(value, list):
            for item in value:
                if isinstance(item, str):
                    _placeholder_errors(item, f"frontmatter {key}", errors)
                    _secret_errors(item, f"frontmatter {key}", errors)


def _evidence_file_errors(
    document: MarkdownDocument,
    base_dir: Path,
    errors: list[str],
    warnings: list[str],
    *,
    where: str,
) -> None:
    refs = document.meta.get("evidence_refs")
    if not isinstance(refs, list):
        errors.append("evidence_refs must be a list of relative paths")
        return
    manifest_name = document.meta.get("evidence_manifest")
    manifest_files: dict[str, dict[str, Any]] | None = None
    if manifest_name is not None:
        if not _nonempty_string(manifest_name):
            errors.append("evidence_manifest must be a non-empty relative path when present (or omit it)")
        else:
            manifest_rel = _validate_relative_ref(manifest_name, "evidence_manifest", errors)
            if manifest_rel is not None:
                manifest_path = _resolve_ref(base_dir, manifest_rel, "evidence_manifest", errors)
                if manifest_path is None:
                    manifest_files = None
                elif not manifest_path.is_file():
                    errors.append(f"evidence_manifest does not exist: {manifest_rel}")
                else:
                    try:
                        manifest = load_manifest(manifest_path)
                        manifest_files = {entry["path"]: entry for entry in manifest["files"]}
                    except ManifestError as exc:
                        errors.append(f"evidence_manifest is invalid: {exc}")

    seen: set[str] = set()
    for index, raw_ref in enumerate(refs):
        field = f"evidence_refs[{index}]"
        relative = _validate_relative_ref(raw_ref, field, errors)
        if relative is None:
            continue
        if relative in seen:
            errors.append(f"duplicate evidence reference: {relative}")
            continue
        seen.add(relative)
        absolute = _resolve_ref(base_dir, relative, field, errors)
        if absolute is None:
            continue
        if not absolute.is_file():
            errors.append(f"evidence file does not exist: {relative}")
            continue
        try:
            size = absolute.stat().st_size
        except OSError as exc:
            errors.append(f"cannot stat evidence file {relative}: {exc}")
            continue
        if size == 0:
            errors.append(f"evidence file is empty: {relative}")
        if manifest_files is not None:
            entry = manifest_files.get(relative)
            if entry is None:
                errors.append(f"evidence file is not listed in evidence_manifest: {relative}")
            else:
                try:
                    actual_digest = sha256_file(absolute)
                except ManifestError as exc:
                    errors.append(str(exc))
                else:
                    if actual_digest != entry["sha256"] or size != entry["size_bytes"]:
                        errors.append(f"evidence file does not match evidence_manifest: {relative}")
        if size > MAX_EVIDENCE_SCAN_BYTES:
            warnings.append(f"secret scan skipped for large evidence file ({size} bytes): {relative}")
            continue
        try:
            content = absolute.read_text(encoding="utf-8")
        except (UnicodeDecodeError, OSError):
            warnings.append(f"secret scan skipped for non-UTF-8 or unreadable evidence file: {relative}")
            continue
        _secret_errors(content, f"evidence file {relative}", errors)


def _scope_errors(document: MarkdownDocument, base_dir: Path, errors: list[str]) -> None:
    reference = document.meta.get("scope_reference")
    if not _nonempty_string(reference):
        errors.append("scope_reference must name the engagement scope file")
        return
    relative = _validate_relative_ref(reference.split("#", 1)[0], "scope_reference", errors)
    if relative is None:
        return
    scope_path = _resolve_ref(base_dir, relative, "scope_reference", errors)
    if scope_path is None:
        return
    if not scope_path.is_file():
        errors.append(f"scope_reference does not exist: {relative}")
        return
    try:
        policy = ScopePolicy.from_file(scope_path)
    except ScopeError as exc:
        errors.append(f"scope_reference is not a valid scope document: {exc}")
        return
    target = document.meta.get("target")
    if isinstance(target, str) and re.match(r"^(?i:https?)://", target.strip()):
        try:
            decision = policy.evaluate(target.strip(), mode="offline")
        except ScopeError as exc:
            errors.append(f"target URL cannot be evaluated against scope: {exc}")
            return
        if not decision.in_scope:
            errors.append("target is not in scope according to scope_reference: " + "; ".join(decision.reasons))


def _validate_finding_document(
    document: MarkdownDocument,
    base_dir: Path,
    *,
    final: bool,
    errors: list[str],
    warnings: list[str],
) -> str | None:
    meta = document.meta
    allowed = set(FINDING_REQUIRED_META) | set(FINDING_OPTIONAL_META)
    for key in FINDING_REQUIRED_META:
        if key not in meta:
            errors.append(f"missing required frontmatter field: {key}")
    for key in sorted(set(meta) - allowed):
        errors.append(f"unexpected frontmatter field: {key}")
    if meta.get("record_type") != "finding":
        errors.append("record_type must be \"finding\"")
        return None

    finding_id = meta.get("finding_id")
    if not isinstance(finding_id, str) or not FINDING_ID_RE.match(finding_id):
        errors.append("finding_id must match ^[A-Za-z0-9][A-Za-z0-9._-]{2,63}$")
        finding_id = None

    title = meta.get("title")
    if not _nonempty_string(title) or len(title.strip()) > 200:
        errors.append("title must be a non-empty string of at most 200 characters")
    elif document.title != title.strip():
        errors.append("H1 title must exactly match frontmatter title")
    if document.title is None:
        errors.append("document must contain exactly one H1 title")

    target = meta.get("target")
    if not _nonempty_string(target):
        errors.append("target must name the affected in-scope asset")
    category = meta.get("category")
    if not _nonempty_string(category) or not CATEGORY_RE.match(category.strip().lower()):
        errors.append("category must be a lowercase category slug such as authorization")
    status = meta.get("status")
    if status not in ALLOWED_STATUSES:
        errors.append(f"status must be one of: {', '.join(ALLOWED_STATUSES)}")
    confidence = meta.get("confidence")
    if confidence not in ALLOWED_CONFIDENCE:
        errors.append(f"confidence must be one of: {', '.join(ALLOWED_CONFIDENCE)}")
    severity = meta.get("severity")
    if severity not in ALLOWED_SEVERITIES:
        errors.append(f"severity must be one of: {', '.join(ALLOWED_SEVERITIES)}")

    discovered = _parse_timestamp(meta.get("discovered_at"), "discovered_at", errors)
    validated_raw = meta.get("validated_at")
    validated: datetime | None = None
    if validated_raw is not None:
        validated = _parse_timestamp(validated_raw, "validated_at", errors)
        if discovered is not None and validated is not None and validated < discovered:
            errors.append("validated_at must not be earlier than discovered_at")

    refs = meta.get("evidence_refs")
    if not isinstance(refs, list) or any(not isinstance(item, str) for item in refs):
        errors.append("evidence_refs must be a list of strings")
        refs = []
    if status in ("candidate", "reproduced", "verified") and not refs:
        errors.append(f"status '{status}' requires at least one evidence reference")
    if status in ("reproduced", "verified") and validated_raw is None:
        errors.append(f"status '{status}' requires validated_at")
    if status in ("theoretical", "suspected") and validated_raw is not None:
        errors.append(f"status '{status}' must not have a validated_at timestamp")
    if status == "candidate" and validated_raw is not None:
        errors.append("status 'candidate' means validation is still pending and must leave validated_at null")
    if status in ("theoretical", "suspected", "candidate") and severity != "unrated":
        errors.append(f"status '{status}' cannot carry a severity rating; use severity 'unrated'")
    if status == "verified":
        if severity not in RATED_SEVERITIES:
            errors.append("verified findings require a rated severity (info, low, medium, high, or critical)")
        if confidence == "low":
            errors.append("verified findings require medium or high confidence")
    if final and status != "verified":
        errors.append(f"final reports accept only verified findings (status is '{status}')")

    cvss = meta.get("cvss")
    if cvss is not None:
        _validate_cvss(cvss, errors)
        if status != "verified":
            errors.append("cvss must not be supplied for an unverified finding")
        if severity == "unrated":
            errors.append("cvss cannot accompany severity 'unrated'")

    _metadata_placeholder_errors(meta, errors)
    _section_errors(document, FINDING_SECTIONS, errors)
    _placeholder_errors(document.body, "document body", errors)
    _secret_errors(document.body, "document body", errors)
    for key in ("title", "target"):
        if isinstance(meta.get(key), str):
            _placeholder_errors(meta[key], f"frontmatter {key}", errors)

    _evidence_file_errors(document, base_dir, errors, warnings, where="finding")
    _scope_errors(document, base_dir, errors)
    return finding_id


def _validate_report_document(
    document: MarkdownDocument,
    path: Path,
    base_dir: Path,
    *,
    final: bool,
    errors: list[str],
    warnings: list[str],
    seen_paths: set[Path],
) -> tuple[str | None, list[dict[str, Any]]]:
    meta = document.meta
    allowed = set(REPORT_REQUIRED_META) | set(REPORT_OPTIONAL_META)
    for key in REPORT_REQUIRED_META:
        if key not in meta:
            errors.append(f"missing required frontmatter field: {key}")
    for key in sorted(set(meta) - allowed):
        errors.append(f"unexpected frontmatter field: {key}")
    if meta.get("record_type") != "report":
        errors.append("record_type must be \"report\"")
        return None, []
    report_id = meta.get("report_id")
    if not isinstance(report_id, str) or not REPORT_ID_RE.match(report_id):
        errors.append("report_id must match ^[A-Za-z0-9][A-Za-z0-9._-]{2,63}$")
        report_id = None
    title = meta.get("title")
    if not _nonempty_string(title) or len(title.strip()) > 200:
        errors.append("title must be a non-empty string of at most 200 characters")
    elif document.title != title.strip():
        errors.append("H1 title must exactly match frontmatter title")
    if document.title is None:
        errors.append("document must contain exactly one H1 title")
    if not _nonempty_string(meta.get("engagement")):
        errors.append("engagement must be a non-empty string")
    _parse_timestamp(meta.get("prepared_at"), "prepared_at", errors)
    report_status = meta.get("report_status")
    if report_status not in REPORT_STATUSES:
        errors.append(f"report_status must be one of: {', '.join(REPORT_STATUSES)}")
    if final and report_status != "final":
        errors.append("--final requires report_status to be \"final\" in a consolidated report")
    require_verified = final or report_status == "final"

    _metadata_placeholder_errors(meta, errors)
    _section_errors(document, REPORT_SECTIONS, errors)
    _placeholder_errors(document.body, "document body", errors)
    _secret_errors(document.body, "document body", errors)

    finding_files = meta.get("finding_files")
    nested: list[dict[str, Any]] = []
    if not isinstance(finding_files, list) or not finding_files:
        errors.append("finding_files must be a non-empty list of relative paths")
        return report_id, nested
    seen_ids: set[str] = set()
    seen_files: set[str] = set()
    for index, raw_file in enumerate(finding_files):
        relative = _validate_relative_ref(raw_file, f"finding_files[{index}]", errors)
        if relative is None:
            continue
        if relative in seen_files:
            errors.append(f"finding file is referenced more than once: {relative}")
            continue
        seen_files.add(relative)
        finding_path = _resolve_ref(base_dir, relative, f"finding_files[{index}]", errors)
        if finding_path is None:
            continue
        resolved = finding_path.resolve()
        if resolved in seen_paths:
            errors.append(f"finding file is referenced more than once or recursively: {relative}")
            continue
        if not finding_path.is_file():
            errors.append(f"finding file does not exist: {relative}")
            continue
        result = validate_document(finding_path, base_dir, final=require_verified, _seen=seen_paths)
        nested.append(result)
        if result.get("record_type") != "finding":
            errors.append(f"report may reference only finding files: {relative}")
        if result.get("id"):
            if result["id"] in seen_ids:
                errors.append(f"duplicate finding_id in report: {result['id']}")
            seen_ids.add(result["id"])
        if result["errors"]:
            errors.extend(f"{relative}: {error}" for error in result["errors"])
    return report_id, nested


def validate_document(
    path: str | Path,
    base_dir: str | Path,
    *,
    final: bool = False,
    _seen: set[Path] | None = None,
) -> dict[str, Any]:
    """Validate one finding or consolidated report and return a result object."""
    file_path = Path(path)
    base = Path(base_dir).resolve()
    seen = set() if _seen is None else set(_seen)
    resolved = file_path.resolve()
    errors: list[str] = []
    warnings: list[str] = []
    result: dict[str, Any] = {
        "path": str(file_path),
        "record_type": None,
        "id": None,
        "status": None,
        "valid": False,
        "errors": errors,
        "warnings": warnings,
    }
    if resolved in seen:
        errors.append("recursive document reference detected")
        return result
    seen.add(resolved)
    try:
        text = file_path.read_text(encoding="utf-8")
    except OSError as exc:
        raise DocumentParseError(f"cannot read {file_path}: {exc}") from exc
    try:
        document = parse_markdown(text)
    except DocumentParseError as exc:
        errors.append(str(exc))
        return result

    record_type = document.meta.get("record_type")
    result["record_type"] = record_type if isinstance(record_type, str) else None
    if record_type == "finding":
        result["status"] = document.meta.get("status") if isinstance(document.meta.get("status"), str) else None
        result["id"] = _validate_finding_document(document, base, final=final, errors=errors, warnings=warnings)
    elif record_type == "report":
        result["id"], nested = _validate_report_document(
            document, file_path, base, final=final, errors=errors, warnings=warnings, seen_paths=seen
        )
        result["findings"] = nested
    else:
        errors.append("record_type must be \"finding\" or \"report\"")
    result["valid"] = not errors
    return result


def _count_findings(results: Sequence[dict[str, Any]]) -> int:
    count = 0
    for result in results:
        if result.get("record_type") == "finding":
            count += 1
        for nested in result.get("findings", []) or []:
            if nested.get("record_type") == "finding":
                count += 1
    return count


def _flatten(results: Sequence[dict[str, Any]]) -> list[dict[str, Any]]:
    flat: list[dict[str, Any]] = []
    for result in results:
        flat.append(result)
        flat.extend(_flatten(result.get("findings", []) or []))
    return flat


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description=(
            "Validate bughunt finding files and consolidated reports. "
            "Checks sections, status/evidence consistency, scope membership, hashes, placeholders, and secrets."
        ),
        epilog=(
            "Examples:\n"
            "  report_validator.py findings/BF-001.md --base-dir engagements/acme\n"
            "  report_validator.py findings/BF-001.md --final --base-dir engagements/acme\n"
            "  report_validator.py reports/report.md --final --base-dir engagements/acme --format json\n"
        ),
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    parser.add_argument("documents", nargs="+", help="Finding or report Markdown files")
    parser.add_argument("--base-dir", default=".", help="Engagement root for relative references (default: current directory)")
    parser.add_argument("--final", action="store_true", help="Require verified findings and a final consolidated report")
    parser.add_argument("--format", choices=("text", "json"), default="text", help="Output format (default: text)")
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    parser = _build_parser()
    args = parser.parse_args(argv)
    base = Path(args.base_dir)
    if not base.is_dir():
        print(f"report_validator: error: base directory does not exist: {base}", file=sys.stderr)
        return 2
    results: list[dict[str, Any]] = []
    had_io_error = False
    for document_path in args.documents:
        path = Path(document_path)
        if not path.is_file():
            results.append(
                {
                    "path": str(path),
                    "record_type": None,
                    "id": None,
                    "status": None,
                    "valid": False,
                    "errors": [f"document does not exist: {path}"],
                    "warnings": [],
                }
            )
            had_io_error = True
            continue
        try:
            results.append(validate_document(path, base, final=args.final))
        except DocumentParseError as exc:
            results.append(
                {
                    "path": str(path),
                    "record_type": None,
                    "id": None,
                    "status": None,
                    "valid": False,
                    "errors": [str(exc)],
                    "warnings": [],
                }
            )
            had_io_error = True

    flat = _flatten(results)
    all_valid = all(item["valid"] for item in flat)
    payload = {
        "valid": all_valid,
        "final": bool(args.final),
        "base_dir": str(base.resolve()),
        "finding_count": _count_findings(results),
        "results": results,
    }
    if args.format == "json":
        print(json.dumps(payload, indent=2, sort_keys=True))
    else:
        for item in flat:
            status = "VALID" if item["valid"] else "INVALID"
            label = item.get("id") or "unidentified"
            kind = item.get("record_type") or "document"
            print(f"{status} [{kind} {label}] {item['path']}")
            for warning in item.get("warnings", []):
                print(f"  warning: {warning}")
            for error in item.get("errors", []):
                print(f"  error: {error}")
        print(
            f"Summary: {sum(1 for item in flat if item['valid'])}/{len(flat)} document(s) valid; "
            f"{payload['finding_count']} finding(s) checked."
        )
    if had_io_error:
        return 2
    return 0 if all_valid else 1


if __name__ == "__main__":
    raise SystemExit(main())
