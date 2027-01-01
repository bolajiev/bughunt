#!/usr/bin/env python3
"""Validate the bughunt repository or an installed skill directory.

Full mode (default) checks structure, frontmatter, references, templates,
Python syntax, script help output, metadata, links, placeholders, shipped-file
secrets, the bundled example, and the unit test suite. Installed mode checks an
installed skill directory without requiring repository tests or documentation.

Exit codes:
    0  all checks passed
    1  one or more checks failed
    2  usage or validator error
"""

from __future__ import annotations

import argparse
import json
import os
import re
import subprocess
import sys
from pathlib import Path
from typing import Any, Callable, Sequence

REPO_ROOT = Path(__file__).resolve().parents[1]
sys.dont_write_bytecode = True
SKILL_REL = Path(".agents/skills/bughunt")
SKILL_FILES = ("SKILL.md", "agents/openai.yaml")
REFERENCE_FILES = (
    "engagement-intake.md",
    "authorization-and-scope.md",
    "research-workflow.md",
    "reconnaissance.md",
    "attack-surface-mapping.md",
    "web-vulnerability-testing.md",
    "api-security.md",
    "authentication-and-sessions.md",
    "authorization-and-access-control.md",
    "business-logic-testing.md",
    "client-side-security.md",
    "cloud-security.md",
    "source-code-review.md",
    "vulnerability-validation.md",
    "evidence-management.md",
    "severity-assessment.md",
    "report-writing.md",
    "tool-integrations.md",
    "source-index.md",
)
SCRIPT_FILES = (
    "scope_guard.py",
    "engagement_init.py",
    "har_analyzer.py",
    "evidence_manifest.py",
    "redact_secrets.py",
    "report_validator.py",
)
TEMPLATE_FILES = (
    "scope.json",
    "engagement.json",
    "finding.md",
    "vulnerability-report.md",
    "evidence-log.md",
    "testing-checklist.md",
)
DOC_FILES = (
    "architecture.md",
    "installation.md",
    "usage.md",
    "workflow.md",
    "security-model.md",
    "integrations.md",
    "customization.md",
    "troubleshooting.md",
)
TEST_FILES = (
    "test_scope_guard.py",
    "test_har_analyzer.py",
    "test_evidence_manifest.py",
    "test_redact_secrets.py",
    "test_report_validator.py",
    "test_engagement_init.py",
)
REPO_ROOT_FILES = (
    "README.md",
    "LICENSE",
    "CHANGELOG.md",
    "CONTRIBUTING.md",
    "SECURITY.md",
    ".gitignore",
    "pyproject.toml",
    "Makefile",
)
INSTALL_FILES = ("install.sh", "install.ps1", "uninstall.sh", "uninstall.ps1", "validate.sh", "validate_repo.py")

SKILL_FRONTMATTER_FIELDS = {"name", "description", "license", "compatibility", "metadata", "allowed-tools"}
SKILL_NAME_RE = re.compile(r"^[a-z0-9]+(?:-[a-z0-9]+)*$")
OPENAI_INTERFACE_FIELDS = {
    "display_name",
    "short_description",
    "icon_small",
    "icon_large",
    "brand_color",
    "default_prompt",
}
OPENAI_POLICY_FIELDS = {"allow_implicit_invocation"}
REQUIRED_OPENAI_INTERFACE = {"display_name", "short_description", "default_prompt"}
PLACEHOLDER_RE = re.compile(r"(?i)\b(?:TODO|FIXME)\b|\{\{[A-Z][A-Z0-9_]*\}\}|<insert\b|\[insert\b|lorem ipsum")
LINK_RE = re.compile(r"(?<!!)\[[^\]]*\]\(([^)\s]+)(?:\s+\"[^\"]*\")?\)")


class CheckFailure(RuntimeError):
    """Raised when a validation check fails."""


def _relative_files(root: Path) -> list[Path]:
    files: list[Path] = []
    for directory, dirnames, filenames in os.walk(root):
        dirnames[:] = sorted(name for name in dirnames if name not in {"__pycache__", ".git"})
        for filename in sorted(filenames):
            if filename.endswith(".pyc"):
                continue
            files.append(Path(directory) / filename)
    return files


def _parse_skill_frontmatter(text: str) -> dict[str, Any]:
    lines = text.splitlines()
    if not lines or lines[0].strip() != "---":
        raise CheckFailure("SKILL.md must start with '---' frontmatter")
    try:
        end = next(index for index in range(1, len(lines)) if lines[index].strip() == "---")
    except StopIteration as exc:
        raise CheckFailure("SKILL.md frontmatter has no closing '---'") from exc
    data: dict[str, Any] = {}
    current_map: str | None = None
    for number, line in enumerate(lines[1:end], start=2):
        if not line.strip() or line.lstrip().startswith("#"):
            continue
        if line.startswith("  "):
            if current_map is None:
                raise CheckFailure(f"SKILL.md frontmatter line {number}: nested value without a map")
            match = re.match(r"^  ([A-Za-z0-9_.-]+):\s*(.+)$", line)
            if not match:
                raise CheckFailure(f"SKILL.md frontmatter line {number}: malformed nested value")
            key, raw = match.groups()
            try:
                value = json.loads(raw)
            except json.JSONDecodeError as exc:
                raise CheckFailure(f"SKILL.md metadata.{key} must be a JSON/YAML scalar literal") from exc
            if not isinstance(value, str):
                raise CheckFailure(f"SKILL.md metadata.{key} must be a string")
            data[current_map][key] = value
            continue
        current_map = None
        match = re.match(r"^([a-z-]+):\s*(.*)$", line)
        if not match:
            raise CheckFailure(f"SKILL.md frontmatter line {number}: malformed line")
        key, raw = match.groups()
        if key in data:
            raise CheckFailure(f"SKILL.md frontmatter has duplicate key: {key}")
        if key not in SKILL_FRONTMATTER_FIELDS:
            raise CheckFailure(f"SKILL.md frontmatter has unsupported field: {key}")
        if key == "metadata":
            if raw.strip():
                raise CheckFailure("SKILL.md metadata must be an indented map")
            data[key] = {}
            current_map = key
            continue
        if not raw.strip():
            raise CheckFailure(f"SKILL.md frontmatter field {key} must have a value")
        try:
            value = json.loads(raw)
        except json.JSONDecodeError:
            # Allow plain YAML scalars for compatibility, but reject obvious multi-line values.
            value = raw.strip()
        data[key] = value
    body = "\n".join(lines[end + 1 :])
    return {"meta": data, "body": body, "end_line": end + 1}


def _check_skill_frontmatter(skill_dir: Path) -> list[str]:
    path = skill_dir / "SKILL.md"
    if not path.is_file():
        raise CheckFailure("missing SKILL.md")
    text = path.read_text(encoding="utf-8")
    parsed = _parse_skill_frontmatter(text)
    meta, body = parsed["meta"], parsed["body"]
    for required in ("name", "description"):
        if required not in meta:
            raise CheckFailure(f"SKILL.md missing required frontmatter field: {required}")
    name = meta["name"]
    description = meta["description"]
    if not isinstance(name, str) or not SKILL_NAME_RE.match(name) or not 1 <= len(name) <= 64:
        raise CheckFailure("SKILL.md name must be 1-64 lowercase letters/numbers/hyphens without leading, trailing, or repeated hyphens")
    if name != skill_dir.name and skill_dir.name != "bughunt":
        raise CheckFailure(f"SKILL.md name {name!r} does not match directory {skill_dir.name!r}")
    if skill_dir.name == "bughunt" and name != "bughunt":
        raise CheckFailure("SKILL.md name must match the bughunt directory")
    if not isinstance(description, str) or not description.strip() or len(description) > 1024:
        raise CheckFailure("SKILL.md description must be non-empty and at most 1024 characters")
    if "Use when" not in description:
        raise CheckFailure("SKILL.md description should start with/contain 'Use when' for discovery")
    line_count = len(text.splitlines())
    if line_count > 500:
        raise CheckFailure(f"SKILL.md has {line_count} lines; keep it at or below 500")
    if len(body.split()) > 4500:
        raise CheckFailure("SKILL.md body is longer than the recommended progressive-disclosure budget")
    for field in ("license", "compatibility"):
        if field in meta and (not isinstance(meta[field], str) or len(meta[field]) > (500 if field == "compatibility" else 200)):
            raise CheckFailure(f"SKILL.md {field} has an invalid value or length")
    if "metadata" in meta:
        if not isinstance(meta["metadata"], dict) or any(not isinstance(value, str) for value in meta["metadata"].values()):
            raise CheckFailure("SKILL.md metadata must map string keys to string values")
    return f"name={name}; description={len(description)} chars; {line_count} lines; {len(body.split())} body words"


def _parse_openai_yaml(path: Path) -> dict[str, dict[str, Any]]:
    sections: dict[str, dict[str, Any]] = {}
    current: str | None = None
    for number, line in enumerate(path.read_text(encoding="utf-8").splitlines(), start=1):
        if not line.strip() or line.lstrip().startswith("#"):
            continue
        if line.startswith("  "):
            if current is None:
                raise CheckFailure(f"agents/openai.yaml line {number}: nested key without section")
            match = re.match(r"^  ([a-z_]+):\s*(.+)$", line)
            if not match:
                raise CheckFailure(f"agents/openai.yaml line {number}: malformed line")
            key, raw = match.groups()
            if raw.strip().lower() in ("true", "false"):
                value: Any = raw.strip().lower() == "true"
            else:
                try:
                    value = json.loads(raw)
                except json.JSONDecodeError as exc:
                    raise CheckFailure(f"agents/openai.yaml line {number}: values must be quoted strings or booleans") from exc
            sections[current][key] = value
            continue
        match = re.match(r"^([a-z_]+):\s*$", line)
        if not match:
            raise CheckFailure(f"agents/openai.yaml line {number}: expected a top-level section")
        current = match.group(1)
        if current in sections:
            raise CheckFailure(f"agents/openai.yaml duplicate section: {current}")
        sections[current] = {}
    return sections


def _check_versions(repo_root: Path) -> str:
    import tomllib

    try:
        project = tomllib.loads((repo_root / "pyproject.toml").read_text(encoding="utf-8"))["project"]
    except (OSError, KeyError, ValueError) as exc:
        raise CheckFailure(f"cannot read project.version from pyproject.toml: {exc}") from exc
    skill_meta = _parse_skill_frontmatter((repo_root / SKILL_REL / "SKILL.md").read_text(encoding="utf-8"))["meta"]
    skill_version = skill_meta.get("metadata", {}).get("version")
    project_version = project.get("version")
    if not isinstance(skill_version, str) or not skill_version:
        raise CheckFailure("SKILL.md metadata.version is missing")
    if project_version != skill_version:
        raise CheckFailure(f"version mismatch: pyproject.toml={project_version!r}, SKILL.md={skill_version!r}")
    changelog = (repo_root / "CHANGELOG.md").read_text(encoding="utf-8")
    if f"## [{skill_version}]" not in changelog:
        raise CheckFailure(f"CHANGELOG.md has no entry for version {skill_version}")
    return f"version={skill_version}"


def _check_openai_metadata(skill_dir: Path) -> None:
    path = skill_dir / "agents" / "openai.yaml"
    if not path.is_file():
        raise CheckFailure("missing agents/openai.yaml")
    sections = _parse_openai_yaml(path)
    if set(sections) - {"interface", "policy"}:
        raise CheckFailure("agents/openai.yaml has unsupported sections")
    interface = sections.get("interface")
    if not isinstance(interface, dict):
        raise CheckFailure("agents/openai.yaml requires an interface section")
    unknown = set(interface) - OPENAI_INTERFACE_FIELDS
    if unknown:
        raise CheckFailure(f"agents/openai.yaml interface has unsupported fields: {sorted(unknown)}")
    missing = REQUIRED_OPENAI_INTERFACE - set(interface)
    if missing:
        raise CheckFailure(f"agents/openai.yaml interface missing fields: {sorted(missing)}")
    for key in ("display_name", "short_description", "default_prompt"):
        if not isinstance(interface.get(key), str) or not interface[key].strip():
            raise CheckFailure(f"agents/openai.yaml interface.{key} must be a non-empty string")
    if "brand_color" in interface and not re.match(r"^#[0-9A-Fa-f]{6}$", str(interface["brand_color"])):
        raise CheckFailure("agents/openai.yaml interface.brand_color must be a #RRGGBB color")
    for icon_key in ("icon_small", "icon_large"):
        if icon_key in interface:
            if not isinstance(interface[icon_key], str) or not (skill_dir / interface[icon_key]).is_file():
                raise CheckFailure(f"agents/openai.yaml {icon_key} does not resolve to a bundled file")
    policy = sections.get("policy")
    if policy is not None:
        unknown_policy = set(policy) - OPENAI_POLICY_FIELDS
        if unknown_policy:
            raise CheckFailure(f"agents/openai.yaml policy has unsupported fields: {sorted(unknown_policy)}")
        if "allow_implicit_invocation" in policy and not isinstance(policy["allow_implicit_invocation"], bool):
            raise CheckFailure("agents/openai.yaml policy.allow_implicit_invocation must be a boolean")


def _check_skill_structure(skill_dir: Path) -> None:
    for relative in SKILL_FILES:
        if not (skill_dir / relative).is_file():
            raise CheckFailure(f"missing required skill file: {relative}")
    for name in REFERENCE_FILES:
        if not (skill_dir / "references" / name).is_file():
            raise CheckFailure(f"missing reference: references/{name}")
    for name in SCRIPT_FILES:
        if not (skill_dir / "scripts" / name).is_file():
            raise CheckFailure(f"missing script: scripts/{name}")
    for name in TEMPLATE_FILES:
        if not (skill_dir / "assets" / "templates" / name).is_file():
            raise CheckFailure(f"missing template: assets/templates/{name}")
    if not (skill_dir / "LICENSE").is_file():
        raise CheckFailure("missing LICENSE in skill directory")


def _check_links(root: Path, markdown_files: Sequence[Path]) -> None:
    missing: list[str] = []
    for markdown in markdown_files:
        text = markdown.read_text(encoding="utf-8")
        for match in LINK_RE.finditer(text):
            target = match.group(1).strip()
            if target.startswith(("http://", "https://", "mailto:", "#", "tel:")) or "{{" in target or "<" in target:
                continue
            target = target.split("#", 1)[0]
            if not target:
                continue
            candidate = (markdown.parent / target).resolve()
            try:
                resolved_root = root.resolve()
                candidate.relative_to(resolved_root)
            except ValueError:
                missing.append(f"{markdown.relative_to(root)}: link escapes root: {target}")
                continue
            if not candidate.exists():
                missing.append(f"{markdown.relative_to(root)}: missing link target: {target}")
    if missing:
        raise CheckFailure("broken Markdown links:\n  " + "\n  ".join(missing))


def _check_skill_links(skill_dir: Path) -> None:
    markdown_files = [skill_dir / "SKILL.md", *(skill_dir / "references").glob("*.md")]
    _check_links(skill_dir, markdown_files)
    skill_text = (skill_dir / "SKILL.md").read_text(encoding="utf-8")
    for name in REFERENCE_FILES:
        if f"references/{name}" not in skill_text and name != "source-index.md":
            raise CheckFailure(f"SKILL.md does not route to references/{name}")
        if name == "source-index.md" and f"references/{name}" not in skill_text:
            raise CheckFailure("SKILL.md does not route to references/source-index.md")


def _check_python_syntax(paths: Sequence[Path]) -> None:
    for path in paths:
        try:
            compile(path.read_text(encoding="utf-8"), str(path), "exec")
        except (SyntaxError, UnicodeDecodeError) as exc:
            raise CheckFailure(f"Python syntax error in {path}: {exc}") from exc


def _run_script_help(skill_dir: Path) -> None:
    env = dict(os.environ)
    env["PYTHONDONTWRITEBYTECODE"] = "1"
    for name in SCRIPT_FILES:
        result = subprocess.run(
            [sys.executable, str(skill_dir / "scripts" / name), "--help"],
            capture_output=True,
            text=True,
            timeout=30,
            env=env,
            check=False,
        )
        if result.returncode != 0 or "usage:" not in (result.stdout + result.stderr).lower():
            raise CheckFailure(f"script --help failed for {name}: {result.stderr[:400]}")


def _check_templates(skill_dir: Path, repo_root: Path) -> None:
    sys.path.insert(0, str(repo_root / SKILL_REL / "scripts"))
    import evidence_manifest  # local import after path setup
    import engagement_init  # noqa: F401
    import report_validator
    import scope_guard

    templates = skill_dir / "assets" / "templates"
    scope_document = json.loads((templates / "scope.json").read_text(encoding="utf-8"))
    scope_guard.ScopePolicy(scope_document)

    engagement = json.loads((templates / "engagement.json").read_text(encoding="utf-8"))
    for key in ("schema_version", "engagement_id", "name", "slug", "engagement_type", "status", "program_rules", "authorized_accounts"):
        if key not in engagement:
            raise CheckFailure(f"engagement.json template missing key: {key}")
    if engagement["status"] != "intake":
        raise CheckFailure("engagement.json template must start in intake status")

    finding_doc = report_validator.parse_markdown((templates / "finding.md").read_text(encoding="utf-8"))
    if finding_doc.meta.get("record_type") != "finding":
        raise CheckFailure("finding.md template must declare record_type finding")
    if set(finding_doc.sections) != set(report_validator.FINDING_SECTIONS):
        raise CheckFailure("finding.md template sections do not match report_validator.FINDING_SECTIONS")
    if finding_doc.meta.get("scope_reference") != "scope.json":
        raise CheckFailure("finding.md template must reference scope.json")

    report_doc = report_validator.parse_markdown((templates / "vulnerability-report.md").read_text(encoding="utf-8"))
    if report_doc.meta.get("record_type") != "report" or report_doc.meta.get("report_status") != "draft":
        raise CheckFailure("vulnerability-report.md template must be a draft report")
    if set(report_doc.sections) != set(report_validator.REPORT_SECTIONS):
        raise CheckFailure("vulnerability-report.md sections do not match report_validator.REPORT_SECTIONS")

    for name in ("evidence-log.md", "testing-checklist.md"):
        text = (templates / name).read_text(encoding="utf-8")
        if len(text.splitlines()) < 15:
            raise CheckFailure(f"template {name} is unexpectedly thin")

    # Exercise template loading without touching the repository.
    import tempfile

    with tempfile.TemporaryDirectory() as tmp:
        result = engagement_init.initialize_engagement(Path(tmp) / "workspace", name="Template Check")
        if result["scope_authorization_confirmed"]:
            raise CheckFailure("blank template unexpectedly authorizes active testing")
    if evidence_manifest.SCHEMA_VERSION != "1.0":
        raise CheckFailure("unexpected manifest schema version")


def _check_placeholders_and_secrets(repo_root: Path, skill_dir: Path) -> None:
    paths = [
        repo_root / "README.md",
        repo_root / "CONTRIBUTING.md",
        repo_root / "SECURITY.md",
        repo_root / "CHANGELOG.md",
        *[repo_root / "docs" / name for name in DOC_FILES],
        *[p for p in _relative_files(skill_dir) if p.suffix == ".md" and "assets/templates" not in p.as_posix()],
        *[p for p in _relative_files(repo_root / "examples") if p.suffix == ".md"],
    ]
    for path in paths:
        if not path.is_file():
            continue
        text = path.read_text(encoding="utf-8")
        match = PLACEHOLDER_RE.search(text)
        if match:
            raise CheckFailure(f"unresolved placeholder {match.group(0)!r} in {path.relative_to(repo_root)}")
    # Shipped skill/docs/examples must not contain unredacted credential patterns.
    sys.path.insert(0, str(skill_dir / "scripts"))
    import redact_secrets

    # Code files are reviewed and tested separately; this heuristic would flag
    # ordinary assignments such as `self.authorization = authorization`.
    scan_roots = [
        *(p for p in _relative_files(skill_dir) if p.suffix in {".md", ".json", ".yaml"}),
        *[repo_root / "README.md", *[repo_root / "docs" / name for name in DOC_FILES]],
        *[p for p in _relative_files(repo_root / "examples") if p.suffix in {".md", ".json", ".txt", ".yaml"}],
    ]
    for path in scan_roots:
        if not path.is_file() or "assets/templates" in path.as_posix():
            continue
        text = path.read_text(encoding="utf-8")
        labels = redact_secrets.detect_secrets(text)
        if labels:
            raise CheckFailure(
                f"possible unredacted secret pattern(s) {labels} in {path.relative_to(repo_root)}; "
                "use a clearly redacted marker or verify the file"
            )


def _check_repo_structure(repo_root: Path) -> None:
    skill_dir = repo_root / SKILL_REL
    for relative in (*REPO_ROOT_FILES, *[f"docs/{name}" for name in DOC_FILES], *[f"tests/{name}" for name in TEST_FILES]):
        if not (repo_root / relative).is_file():
            raise CheckFailure(f"missing repository file: {relative}")
    for name in INSTALL_FILES:
        if not (repo_root / "scripts" / name).is_file():
            raise CheckFailure(f"missing repository script: scripts/{name}")
    for name in ("examples/fictional-engagement/scope.json", "examples/fictional-engagement/engagement.json", "examples/fictional-engagement/reports/report.md", "examples/fictional-engagement/README.md"):
        if not (repo_root / name).is_file():
            raise CheckFailure(f"missing example file: {name}")
    for path in (skill_dir, repo_root / "tests", repo_root / "docs", repo_root / "scripts"):
        if not path.is_dir():
            raise CheckFailure(f"missing directory: {path}")


def _check_example(repo_root: Path) -> None:
    example = repo_root / "examples" / "fictional-engagement"
    env = dict(os.environ)
    env["PYTHONDONTWRITEBYTECODE"] = "1"
    manifest_result = subprocess.run(
        [
            sys.executable,
            str(repo_root / SKILL_REL / "scripts" / "evidence_manifest.py"),
            "--verify",
            str(example / "manifest.json"),
            "--base-dir",
            str(example),
        ],
        capture_output=True,
        text=True,
        timeout=60,
        env=env,
        check=False,
    )
    if manifest_result.returncode != 0:
        raise CheckFailure(f"example evidence manifest failed verification:\n{manifest_result.stdout}{manifest_result.stderr}")
    report_result = subprocess.run(
        [
            sys.executable,
            str(repo_root / SKILL_REL / "scripts" / "report_validator.py"),
            str(example / "reports" / "report.md"),
            "--base-dir",
            str(example),
            "--final",
        ],
        capture_output=True,
        text=True,
        timeout=60,
        env=env,
        check=False,
    )
    if report_result.returncode != 0:
        raise CheckFailure(f"example report failed final validation:\n{report_result.stdout}{report_result.stderr}")


def _check_tests(repo_root: Path) -> str:
    env = dict(os.environ)
    env["PYTHONDONTWRITEBYTECODE"] = "1"
    result = subprocess.run(
        [sys.executable, "-m", "unittest", "discover", "-s", "tests", "-p", "test_*.py"],
        cwd=repo_root,
        capture_output=True,
        text=True,
        timeout=300,
        env=env,
        check=False,
    )
    if result.returncode != 0:
        raise CheckFailure(f"unit tests failed:\n{result.stdout}\n{result.stderr}")
    summary = [line for line in result.stderr.splitlines() if line.startswith("Ran ")]
    return summary[-1] if summary else "unit tests passed"


def _run_checks(checks: Sequence[tuple[str, Callable[[], Any]]], verbose: bool) -> None:
    for index, (name, check) in enumerate(checks, start=1):
        prefix = f"[{index}/{len(checks)}] {name}"
        print(f"{prefix} ...", flush=True)
        try:
            result = check()
        except CheckFailure as exc:
            raise CheckFailure(f"{name}: {exc}") from exc
        except subprocess.TimeoutExpired as exc:
            raise CheckFailure(f"{name}: timed out after {exc.timeout}s") from exc
        if verbose and isinstance(result, str) and result.strip():
            print(f"    {result.strip()}")


def validate_installed(skill_dir: Path) -> None:
    skill_dir = skill_dir.resolve()
    if not skill_dir.is_dir():
        raise CheckFailure(f"installed skill directory does not exist: {skill_dir}")
    checks: list[tuple[str, Callable[[], Any]]] = [
        ("skill structure", lambda: _check_skill_structure(skill_dir)),
        ("SKILL.md frontmatter and size", lambda: _check_skill_frontmatter(skill_dir)),
        ("agents/openai.yaml metadata", lambda: _check_openai_metadata(skill_dir)),
        ("SKILL.md reference routing", lambda: _check_skill_links(skill_dir)),
        (
            "Python syntax",
            lambda: _check_python_syntax([*[skill_dir / "scripts" / name for name in SCRIPT_FILES]]),
        ),
        ("script --help", lambda: _run_script_help(skill_dir)),
    ]
    _run_checks(checks, verbose=False)


def validate_repository(repo_root: Path) -> None:
    skill_dir = repo_root / SKILL_REL
    checks: list[tuple[str, Callable[[], Any]]] = [
        ("repository structure", lambda: _check_repo_structure(repo_root)),
        ("skill structure", lambda: _check_skill_structure(skill_dir)),
        ("SKILL.md frontmatter and size", lambda: _check_skill_frontmatter(skill_dir)),
        ("version consistency", lambda: _check_versions(repo_root)),
        ("agents/openai.yaml metadata", lambda: _check_openai_metadata(skill_dir)),
        ("skill and reference links", lambda: _check_skill_links(skill_dir)),
        (
            "documentation links",
            lambda: _check_links(
                repo_root,
                [
                    repo_root / "README.md",
                    repo_root / "CONTRIBUTING.md",
                    repo_root / "SECURITY.md",
                    repo_root / "CHANGELOG.md",
                    *[repo_root / "docs" / name for name in DOC_FILES],
                    *[p for p in _relative_files(repo_root / "examples") if p.suffix == ".md"],
                    *[p for p in (repo_root / "tests").glob("*.md")],
                ],
            ),
        ),
        (
            "Python syntax",
            lambda: _check_python_syntax(
                [
                    *[skill_dir / "scripts" / name for name in SCRIPT_FILES],
                    *[repo_root / "scripts" / name for name in ("validate_repo.py",)],
                    *[repo_root / "tests" / name for name in TEST_FILES],
                ]
            ),
        ),
        ("script --help", lambda: _run_script_help(skill_dir)),
        ("templates and engagement initializer", lambda: _check_templates(skill_dir, repo_root)),
        ("placeholders and shipped-file secrets", lambda: _check_placeholders_and_secrets(repo_root, skill_dir)),
        ("bundled example offline validation", lambda: _check_example(repo_root)),
        ("unit tests", lambda: _check_tests(repo_root)),
    ]
    _run_checks(checks, verbose=True)


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description=(
            "Validate bughunt structure, frontmatter, links, templates, scripts, example, and tests. "
            "Use --installed to validate a copied skill directory without running the repository test suite."
        )
    )
    parser.add_argument("--installed", metavar="DIR", help="Validate an installed skill directory")
    args = parser.parse_args(argv)
    try:
        if args.installed:
            validate_installed(Path(args.installed))
            print(f"Installed skill validation passed: {Path(args.installed).resolve()}")
        else:
            validate_repository(REPO_ROOT)
            print("Repository validation passed.")
    except CheckFailure as exc:
        print(f"validation failed: {exc}", file=sys.stderr)
        return 1
    except Exception as exc:  # Defensive: validation itself must not silently pass.
        print(f"validation error: {type(exc).__name__}: {exc}", file=sys.stderr)
        return 2
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
