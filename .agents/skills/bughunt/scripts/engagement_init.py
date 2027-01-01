#!/usr/bin/env python3
"""Initialize a local bughunt engagement workspace from bundled templates.

The command creates a new directory only. It refuses to write into an existing
path, performs no network activity, and starts with authorization unconfirmed.

Exit codes:
    0  workspace created
    1  workspace refused or I/O failure
    2  usage, template, or scope-file error
"""

from __future__ import annotations

import argparse
import json
import re
import sys
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Sequence

try:  # Support direct script and package-style imports.
    from .scope_guard import ScopeError, ScopePolicy
except ImportError:  # pragma: no cover - exercised by direct CLI execution
    from scope_guard import ScopeError, ScopePolicy

SCHEMA_VERSION = "1.0"
ENGAGEMENT_TYPES = ("bug-bounty", "private-program", "penetration-test", "lab")
SLUG_RE = re.compile(r"^[a-z0-9][a-z0-9-]{0,62}$")
TEMPLATE_DIR = Path(__file__).resolve().parent.parent / "assets" / "templates"


class InitError(ValueError):
    """Raised when an engagement workspace cannot be initialized safely."""


def slugify(name: str) -> str:
    value = re.sub(r"[^a-z0-9]+", "-", name.lower()).strip("-")
    value = value[:63].strip("-")
    return value or "engagement"


def _load_template(name: str) -> str:
    path = TEMPLATE_DIR / name
    try:
        return path.read_text(encoding="utf-8")
    except OSError as exc:
        raise InitError(f"missing bundled template {name}: {exc}") from exc


def _load_template_json(name: str) -> dict[str, Any]:
    try:
        data = json.loads(_load_template(name))
    except json.JSONDecodeError as exc:
        raise InitError(f"bundled template {name} is not valid JSON: {exc}") from exc
    if not isinstance(data, dict):
        raise InitError(f"bundled template {name} must contain a JSON object")
    return data


def _validate_name(name: str) -> str:
    cleaned = name.strip()
    if not cleaned:
        raise InitError("engagement name must not be empty")
    if len(cleaned) > 120:
        raise InitError("engagement name must be 120 characters or fewer")
    if any(ord(char) < 32 or ord(char) == 127 for char in cleaned):
        raise InitError("engagement name must not contain control characters")
    return cleaned


def _load_optional_scope(scope_file: str | None) -> dict[str, Any] | None:
    if scope_file is None:
        return None
    try:
        policy = ScopePolicy.from_file(scope_file)
    except ScopeError as exc:
        raise InitError(f"scope file is invalid: {exc}") from exc
    return policy.document


def initialize_engagement(
    workspace: str | Path,
    *,
    name: str,
    slug: str | None = None,
    engagement_type: str = "bug-bounty",
    platform: str = "",
    program_url: str = "",
    researcher: str = "",
    scope_file: str | Path | None = None,
    timestamp: datetime | None = None,
) -> dict[str, Any]:
    """Create a new engagement workspace and return its metadata."""
    destination = Path(workspace)
    cleaned_name = _validate_name(name)
    chosen_slug = (slug or slugify(cleaned_name)).strip()
    if not SLUG_RE.match(chosen_slug):
        raise InitError("slug must match ^[a-z0-9][a-z0-9-]{0,62}$")
    if engagement_type not in ENGAGEMENT_TYPES:
        raise InitError(f"engagement_type must be one of {ENGAGEMENT_TYPES}")
    scope_document = _load_optional_scope(str(scope_file) if scope_file is not None else None)

    if destination.exists():
        raise InitError(f"workspace already exists; refusing to overwrite: {destination}")
    if not destination.parent.exists() and destination.parent != Path(""):
        try:
            destination.parent.mkdir(parents=True, exist_ok=True)
        except OSError as exc:
            raise InitError(f"cannot create workspace parent: {exc}") from exc

    engagement = _load_template_json("engagement.json")
    scope_template = _load_template_json("scope.json")
    moment = timestamp or datetime.now(timezone.utc)
    if moment.tzinfo is None:
        raise InitError("timestamp must be timezone-aware")
    created_at = moment.astimezone(timezone.utc).replace(microsecond=0).isoformat().replace("+00:00", "Z")

    engagement.update(
        {
            "schema_version": SCHEMA_VERSION,
            "engagement_id": f"{chosen_slug}-{moment.astimezone(timezone.utc).strftime('%Y%m%d')}",
            "name": cleaned_name,
            "slug": chosen_slug,
            "engagement_type": engagement_type,
            "platform": platform.strip(),
            "program_url": program_url.strip(),
            "researcher": researcher.strip(),
            "created_at": created_at,
            "status": "intake",
        }
    )
    selected_scope = scope_document if scope_document is not None else scope_template
    if not isinstance(selected_scope, dict):
        raise InitError("scope must be a JSON object")
    # Copy the scope object so template state never leaks between calls.
    scope = json.loads(json.dumps(selected_scope))
    engagement_meta = scope.get("engagement")
    if not isinstance(engagement_meta, dict):
        raise InitError("scope.engagement must be an object")
    engagement_meta["name"] = cleaned_name
    engagement_meta["type"] = engagement_type

    try:
        destination.mkdir(parents=False, exist_ok=False)
        for directory in ("evidence/raw", "findings", "reports", "notes"):
            (destination / directory).mkdir(parents=True, exist_ok=True)
        (destination / "engagement.json").write_text(
            json.dumps(engagement, indent=2, sort_keys=True) + "\n", encoding="utf-8"
        )
        (destination / "scope.json").write_text(
            json.dumps(scope, indent=2, sort_keys=True) + "\n", encoding="utf-8"
        )
        (destination / "testing-checklist.md").write_text(_load_template("testing-checklist.md"), encoding="utf-8")
        (destination / "evidence-log.md").write_text(_load_template("evidence-log.md"), encoding="utf-8")
        (destination / "notes" / "research-log.md").write_text(
            "# Research log\n\nRecord observations, hypotheses, decisions, and stop conditions here.\n",
            encoding="utf-8",
        )
        (destination / "README.md").write_text(_workspace_readme(cleaned_name, chosen_slug), encoding="utf-8")
    except OSError as exc:
        raise InitError(f"failed while creating workspace: {exc}") from exc
    return {
        "workspace": str(destination),
        "engagement_id": engagement["engagement_id"],
        "slug": chosen_slug,
        "scope_authorization_confirmed": bool(
            isinstance(scope.get("authorization"), dict) and scope["authorization"].get("confirmed") is True
        ),
    }


def _workspace_readme(name: str, slug: str) -> str:
    return f"""# Engagement workspace: {name}

Slug: `{slug}`

This directory was created by bughunt. Authorization starts unconfirmed.

## Layout

- `engagement.json` — intake metadata, rules notes, accounts, and references.
- `scope.json` — the machine-checked scope and authorization record.
- `evidence/raw/` — original local evidence; keep read-only after capture.
- `evidence/` — redacted, shareable copies and manifests.
- `findings/` — one Markdown finding per issue, created from `finding.md`.
- `reports/` — consolidated reports and exports.
- `notes/` — research log, attack-surface inventory, and working notes.

## Next steps

1. Complete `engagement.json` and `scope.json` using the program's published rules.
2. Record authorization evidence in `scope.json` only after it is genuinely confirmed.
3. Validate every target before any network activity:

   ```bash
   python3 ../../.agents/skills/bughunt/scripts/scope_guard.py \\
     --scope scope.json --mode passive --url https://app.example.com/
   ```

   Adjust the script path to wherever the skill is installed. A denied result is a stop condition.
4. Only after explicit authorization, scope validation, and confirmation of the exact operation,
   switch to `--mode active-safe` (or `--mode lab` for a designated lab).
5. Redact raw evidence into `evidence/` with `redact_secrets.py`, then create and verify
   `manifest.json` with `evidence_manifest.py`.
6. Validate findings and reports before sharing:

   ```bash
   python3 ../../.agents/skills/bughunt/scripts/report_validator.py \\
     findings/BF-001.md --final
   ```
"""


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description=(
            "Create a new bughunt engagement workspace. Refuses to overwrite existing paths, "
            "starts with authorization unconfirmed, and performs no network activity."
        ),
        epilog=(
            "Example:\n"
            "  engagement_init.py --workspace engagements/acme --name 'Acme Public Program' \\\n"
            "    --platform HackerOne --researcher 'Alex Example'\n"
        ),
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    parser.add_argument("--workspace", required=True, help="New directory to create for this engagement")
    parser.add_argument("--name", required=True, help="Human-readable engagement name")
    parser.add_argument("--slug", help="Optional lowercase slug (default: derived from --name)")
    parser.add_argument("--type", choices=ENGAGEMENT_TYPES, default="bug-bounty", help="Engagement type")
    parser.add_argument("--platform", default="", help="Bug bounty platform or program owner, if any")
    parser.add_argument("--program-url", default="", help="Published program/rules URL, if any")
    parser.add_argument("--researcher", default="", help="Researcher name or handle")
    parser.add_argument("--scope-file", help="Existing valid scope JSON to copy instead of the blank template")
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    parser = _build_parser()
    args = parser.parse_args(argv)
    try:
        result = initialize_engagement(
            args.workspace,
            name=args.name,
            slug=args.slug,
            engagement_type=args.type,
            platform=args.platform,
            program_url=args.program_url,
            researcher=args.researcher,
            scope_file=args.scope_file,
        )
    except InitError as exc:
        print(f"engagement_init: error: {exc}", file=sys.stderr)
        return 1 if "already exists" in str(exc) else 2
    except OSError as exc:
        print(f"engagement_init: error: {exc}", file=sys.stderr)
        return 1
    print(f"Created engagement workspace: {result['workspace']}")
    print(f"Engagement ID: {result['engagement_id']}")
    print(
        "Authorization is "
        + ("CONFIRMED in the copied scope file; review it before active testing." if result["scope_authorization_confirmed"] else "NOT confirmed. Complete scope.json and stop before active testing.")
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
