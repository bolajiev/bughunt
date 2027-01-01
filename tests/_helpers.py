"""Shared, offline test helpers for bughunt."""

from __future__ import annotations

import copy
import json
import sys
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[1]
SKILL_DIR = ROOT / ".agents" / "skills" / "bughunt"
SCRIPTS_DIR = SKILL_DIR / "scripts"
TEMPLATES_DIR = SKILL_DIR / "assets" / "templates"
if str(SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPTS_DIR))


def load_json(path: Path) -> dict[str, Any]:
    return json.loads(path.read_text(encoding="utf-8"))


def blank_scope() -> dict[str, Any]:
    return load_json(TEMPLATES_DIR / "scope.json")


def active_scope() -> dict[str, Any]:
    scope = copy.deepcopy(blank_scope())
    scope["engagement"]["name"] = "Fictional Example Program"
    scope["authorization"].update(
        {
            "confirmed": True,
            "confirmed_by": "Fictional program rules",
            "confirmed_at": "2026-01-01T00:00:00Z",
            "evidence": "https://program.example.test/rules (fictional)",
            "lab_environment": True,
        }
    )
    targets = scope["targets"]
    targets.update(
        {
            "domains": ["example.com"],
            "subdomains": ["api.example.com"],
            "wildcard_domains": ["*.dev.example.com"],
            "excluded_domains": ["admin.example.com", "*.internal.dev.example.com"],
            "ip_addresses": ["203.0.113.10"],
            "cidr_ranges": ["198.51.100.0/28", "2001:db8:10::/48"],
            "excluded_ips": ["198.51.100.2"],
            "excluded_cidrs": ["198.51.100.8/30"],
            "protocols": ["http", "https"],
            "ports": [80, 443, 8443],
            "paths": ["/", "/api"],
            "excluded_paths": ["/admin", "/api/internal"],
            "testing_windows": [
                {"start": "2026-01-01T09:00:00Z", "end": "2026-01-01T17:00:00Z"}
            ],
        }
    )
    scope["testing"]["forbidden_categories"] = ["denial-of-service"]
    return scope


def write_json(path: Path, data: Any) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(data, indent=2, sort_keys=True) + "\n", encoding="utf-8")
