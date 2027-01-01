#!/usr/bin/env python3
"""Fail-closed authorization and scope checks for bughunt.

This script is deliberately offline: it never resolves DNS, opens sockets, or
follows redirects. It compares a normalized URL with an explicit scope file and
applies the execution-mode and confirmation rules from the engagement.

Exit codes:
    0  every evaluated target is permitted in the requested mode
    1  at least one target is denied
    2  usage, scope-file, or parsing error
"""

from __future__ import annotations

import argparse
import ipaddress
import json
import re
import sys
import unicodedata
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Iterable, Sequence
from urllib.parse import quote, unquote, urljoin, urlsplit

SCHEMA_VERSION = "1.0"
MODES = ("offline", "passive", "active-safe", "lab")
SUPPORTED_SCHEMES = {"http": 80, "https": 443, "ws": 80, "wss": 443}
CATEGORY_RE = re.compile(r"^[a-z0-9][a-z0-9-]{0,63}$")
LABEL_RE = re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$")
NUMERIC_HOST_RE = re.compile(r"^(?:0x[0-9a-f]+|[0-9]+)(?:\.(?:0x[0-9a-f]+|[0-9]+))*$")
HEX = set("0123456789abcdefABCDEF")


class ScopeError(ValueError):
    """Raised when a scope document or target cannot be evaluated safely."""


@dataclass(frozen=True)
class Target:
    """A normalized network target."""

    original: str
    normalized_url: str
    scheme: str
    host: str
    port: int
    path: str
    ip: ipaddress.IPv4Address | ipaddress.IPv6Address | None = None


@dataclass(frozen=True)
class Decision:
    """Result of evaluating one target against one mode and category."""

    target: Target
    in_scope: bool
    permitted: bool
    reasons: tuple[str, ...]
    mode: str
    category: str | None

    def to_dict(self) -> dict[str, Any]:
        return {
            "input": self.target.original,
            "normalized_url": self.target.normalized_url,
            "scheme": self.target.scheme,
            "host": self.target.host,
            "port": self.target.port,
            "path": self.target.path,
            "mode": self.mode,
            "category": self.category,
            "in_scope": self.in_scope,
            "permitted": self.permitted,
            "reasons": list(self.reasons),
        }


def _is_hex_escape(text: str, index: int) -> bool:
    return (
        index + 2 < len(text)
        and text[index] == "%"
        and text[index + 1] in HEX
        and text[index + 2] in HEX
    )


def _check_percent_escapes(text: str) -> None:
    index = 0
    while index < len(text):
        if text[index] == "%":
            if not _is_hex_escape(text, index):
                raise ScopeError("malformed percent escape in path")
            index += 3
        else:
            index += 1


def _remove_dot_segments(path: str) -> str:
    stack: list[str] = []
    for segment in path.split("/"):
        if segment in ("", "."):
            continue
        if segment == "..":
            if stack:
                stack.pop()
            continue
        stack.append(segment)
    return "/" + "/".join(stack)


def normalize_path(path: str) -> str:
    """Normalize percent escapes, separators, duplicate slashes, and dot segments.

    Decoding is iterative so single- and double-encoded traversal sequences
    normalize to the same path. A path that does not stabilize within six
    passes is rejected instead of guessed at.
    """
    if not isinstance(path, str) or not path:
        return "/"
    if not path.startswith("/"):
        raise ScopeError("path must start with '/'")
    if any(ord(char) < 0x20 or ord(char) == 0x7F for char in path):
        raise ScopeError("control character in path")
    current = path
    seen: set[str] = set()
    for _ in range(7):
        if current in seen:
            raise ScopeError("path normalization did not converge")
        seen.add(current)
        _check_percent_escapes(current)
        try:
            decoded = unquote(current, encoding="utf-8", errors="strict")
        except UnicodeDecodeError as exc:
            raise ScopeError("path contains invalid UTF-8 percent encoding") from exc
        decoded = decoded.replace("\\", "/")
        if any(ord(char) < 0x20 or ord(char) == 0x7F for char in decoded):
            raise ScopeError("control character in decoded path")
        normalized = _remove_dot_segments(decoded)
        if normalized == current:
            return normalized
        current = normalized
    raise ScopeError("path encoding is too deeply nested to normalize safely")


def _normalize_hostname(host: str) -> str:
    if not host:
        raise ScopeError("empty hostname")
    if any(char.isspace() for char in host) or "%" in host:
        raise ScopeError("malformed hostname")
    host = unicodedata.normalize("NFC", host).lower()
    for dot_variant in ("\u3002", "\uff0e", "\uff61"):
        host = host.replace(dot_variant, ".")
    # DNS allows one trailing root dot. Multiple dots create empty labels and
    # are rejected below rather than stripped as if they were equivalent.
    if host.endswith("."):
        host = host[:-1]
    if not host:
        raise ScopeError("empty hostname")
    if host.startswith(".") or ".." in host or host.endswith("."):
        raise ScopeError("empty label in hostname")
    if NUMERIC_HOST_RE.match(host):
        raise ScopeError("non-canonical numeric host is ambiguous")
    try:
        ascii_host = host.encode("idna").decode("ascii").lower()
    except (UnicodeError, ValueError) as exc:
        raise ScopeError("hostname is not valid IDNA") from exc
    if len(ascii_host) > 253:
        raise ScopeError("hostname exceeds 253 characters")
    labels = ascii_host.split(".")
    if any(not LABEL_RE.match(label) for label in labels):
        raise ScopeError("hostname contains an invalid label")
    return ascii_host


def _canonical_ip(value: str) -> ipaddress.IPv4Address | ipaddress.IPv6Address:
    try:
        address = ipaddress.ip_address(value)
    except ValueError as exc:
        raise ScopeError("invalid IP address") from exc
    if isinstance(address, ipaddress.IPv6Address) and address.ipv4_mapped is not None:
        return address.ipv4_mapped
    return address


def _parse_host(raw_host: str) -> tuple[str, ipaddress.IPv4Address | ipaddress.IPv6Address | None]:
    host = raw_host.strip()
    if not host:
        raise ScopeError("empty host")
    if "%" in host or "\\" in host:
        raise ScopeError("malformed host")
    try:
        address = ipaddress.ip_address(host)
    except ValueError:
        address = None
    if address is not None:
        canonical = _canonical_ip(str(address))
        return str(canonical), canonical
    if ":" in host:
        raise ScopeError("malformed IPv6 literal")
    return _normalize_hostname(host), None


def _format_host_for_url(host: str, ip: ipaddress.IPv4Address | ipaddress.IPv6Address | None) -> str:
    if isinstance(ip, ipaddress.IPv6Address):
        return f"[{host}]"
    return host


def parse_target(url: str) -> Target:
    """Parse and normalize a URL without any network access."""
    if not isinstance(url, str) or not url:
        raise ScopeError("URL must be a non-empty string")
    if url != url.strip():
        raise ScopeError("URL has leading or trailing whitespace")
    if any(char.isspace() for char in url):
        raise ScopeError("URL contains unescaped whitespace")
    if any(ord(char) < 0x20 or ord(char) == 0x7F for char in url):
        raise ScopeError("URL contains a control character")
    if "\\" in url:
        raise ScopeError("backslashes are not accepted in URLs")
    try:
        split = urlsplit(url)
    except ValueError as exc:
        raise ScopeError(f"malformed URL: {exc}") from exc
    scheme = split.scheme.lower()
    if scheme not in SUPPORTED_SCHEMES:
        raise ScopeError("unsupported or missing URL scheme")
    if not split.netloc:
        raise ScopeError("URL has no host")
    if "@" in split.netloc or split.username is not None or split.password is not None:
        raise ScopeError("userinfo is not accepted in target URLs")
    try:
        port = split.port
    except ValueError as exc:
        raise ScopeError("invalid port") from exc
    if port is None:
        port = SUPPORTED_SCHEMES[scheme]
    if not 1 <= port <= 65535:
        raise ScopeError("port out of range")
    host, ip = _parse_host(split.hostname or "")
    path = normalize_path(split.path or "/")
    host_for_url = _format_host_for_url(host, ip)
    netloc = host_for_url
    if port != SUPPORTED_SCHEMES[scheme]:
        netloc = f"{host_for_url}:{port}"
    encoded_path = quote(path, safe="/-._~!$&'()*+,;=:@")
    normalized = f"{scheme}://{netloc}{encoded_path}"
    if split.query:
        normalized = f"{normalized}?{split.query}"
    return Target(
        original=url,
        normalized_url=normalized,
        scheme=scheme,
        host=host,
        port=port,
        path=path,
        ip=ip,
    )


def _normalize_scope_host(value: Any, *, wildcard_allowed: bool) -> tuple[str, bool]:
    if not isinstance(value, str) or not value:
        raise ScopeError("scope host must be a non-empty string")
    value = value.strip()
    is_wildcard = value.startswith("*.")
    if "*" in value and not is_wildcard:
        raise ScopeError(f"invalid wildcard host: {value!r}")
    base = value[2:] if is_wildcard else value
    if is_wildcard and not wildcard_allowed:
        raise ScopeError("wildcards are only accepted in wildcard/excluded lists")
    host, ip = _parse_host(base)
    if ip is not None:
        raise ScopeError("IP addresses belong in ip_addresses or cidr_ranges, not domain lists")
    if is_wildcard and "." not in host:
        raise ScopeError("wildcard base must contain at least two labels")
    return host, is_wildcard


def _host_matches(host: str, patterns: Iterable[tuple[str, bool]]) -> bool:
    for base, is_wildcard in patterns:
        if is_wildcard:
            if host != base and host.endswith("." + base):
                return True
        elif host == base:
            return True
    return False


def _path_matches(path: str, patterns: Iterable[str]) -> bool:
    for pattern in patterns:
        if pattern == "/":
            return True
        if path == pattern or path.startswith(pattern + "/"):
            return True
    return False


def _parse_iso_datetime(value: Any, field: str) -> datetime:
    if not isinstance(value, str) or not value:
        raise ScopeError(f"{field} must be an ISO-8601 string")
    text = value.strip()
    if text.endswith("Z"):
        text = text[:-1] + "+00:00"
    try:
        parsed = datetime.fromisoformat(text)
    except ValueError as exc:
        raise ScopeError(f"{field} is not a valid ISO-8601 datetime") from exc
    if parsed.tzinfo is None:
        raise ScopeError(f"{field} must include a timezone")
    return parsed.astimezone(timezone.utc)


def _string_list(container: dict[str, Any], key: str, *, required: bool = False) -> list[str]:
    if key not in container:
        if required:
            raise ScopeError(f"scope is missing required list: {key}")
        return []
    value = container[key]
    if not isinstance(value, list) or any(not isinstance(item, str) for item in value):
        raise ScopeError(f"scope field {key} must be a list of strings")
    return list(value)


def _int_list(container: dict[str, Any], key: str, *, required: bool = False) -> list[int]:
    if key not in container:
        if required:
            raise ScopeError(f"scope is missing required list: {key}")
        return []
    value = container[key]
    if not isinstance(value, list) or any(isinstance(item, bool) or not isinstance(item, int) for item in value):
        raise ScopeError(f"scope field {key} must be a list of integers")
    return list(value)


def _category_list(container: dict[str, Any], key: str, *, required: bool = False) -> frozenset[str]:
    values = _string_list(container, key, required=required)
    normalized: set[str] = set()
    for value in values:
        lowered = value.strip().lower()
        if not CATEGORY_RE.match(lowered):
            raise ScopeError(f"invalid category name in {key}: {value!r}")
        normalized.add(lowered)
    return frozenset(normalized)


class ScopePolicy:
    """An immutable, validated view of a bughunt scope document."""

    def __init__(self, document: dict[str, Any]) -> None:
        if not isinstance(document, dict):
            raise ScopeError("scope document must be a JSON object")
        if document.get("schema_version") != SCHEMA_VERSION:
            raise ScopeError(f"scope schema_version must be {SCHEMA_VERSION!r}")
        self.document = document

        engagement = document.get("engagement")
        self.engagement = engagement if isinstance(engagement, dict) else {}
        if "engagement" in document and not isinstance(engagement, dict):
            raise ScopeError("engagement must be an object")

        authorization = document.get("authorization")
        if not isinstance(authorization, dict):
            raise ScopeError("authorization must be an object")
        self.authorization = authorization
        if not isinstance(authorization.get("confirmed", False), bool):
            raise ScopeError("authorization.confirmed must be a boolean")
        if not isinstance(authorization.get("lab_environment", False), bool):
            raise ScopeError("authorization.lab_environment must be a boolean")

        targets = document.get("targets")
        if not isinstance(targets, dict):
            raise ScopeError("targets must be an object")
        self.targets = targets

        self.protocols = frozenset(value.strip().lower() for value in _string_list(targets, "protocols", required=True))
        if not self.protocols:
            raise ScopeError("targets.protocols must not be empty")
        unsupported = self.protocols - set(SUPPORTED_SCHEMES)
        if unsupported:
            raise ScopeError(f"unsupported protocol(s) in scope: {sorted(unsupported)}")

        ports = _int_list(targets, "ports", required=True)
        if not ports or any(not 1 <= port <= 65535 for port in ports):
            raise ScopeError("targets.ports must list ports between 1 and 65535")
        self.ports = frozenset(ports)

        raw_paths = _string_list(targets, "paths", required=True)
        if not raw_paths:
            raise ScopeError("targets.paths must not be empty; use ['/'] to allow all paths")
        self.paths = frozenset(normalize_path(path) for path in raw_paths)
        self.excluded_paths = frozenset(normalize_path(path) for path in _string_list(targets, "excluded_paths"))

        self.domains = frozenset(
            _normalize_scope_host(item, wildcard_allowed=False)[0] for item in _string_list(targets, "domains")
        )
        self.subdomains = frozenset(
            _normalize_scope_host(item, wildcard_allowed=False)[0] for item in _string_list(targets, "subdomains")
        )
        self.wildcards = frozenset(
            _normalize_scope_host(item, wildcard_allowed=True) for item in _string_list(targets, "wildcard_domains")
        )
        self.excluded_domains = frozenset(
            _normalize_scope_host(item, wildcard_allowed=True) for item in _string_list(targets, "excluded_domains")
        )

        self.ip_addresses = frozenset(
            _canonical_ip(item.strip()) for item in _string_list(targets, "ip_addresses")
        )
        self.excluded_ips = frozenset(
            _canonical_ip(item.strip()) for item in _string_list(targets, "excluded_ips")
        )
        self.cidrs = tuple(self._parse_network(item) for item in _string_list(targets, "cidr_ranges"))
        self.excluded_cidrs = tuple(
            self._parse_network(item) for item in _string_list(targets, "excluded_cidrs")
        )

        windows = targets.get("testing_windows", [])
        if not isinstance(windows, list):
            raise ScopeError("targets.testing_windows must be a list")
        parsed_windows: list[tuple[datetime, datetime]] = []
        for index, window in enumerate(windows):
            if not isinstance(window, dict):
                raise ScopeError(f"testing_windows[{index}] must be an object")
            start = _parse_iso_datetime(window.get("start"), f"testing_windows[{index}].start")
            end = _parse_iso_datetime(window.get("end"), f"testing_windows[{index}].end")
            if start >= end:
                raise ScopeError(f"testing_windows[{index}] ends before it starts")
            parsed_windows.append((start, end))
        self.testing_windows = tuple(parsed_windows)

        testing = document.get("testing")
        if not isinstance(testing, dict):
            raise ScopeError("testing must be an object")
        self.testing = testing
        self.allowed_categories = _category_list(testing, "allowed_categories")
        self.forbidden_categories = _category_list(testing, "forbidden_categories")

    @staticmethod
    def _parse_network(value: str) -> ipaddress.IPv4Network | ipaddress.IPv6Network:
        text = value.strip()
        try:
            network = ipaddress.ip_network(text, strict=True)
        except ValueError as exc:
            raise ScopeError(f"invalid or non-canonical CIDR range: {value!r}") from exc
        return network

    @classmethod
    def from_file(cls, path: str | Path) -> "ScopePolicy":
        file_path = Path(path)
        try:
            text = file_path.read_text(encoding="utf-8")
        except OSError as exc:
            raise ScopeError(f"cannot read scope file: {exc}") from exc
        try:
            document = json.loads(text)
        except json.JSONDecodeError as exc:
            raise ScopeError(f"invalid JSON in scope file: {exc}") from exc
        return cls(document)

    def authorization_problems(self) -> list[str]:
        """Return reasons the authorization record cannot support active testing."""
        problems: list[str] = []
        if self.authorization.get("confirmed") is not True:
            problems.append("authorization.confirmed is not true")
        for key in ("confirmed_by", "confirmed_at", "evidence"):
            value = self.authorization.get(key)
            if not isinstance(value, str) or not value.strip():
                problems.append(f"authorization.{key} is empty")
        if isinstance(self.authorization.get("confirmed_at"), str) and self.authorization["confirmed_at"].strip():
            try:
                _parse_iso_datetime(self.authorization["confirmed_at"], "authorization.confirmed_at")
            except ScopeError as exc:
                problems.append(str(exc))
        return problems

    def _window_problem(self, when: datetime) -> str | None:
        if not self.testing_windows:
            return None
        moment = when.astimezone(timezone.utc)
        if any(start <= moment <= end for start, end in self.testing_windows):
            return None
        return "current time is outside every configured testing window"

    def _scope_problems(self, target: Target) -> list[str]:
        """Return reasons a target is not in scope (empty means in scope)."""
        reasons: list[str] = []
        if target.scheme not in self.protocols:
            reasons.append(f"protocol {target.scheme!r} is not allowed")
        if target.port not in self.ports:
            reasons.append(f"port {target.port} is not allowed")

        path_excluded = _path_matches(target.path, self.excluded_paths)

        host_excluded = False
        host_allowed = False
        if target.ip is not None:
            if target.ip in self.excluded_ips:
                host_excluded = True
            if any(target.ip in network for network in self.excluded_cidrs):
                host_excluded = True
            if isinstance(target.ip, ipaddress.IPv4Address):
                ip_allowed = any(
                    target.ip == entry
                    for entry in self.ip_addresses
                    if isinstance(entry, ipaddress.IPv4Address)
                )
            else:
                ip_allowed = any(
                    target.ip == entry
                    for entry in self.ip_addresses
                    if isinstance(entry, ipaddress.IPv6Address)
                )
            cidr_allowed = any(target.ip in network for network in self.cidrs)
            host_allowed = ip_allowed or cidr_allowed
        else:
            host_excluded = _host_matches(target.host, self.excluded_domains)
            exact_allowed = target.host in self.domains or target.host in self.subdomains
            wildcard_allowed = _host_matches(target.host, self.wildcards)
            host_allowed = exact_allowed or wildcard_allowed

        if host_excluded:
            reasons.append("host is explicitly excluded")
        if path_excluded:
            reasons.append("path is explicitly excluded")
        if not host_allowed:
            reasons.append("host is not listed in scope (subdomains require explicit entries or a wildcard)")
        if reasons:
            return reasons
        if not target.path or not _path_matches(target.path, self.paths):
            return ["path is not covered by the allowed path prefixes"]
        return []

    def _category_problems(self, category: str | None, mode: str) -> tuple[str | None, list[str]]:
        if category is None and mode == "passive":
            chosen = "reconnaissance"
        else:
            chosen = category.strip().lower() if isinstance(category, str) and category.strip() else None
        if chosen is None:
            return None, ["a testing category is required for this mode"]
        if not CATEGORY_RE.match(chosen):
            return chosen, ["testing category has an invalid format"]
        reasons: list[str] = []
        if chosen in self.forbidden_categories:
            reasons.append("testing category is explicitly forbidden")
        if chosen not in self.allowed_categories:
            reasons.append("testing category is not in allowed_categories")
        return chosen, reasons

    def evaluate(
        self,
        url: str,
        *,
        mode: str = "offline",
        category: str | None = None,
        operation: str | None = None,
        operation_confirmed: bool = False,
        now: datetime | None = None,
    ) -> Decision:
        """Evaluate one URL. Raises ScopeError when the URL cannot be parsed."""
        if mode not in MODES:
            raise ScopeError(f"unknown mode: {mode!r}")
        target = parse_target(url)
        scope_reasons = self._scope_problems(target)
        in_scope = not scope_reasons
        reasons: list[str] = []
        chosen_category: str | None = None

        if mode == "offline":
            reasons.append("offline mode forbids network activity; this result is informational only")
            if scope_reasons:
                reasons.extend(scope_reasons)
            return Decision(target, in_scope, False, tuple(reasons), mode, None)

        chosen_category, category_reasons = self._category_problems(category, mode)
        reasons.extend(scope_reasons)
        reasons.extend(category_reasons)

        if mode in ("active-safe", "lab"):
            reasons.extend(self.authorization_problems())
            if not isinstance(operation, str) or not operation.strip():
                reasons.append("an explicit operation description is required")
            if operation_confirmed is not True:
                reasons.append("the intended operation has not been confirmed")
            if mode == "lab" and self.authorization.get("lab_environment") is not True:
                reasons.append("lab mode requires authorization.lab_environment to be true")

        moment = now or datetime.now(timezone.utc)
        if moment.tzinfo is None:
            raise ScopeError("evaluation time must be timezone-aware")
        window_problem = self._window_problem(moment)
        if window_problem:
            reasons.append(window_problem)

        # Stable de-duplication keeps reports readable when reasons overlap.
        deduped = tuple(dict.fromkeys(reasons))
        permitted = not deduped
        return Decision(target, in_scope, permitted, deduped, mode, chosen_category)

    def evaluate_redirect(
        self,
        source_url: str,
        location: str,
        *,
        mode: str = "offline",
        category: str | None = None,
        operation: str | None = None,
        operation_confirmed: bool = False,
        now: datetime | None = None,
    ) -> Decision:
        """Resolve a redirect Location and evaluate only its destination."""
        parse_target(source_url)  # validates the source syntax
        if not isinstance(location, str) or not location:
            raise ScopeError("redirect location must be a non-empty string")
        if location != location.strip():
            raise ScopeError("redirect location has leading or trailing whitespace")
        if any(ord(char) < 0x20 or ord(char) == 0x7F for char in location):
            raise ScopeError("redirect location contains a control character")
        if "\\" in location:
            raise ScopeError("backslashes are not accepted in redirect locations")
        destination = urljoin(source_url, location)
        decision = self.evaluate(
            destination,
            mode=mode,
            category=category,
            operation=operation,
            operation_confirmed=operation_confirmed,
            now=now,
        )
        return Decision(
            target=decision.target,
            in_scope=decision.in_scope,
            permitted=decision.permitted,
            reasons=tuple(f"redirect from {source_url}: {reason}" for reason in decision.reasons),
            mode=decision.mode,
            category=decision.category,
        )


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description=(
            "Validate target URLs against an explicit bughunt scope. "
            "Default-deny, offline, and fail-closed. No DNS or network access is performed."
        ),
        epilog=(
            "Examples:\n"
            "  scope_guard.py --scope engagement/scope.json --url https://api.example.com/v1/me --mode passive\n"
            "  scope_guard.py --scope scope.json --mode active-safe --category authorization \\\n"
            "      --operation 'Compare two researcher-owned objects' --operation-confirmed \\\n"
            "      --url https://api.example.com/v1/orders/1001\n"
            "  scope_guard.py --scope scope.json --mode active-safe --category authorization \\\n"
            "      --operation 'Check redirect handling' --operation-confirmed \\\n"
            "      --url https://example.com/login --location /account\n"
        ),
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    parser.add_argument("--scope", required=True, help="Path to the scope JSON document")
    parser.add_argument("--mode", choices=MODES, default="offline", help="Execution mode (default: offline)")
    parser.add_argument("--category", help="Testing category to check against allowed/forbidden lists")
    parser.add_argument("--operation", help="Plain-language description of the intended test")
    parser.add_argument(
        "--operation-confirmed",
        action="store_true",
        help="Affirm that the intended operation has been explicitly confirmed",
    )
    parser.add_argument("--url", help="Target URL to check (repeat checks through separate calls or script API)")
    parser.add_argument("--location", help="Redirect Location value to resolve against --url")
    parser.add_argument("--format", choices=("json", "text"), default="json", help="Output format (default: json)")
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    parser = _build_parser()
    args = parser.parse_args(argv)
    if not args.url:
        parser.error("--url is required")
    if args.location is not None and args.operation and args.mode == "offline":
        # No special behaviour: offline stays informational. This branch only
        # keeps the CLI contract explicit for callers.
        pass
    try:
        policy = ScopePolicy.from_file(args.scope)
        if args.location is not None:
            decision = policy.evaluate_redirect(
                args.url,
                args.location,
                mode=args.mode,
                category=args.category,
                operation=args.operation,
                operation_confirmed=args.operation_confirmed,
            )
            check = "redirect"
        else:
            decision = policy.evaluate(
                args.url,
                mode=args.mode,
                category=args.category,
                operation=args.operation,
                operation_confirmed=args.operation_confirmed,
            )
            check = "url"
    except ScopeError as exc:
        print(f"scope_guard: error: {exc}", file=sys.stderr)
        return 2

    payload = {
        "scope_schema_version": SCHEMA_VERSION,
        "mode": args.mode,
        "check": check,
        "permitted": decision.permitted,
        "decision": decision.to_dict(),
    }
    if args.format == "json":
        print(json.dumps(payload, indent=2, sort_keys=True))
    else:
        status = "PERMITTED" if decision.permitted else "DENIED"
        print(f"{status}: {decision.target.original}")
        print(f"  normalized: {decision.target.normalized_url}")
        print(f"  mode/category: {decision.mode}/{decision.category or '-'}")
        print(f"  in_scope: {str(decision.in_scope).lower()}")
        for reason in decision.reasons:
            print(f"  - {reason}")
    return 0 if decision.permitted else 1


if __name__ == "__main__":
    raise SystemExit(main())
