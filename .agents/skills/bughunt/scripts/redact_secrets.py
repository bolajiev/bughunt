#!/usr/bin/env python3
"""Redact credentials and session material from evidence before sharing.

The redactor is intentionally conservative. It works on local text, JSON, and
HAR files, never uploads content, and never writes over its input file.

Exit codes:
    0  output written successfully
    1  output refused or I/O failure
    2  usage or input-format error
"""

from __future__ import annotations

import argparse
import json
import re
import sys
from pathlib import Path
from typing import Any, Callable, Sequence

REDACTED = "[REDACTED]"
MAX_INPUT_BYTES = 100 * 1024 * 1024

# Key names that indicate a value is a credential, token, or session artifact.
# Matching is done after lowercasing and replacing '-' with '_'.
_SENSITIVE_KEYS = {
    "access_token",
    "api_key",
    "apikey",
    "assertion",
    "auth",
    "auth_token",
    "authorization",
    "bearer",
    "code",
    "client_secret",
    "consumer_secret",
    "cookie",
    "credential",
    "credentials",
    "csrf",
    "csrf_token",
    "http_authorization",
    "http_cookie",
    "id_token",
    "jwt",
    "passcode",
    "passwd",
    "password",
    "pem",
    "private_key",
    "proxy_authorization",
    "pwd",
    "refresh_token",
    "samlresponse",
    "secret",
    "session",
    "session_id",
    "session_token",
    "sessionid",
    "set_cookie",
    "sig",
    "signature",
    "state",
    "ticket",
    "token",
    "x_access_token",
    "x_amz_security_token",
    "x_amz_signature",
    "x_api_key",
    "x_auth_token",
    "x_csrf_token",
    "xsrf",
    "xsrf_token",
}
_COOKIE_KEYS = {"cookie", "cookies", "set_cookie", "set_cookie2"}
_HEADER_VALUE_KEYS = {"value", "values"}


def _normalize_key(key: Any) -> str:
    if not isinstance(key, str):
        return ""
    # Split common camelCase forms (apiKey -> api_key, sessionToken -> session_token).
    spaced = re.sub(r"(?<=[a-z0-9])(?=[A-Z])", "_", key.strip())
    return re.sub(r"[-\s]+", "_", spaced).lower()


def is_sensitive_key(key: Any) -> bool:
    """Return True when a key name denotes credential or session material."""
    normalized = _normalize_key(key)
    if normalized in _SENSITIVE_KEYS:
        return True
    # Catch product-specific suffixes without redacting harmless names like "token_count".
    suffixes = (
        "_secret",
        "_password",
        "_passwd",
        "_api_key",
        "_access_token",
        "_refresh_token",
        "_id_token",
        "_session_token",
        "_session_id",
        "_private_key",
    )
    return any(normalized.endswith(suffix) for suffix in suffixes)


def _sub(
    pattern: re.Pattern[str],
    repl: Callable[[re.Match[str]], str],
    text: str,
    counts: dict[str, int],
    label: str,
) -> str:
    changed = 0

    def wrapped(match: re.Match[str]) -> str:
        nonlocal changed
        replacement = repl(match)
        if replacement != match.group(0):
            changed += 1
        return replacement

    result = pattern.sub(wrapped, text)
    if changed:
        counts[label] = counts.get(label, 0) + changed
    return result


PRIVATE_KEY_RE = re.compile(
    r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----.*?-----END [A-Z0-9 ]*PRIVATE KEY-----",
    re.DOTALL,
)


def _private_key_repl(match: re.Match[str]) -> str:
    return REDACTED


HEADER_SENSITIVE = r"(?:proxy-)?authorization|cookie|set-cookie"
AUTH_LINE_RE = re.compile(
    rf"(?im)^(?P<prefix>[ \t]*(?:proxy-)?authorization[ \t]*:[ \t]*)(?P<value>[^\r\n]+)$"
)
COOKIE_LINE_RE = re.compile(rf"(?im)^(?P<prefix>[ \t]*(?:set-)?cookie[ \t]*:[ \t]*)(?P<value>[^\r\n]+)$")


def _header_line_repl(match: re.Match[str]) -> str:
    if match.group("value").strip() == REDACTED:
        return match.group(0)
    return match.group("prefix") + REDACTED


JSON_HEADER_RE = re.compile(
    rf'(?i)(?P<prefix>"(?:{HEADER_SENSITIVE})"\s*:\s*")(?P<value>(?:\\.|[^"\\])*)(?P<suffix>")'
)


def _json_header_repl(match: re.Match[str]) -> str:
    if match.group("value") == REDACTED:
        return match.group(0)
    return match.group("prefix") + REDACTED + match.group("suffix")


SENSITIVE_KEY_PATTERN = (
    r"(?:(?:proxy-)?authorization|(?:set-)?cookie|http[_-]?authorization|http[_-]?cookie|"
    r"password|passwd|pwd|passcode|secret|client[_-]?secret|consumer[_-]?secret|"
    r"api[_-]?key|apikey|x-api-key|x-auth-token|x-access-token|x-amz-security-token|x-amz-signature|"
    r"access[_-]?token|refresh[_-]?token|id[_-]?token|token|"
    r"session(?:[_-]?(?:id|token))?|auth[_-]?token|csrf[_-]?token|xsrf[_-]?token|"
    r"private[_-]?key|credentials?|bearer|jwt|signature)"
)

# The optional closing quote lets this work on raw JSON text as well as key=value lines.
_KEY_PREFIX = rf"(?i)(?P<prefix>\b{SENSITIVE_KEY_PATTERN}\b[\"']?[ \t]*[:=][ \t]*)"
QUOTED_DOUBLE_KV_RE = re.compile(
    _KEY_PREFIX + r'(?P<quote>")(?P<value>(?:\\.|[^"\\])*)(?P=quote)'
)
QUOTED_SINGLE_KV_RE = re.compile(
    _KEY_PREFIX + r"(?P<quote>')(?P<value>(?:\\.|[^'\\])*)(?P=quote)"
)
SCHEME_KV_RE = re.compile(
    _KEY_PREFIX + r"(?P<value>(?:Bearer|Basic|Token|Digest)\s+[^\s,;\"']+)"
)
UNQUOTED_KV_RE = re.compile(
    _KEY_PREFIX + r"(?![{\[`*_#])(?P<value>[^\s&,;<>\"']+)"
)


def _quoted_kv_repl(match: re.Match[str]) -> str:
    if match.group("value") == REDACTED:
        return match.group(0)
    return match.group("prefix") + match.group("quote") + REDACTED + match.group("quote")


def _unquoted_kv_repl(match: re.Match[str]) -> str:
    if match.group("value") == REDACTED:
        return match.group(0)
    return match.group("prefix") + REDACTED


def _scheme_kv_repl(match: re.Match[str]) -> str:
    if match.group("value").strip() == REDACTED:
        return match.group(0)
    return match.group("prefix") + REDACTED


QUERY_SECRET_RE = re.compile(
    r"(?i)(?P<prefix>[?&](?:code|state|ticket|samlresponse|assertion|sig)=)(?!\[REDACTED\])(?P<value>[^&#\s\"']+)"
)


def _query_secret_repl(match: re.Match[str]) -> str:
    return match.group("prefix") + REDACTED


BEARER_RE = re.compile(r"(?i)\bBearer\s+(?!\[REDACTED\])[A-Za-z0-9._~+/=-]{8,}")
BASIC_RE = re.compile(
    r"(?i)\bBasic\s+"
    r"(?!(?:authentication|authorization|configuration|implementation|troubleshooting|encoding|example|"
    r"credential|credentials|token|tokens|auth|settings|scheme|schemes|support|access)\b)"
    r"(?=[A-Za-z0-9+/=]{8,})(?=[A-Za-z0-9+/=]*[A-Z])(?=[A-Za-z0-9+/=]*[a-z])"
    r"[A-Za-z0-9+/=]{8,}"
)
JWT_RE = re.compile(r"\beyJ[A-Za-z0-9_-]{5,}\.[A-Za-z0-9_-]{5,}\.[A-Za-z0-9_-]*")
URL_USERINFO_RE = re.compile(
    r"(?i)(?P<scheme>https?://)(?!\[REDACTED\]@)(?P<userinfo>[^\s/@]+)@"
)
AWS_KEY_RE = re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b")
GITHUB_TOKEN_RE = re.compile(r"\b(?:gh[pousr]_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,})\b")
SLACK_TOKEN_RE = re.compile(r"\bxox[baprs]-[A-Za-z0-9-]{10,}\b")
STRIPE_KEY_RE = re.compile(r"\b(?:sk|rk)_(?:live|test)_[A-Za-z0-9]{10,}\b")
GOOGLE_API_KEY_RE = re.compile(r"\bAIza[0-9A-Za-z_-]{30,}\b")
OPENAI_STYLE_KEY_RE = re.compile(r"\bsk-(?:ant-)?[A-Za-z0-9_-]{20,}\b")

TOKEN_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("provider_token", AWS_KEY_RE),
    ("provider_token", GITHUB_TOKEN_RE),
    ("provider_token", SLACK_TOKEN_RE),
    ("provider_token", STRIPE_KEY_RE),
    ("provider_token", GOOGLE_API_KEY_RE),
    ("provider_token", OPENAI_STYLE_KEY_RE),
)


def _constant_repl(match: re.Match[str]) -> str:
    return REDACTED


def redact_text(text: str) -> tuple[str, dict[str, int]]:
    """Redact sensitive patterns from arbitrary text.

    Returns the redacted text and a per-category count. Counts never include
    the matched secret value.
    """
    if not isinstance(text, str):
        raise TypeError("redact_text expects a string")
    counts: dict[str, int] = {}
    result = _sub(PRIVATE_KEY_RE, _private_key_repl, text, counts, "private_key")
    result = _sub(JSON_HEADER_RE, _json_header_repl, result, counts, "sensitive_header")
    result = _sub(AUTH_LINE_RE, _header_line_repl, result, counts, "sensitive_header")
    result = _sub(COOKIE_LINE_RE, _header_line_repl, result, counts, "sensitive_header")
    result = _sub(QUOTED_DOUBLE_KV_RE, _quoted_kv_repl, result, counts, "sensitive_field")
    result = _sub(QUOTED_SINGLE_KV_RE, _quoted_kv_repl, result, counts, "sensitive_field")
    result = _sub(SCHEME_KV_RE, _scheme_kv_repl, result, counts, "sensitive_field")
    result = _sub(UNQUOTED_KV_RE, _unquoted_kv_repl, result, counts, "sensitive_field")
    result = _sub(QUERY_SECRET_RE, _query_secret_repl, result, counts, "sensitive_query_parameter")
    result = _sub(BEARER_RE, _constant_repl, result, counts, "bearer_token")
    result = _sub(BASIC_RE, _constant_repl, result, counts, "basic_credentials")
    result = _sub(JWT_RE, _constant_repl, result, counts, "jwt")
    result = _sub(URL_USERINFO_RE, lambda m: m.group("scheme") + REDACTED + "@", result, counts, "url_userinfo")
    for label, pattern in TOKEN_PATTERNS:
        result = _sub(pattern, _constant_repl, result, counts, label)
    return result, counts


def _name_value_pair(node: dict[str, Any]) -> tuple[str, str, Any] | None:
    """Return (name, value_key, value) when node looks like {name, value}."""
    name = node.get("name")
    if not isinstance(name, str):
        return None
    for candidate in ("value", "values"):
        if candidate in node:
            return name, candidate, node[candidate]
    return None


def _redact_data(
    node: Any,
    counts: dict[str, int],
    *,
    cookie_context: bool = False,
) -> Any:
    if isinstance(node, dict):
        pair = _name_value_pair(node)
        if pair is not None:
            name, value_key, _value = pair
            if cookie_context or is_sensitive_key(name):
                return {
                    key: (
                        REDACTED
                        if key == value_key
                        else _redact_data(
                            value,
                            counts,
                            cookie_context=(_normalize_key(key) in _COOKIE_KEYS or cookie_context),
                        )
                    )
                    for key, value in node.items()
                }
        redacted: dict[str, Any] = {}
        for key, value in node.items():
            normalized = _normalize_key(key)
            if cookie_context and normalized not in {"name", "path", "domain", "expires", "http_only", "secure", "same_site"}:
                if isinstance(value, str) and normalized not in {"raw", "same_site"}:
                    if value != REDACTED:
                        counts["sensitive_cookie"] = counts.get("sensitive_cookie", 0) + 1
                    redacted[key] = REDACTED
                    continue
            if is_sensitive_key(key):
                if isinstance(value, str):
                    if value != REDACTED:
                        counts["sensitive_field"] = counts.get("sensitive_field", 0) + 1
                    redacted[key] = REDACTED
                elif isinstance(value, list):
                    redacted[key] = _redact_data(
                        value,
                        counts,
                        cookie_context=normalized in _COOKIE_KEYS,
                    )
                elif value is None:
                    redacted[key] = None
                else:
                    # A non-string credential container (for example a form
                    # object under "credentials") is replaced wholesale.
                    counts["sensitive_field"] = counts.get("sensitive_field", 0) + 1
                    redacted[key] = REDACTED
                continue
            redacted[key] = _redact_data(
                value,
                counts,
                cookie_context=(normalized in _COOKIE_KEYS),
            )
        return redacted
    if isinstance(node, list):
        return [_redact_data(item, counts, cookie_context=cookie_context) for item in node]
    if isinstance(node, str):
        redacted_text, nested_counts = redact_text(node)
        for label, count in nested_counts.items():
            counts[label] = counts.get(label, 0) + count
        return redacted_text
    return node


def redact_data(data: Any) -> tuple[Any, dict[str, int]]:
    """Return a deep-copied, redacted JSON-compatible object and counts."""
    counts: dict[str, int] = {}
    return _redact_data(data, counts), counts


def detect_secrets(text: str) -> list[str]:
    """Return category labels for sensitive material found in text.

    Only labels are returned, never matched values. This is used by
    report_validator and is a heuristic, not a guarantee.
    """
    _redacted, counts = redact_text(text)
    return sorted(counts)


def _parse_mode(mode: str, path: Path) -> str:
    if mode != "auto":
        return mode
    if path.suffix.lower() in {".har", ".json"}:
        return "json"
    return "text"


def _read_text(path: Path) -> str:
    try:
        size = path.stat().st_size
    except OSError as exc:
        raise ValueError(f"cannot stat input: {exc}") from exc
    if size > MAX_INPUT_BYTES:
        raise ValueError(f"input exceeds {MAX_INPUT_BYTES} byte safety limit")
    try:
        return path.read_text(encoding="utf-8")
    except UnicodeDecodeError as exc:
        raise ValueError("input is not valid UTF-8 text") from exc
    except OSError as exc:
        raise ValueError(f"cannot read input: {exc}") from exc


def redact_file(
    input_path: str | Path,
    output_path: str | Path,
    *,
    mode: str = "auto",
    force: bool = False,
) -> dict[str, int]:
    """Redact a local file to a different path. Never overwrites the input."""
    source = Path(input_path)
    destination = Path(output_path)
    if not source.is_file():
        raise ValueError(f"input file does not exist: {source}")
    if source.resolve() == destination.resolve():
        raise ValueError("refusing to overwrite the original evidence file")
    if destination.exists() and not force:
        raise FileExistsError(f"output already exists (use --force to replace): {destination}")

    raw = _read_text(source)
    selected_mode = _parse_mode(mode, source)
    if selected_mode == "json":
        try:
            parsed = json.loads(raw)
        except json.JSONDecodeError as exc:
            raise ValueError(f"input is not valid JSON: {exc}") from exc
        redacted, counts = redact_data(parsed)
        output = json.dumps(redacted, indent=2, ensure_ascii=False) + "\n"
    else:
        output, counts = redact_text(raw)

    try:
        destination.parent.mkdir(parents=True, exist_ok=True)
        destination.write_text(output, encoding="utf-8")
    except OSError as exc:
        raise ValueError(f"cannot write output: {exc}") from exc
    return counts


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description=(
            "Redact credentials, cookies, tokens, and common secrets from local evidence. "
            "The input file is never modified, and no network access is performed."
        ),
        epilog="Example: redact_secrets.py raw.har --output evidence/redacted.har",
    )
    parser.add_argument("input", help="Local text, JSON, or HAR file to read")
    parser.add_argument("--output", "-o", required=True, help="Destination path (must differ from input)")
    parser.add_argument(
        "--mode",
        choices=("auto", "text", "json"),
        default="auto",
        help="Input format; auto treats .json/.har as JSON and everything else as text",
    )
    parser.add_argument("--force", action="store_true", help="Replace an existing output file")
    parser.add_argument("--quiet", action="store_true", help="Do not print the summary line")
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    parser = _build_parser()
    args = parser.parse_args(argv)
    try:
        counts = redact_file(args.input, args.output, mode=args.mode, force=args.force)
    except FileExistsError as exc:
        print(f"redact_secrets: error: {exc}", file=sys.stderr)
        return 1
    except ValueError as exc:
        print(f"redact_secrets: error: {exc}", file=sys.stderr)
        return 2
    if not args.quiet:
        total = sum(counts.values())
        detail = ", ".join(f"{label}={count}" for label, count in sorted(counts.items())) or "none"
        print(f"Redacted {total} value(s) [{detail}] -> {args.output}")
        if total == 0:
            print("No known secret pattern matched. Review the file manually before sharing.", file=sys.stderr)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
