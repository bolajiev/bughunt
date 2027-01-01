#!/usr/bin/env python3
"""Analyze a local HTTP Archive (HAR) file without network access.

The analyzer extracts endpoints, methods, parameter names, and request
metadata. Sensitive values are redacted by default, cookies are always
redacted, and raw request/response bodies are never emitted.

Exit codes:
    0  analysis written successfully
    1  output refused (already exists without --force)
    2  usage, input, or HAR-format error
"""

from __future__ import annotations

import argparse
import json
import re
import sys
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Sequence
from urllib.parse import parse_qsl, quote_plus, urlsplit

try:  # Support both direct script execution and package-style imports.
    from .redact_secrets import REDACTED, is_sensitive_key, redact_data, redact_text
except ImportError:  # pragma: no cover - exercised by direct CLI execution
    from redact_secrets import REDACTED, is_sensitive_key, redact_data, redact_text

TOOL_NAME = "bughunt-har-analyzer"
SCHEMA_VERSION = "1.0"
MAX_INPUT_BYTES = 100 * 1024 * 1024
MAX_ENTRIES = 100_000
MAX_BODY_PARSE_CHARS = 1_000_000

EXTRA_SENSITIVE_PARAMS = {
    "assertion",
    "auth",
    "code",
    "key",
    "otp",
    "samlresponse",
    "sig",
    "state",
    "ticket",
}
URL_HEADERS = {"referer", "referrer", "origin", "location", "content-location"}


class HarError(ValueError):
    """Raised when a HAR document is malformed or unsafe to process."""


def _normalize_name(name: Any) -> str:
    if not isinstance(name, str):
        return ""
    spaced = re.sub(r"(?<=[a-z0-9])(?=[A-Z])", "_", name.strip())
    return re.sub(r"[-\s]+", "_", spaced).lower()


def _is_sensitive_param(name: Any) -> bool:
    normalized = _normalize_name(name)
    return is_sensitive_key(name) or normalized in EXTRA_SENSITIVE_PARAMS


def _sanitize_url(url: Any, *, redact_all_values: bool = False) -> str:
    if not isinstance(url, str):
        return ""
    try:
        split = urlsplit(url)
    except ValueError:
        return redact_text(url)[0]
    if not split.scheme and not split.netloc:
        return redact_text(url)[0]
    netloc = split.netloc
    if "@" in netloc:
        netloc = REDACTED + "@" + netloc.rsplit("@", 1)[1]
    path = redact_text(split.path)[0] if split.path else ""
    pairs = parse_qsl(split.query, keep_blank_values=True) if split.query else []
    if pairs:
        pieces: list[str] = []
        for key, value in pairs:
            safe_value = REDACTED if (redact_all_values or _is_sensitive_param(key)) else value
            safe_value = redact_text(safe_value)[0]
            pieces.append(f"{quote_plus(key)}={quote_plus(safe_value, safe='[]')}")
        query = "&".join(pieces)
    else:
        query = redact_text(split.query)[0] if split.query else ""
    sanitized = f"{split.scheme}://{netloc}{path}"
    if query:
        sanitized += f"?{query}"
    return sanitized


def _sanitize_headers(
    headers: Any,
    *,
    redact_all_values: bool = False,
) -> list[dict[str, str]]:
    if not isinstance(headers, list):
        return []
    cleaned: list[dict[str, str]] = []
    for header in headers:
        if not isinstance(header, dict):
            continue
        name = header.get("name")
        value = header.get("value")
        if not isinstance(name, str):
            continue
        if not isinstance(value, str):
            value = "" if value is None else str(value)
        if _normalize_name(name) in URL_HEADERS and "://" in value:
            value = _sanitize_url(value, redact_all_values=redact_all_values)
        pair = {"name": name, "value": value}
        sanitized_pair, _counts = redact_data(pair)
        if not isinstance(sanitized_pair, dict):
            sanitized_pair = {"name": name, "value": REDACTED}
        cleaned.append(
            {
                "name": str(sanitized_pair.get("name", name)),
                "value": str(sanitized_pair.get("value", REDACTED)),
            }
        )
    return cleaned


def _sanitize_query_list(
    query_items: Any,
    *,
    redact_all_values: bool = False,
) -> list[dict[str, str]]:
    if not isinstance(query_items, list):
        return []
    output: list[dict[str, str]] = []
    for item in query_items:
        if not isinstance(item, dict):
            continue
        name = item.get("name")
        if not isinstance(name, str):
            continue
        value = item.get("value")
        if not isinstance(value, str):
            value = "" if value is None else str(value)
        safe_value = REDACTED if (redact_all_values or _is_sensitive_param(name)) else redact_text(value)[0]
        output.append({"name": name, "value": safe_value})
    return output


def _query_from_url(url: str) -> list[dict[str, str]]:
    try:
        split = urlsplit(url)
    except ValueError:
        return []
    return [{"name": name, "value": value} for name, value in parse_qsl(split.query, keep_blank_values=True)]


def _sanitize_cookies(cookies: Any) -> list[dict[str, str]]:
    if not isinstance(cookies, list):
        return []
    output: list[dict[str, str]] = []
    for cookie in cookies:
        if not isinstance(cookie, dict):
            continue
        name = cookie.get("name")
        if not isinstance(name, str):
            continue
        entry: dict[str, str] = {"name": name, "value": REDACTED}
        for key in ("path", "domain", "httpOnly", "secure", "sameSite", "expires"):
            if key in cookie and isinstance(cookie[key], (str, bool)):
                entry[key] = str(cookie[key])
        output.append(entry)
    return output


def _collect_json_keys(node: Any, prefix: str, output: list[dict[str, str]], depth: int) -> None:
    if depth > 3:
        return
    if isinstance(node, dict):
        for key, value in node.items():
            name = f"{prefix}.{key}" if prefix else str(key)
            if isinstance(value, (dict, list)) and depth < 3:
                _collect_json_keys(value, name, output, depth + 1)
            else:
                output.append({"name": name, "value": REDACTED})
    elif isinstance(node, list):
        for index, value in enumerate(node[:25]):
            _collect_json_keys(value, f"{prefix}[{index}]", output, depth + 1)


def _extract_body_metadata(post_data: Any) -> dict[str, Any]:
    """Describe body parameters without ever emitting raw body values."""
    if not isinstance(post_data, dict):
        return {}
    mime = post_data.get("mimeType")
    mime = mime if isinstance(mime, str) else ""
    metadata: dict[str, Any] = {"mime_type": mime, "params": [], "raw_body_omitted": True}
    params = post_data.get("params")
    collected: list[dict[str, str]] = []
    if isinstance(params, list):
        for param in params:
            if not isinstance(param, dict) or not isinstance(param.get("name"), str):
                continue
            collected.append({"name": param["name"], "value": REDACTED})
    text = post_data.get("text")
    if isinstance(text, str) and len(text) <= MAX_BODY_PARSE_CHARS:
        metadata["text_length"] = len(text)
        lower_mime = mime.lower()
        if "json" in lower_mime or text.lstrip().startswith(("{", "[")):
            try:
                parsed = json.loads(text)
            except json.JSONDecodeError:
                parsed = None
            if parsed is not None and not collected:
                # Body field names only; values are not copied into the report.
                _collect_json_keys(parsed, "", collected, 0)
        elif "x-www-form-urlencoded" in lower_mime and not collected:
            for name, _value in parse_qsl(text, keep_blank_values=True):
                collected.append({"name": name, "value": REDACTED})
    metadata["params"] = collected[:200]
    metadata["param_count"] = len(collected)
    return metadata


def _origin_and_path(url: str) -> tuple[str, str]:
    try:
        split = urlsplit(url)
    except ValueError:
        return "unparsed", "/"
    host = split.hostname or ""
    try:
        port = split.port
    except ValueError:
        port = None
    origin = f"{split.scheme}://{host}"
    if port is not None and port not in (80, 443):
        origin += f":{port}"
    return origin, split.path or "/"


def _entry_request(entry: dict[str, Any], index: int, *, redact_all_values: bool) -> dict[str, Any]:
    request = entry.get("request")
    response = entry.get("response")
    if not isinstance(request, dict):
        raise HarError(f"entries[{index}].request must be an object")
    if not isinstance(response, dict):
        response = {}
    method = str(request.get("method", "GET")).upper()
    raw_url = request.get("url", "")
    if not isinstance(raw_url, str):
        raise HarError(f"entries[{index}].request.url must be a string")
    url = _sanitize_url(raw_url, redact_all_values=redact_all_values)
    query = _sanitize_query_list(
        request.get("queryString"), redact_all_values=redact_all_values
    ) or _sanitize_query_list(
        _query_from_url(raw_url), redact_all_values=redact_all_values
    )

    status = response.get("status")
    status = status if isinstance(status, int) else None
    response_meta: dict[str, Any] = {
        "status": status,
        "headers": _sanitize_headers(response.get("headers"), redact_all_values=redact_all_values),
        "cookies": _sanitize_cookies(response.get("cookies")),
        "mime_type": response.get("content", {}).get("mimeType")
        if isinstance(response.get("content"), dict)
        else None,
        "content_size": response.get("content", {}).get("size")
        if isinstance(response.get("content"), dict) and isinstance(response.get("content", {}).get("size"), int)
        else None,
        "redirect_url": _sanitize_url(
            response.get("redirectURL", ""), redact_all_values=redact_all_values
        )
        if isinstance(response.get("redirectURL"), str) and response.get("redirectURL")
        else "",
    }
    time_value = entry.get("time")
    started = entry.get("startedDateTime")
    return {
        "index": index,
        "started_at": started if isinstance(started, str) else None,
        "time_ms": time_value if isinstance(time_value, (int, float)) else None,
        "request": {
            "method": method,
            "url": url,
            "headers": _sanitize_headers(request.get("headers"), redact_all_values=redact_all_values),
            "cookies": _sanitize_cookies(request.get("cookies")),
            "query": query,
            "body": _extract_body_metadata(request.get("postData")),
        },
        "response": response_meta,
    }


def _entry_page(entry: dict[str, Any]) -> str | None:
    page = entry.get("pageref")
    return page if isinstance(page, str) else None


def analyze_har(document: Any, *, source_name: str = "input.har", redact_all_values: bool = False) -> dict[str, Any]:
    """Analyze a parsed HAR object and return a redacted summary dictionary."""
    if not isinstance(document, dict):
        raise HarError("HAR root must be a JSON object")
    log = document.get("log")
    if not isinstance(log, dict):
        raise HarError("HAR is missing the log object")
    entries = log.get("entries")
    if not isinstance(entries, list):
        raise HarError("HAR log.entries must be a list")
    if len(entries) > MAX_ENTRIES:
        raise HarError(f"HAR exceeds the {MAX_ENTRIES} entry safety limit")

    analyzed: list[dict[str, Any]] = []
    for index, entry in enumerate(entries):
        if not isinstance(entry, dict):
            raise HarError(f"entries[{index}] must be an object")
        analyzed.append(_entry_request(entry, index, redact_all_values=redact_all_values))

    endpoints: dict[tuple[str, str, str], dict[str, Any]] = {}
    for entry in analyzed:
        request = entry["request"]
        raw_entry = entries[entry["index"]]
        raw_request = raw_entry.get("request", {}) if isinstance(raw_entry, dict) else {}
        raw_url = raw_request.get("url", "") if isinstance(raw_request, dict) else ""
        origin, path = _origin_and_path(raw_url if isinstance(raw_url, str) else request["url"])
        key = (origin, path, request["method"])
        bucket = endpoints.setdefault(
            key,
            {
                "origin": origin,
                "path": path,
                "methods": [],
                "query_parameters": [],
                "request_count": 0,
                "statuses": [],
                "pages": [],
            },
        )
        if request["method"] not in bucket["methods"]:
            bucket["methods"].append(request["method"])
        bucket["request_count"] += 1
        for param in request["query"]:
            if param["name"] not in bucket["query_parameters"]:
                bucket["query_parameters"].append(param["name"])
        status = entry["response"]["status"]
        if status is not None and status not in bucket["statuses"]:
            bucket["statuses"].append(status)
        page = _entry_page(entries[entry["index"]])
        if page and page not in bucket["pages"]:
            bucket["pages"].append(page)

    endpoint_list = []
    for bucket in endpoints.values():
        bucket["methods"].sort()
        bucket["query_parameters"].sort()
        bucket["statuses"].sort()
        endpoint_list.append(bucket)
    endpoint_list.sort(key=lambda item: (item["origin"], item["path"], ",".join(item["methods"])))

    creator = log.get("creator")
    creator_text = ""
    if isinstance(creator, dict):
        creator_text = " ".join(
            str(creator.get(key, "")) for key in ("name", "version") if creator.get(key)
        ).strip()
    pages = log.get("pages")
    summary = {
        "tool": TOOL_NAME,
        "schema_version": SCHEMA_VERSION,
        "generated_at": datetime.now(timezone.utc).replace(microsecond=0).isoformat().replace("+00:00", "Z"),
        "source_file": Path(source_name).name,
        "har_version": log.get("version") if isinstance(log.get("version"), str) else None,
        "creator": redact_text(creator_text)[0],
        "page_count": len(pages) if isinstance(pages, list) else 0,
        "entry_count": len(analyzed),
        "redaction": {
            "query_values": "all" if redact_all_values else "sensitive-parameters",
            "cookies": "all-values",
            "headers": "sensitive-headers-and-token-patterns",
            "bodies": "metadata-only",
        },
        "endpoints": endpoint_list,
        "entries": analyzed,
    }
    return summary


def _read_har(path: Path) -> dict[str, Any]:
    try:
        size = path.stat().st_size
    except OSError as exc:
        raise HarError(f"cannot stat HAR file: {exc}") from exc
    if size > MAX_INPUT_BYTES:
        raise HarError(f"HAR exceeds the {MAX_INPUT_BYTES} byte safety limit")
    try:
        text = path.read_text(encoding="utf-8-sig")
    except UnicodeDecodeError as exc:
        raise HarError("HAR is not valid UTF-8") from exc
    except OSError as exc:
        raise HarError(f"cannot read HAR file: {exc}") from exc
    try:
        document = json.loads(text)
    except json.JSONDecodeError as exc:
        raise HarError(f"HAR is not valid JSON: {exc}") from exc
    return document


def render_markdown(summary: dict[str, Any]) -> str:
    """Render an analysis summary as a compact Markdown document."""
    lines = [
        "# HAR analysis",
        "",
        f"- Source: `{summary['source_file']}`",
        f"- Generated: {summary['generated_at']}",
        f"- Entries: {summary['entry_count']}",
        f"- Redaction: query values = {summary['redaction']['query_values']}; cookies = all values; bodies = metadata only",
        "",
        "## Endpoints",
        "",
        "| Origin | Path | Methods | Query parameters | Requests | Statuses |",
        "| --- | --- | --- | --- | --- | --- |",
    ]
    for endpoint in summary["endpoints"]:
        params = ", ".join(f"`{name}`" for name in endpoint["query_parameters"]) or "-"
        statuses = ", ".join(str(status) for status in endpoint["statuses"]) or "-"
        lines.append(
            "| {origin} | `{path}` | {methods} | {params} | {count} | {statuses} |".format(
                origin=endpoint["origin"].replace("|", "\\|"),
                path=endpoint["path"].replace("|", "\\|"),
                methods=", ".join(endpoint["methods"]),
                params=params.replace("|", "\\|"),
                count=endpoint["request_count"],
                statuses=statuses,
            )
        )
    lines.extend(["", "## Request metadata", ""])
    for entry in summary["entries"]:
        request = entry["request"]
        params = ", ".join(f"`{param['name']}`" for param in request["query"]) or "-"
        lines.append(
            f"- #{entry['index']} `{request['method']}` {request['url']} — query: {params}; status: {entry['response']['status']}"
        )
    lines.append("")
    return "\n".join(lines)


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description=(
            "Analyze a local HAR file for endpoints, methods, and parameter metadata. "
            "Sensitive values are redacted by default, raw bodies are omitted, and nothing is uploaded."
        ),
        epilog="Example: har_analyzer.py capture.har --output notes/har-summary.json",
    )
    parser.add_argument("input", help="Local HAR file")
    parser.add_argument("--output", "-o", help="Write output to this path instead of stdout")
    parser.add_argument("--format", choices=("json", "markdown"), default="json", help="Output format (default: json)")
    parser.add_argument(
        "--redact-all-values",
        action="store_true",
        help="Redact every query/form value, including values not recognized as sensitive",
    )
    parser.add_argument("--force", action="store_true", help="Replace an existing output file")
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    parser = _build_parser()
    args = parser.parse_args(argv)
    try:
        document = _read_har(Path(args.input))
        summary = analyze_har(document, source_name=args.input, redact_all_values=args.redact_all_values)
        output = render_markdown(summary) if args.format == "markdown" else json.dumps(summary, indent=2, sort_keys=True) + "\n"
        if args.output:
            destination = Path(args.output)
            if destination.exists() and not args.force:
                print(f"har_analyzer: error: output already exists (use --force): {destination}", file=sys.stderr)
                return 1
            destination.parent.mkdir(parents=True, exist_ok=True)
            destination.write_text(output, encoding="utf-8")
            print(f"Wrote {args.format} summary for {summary['entry_count']} entries to {destination}")
        else:
            sys.stdout.write(output)
    except HarError as exc:
        print(f"har_analyzer: error: {exc}", file=sys.stderr)
        return 2
    except OSError as exc:
        print(f"har_analyzer: error: {exc}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
