#!/usr/bin/env python3
"""Create and verify a SHA-256 manifest for engagement evidence.

The manifest is reproducible in content apart from its generation timestamp:
paths are POSIX-style and relative to an explicit base directory, files are
sorted, and symlinks are rejected rather than followed.

Exit codes:
    0  manifest written, or verification succeeded
    1  verification found missing, changed, or extra files; or output refused
    2  usage, manifest-format, or I/O error
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import stat
import sys
from datetime import datetime, timezone
from pathlib import Path, PurePosixPath
from typing import Any, Iterable, Sequence

SCHEMA_VERSION = "1.0"
TOOL_NAME = "bughunt-evidence-manifest"
CHUNK_SIZE = 1024 * 1024


class ManifestError(ValueError):
    """Raised when evidence cannot be hashed or a manifest is invalid."""


def sha256_file(path: str | Path) -> str:
    """Return the SHA-256 hex digest of a file, read in chunks."""
    digest = hashlib.sha256()
    try:
        with Path(path).open("rb") as handle:
            while True:
                chunk = handle.read(CHUNK_SIZE)
                if not chunk:
                    break
                digest.update(chunk)
    except OSError as exc:
        raise ManifestError(f"cannot read file {path}: {exc}") from exc
    return digest.hexdigest()


def _relative_posix(path: Path, base: Path) -> str:
    try:
        relative = path.relative_to(base)
    except ValueError as exc:
        raise ManifestError(f"path is outside base directory: {path}") from exc
    text = relative.as_posix()
    return text or "."


def _validate_relative_path(value: Any, field: str, *, allow_dot: bool = False) -> str:
    if not isinstance(value, str) or not value or "\\" in value:
        raise ManifestError(f"{field} must be a non-empty POSIX-style relative path")
    pure = PurePosixPath(value)
    if pure.is_absolute():
        raise ManifestError(f"{field} must be relative: {value!r}")
    if any(part == ".." for part in pure.parts):
        raise ManifestError(f"{field} must not contain '..': {value!r}")
    normalized = pure.as_posix()
    if normalized in ("", ".") and not allow_dot:
        raise ManifestError(f"{field} must name a file or directory")
    return normalized


def _scan_inputs(
    inputs: Sequence[str | Path],
    base_dir: str | Path,
    exclude_resolved: Iterable[Path] = (),
) -> tuple[list[str], list[str]]:
    """Return (roots, relative file paths) after validating the tree."""
    base = Path(base_dir).resolve()
    if not base.is_dir():
        raise ManifestError(f"base directory does not exist or is not a directory: {base_dir}")
    if not inputs:
        raise ManifestError("at least one evidence path is required")
    excluded = {path.resolve() for path in exclude_resolved}

    roots: set[str] = set()
    files: set[str] = set()

    def add_file(path: Path) -> None:
        if path.is_symlink():
            raise ManifestError(f"symlinks are not accepted in evidence: {path}")
        try:
            mode = path.stat().st_mode
        except OSError as exc:
            raise ManifestError(f"cannot stat evidence file {path}: {exc}") from exc
        if not stat.S_ISREG(mode):
            raise ManifestError(f"evidence path is not a regular file: {path}")
        if path.resolve() in excluded:
            return
        files.add(_relative_posix(path.resolve(), base))

    for raw_input in inputs:
        candidate = Path(raw_input)
        if not candidate.is_absolute():
            # Relative evidence paths are interpreted from the manifest root,
            # so the CLI works the same from any current directory.
            candidate = base / candidate
        if candidate.is_symlink():
            raise ManifestError(f"symlinks are not accepted in evidence: {candidate}")
        if not candidate.exists():
            raise ManifestError(f"evidence path does not exist: {candidate}")
        resolved = candidate.resolve()
        relative = _relative_posix(resolved, base)
        roots.add(relative)
        if candidate.is_file():
            add_file(candidate)
        elif candidate.is_dir():
            for directory, dirnames, filenames in os.walk(candidate, followlinks=False):
                current = Path(directory)
                for name in list(dirnames):
                    child = current / name
                    if child.is_symlink():
                        raise ManifestError(f"symlinks are not accepted in evidence: {child}")
                for name in filenames:
                    add_file(current / name)
        else:
            raise ManifestError(f"evidence path is neither a regular file nor a directory: {candidate}")

    return sorted(roots), sorted(files)


def build_manifest(
    inputs: Sequence[str | Path],
    base_dir: str | Path,
    *,
    exclude_paths: Iterable[str | Path] = (),
    generated_at: datetime | None = None,
) -> dict[str, Any]:
    """Build a manifest dictionary for files or directories under base_dir."""
    base = Path(base_dir).resolve()
    excluded_resolved = [Path(item).resolve() for item in exclude_paths]
    roots, relative_files = _scan_inputs(inputs, base, excluded_resolved)
    entries: list[dict[str, Any]] = []
    total_bytes = 0
    for relative in relative_files:
        absolute = base.joinpath(*PurePosixPath(relative).parts)
        try:
            size = absolute.stat().st_size
        except OSError as exc:
            raise ManifestError(f"cannot stat evidence file {absolute}: {exc}") from exc
        entries.append({"path": relative, "size_bytes": size, "sha256": sha256_file(absolute)})
        total_bytes += size
    moment = generated_at or datetime.now(timezone.utc)
    if moment.tzinfo is None:
        raise ManifestError("generated_at must be timezone-aware")
    return {
        "schema_version": SCHEMA_VERSION,
        "tool": TOOL_NAME,
        "algorithm": "sha256",
        "generated_at": moment.astimezone(timezone.utc).replace(microsecond=0).isoformat().replace("+00:00", "Z"),
        "roots": roots,
        "total_files": len(entries),
        "total_bytes": total_bytes,
        "files": entries,
    }


def load_manifest(path: str | Path) -> dict[str, Any]:
    """Load and structurally validate a manifest."""
    manifest_path = Path(path)
    try:
        raw = manifest_path.read_text(encoding="utf-8")
    except OSError as exc:
        raise ManifestError(f"cannot read manifest: {exc}") from exc
    try:
        manifest = json.loads(raw)
    except json.JSONDecodeError as exc:
        raise ManifestError(f"manifest is not valid JSON: {exc}") from exc
    if not isinstance(manifest, dict):
        raise ManifestError("manifest root must be an object")
    if manifest.get("schema_version") != SCHEMA_VERSION:
        raise ManifestError(f"unsupported manifest schema_version; expected {SCHEMA_VERSION!r}")
    if manifest.get("algorithm") != "sha256":
        raise ManifestError("manifest algorithm must be 'sha256'")
    roots = manifest.get("roots")
    if not isinstance(roots, list) or not roots:
        raise ManifestError("manifest roots must be a non-empty list")
    normalized_roots = [_validate_relative_path(root, "manifest root", allow_dot=True) for root in roots]
    files = manifest.get("files")
    if not isinstance(files, list):
        raise ManifestError("manifest files must be a list")
    seen: set[str] = set()
    for index, entry in enumerate(files):
        if not isinstance(entry, dict):
            raise ManifestError(f"manifest files[{index}] must be an object")
        relative = _validate_relative_path(entry.get("path"), f"manifest files[{index}].path")
        if relative in seen:
            raise ManifestError(f"duplicate manifest entry: {relative}")
        seen.add(relative)
        size = entry.get("size_bytes")
        if isinstance(size, bool) or not isinstance(size, int) or size < 0:
            raise ManifestError(f"invalid size_bytes for {relative}")
        digest = entry.get("sha256")
        if not isinstance(digest, str) or len(digest) != 64 or any(char not in "0123456789abcdef" for char in digest):
            raise ManifestError(f"invalid sha256 for {relative}")
    if manifest.get("total_files") != len(files):
        raise ManifestError("manifest total_files does not match the files list")
    manifest["roots"] = normalized_roots
    return manifest


def verify_manifest(manifest_path: str | Path, base_dir: str | Path) -> dict[str, Any]:
    """Re-hash files under the manifest roots and compare the results."""
    manifest = load_manifest(manifest_path)
    base = Path(base_dir).resolve()
    if not base.is_dir():
        raise ManifestError(f"base directory does not exist or is not a directory: {base_dir}")
    roots = manifest["roots"]
    absolute_roots = [base.joinpath(*PurePosixPath(root).parts) for root in roots]
    try:
        _roots, actual_files = _scan_inputs(absolute_roots, base, [Path(manifest_path).resolve()])
    except ManifestError as exc:
        raise ManifestError(f"cannot verify evidence tree: {exc}") from exc

    expected = {entry["path"]: entry for entry in manifest["files"]}
    actual_set = set(actual_files)
    expected_set = set(expected)
    missing = sorted(expected_set - actual_set)
    extra = sorted(actual_set - expected_set)
    changed: list[dict[str, Any]] = []
    for relative in sorted(expected_set & actual_set):
        absolute = base.joinpath(*PurePosixPath(relative).parts)
        try:
            size = absolute.stat().st_size
        except OSError as exc:
            raise ManifestError(f"cannot stat evidence file {absolute}: {exc}") from exc
        digest = sha256_file(absolute)
        if size != expected[relative]["size_bytes"] or digest != expected[relative]["sha256"]:
            changed.append(
                {
                    "path": relative,
                    "expected_sha256": expected[relative]["sha256"],
                    "actual_sha256": digest,
                    "expected_size_bytes": expected[relative]["size_bytes"],
                    "actual_size_bytes": size,
                }
            )
    return {
        "ok": not missing and not changed and not extra,
        "manifest": str(manifest_path),
        "base_dir": str(base),
        "checked_files": len(expected_set),
        "missing": missing,
        "changed": changed,
        "extra": extra,
    }


def _write_manifest(manifest: dict[str, Any], output: str | Path, *, force: bool) -> Path:
    destination = Path(output)
    if destination.exists() and not force:
        raise FileExistsError(f"manifest already exists (use --force to replace): {destination}")
    destination.parent.mkdir(parents=True, exist_ok=True)
    serialized = json.dumps(manifest, indent=2, sort_keys=True) + "\n"
    try:
        destination.write_text(serialized, encoding="utf-8")
    except OSError as exc:
        raise ManifestError(f"cannot write manifest: {exc}") from exc
    return destination


def _print_verification(result: dict[str, Any], output_format: str) -> None:
    if output_format == "json":
        print(json.dumps(result, indent=2, sort_keys=True))
        return
    status = "OK" if result["ok"] else "FAILED"
    print(f"{status}: checked {result['checked_files']} file(s) in {result['base_dir']}")
    for path in result["missing"]:
        print(f"  missing: {path}")
    for item in result["changed"]:
        print(f"  changed: {item['path']}")
    for path in result["extra"]:
        print(f"  extra: {path}")


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description=(
            "Create or verify a SHA-256 evidence manifest. Paths are relative to --base-dir. "
            "Symlinks are rejected. No network access is performed."
        ),
        epilog=(
            "Examples:\n"
            "  evidence_manifest.py evidence notes --base-dir engagements/acme --output engagements/acme/manifest.json\n"
            "  evidence_manifest.py --verify engagements/acme/manifest.json --base-dir engagements/acme\n"
        ),
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    parser.add_argument("paths", nargs="*", help="Evidence files or directories to hash (generation mode)")
    parser.add_argument("--base-dir", help="Directory that manifest paths are relative to")
    parser.add_argument("--output", "-o", help="Manifest path (default: stdout)")
    parser.add_argument("--force", action="store_true", help="Replace an existing manifest")
    parser.add_argument("--verify", metavar="MANIFEST", help="Verify an existing manifest instead of generating one")
    parser.add_argument("--format", choices=("json", "text"), default="text", help="Verification output format")
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    parser = _build_parser()
    args = parser.parse_args(argv)
    if args.verify:
        if args.paths or args.output:
            parser.error("--verify cannot be combined with evidence paths or --output")
        verify_base = args.base_dir or str(Path(args.verify).resolve().parent)
        try:
            result = verify_manifest(args.verify, verify_base)
        except ManifestError as exc:
            print(f"evidence_manifest: error: {exc}", file=sys.stderr)
            return 2
        _print_verification(result, args.format)
        return 0 if result["ok"] else 1

    if not args.paths:
        parser.error("provide evidence paths, or use --verify MANIFEST")
    base = args.base_dir or str(Path.cwd())
    output_path = Path(args.output).resolve() if args.output else None
    exclude = [output_path] if output_path is not None else []
    try:
        manifest = build_manifest(args.paths, base, exclude_paths=exclude)
        if args.output:
            destination = _write_manifest(manifest, args.output, force=args.force)
            print(
                f"Wrote manifest for {manifest['total_files']} file(s), "
                f"{manifest['total_bytes']} byte(s) to {destination}"
            )
        else:
            print(json.dumps(manifest, indent=2, sort_keys=True))
    except FileExistsError as exc:
        print(f"evidence_manifest: error: {exc}", file=sys.stderr)
        return 1
    except ManifestError as exc:
        print(f"evidence_manifest: error: {exc}", file=sys.stderr)
        return 2
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
