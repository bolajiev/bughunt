"""Tests for evidence hashing, manifests, and verification."""

from __future__ import annotations

import hashlib
import json
import os
import subprocess
import sys
import tempfile
import unittest
from datetime import datetime, timezone
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from _helpers import SCRIPTS_DIR  # noqa: E402

import evidence_manifest  # noqa: E402
from evidence_manifest import ManifestError  # noqa: E402

FIXED_TIME = datetime(2026, 1, 1, 12, 0, 0, tzinfo=timezone.utc)


class ManifestTests(unittest.TestCase):
    def make_tree(self, base: Path) -> None:
        (base / "evidence" / "nested").mkdir(parents=True)
        (base / "evidence" / "a.txt").write_text("alpha\n", encoding="utf-8")
        (base / "evidence" / "nested" / "b.bin").write_bytes(b"\x00\x01\x02beta")
        (base / "notes.txt").write_text("not evidence\n", encoding="utf-8")

    def test_build_manifest_is_sorted_and_hashes_content(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            self.make_tree(base)
            manifest = evidence_manifest.build_manifest(["evidence"], base, generated_at=FIXED_TIME)
            self.assertEqual(manifest["schema_version"], "1.0")
            self.assertEqual(manifest["algorithm"], "sha256")
            self.assertEqual(manifest["generated_at"], "2026-01-01T12:00:00Z")
            self.assertEqual(manifest["roots"], ["evidence"])
            self.assertEqual([entry["path"] for entry in manifest["files"]], ["evidence/a.txt", "evidence/nested/b.bin"])
            self.assertEqual(manifest["total_files"], 2)
            self.assertEqual(manifest["total_bytes"], 6 + 7)
            first = manifest["files"][0]
            self.assertEqual(first["size_bytes"], 6)
            self.assertEqual(first["sha256"], hashlib.sha256(b"alpha\n").hexdigest())
            self.assertEqual(manifest["files"][1]["sha256"], hashlib.sha256(b"\x00\x01\x02beta").hexdigest())

    def test_generated_at_is_utc_and_reproducible_for_hashes(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            self.make_tree(base)
            first = evidence_manifest.build_manifest(["evidence", "notes.txt"], base, generated_at=FIXED_TIME)
            second = evidence_manifest.build_manifest(["evidence", "notes.txt"], base, generated_at=FIXED_TIME)
            self.assertEqual(first, second)
            self.assertEqual(first["roots"], ["evidence", "notes.txt"])

    def test_manifest_output_inside_evidence_is_excluded(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            self.make_tree(base)
            manifest_path = base / "evidence" / "manifest.json"
            manifest = evidence_manifest.build_manifest(
                ["evidence"], base, exclude_paths=[manifest_path], generated_at=FIXED_TIME
            )
            self.assertNotIn("evidence/manifest.json", [entry["path"] for entry in manifest["files"]])
            evidence_manifest._write_manifest(manifest, manifest_path, force=False)
            result = evidence_manifest.verify_manifest(manifest_path, base)
            self.assertTrue(result["ok"], result)

    def test_verify_detects_unchanged_missing_changed_and_extra(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            self.make_tree(base)
            manifest_path = base / "manifest.json"
            manifest = evidence_manifest.build_manifest(["evidence"], base, exclude_paths=[manifest_path], generated_at=FIXED_TIME)
            evidence_manifest._write_manifest(manifest, manifest_path, force=False)
            ok = evidence_manifest.verify_manifest(manifest_path, base)
            self.assertTrue(ok["ok"], ok)
            self.assertEqual(ok["checked_files"], 2)
            self.assertEqual(ok["missing"], [])
            self.assertEqual(ok["changed"], [])
            self.assertEqual(ok["extra"], [])

            (base / "evidence" / "a.txt").write_text("tampered\n", encoding="utf-8")
            (base / "evidence" / "nested" / "b.bin").unlink()
            (base / "evidence" / "new.txt").write_text("new\n", encoding="utf-8")
            result = evidence_manifest.verify_manifest(manifest_path, base)
            self.assertFalse(result["ok"])
            self.assertEqual(result["missing"], ["evidence/nested/b.bin"])
            self.assertEqual(result["extra"], ["evidence/new.txt"])
            self.assertEqual([item["path"] for item in result["changed"]], ["evidence/a.txt"])
            changed = result["changed"][0]
            self.assertEqual(changed["expected_sha256"], hashlib.sha256(b"alpha\n").hexdigest())
            self.assertEqual(changed["actual_sha256"], hashlib.sha256(b"tampered\n").hexdigest())

    def test_same_size_change_is_detected_by_hash(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            self.make_tree(base)
            manifest_path = base / "manifest.json"
            manifest = evidence_manifest.build_manifest(["evidence"], base, exclude_paths=[manifest_path])
            evidence_manifest._write_manifest(manifest, manifest_path, force=False)
            (base / "evidence" / "a.txt").write_text("omega\n", encoding="utf-8")  # same byte length
            result = evidence_manifest.verify_manifest(manifest_path, base)
            self.assertFalse(result["ok"])
            self.assertEqual(len(result["changed"]), 1)

    def test_symlinks_and_outside_base_are_rejected(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp) / "base"
            base.mkdir()
            outside = Path(tmp) / "outside.txt"
            outside.write_text("outside", encoding="utf-8")
            with self.assertRaises(ManifestError):
                evidence_manifest.build_manifest([outside], base)
            link = base / "link.txt"
            if hasattr(os, "symlink"):
                try:
                    link.symlink_to(outside)
                except (OSError, NotImplementedError):
                    self.skipTest("symlinks are not available in this environment")
                with self.assertRaises(ManifestError):
                    evidence_manifest.build_manifest([link], base)
                directory = base / "dir"
                directory.mkdir()
                (directory / "linked").symlink_to(outside)
                with self.assertRaises(ManifestError):
                    evidence_manifest.build_manifest(["dir"], base)

    def test_missing_input_and_empty_input_are_rejected(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            with self.assertRaises(ManifestError):
                evidence_manifest.build_manifest([], base)
            with self.assertRaises(ManifestError):
                evidence_manifest.build_manifest(["does-not-exist"], base)

    def test_malformed_manifests_are_rejected(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            self.make_tree(base)
            valid = evidence_manifest.build_manifest(["evidence"], base)
            malformed_variants = []
            bad = json.loads(json.dumps(valid)); bad["schema_version"] = "2.0"; malformed_variants.append(bad)
            bad = json.loads(json.dumps(valid)); bad["algorithm"] = "md5"; malformed_variants.append(bad)
            bad = json.loads(json.dumps(valid)); bad["roots"] = []; malformed_variants.append(bad)
            bad = json.loads(json.dumps(valid)); bad["roots"] = ["../outside"]; malformed_variants.append(bad)
            bad = json.loads(json.dumps(valid)); bad["files"][0]["path"] = "/etc/passwd"; malformed_variants.append(bad)
            bad = json.loads(json.dumps(valid)); bad["files"][0]["sha256"] = "not-a-hash"; malformed_variants.append(bad)
            bad = json.loads(json.dumps(valid)); bad["files"][0]["size_bytes"] = -1; malformed_variants.append(bad)
            bad = json.loads(json.dumps(valid)); bad["files"].append(dict(bad["files"][0])); malformed_variants.append(bad)
            bad = json.loads(json.dumps(valid)); bad["total_files"] = 99; malformed_variants.append(bad)
            for index, manifest in enumerate(malformed_variants):
                path = base / f"bad-{index}.json"
                path.write_text(json.dumps(manifest), encoding="utf-8")
                with self.subTest(index=index):
                    with self.assertRaises(ManifestError):
                        evidence_manifest.load_manifest(path)
                    with self.assertRaises(ManifestError):
                        evidence_manifest.verify_manifest(path, base)


class ManifestCliTests(unittest.TestCase):
    def run_cli(self, *args: str) -> subprocess.CompletedProcess[str]:
        return subprocess.run(
            [sys.executable, str(SCRIPTS_DIR / "evidence_manifest.py"), *args],
            capture_output=True,
            text=True,
            check=False,
        )

    def test_cli_generate_verify_and_failures(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            (base / "evidence").mkdir()
            (base / "evidence" / "one.txt").write_text("one\n", encoding="utf-8")
            manifest_path = base / "manifest.json"
            generated = self.run_cli("evidence", "--base-dir", str(base), "--output", str(manifest_path))
            self.assertEqual(generated.returncode, 0, generated.stderr)
            self.assertTrue(manifest_path.is_file())
            refused = self.run_cli("evidence", "--base-dir", str(base), "--output", str(manifest_path))
            self.assertEqual(refused.returncode, 1)
            verified = self.run_cli("--verify", str(manifest_path), "--base-dir", str(base))
            self.assertEqual(verified.returncode, 0, verified.stdout + verified.stderr)
            self.assertIn("OK", verified.stdout)
            json_verified = self.run_cli("--verify", str(manifest_path), "--base-dir", str(base), "--format", "json")
            self.assertEqual(json_verified.returncode, 0)
            self.assertTrue(json.loads(json_verified.stdout)["ok"])
            (base / "evidence" / "one.txt").write_text("changed\n", encoding="utf-8")
            failed = self.run_cli("--verify", str(manifest_path), "--base-dir", str(base))
            self.assertEqual(failed.returncode, 1)
            self.assertIn("FAILED", failed.stdout)
            self.assertIn("changed: evidence/one.txt", failed.stdout)
            missing = self.run_cli("--verify", str(base / "missing.json"), "--base-dir", str(base))
            self.assertEqual(missing.returncode, 2)
            no_args = self.run_cli("--base-dir", str(base))
            self.assertEqual(no_args.returncode, 2)
            static_stdout = self.run_cli("evidence", "--base-dir", str(base))
            self.assertEqual(static_stdout.returncode, 0)
            self.assertEqual(json.loads(static_stdout.stdout)["total_files"], 1)
            self.assertEqual(self.run_cli("--help").returncode, 0)


if __name__ == "__main__":
    unittest.main()
