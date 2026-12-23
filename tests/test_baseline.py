"""Unit tests for baseline creation, validation, comparison, and updates."""

from __future__ import annotations

import hashlib
import json
import sys
import tempfile
import unittest
from pathlib import Path

_SRC_DIR = str(Path(__file__).resolve().parent.parent / "src")
if _SRC_DIR not in sys.path:
    sys.path.append(_SRC_DIR)

from file_integrity_monitor.baseline import (
    SCHEMA_VERSION,
    check_directory,
    init_baseline,
    load_baseline,
    update_baseline,
)
from file_integrity_monitor.scanner import FIMError


class TestBaseline(unittest.TestCase):
    """Verify baseline persistence, schema validation, drift detection, and updates."""

    def test_init_and_load_baseline_schema(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            root = Path(tmpdir) / "site"
            root.mkdir()
            (root / "index.html").write_text("<h1>Hello</h1>", encoding="utf-8")
            baseline_file = Path(tmpdir) / "baseline.json"

            created, saved_path = init_baseline(root, baseline_file, exclude_patterns=["*.tmp"])
            self.assertEqual(saved_path, baseline_file.resolve())

            raw = json.loads(baseline_file.read_text(encoding="utf-8"))
            self.assertEqual(raw["schema_version"], SCHEMA_VERSION)
            self.assertTrue(raw["created_at"].endswith("Z"))
            self.assertEqual(raw["root_path"], str(root.resolve()))
            self.assertEqual(raw["algorithm"], "sha256")
            self.assertEqual(raw["exclude_patterns"], ["*.tmp"])
            self.assertIn("index.html", raw["files"])
            self.assertEqual(
                raw["files"]["index.html"]["sha256"],
                hashlib.sha256(b"<h1>Hello</h1>").hexdigest(),
            )
            self.assertEqual(raw["files"]["index.html"]["size"], len(b"<h1>Hello</h1>"))
            self.assertIsInstance(raw["files"]["index.html"]["mtime_ns"], int)

            loaded = load_baseline(baseline_file)
            self.assertEqual(loaded, created)

    def test_check_detects_combined_drift(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            root = Path(tmpdir) / "app"
            root.mkdir()
            (root / "keep.txt").write_text("unchanged", encoding="utf-8")
            (root / "modify.txt").write_text("original", encoding="utf-8")
            (root / "remove.txt").write_text("goodbye", encoding="utf-8")
            baseline_file = Path(tmpdir) / "baseline.json"

            init_baseline(root, baseline_file)

            # Introduce combined drift
            (root / "modify.txt").write_text("tampered", encoding="utf-8")
            (root / "remove.txt").unlink()
            (root / "new.txt").write_text("added", encoding="utf-8")

            result = check_directory(root, baseline_file)
            self.assertTrue(result.has_changes)
            self.assertEqual(result.status, "drift_detected")
            self.assertEqual(result.added, ["new.txt"])
            self.assertEqual(result.deleted, ["remove.txt"])
            self.assertEqual(result.unchanged, 1)
            self.assertEqual(len(result.modified), 1)
            self.assertEqual(result.modified[0].path, "modify.txt")
            self.assertEqual(
                result.modified[0].expected_sha256,
                hashlib.sha256(b"original").hexdigest(),
            )
            self.assertEqual(
                result.modified[0].actual_sha256,
                hashlib.sha256(b"tampered").hexdigest(),
            )

    def test_update_baseline_preserves_created_at_and_clears_drift(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            root = Path(tmpdir) / "app"
            root.mkdir()
            (root / "a.txt").write_text("v1", encoding="utf-8")
            baseline_file = Path(tmpdir) / "baseline.json"

            original, _ = init_baseline(root, baseline_file, exclude_patterns=["*.bak"])
            (root / "a.txt").write_text("v2", encoding="utf-8")
            (root / "b.txt").write_text("new", encoding="utf-8")

            updated, diff, _ = update_baseline(root, baseline_file, exclude_patterns=["*.tmp"])
            self.assertEqual(updated.created_at, original.created_at)
            self.assertIsNotNone(updated.updated_at)
            self.assertEqual(updated.exclude_patterns, ["*.bak", "*.tmp"])
            self.assertEqual(diff.added, ["b.txt"])
            self.assertEqual([m.path for m in diff.modified], ["a.txt"])

            after_check = check_directory(root, baseline_file)
            self.assertFalse(after_check.has_changes)
            self.assertEqual(after_check.unchanged, 2)

    def test_load_baseline_validation_errors(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            tmp = Path(tmpdir)

            # Missing file
            with self.assertRaises(FIMError):
                load_baseline(tmp / "missing.json")

            # Directory instead of file
            with self.assertRaises(FIMError):
                load_baseline(tmp)

            # Malformed JSON
            bad_json = tmp / "bad.json"
            bad_json.write_text("{not-json", encoding="utf-8")
            with self.assertRaises(FIMError):
                load_baseline(bad_json)

            # Unsupported schema version
            bad_schema = tmp / "schema.json"
            bad_schema.write_text(
                json.dumps(
                    {
                        "schema_version": "9.9",
                        "created_at": "2026-01-01T00:00:00Z",
                        "root_path": "/tmp",
                        "algorithm": "sha256",
                        "exclude_patterns": [],
                        "files": {},
                    }
                ),
                encoding="utf-8",
            )
            with self.assertRaises(FIMError):
                load_baseline(bad_schema)

            # Unsupported algorithm
            bad_algo = tmp / "algo.json"
            bad_algo.write_text(
                json.dumps(
                    {
                        "schema_version": "1.0",
                        "created_at": "2026-01-01T00:00:00Z",
                        "root_path": "/tmp",
                        "algorithm": "md5",
                        "exclude_patterns": [],
                        "files": {},
                    }
                ),
                encoding="utf-8",
            )
            with self.assertRaises(FIMError):
                load_baseline(bad_algo)


if __name__ == "__main__":
    unittest.main()
