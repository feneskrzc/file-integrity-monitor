"""Unit tests for baseline creation, validation, comparison, and updates."""

from __future__ import annotations

import hashlib
import json
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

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

            # Non-UTF-8 binary baseline file
            binary_file = tmp / "binary.json"
            binary_file.write_bytes(b"\xff\xfe\x00\x80invalid-utf8")
            with self.assertRaises(FIMError) as ctx:
                load_baseline(binary_file)
            self.assertIn("not valid UTF-8", str(ctx.exception))

    def test_check_excludes_baseline_and_cli_patterns_consistently(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            root = Path(tmpdir) / "app"
            (root / "src" / "pkg" / "generated").mkdir(parents=True)
            (root / "keep.txt").write_text("stable", encoding="utf-8")
            (root / "volatile.cfg").write_text("v1", encoding="utf-8")
            (root / "src" / "pkg" / "generated" / "auto.py").write_text("gen=1", encoding="utf-8")
            (root / "runtime.log").write_text("log1", encoding="utf-8")
            baseline_file = Path(tmpdir) / "baseline.json"

            # Init excludes *.log, while volatile.cfg and auto.py ARE recorded in baseline
            created, _ = init_baseline(root, baseline_file, exclude_patterns=["*.log"])
            self.assertEqual(
                sorted(created.files.keys()),
                ["keep.txt", "src/pkg/generated/auto.py", "volatile.cfg"],
            )

            # Modify baseline-recorded files and log file
            (root / "volatile.cfg").write_text("v2-changed", encoding="utf-8")
            (root / "src" / "pkg" / "generated" / "auto.py").unlink()
            (root / "runtime.log").write_text("log2-changed", encoding="utf-8")

            # Passing check-time --exclude for baseline-tracked files avoids false modified/deleted drift
            result = check_directory(
                root,
                baseline_file,
                exclude_patterns=["volatile.cfg", "src/**/generated/*.py"],
            )
            self.assertFalse(result.has_changes)
            self.assertEqual(result.status, "intact")
            self.assertEqual(result.unchanged, 1)
            self.assertEqual(result.total_baseline, 1)
            self.assertEqual(result.total_current, 1)

            # Baseline file on disk must remain unmodified by check
            reloaded = load_baseline(baseline_file)
            self.assertEqual(reloaded.exclude_patterns, ["*.log"])
            self.assertIn("volatile.cfg", reloaded.files)

            # Drift on a non-excluded file is still detected alongside check-time exclusions
            (root / "keep.txt").write_text("tampered", encoding="utf-8")
            drift = check_directory(
                root,
                baseline_file,
                exclude_patterns=["volatile.cfg", "src/**/generated/*.py"],
            )
            self.assertTrue(drift.has_changes)
            self.assertEqual([item.path for item in drift.modified], ["keep.txt"])
            self.assertEqual(drift.deleted, [])
            self.assertEqual(drift.added, [])

    def test_update_preserves_created_at_and_refreshes_exclude_patterns(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            root = Path(tmpdir) / "app"
            (root / "nested" / "cache").mkdir(parents=True)
            (root / "core.py").write_text("x = 1\n", encoding="utf-8")
            (root / "nested" / "cache" / "blob.bin").write_bytes(b"\x01\x02\x03")
            baseline_file = Path(tmpdir) / "baseline.json"

            original, _ = init_baseline(root, baseline_file, exclude_patterns=["*.log"])
            self.assertIn("nested/cache/blob.bin", original.files)

            # Update with duplicate existing pattern + new nested exclusion pattern
            updated, diff, _ = update_baseline(
                root,
                baseline_file,
                exclude_patterns=["*.log", "**/cache/*"],
            )
            self.assertEqual(updated.created_at, original.created_at)
            self.assertIsNotNone(updated.updated_at)
            self.assertEqual(updated.exclude_patterns, ["*.log", "**/cache/*"])
            self.assertEqual(list(updated.files.keys()), ["core.py"])
            self.assertEqual(diff.deleted, ["nested/cache/blob.bin"])

            # Subsequent check uses persisted exclusions without extra flags
            (root / "nested" / "cache" / "blob.bin").write_bytes(b"\xff\xff")
            check_after = check_directory(root, baseline_file)
            self.assertFalse(check_after.has_changes)
            self.assertEqual(check_after.unchanged, 1)

    def test_unicode_filenames_roundtrip_init_check_update(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            root = Path(tmpdir) / "proje_üç"
            sub = root / "belgeler_şğ"
            sub.mkdir(parents=True)
            target = sub / "rapor_日本語_é.txt"
            target.write_text("ilk içerik", encoding="utf-8")
            baseline_file = Path(tmpdir) / "baseline.json"

            created, _ = init_baseline(root, baseline_file)
            rel_key = "belgeler_şğ/rapor_日本語_é.txt"
            self.assertIn(rel_key, created.files)

            clean = check_directory(root, baseline_file)
            self.assertFalse(clean.has_changes)

            target.write_text("güncel içerik", encoding="utf-8")
            drifted = check_directory(root, baseline_file)
            self.assertTrue(drifted.has_changes)
            self.assertEqual([m.path for m in drifted.modified], [rel_key])

            updated, diff, _ = update_baseline(root, baseline_file)
            self.assertEqual(updated.created_at, created.created_at)
            self.assertEqual([m.path for m in diff.modified], [rel_key])

            after_update = check_directory(root, baseline_file)
            self.assertFalse(after_update.has_changes)

    def test_unreadable_file_raises_fim_error_in_init_check_update(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            root = Path(tmpdir) / "app"
            root.mkdir()
            target = root / "protected.conf"
            target.write_text("key=value\n", encoding="utf-8")
            baseline_file = Path(tmpdir) / "baseline.json"

            original_open = Path.open

            def deny_protected(path_obj: Path, *args: object, **kwargs: object) -> object:
                if path_obj.name == "protected.conf":
                    raise PermissionError(13, "Permission denied", str(path_obj))
                return original_open(path_obj, *args, **kwargs)

            # init failure on unreadable file
            with mock.patch.object(Path, "open", autospec=True, side_effect=deny_protected):
                with self.assertRaises(FIMError) as ctx:
                    init_baseline(root, baseline_file)
                self.assertIn("Unable to read file", str(ctx.exception))

            # Create valid baseline, then test check and update failures
            init_baseline(root, baseline_file)

            with mock.patch.object(Path, "open", autospec=True, side_effect=deny_protected):
                with self.assertRaises(FIMError) as ctx:
                    check_directory(root, baseline_file)
                self.assertIn("Unable to read file", str(ctx.exception))

                with self.assertRaises(FIMError) as ctx:
                    update_baseline(root, baseline_file)
                self.assertIn("Unable to read file", str(ctx.exception))


if __name__ == "__main__":
    unittest.main()
