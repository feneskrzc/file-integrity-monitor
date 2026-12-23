"""Unit tests for filesystem scanning and SHA-256 streaming hashing."""

from __future__ import annotations

import hashlib
import os
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

_SRC_DIR = str(Path(__file__).resolve().parent.parent / "src")
if _SRC_DIR not in sys.path:
    sys.path.append(_SRC_DIR)

from file_integrity_monitor.scanner import (
    CHUNK_SIZE,
    FIMError,
    hash_file,
    is_excluded,
    normalize_patterns,
    scan_directory,
)


class TestScanner(unittest.TestCase):
    """Verify streaming hashing, glob exclusions, symlink safety, and scanning."""

    def test_hash_file_streaming_multi_chunk(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            payload = (b"0123456789abcdef" * ((CHUNK_SIZE * 3) // 16)) + b"tail-bytes"
            file_path = Path(tmpdir) / "large.bin"
            file_path.write_bytes(payload)

            expected = hashlib.sha256(payload).hexdigest()
            self.assertEqual(hash_file(file_path), expected)

    def test_hash_file_empty(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            file_path = Path(tmpdir) / "empty.txt"
            file_path.write_bytes(b"")

            expected = hashlib.sha256(b"").hexdigest()
            self.assertEqual(hash_file(file_path), expected)

    def test_normalize_patterns_deduplicates_and_cleans(self) -> None:
        patterns = ["./logs\\*.log", "logs/*.log", "/cache/*", "  ", "*.tmp"]
        self.assertEqual(normalize_patterns(patterns), ["logs/*.log", "cache/*", "*.tmp"])

    def test_is_excluded_glob_variants(self) -> None:
        patterns = normalize_patterns(["*.log", "cache/*", "**/__pycache__/*", "secret.txt"])
        self.assertTrue(is_excluded("app.log", patterns))
        self.assertTrue(is_excluded("nested/dir/app.log", patterns))
        self.assertTrue(is_excluded("cache/session.dat", patterns))
        self.assertTrue(is_excluded("__pycache__/mod.pyc", patterns))
        self.assertTrue(is_excluded("pkg/__pycache__/mod.pyc", patterns))
        self.assertTrue(is_excluded("sub/secret.txt", patterns))
        self.assertFalse(is_excluded("config/app.ini", patterns))
        self.assertFalse(is_excluded("other/cache/session.dat", patterns))

    def test_scan_directory_normalizes_posix_paths_and_excludes_baseline(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            root = Path(tmpdir)
            (root / "a.txt").write_text("alpha", encoding="utf-8")
            nested = root / "sub" / "deep"
            nested.mkdir(parents=True)
            (nested / "b.txt").write_text("beta", encoding="utf-8")
            (root / "debug.log").write_text("ignored", encoding="utf-8")
            baseline_inside = root / "baseline.json"
            baseline_inside.write_text("{}", encoding="utf-8")

            resolved_root, records = scan_directory(
                root,
                exclude_patterns=["*.log"],
                baseline_path=baseline_inside,
            )

            self.assertEqual(resolved_root, root.resolve())
            self.assertEqual(list(records.keys()), ["a.txt", "sub/deep/b.txt"])
            self.assertEqual(records["a.txt"].size, 5)
            self.assertEqual(
                records["a.txt"].sha256,
                hashlib.sha256(b"alpha").hexdigest(),
            )
            self.assertIsInstance(records["a.txt"].mtime_ns, int)

    def test_scan_directory_does_not_follow_directory_symlink_loops(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            root = Path(tmpdir)
            sub = root / "sub"
            sub.mkdir()
            (sub / "file.txt").write_text("content", encoding="utf-8")

            loop_link = sub / "loop_to_root"
            try:
                os.symlink(root, loop_link, target_is_directory=True)
            except (OSError, NotImplementedError) as exc:
                self.skipTest(f"Symlink creation not permitted in this environment: {exc}")

            _, records = scan_directory(root)
            self.assertEqual(list(records.keys()), ["sub/file.txt"])

    def test_scan_directory_skips_symlink_entries_cross_platform(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            root = Path(tmpdir)
            real_dir = root / "real"
            link_dir = root / "link_dir"
            real_dir.mkdir()
            link_dir.mkdir()
            (real_dir / "keep.txt").write_text("keep", encoding="utf-8")
            (real_dir / "link_file.txt").write_text("ignored", encoding="utf-8")
            (link_dir / "hidden.txt").write_text("ignored", encoding="utf-8")

            original_is_symlink = Path.is_symlink

            def fake_is_symlink(path_obj: Path) -> bool:
                if path_obj.name in {"link_dir", "link_file.txt"}:
                    return True
                return original_is_symlink(path_obj)

            with mock.patch.object(Path, "is_symlink", autospec=True, side_effect=fake_is_symlink):
                _, records = scan_directory(root)

            self.assertEqual(list(records.keys()), ["real/keep.txt"])

    def test_scan_directory_errors_on_missing_or_file_path(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            missing = Path(tmpdir) / "does-not-exist"
            with self.assertRaises(FIMError):
                scan_directory(missing)

            regular_file = Path(tmpdir) / "file.txt"
            regular_file.write_text("hello", encoding="utf-8")
            with self.assertRaises(FIMError):
                scan_directory(regular_file)


if __name__ == "__main__":
    unittest.main()
