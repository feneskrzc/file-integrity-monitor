"""End-to-end CLI tests for the File Integrity Monitor (fim)."""

from __future__ import annotations

import contextlib
import hashlib
import io
import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

_SRC_DIR = str(Path(__file__).resolve().parent.parent / "src")
if _SRC_DIR not in sys.path:
    sys.path.append(_SRC_DIR)

from file_integrity_monitor.cli import EXIT_CHANGES, EXIT_ERROR, EXIT_OK, main


class TestCLI(unittest.TestCase):
    """Test init, check, update subcommands, exit codes, reports, and error handling."""

    def _run_cli(self, args: list[str]) -> tuple[int, str, str]:
        stdout_buf = io.StringIO()
        stderr_buf = io.StringIO()
        with contextlib.redirect_stdout(stdout_buf), contextlib.redirect_stderr(stderr_buf):
            code = main(args)
        return code, stdout_buf.getvalue(), stderr_buf.getvalue()

    def test_init_and_clean_check_exit_zero(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            root = Path(tmpdir) / "monitored"
            root.mkdir()
            (root / "config.ini").write_text("mode=prod\n", encoding="utf-8")
            (root / "sub").mkdir()
            (root / "sub" / "data.txt").write_text("hello", encoding="utf-8")
            baseline = Path(tmpdir) / "baseline.json"

            code, out, err = self._run_cli(["init", str(root), "--baseline", str(baseline)])
            self.assertEqual(code, EXIT_OK)
            self.assertEqual(err, "")
            self.assertIn("Baseline initialized:", out)
            self.assertIn("Files recorded : 2", out)

            code, out, err = self._run_cli(["check", str(root), "--baseline", str(baseline)])
            self.assertEqual(code, EXIT_OK)
            self.assertEqual(err, "")
            self.assertIn("OK: No file integrity changes detected.", out)
            self.assertIn("unchanged=2", out)

    def test_check_detects_added_deleted_and_modified_separately(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            root = Path(tmpdir) / "monitored"
            root.mkdir()
            target = root / "app.conf"
            target.write_text("version=1", encoding="utf-8")
            baseline = Path(tmpdir) / "baseline.json"

            self.assertEqual(self._run_cli(["init", str(root), "--baseline", str(baseline)])[0], EXIT_OK)

            # Added file
            extra = root / "backdoor.sh"
            extra.write_text("echo test", encoding="utf-8")
            code, out, _ = self._run_cli(["check", str(root), "--baseline", str(baseline)])
            self.assertEqual(code, EXIT_CHANGES)
            self.assertIn("Added files (1):", out)
            self.assertIn("+ backdoor.sh", out)
            extra.unlink()

            # Modified file
            expected_hash = hashlib.sha256(b"version=1").hexdigest()
            actual_hash = hashlib.sha256(b"version=2").hexdigest()
            target.write_text("version=2", encoding="utf-8")
            code, out, _ = self._run_cli(["check", str(root), "--baseline", str(baseline)])
            self.assertEqual(code, EXIT_CHANGES)
            self.assertIn("Modified files (1):", out)
            self.assertIn(f"expected sha256: {expected_hash}", out)
            self.assertIn(f"actual   sha256: {actual_hash}", out)

            # Deleted file
            target.unlink()
            code, out, _ = self._run_cli(["check", str(root), "--baseline", str(baseline)])
            self.assertEqual(code, EXIT_CHANGES)
            self.assertIn("Deleted files (1):", out)
            self.assertIn("- app.conf", out)

    def test_check_combined_drift_json_stdout_and_output_file(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            root = Path(tmpdir) / "target"
            root.mkdir()
            (root / "stay.txt").write_text("same", encoding="utf-8")
            (root / "edit.txt").write_text("before", encoding="utf-8")
            (root / "gone.txt").write_text("removed", encoding="utf-8")
            baseline = Path(tmpdir) / "baseline.json"

            self.assertEqual(self._run_cli(["init", str(root), "--baseline", str(baseline)])[0], EXIT_OK)

            (root / "edit.txt").write_text("after", encoding="utf-8")
            (root / "gone.txt").unlink()
            (root / "added.txt").write_text("fresh", encoding="utf-8")

            # JSON to stdout
            code, out, err = self._run_cli(
                ["check", str(root), "--baseline", str(baseline), "--format", "json"]
            )
            self.assertEqual(code, EXIT_CHANGES)
            self.assertEqual(err, "")
            report = json.loads(out)
            self.assertEqual(report["status"], "drift_detected")
            self.assertEqual(
                report["summary"],
                {
                    "added": 1,
                    "deleted": 1,
                    "modified": 1,
                    "unchanged": 1,
                    "total_baseline": 3,
                    "total_current": 3,
                },
            )
            self.assertEqual(report["added"], ["added.txt"])
            self.assertEqual(report["deleted"], ["gone.txt"])
            self.assertEqual(report["modified"][0]["path"], "edit.txt")
            self.assertEqual(
                report["modified"][0]["expected_sha256"],
                hashlib.sha256(b"before").hexdigest(),
            )
            self.assertEqual(
                report["modified"][0]["actual_sha256"],
                hashlib.sha256(b"after").hexdigest(),
            )

            # JSON to --output file
            report_file = Path(tmpdir) / "reports" / "drift.json"
            code, out, err = self._run_cli(
                [
                    "check",
                    str(root),
                    "--baseline",
                    str(baseline),
                    "--format",
                    "json",
                    "--output",
                    str(report_file),
                ]
            )
            self.assertEqual(code, EXIT_CHANGES)
            self.assertEqual(out, "")
            self.assertIn("Report written to:", err)
            file_report = json.loads(report_file.read_text(encoding="utf-8"))
            self.assertEqual(file_report["summary"], report["summary"])
            self.assertEqual(file_report["modified"], report["modified"])

    def test_exclude_glob_patterns(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            root = Path(tmpdir) / "proj"
            (root / "logs").mkdir(parents=True)
            (root / "app.py").write_text("print('ok')\n", encoding="utf-8")
            (root / "logs" / "server.log").write_text("line 1\n", encoding="utf-8")
            (root / "temp.tmp").write_text("scratch", encoding="utf-8")
            baseline = Path(tmpdir) / "baseline.json"

            code, _, _ = self._run_cli(
                [
                    "init",
                    str(root),
                    "--baseline",
                    str(baseline),
                    "--exclude",
                    "*.tmp",
                    "--exclude",
                    "logs/*",
                ]
            )
            self.assertEqual(code, EXIT_OK)

            # Modify excluded files and add another excluded file
            (root / "logs" / "server.log").write_text("line 2\n", encoding="utf-8")
            (root / "logs" / "extra.log").write_text("new log\n", encoding="utf-8")
            (root / "cache.tmp").write_text("ephemeral", encoding="utf-8")

            code, out, _ = self._run_cli(["check", str(root), "--baseline", str(baseline)])
            self.assertEqual(code, EXIT_OK)
            self.assertIn("unchanged=1", out)

            # Additional --exclude passed on check excludes an added file
            (root / "notes.bak").write_text("backup", encoding="utf-8")
            code, _, _ = self._run_cli(
                ["check", str(root), "--baseline", str(baseline), "--exclude", "*.bak"]
            )
            self.assertEqual(code, EXIT_OK)

    def test_baseline_inside_monitored_directory_is_self_excluded(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            root = Path(tmpdir) / "monitored"
            root.mkdir()
            (root / "important.txt").write_text("data", encoding="utf-8")
            baseline_inside = root / ".fim" / "baseline.json"

            code, _, _ = self._run_cli(["init", str(root), "--baseline", str(baseline_inside)])
            self.assertEqual(code, EXIT_OK)

            stored = json.loads(baseline_inside.read_text(encoding="utf-8"))
            self.assertEqual(list(stored["files"].keys()), ["important.txt"])

            code, out, _ = self._run_cli(["check", str(root), "--baseline", str(baseline_inside)])
            self.assertEqual(code, EXIT_OK)
            self.assertIn("unchanged=1", out)

            # Update should also keep excluding the baseline file itself
            (root / "important.txt").write_text("data-v2", encoding="utf-8")
            code, out, _ = self._run_cli(["update", str(root), "--baseline", str(baseline_inside)])
            self.assertEqual(code, EXIT_OK)
            self.assertIn("Total files    : 1", out)

            code, _, _ = self._run_cli(["check", str(root), "--baseline", str(baseline_inside)])
            self.assertEqual(code, EXIT_OK)

    def test_update_command_workflow(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            root = Path(tmpdir) / "monitored"
            root.mkdir()
            (root / "file1.txt").write_text("initial", encoding="utf-8")
            baseline = Path(tmpdir) / "baseline.json"

            self.assertEqual(self._run_cli(["init", str(root), "--baseline", str(baseline)])[0], EXIT_OK)

            (root / "file1.txt").write_text("authorized-change", encoding="utf-8")
            (root / "file2.txt").write_text("authorized-addition", encoding="utf-8")

            code, _, _ = self._run_cli(["check", str(root), "--baseline", str(baseline)])
            self.assertEqual(code, EXIT_CHANGES)

            code, out, err = self._run_cli(["update", str(root), "--baseline", str(baseline)])
            self.assertEqual(code, EXIT_OK)
            self.assertEqual(err, "")
            self.assertIn("Baseline updated:", out)
            self.assertIn("added=1, deleted=0, modified=1, unchanged=0", out)

            code, out, _ = self._run_cli(["check", str(root), "--baseline", str(baseline)])
            self.assertEqual(code, EXIT_OK)
            self.assertIn("unchanged=2", out)

    def test_error_handling_returns_exit_code_two(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            tmp = Path(tmpdir)
            existing_dir = tmp / "dir"
            existing_dir.mkdir()
            missing_dir = tmp / "no_such_dir"
            missing_baseline = tmp / "no_such_baseline.json"

            # init on missing directory
            code, _, err = self._run_cli(["init", str(missing_dir), "--baseline", str(missing_baseline)])
            self.assertEqual(code, EXIT_ERROR)
            self.assertIn("Directory does not exist", err)

            # check with missing baseline
            code, _, err = self._run_cli(["check", str(existing_dir), "--baseline", str(missing_baseline)])
            self.assertEqual(code, EXIT_ERROR)
            self.assertIn("Baseline file does not exist", err)

            # check with missing directory
            valid_baseline = tmp / "baseline.json"
            self.assertEqual(
                self._run_cli(["init", str(existing_dir), "--baseline", str(valid_baseline)])[0],
                EXIT_OK,
            )
            code, _, err = self._run_cli(["check", str(missing_dir), "--baseline", str(valid_baseline)])
            self.assertEqual(code, EXIT_ERROR)
            self.assertIn("Directory does not exist", err)

            # update with missing baseline
            code, _, err = self._run_cli(["update", str(existing_dir), "--baseline", str(missing_baseline)])
            self.assertEqual(code, EXIT_ERROR)
            self.assertIn("Baseline file does not exist", err)

            # check with corrupted baseline JSON
            corrupt = tmp / "corrupt.json"
            corrupt.write_text("not valid json", encoding="utf-8")
            code, _, err = self._run_cli(["check", str(existing_dir), "--baseline", str(corrupt)])
            self.assertEqual(code, EXIT_ERROR)
            self.assertIn("Invalid JSON", err)

    def test_module_invocation_version(self) -> None:
        env = os.environ.copy()
        src_dir = str(Path(__file__).resolve().parent.parent / "src")
        existing = env.get("PYTHONPATH", "")
        env["PYTHONPATH"] = f"{src_dir}{os.pathsep}{existing}" if existing else src_dir

        proc = subprocess.run(
            [sys.executable, "-m", "file_integrity_monitor", "--version"],
            capture_output=True,
            text=True,
            env=env,
            check=False,
        )
        self.assertEqual(proc.returncode, EXIT_OK)
        self.assertIn("fim ", proc.stdout)

    def test_cli_unreadable_file_and_scandir_errors_exit_two_cleanly(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            root = Path(tmpdir) / "monitored"
            root.mkdir()
            (root / "locked.conf").write_text("secret=1\n", encoding="utf-8")
            baseline = Path(tmpdir) / "baseline.json"

            original_open = Path.open

            def deny_locked_file(path_obj: Path, *args: object, **kwargs: object) -> object:
                if path_obj.name == "locked.conf":
                    raise PermissionError(13, "Permission denied", str(path_obj))
                return original_open(path_obj, *args, **kwargs)

            # init with locked file -> exit 2, clean stderr, no traceback
            with mock.patch.object(Path, "open", autospec=True, side_effect=deny_locked_file):
                code, out, err = self._run_cli(["init", str(root), "--baseline", str(baseline)])
            self.assertEqual(code, EXIT_ERROR)
            self.assertEqual(out, "")
            self.assertIn("Error: Unable to read file", err)
            self.assertNotIn("Traceback", err)

            # Create valid baseline normally
            self.assertEqual(
                self._run_cli(["init", str(root), "--baseline", str(baseline)])[0],
                EXIT_OK,
            )

            # check with locked file -> exit 2, clean stderr
            with mock.patch.object(Path, "open", autospec=True, side_effect=deny_locked_file):
                code, out, err = self._run_cli(["check", str(root), "--baseline", str(baseline)])
            self.assertEqual(code, EXIT_ERROR)
            self.assertEqual(out, "")
            self.assertIn("Error: Unable to read file", err)
            self.assertNotIn("Traceback", err)

            # update with locked file -> exit 2, clean stderr
            with mock.patch.object(Path, "open", autospec=True, side_effect=deny_locked_file):
                code, out, err = self._run_cli(["update", str(root), "--baseline", str(baseline)])
            self.assertEqual(code, EXIT_ERROR)
            self.assertEqual(out, "")
            self.assertIn("Error: Unable to read file", err)
            self.assertNotIn("Traceback", err)

            # os.scandir PermissionError during init/check/update -> exit 2, clean stderr
            for subcmd in ("init", "check", "update"):
                with mock.patch.object(
                    os,
                    "scandir",
                    side_effect=PermissionError(13, "Access denied", str(root)),
                ):
                    code, out, err = self._run_cli(
                        [subcmd, str(root), "--baseline", str(baseline)]
                    )
                self.assertEqual(code, EXIT_ERROR)
                self.assertEqual(out, "")
                self.assertIn("Error: Error traversing directory", err)
                self.assertNotIn("Traceback", err)

    def test_cli_check_exclude_overrides_baseline_recorded_file_without_false_drift(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            root = Path(tmpdir) / "monitored"
            (root / "src" / "gen").mkdir(parents=True)
            (root / "app.conf").write_text("v1", encoding="utf-8")
            (root / "state.db").write_text("row1", encoding="utf-8")
            (root / "src" / "gen" / "built.py").write_text("a = 1", encoding="utf-8")
            baseline = Path(tmpdir) / "baseline.json"

            code, _, _ = self._run_cli(
                ["init", str(root), "--baseline", str(baseline), "--exclude", "*.log"]
            )
            self.assertEqual(code, EXIT_OK)

            # Modify baseline-tracked files and create a log file
            (root / "state.db").write_text("row2", encoding="utf-8")
            (root / "src" / "gen" / "built.py").unlink()
            (root / "debug.log").write_text("ignored", encoding="utf-8")

            # Excluding state.db and nested gen/*.py at check time yields clean exit 0
            code, out, err = self._run_cli(
                [
                    "check",
                    str(root),
                    "--baseline",
                    str(baseline),
                    "--exclude",
                    "state.db",
                    "--exclude",
                    "src/**/gen/*.py",
                    "--format",
                    "json",
                ]
            )
            self.assertEqual(code, EXIT_OK)
            self.assertEqual(err, "")
            report = json.loads(out)
            self.assertEqual(report["status"], "intact")
            self.assertEqual(report["summary"]["unchanged"], 1)
            self.assertEqual(report["summary"]["deleted"], 0)
            self.assertEqual(report["summary"]["modified"], 0)

    def test_cli_unicode_filenames_and_update_exclude_refresh(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            root = Path(tmpdir) / "monitored"
            (root / "klasör_ü").mkdir(parents=True)
            uni_file = root / "klasör_ü" / "belge_日本語.txt"
            uni_file.write_text("v1", encoding="utf-8")
            cache_file = root / "klasör_ü" / "temp.cache"
            cache_file.write_text("c1", encoding="utf-8")
            baseline = Path(tmpdir) / "baseline.json"

            code, _, _ = self._run_cli(
                ["init", str(root), "--baseline", str(baseline), "--exclude", "*.tmp"]
            )
            self.assertEqual(code, EXIT_OK)
            initial_data = json.loads(baseline.read_text(encoding="utf-8"))

            uni_file.write_text("v2", encoding="utf-8")
            code, out, _ = self._run_cli(
                ["check", str(root), "--baseline", str(baseline), "--format", "json"]
            )
            self.assertEqual(code, EXIT_CHANGES)
            report = json.loads(out)
            self.assertEqual(report["modified"][0]["path"], "klasör_ü/belge_日本語.txt")

            code, out, err = self._run_cli(
                ["update", str(root), "--baseline", str(baseline), "--exclude", "*.cache"]
            )
            self.assertEqual(code, EXIT_OK)
            self.assertEqual(err, "")
            self.assertIn("Exclusions     : *.tmp, *.cache", out)

            updated_data = json.loads(baseline.read_text(encoding="utf-8"))
            self.assertEqual(updated_data["created_at"], initial_data["created_at"])
            self.assertIn("updated_at", updated_data)
            self.assertEqual(updated_data["exclude_patterns"], ["*.tmp", "*.cache"])
            self.assertEqual(list(updated_data["files"].keys()), ["klasör_ü/belge_日本語.txt"])


if __name__ == "__main__":
    unittest.main()
