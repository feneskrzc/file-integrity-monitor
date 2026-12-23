# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [1.1.0] - 2026-12-24

### Added
- Support for internal `/**/` zero-segment nested glob matching (e.g., `src/**/generated/*.py`) in exclusion patterns.
- Expanded unit and CLI test coverage for unreadable/locked files (`PermissionError` / `OSError` on `Path.open`, `os.scandir`, and `Path.stat`) across `init`, `check`, and `update`.
- Expanded tests for merged baseline + check-time `--exclude` patterns, `update` preserving `created_at` while refreshing `exclude_patterns`, Unicode filenames, nested glob exclusions, and invalid non-UTF-8 baseline handling.
- Documentation of `--exclude` merge semantics across `init`, `check`, and `update`, plus a validation note in `README.md`.
- `.gitignore` rules for local baseline and drift report outputs (`reports/`, `*.drift.json`, `baseline.json`, `drift-report.json`) while explicitly preserving `examples/sample_baseline.json`.

### Fixed
- Hardened filesystem error handling across `scanner.py`, `baseline.py`, `reporter.py`, and `cli.py` so `PermissionError`, `OSError`, and `UnicodeDecodeError` conditions consistently raise domain `FIMError` exceptions and exit with code `2` and an actionable `stderr` message (no raw unhandled tracebacks).
- Applied the full merged effective exclusion pattern set consistently to both live scans and baseline records during `check`, preventing false drift when exclusions match baseline-tracked paths.
- Checked exclusion patterns prior to file stat/open during scanning so excluded locked/unreadable files are skipped safely.

## [1.0.0] - 2026-12-23

### Added
- Initial release of `file-integrity-monitor` (`fim`) CLI with zero third-party runtime dependencies.
- `init`, `check`, and `update` subcommands with streaming 64 KiB SHA-256 hashing.
- Symlink-safe recursive directory scanning and self-excluding baselines stored inside monitored directories.
- Text and JSON drift reporting with `--output` file export and POSIX exit codes (`0` intact, `1` drift detected, `2` error).
- Local unit and end-to-end CLI test suite and GitHub Actions CI workflow.
