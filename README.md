# File Integrity Monitor (`fim`)

[![CI](https://img.shields.io/github/actions/workflow/status/feneskrzc/file-integrity-monitor/ci.yml?branch=main&label=CI)](https://github.com/feneskrzc/file-integrity-monitor/actions/workflows/ci.yml)
[![Python Version](https://img.shields.io/python/required-version-toml?tomlFilePath=https%3A%2F%2Fraw.githubusercontent.com%2Ffeneskrzc%2Ffile-integrity-monitor%2Fmain%2Fpyproject.toml)](https://github.com/feneskrzc/file-integrity-monitor/blob/main/pyproject.toml)
[![License](https://img.shields.io/github/license/feneskrzc/file-integrity-monitor)](https://github.com/feneskrzc/file-integrity-monitor/blob/main/LICENSE)
[![Latest Release](https://img.shields.io/github/v/release/feneskrzc/file-integrity-monitor)](https://github.com/feneskrzc/file-integrity-monitor/releases/latest)

A lightweight, standalone **SHA-256 File Integrity Monitoring (FIM)** CLI tool built exclusively with the Python 3.11+ standard library. Designed for defensive security workflows, blue-team host verification, CI/CD integrity checks, and configuration drift detection.

> **Authorized & Ethical Use Notice**  
> This tool is intended strictly for defensive security monitoring, integrity auditing, and administration of systems and directories you own or have explicit authorization to monitor.

## Features

- **Zero External Dependencies:** Uses only the Python 3.11+ standard library for minimal attack surface and frictionless deployment.
- **Streaming SHA-256 Hashing:** Reads files in 64 KiB chunks so arbitrarily large files are hashed safely with constant memory usage.
- **Symlink-Safe Recursive Scanning:** Walks directory trees without following directory symlinks to prevent traversal loops.
- **Self-Excluding Baselines:** Automatically excludes the baseline JSON file itself if stored inside the monitored directory.
- **Glob Exclusion Patterns:** Supports repeatable `--exclude <glob>` patterns persisted in the baseline and extendable at check/update time.
- **Structured Reporting:** Outputs human-readable text or machine-parseable JSON to stdout or to a file via `--output`.
- **Automation-Friendly Exit Codes:** Deterministic POSIX exit codes (`0` intact, `1` drift detected, `2` error) for cron jobs, SIEM pipelines, and CI checks.

## Requirements

- Python **3.11** or higher
- No third-party runtime packages required

## Installation

```bash
git clone https://github.com/feneskrzc/file-integrity-monitor.git
cd file-integrity-monitor
pip install -e .
```

Verify the installation:

```bash
fim --version
```

You can also run it directly as a Python module:

```bash
python -m file_integrity_monitor --help
```

## Usage

### 1. Initialize a Baseline (`init`)

Scan a target directory recursively and save a SHA-256 baseline snapshot:

```bash
fim init /srv/example-project --baseline /var/lib/fim/example-baseline.json --exclude "*.log" --exclude "tmp/*"
```

Example output:

```text
Baseline initialized: /var/lib/fim/example-baseline.json
Root directory : /srv/example-project
Algorithm      : sha256
Files recorded : 2
Exclusions     : *.log, tmp/*
```

### 2. Check Directory Integrity (`check`)

Compare the current filesystem state against a saved baseline:

```bash
fim check /srv/example-project --baseline /var/lib/fim/example-baseline.json
```

When no changes are present (exit code `0`):

```text
OK: No file integrity changes detected.
Root directory : /srv/example-project
Baseline file  : /var/lib/fim/example-baseline.json
Checked at     : 2026-01-15T12:15:00Z
Summary        : added=0, deleted=0, modified=0, unchanged=2
```

When drift is detected (exit code `1`):

```text
ALERT: File integrity changes detected.
Root directory : /srv/example-project
Baseline file  : /var/lib/fim/example-baseline.json
Checked at     : 2026-01-15T12:20:00Z
Summary        : added=1, deleted=1, modified=1, unchanged=0

Added files (1):
  + unexpected.txt

Deleted files (1):
  - index.html

Modified files (1):
  ~ app.conf
      expected sha256: 839eeb955bd88c56ea656ffadac465c84f7e3bc4793a68411c5014aab81c3222
      actual   sha256: 2cf24dba5fb0a30e26e83b2ac5b9e29e1b161e5c1fa7425e73043362938b9824
```

#### JSON Report Output

Output structured JSON to stdout or write directly to a file with `--output`:

```bash
fim check /srv/example-project --baseline /var/lib/fim/example-baseline.json --format json --output drift-report.json
```

Example JSON report:

```json
{
  "status": "drift_detected",
  "checked_at": "2026-01-15T12:20:00Z",
  "root_path": "/srv/example-project",
  "baseline_path": "/var/lib/fim/example-baseline.json",
  "algorithm": "sha256",
  "summary": {
    "added": 1,
    "deleted": 1,
    "modified": 1,
    "unchanged": 0,
    "total_baseline": 2,
    "total_current": 2
  },
  "added": [
    "unexpected.txt"
  ],
  "deleted": [
    "index.html"
  ],
  "modified": [
    {
      "path": "app.conf",
      "expected_sha256": "839eeb955bd88c56ea656ffadac465c84f7e3bc4793a68411c5014aab81c3222",
      "actual_sha256": "2cf24dba5fb0a30e26e83b2ac5b9e29e1b161e5c1fa7425e73043362938b9824",
      "expected_size": 126,
      "actual_size": 140
    }
  ]
}
```

### 3. Update a Baseline After Authorized Changes (`update`)

Refresh an existing baseline once changes have been reviewed and approved:

```bash
fim update /srv/example-project --baseline /var/lib/fim/example-baseline.json
```

Example output:

```text
Baseline updated: /var/lib/fim/example-baseline.json
Root directory : /srv/example-project
Changes        : added=1, deleted=1, modified=1, unchanged=0
Total files    : 2
Exclusions     : *.log, tmp/*
```

## Exclusion Pattern Behavior (`--exclude`)

Exclusion patterns use POSIX-style globs (such as `*.log`, `tmp/*`, `**/cache/*`, and nested patterns like `src/**/generated/*.py`) and are normalized and deduplicated while preserving order:

- **`init --exclude ...`**: Excluded paths are skipped during the initial scan and stored in the baseline's `exclude_patterns` array.
- **`check --exclude ...`**: Baseline `exclude_patterns` and check-time `--exclude` patterns are merged into a single effective set and applied consistently to **both** the live directory scan and the baseline record set. If a check-time `--exclude` pattern matches a file already recorded in the baseline, that file is ignored on both sides so it does not trigger false `deleted` or `modified` drift. The baseline file on disk is not modified by `check`.
- **`update --exclude ...`**: Existing baseline `exclude_patterns` and new `--exclude` patterns are merged and persisted in the updated baseline. Newly excluded files are removed from the baseline's tracked `files` map, `created_at` is preserved, and `updated_at` is refreshed.
- **Unreadable / Locked Files**: If a non-excluded directory or file cannot be listed, stat'd, or read (`PermissionError` / `OSError`), `fim` reports an actionable error message to `stderr` and exits cleanly with code `2` (no raw traceback). Files matching active exclusion patterns are skipped before opening.

## Exit Codes

| Exit Code | Meaning |
| --------- | ------- |
| `0` | Success / directory matches baseline (no changes detected) |
| `1` | Integrity drift detected (`added`, `deleted`, or `modified` files) |
| `2` | Operational or CLI error (missing directory/baseline, invalid JSON, unreadable file) |

## Baseline Schema

Baselines are stored as deterministic UTF-8 JSON files keyed by normalized relative POSIX paths (`/` separators across all platforms). See [`examples/sample_baseline.json`](examples/sample_baseline.json) for a complete example:

```json
{
  "schema_version": "1.0",
  "created_at": "2026-01-15T12:00:00Z",
  "root_path": "/srv/example-project",
  "algorithm": "sha256",
  "exclude_patterns": [
    "*.log",
    "tmp/*"
  ],
  "files": {
    "app.conf": {
      "sha256": "839eeb955bd88c56ea656ffadac465c84f7e3bc4793a68411c5014aab81c3222",
      "size": 126,
      "mtime_ns": 1768478400000000000
    }
  }
}
```

## Testing & Validation

All automated tests run 100% locally against temporary directories and synthetic files:

```bash
python -m unittest discover -s tests -v
```

**Validation Note:** Streaming SHA-256 digest calculation has been validated locally against synthetic multi-chunk binary and UTF-8 text fixtures (spanning multiple 64 KiB read chunks) and cross-checked against standard OS SHA-256 checksum utilities (`sha256sum` / `Get-FileHash -Algorithm SHA256`), alongside unit and CLI coverage for combined drift detection, symlink loop protection, Unicode filenames, nested glob exclusions, and unreadable/locked file error handling.

## Project Structure

```text
file-integrity-monitor/
├── .github/
│   └── workflows/
│       └── ci.yml
├── examples/
│   ├── sample_baseline.json
│   └── sample_project/
│       ├── app.conf
│       └── index.html
├── src/
│   └── file_integrity_monitor/
│       ├── __init__.py
│       ├── __main__.py
│       ├── baseline.py
│       ├── cli.py
│       ├── reporter.py
│       └── scanner.py
├── tests/
│   ├── __init__.py
│   ├── test_baseline.py
│   ├── test_cli.py
│   └── test_scanner.py
├── .gitignore
├── CHANGELOG.md
├── LICENSE
├── pyproject.toml
├── README.md
└── requirements.txt
```

## License

This project is licensed under the MIT License — see the [LICENSE](LICENSE) file for details.
