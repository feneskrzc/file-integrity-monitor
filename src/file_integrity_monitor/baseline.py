"""Baseline persistence, validation, comparison, and update workflows."""

from __future__ import annotations

import json
import os
import tempfile
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Sequence

from .scanner import (
    FIMError,
    FileRecord,
    HASH_ALGORITHM,
    is_excluded,
    normalize_patterns,
    scan_directory,
)

SCHEMA_VERSION = "1.0"


def utc_now_iso() -> str:
    """Return the current UTC timestamp formatted as ISO-8601 with ``Z`` suffix."""
    return datetime.now(timezone.utc).replace(microsecond=0).isoformat().replace("+00:00", "Z")


@dataclass(frozen=True, slots=True)
class Baseline:
    """Snapshot of expected file hashes and metadata for a monitored directory."""

    schema_version: str
    created_at: str
    root_path: str
    algorithm: str
    exclude_patterns: list[str]
    files: dict[str, FileRecord]
    updated_at: str | None = None

    def to_dict(self) -> dict[str, object]:
        """Serialize baseline to a deterministic JSON-compatible dictionary."""
        payload: dict[str, object] = {
            "schema_version": self.schema_version,
            "created_at": self.created_at,
        }
        if self.updated_at is not None:
            payload["updated_at"] = self.updated_at
        payload.update(
            {
                "root_path": self.root_path,
                "algorithm": self.algorithm,
                "exclude_patterns": list(self.exclude_patterns),
                "files": {
                    rel_path: record.to_dict()
                    for rel_path, record in sorted(self.files.items())
                },
            }
        )
        return payload

    @classmethod
    def from_dict(cls, data: object) -> Baseline:
        """Validate and deserialize a Baseline from parsed JSON data."""
        if not isinstance(data, dict):
            raise FIMError("Invalid baseline format: root JSON value must be an object.")

        schema_version = data.get("schema_version")
        if schema_version != SCHEMA_VERSION:
            raise FIMError(
                f"Unsupported baseline schema_version: {schema_version!r} "
                f"(expected {SCHEMA_VERSION!r})."
            )

        created_at = data.get("created_at")
        if not isinstance(created_at, str) or not created_at.strip():
            raise FIMError("Invalid baseline: missing or invalid 'created_at' timestamp.")

        updated_at = data.get("updated_at")
        if updated_at is not None and (not isinstance(updated_at, str) or not updated_at.strip()):
            raise FIMError("Invalid baseline: 'updated_at' must be a non-empty string if present.")

        root_path = data.get("root_path")
        if not isinstance(root_path, str) or not root_path.strip():
            raise FIMError("Invalid baseline: missing or invalid 'root_path'.")

        algorithm = data.get("algorithm")
        if algorithm != HASH_ALGORITHM:
            raise FIMError(
                f"Unsupported hash algorithm in baseline: {algorithm!r} "
                f"(expected {HASH_ALGORITHM!r})."
            )

        raw_patterns = data.get("exclude_patterns", [])
        if not isinstance(raw_patterns, list) or not all(isinstance(p, str) for p in raw_patterns):
            raise FIMError("Invalid baseline: 'exclude_patterns' must be a list of strings.")

        raw_files = data.get("files")
        if not isinstance(raw_files, dict):
            raise FIMError("Invalid baseline: 'files' must be an object mapping paths to records.")

        parsed_files: dict[str, FileRecord] = {}
        for rel_path, raw_record in raw_files.items():
            if not isinstance(rel_path, str) or not rel_path:
                raise FIMError("Invalid baseline: file keys must be non-empty strings.")
            parsed_files[rel_path] = FileRecord.from_dict(raw_record, rel_path)

        return cls(
            schema_version=schema_version,
            created_at=created_at,
            updated_at=updated_at,
            root_path=root_path,
            algorithm=algorithm,
            exclude_patterns=normalize_patterns(raw_patterns),
            files=dict(sorted(parsed_files.items())),
        )


@dataclass(frozen=True, slots=True)
class ModifiedFile:
    """Details about a file whose content hash differs from the baseline."""

    path: str
    expected_sha256: str
    actual_sha256: str
    expected_size: int
    actual_size: int

    def to_dict(self) -> dict[str, str | int]:
        """Serialize modification record to a JSON-compatible dictionary."""
        return {
            "path": self.path,
            "expected_sha256": self.expected_sha256,
            "actual_sha256": self.actual_sha256,
            "expected_size": self.expected_size,
            "actual_size": self.actual_size,
        }


@dataclass(frozen=True, slots=True)
class CheckResult:
    """Outcome of comparing the current directory state against a baseline."""

    root_path: str
    baseline_path: str
    checked_at: str
    algorithm: str
    added: list[str]
    deleted: list[str]
    modified: list[ModifiedFile]
    unchanged: int
    total_baseline: int
    total_current: int

    @property
    def has_changes(self) -> bool:
        """Return True if any added, deleted, or modified files were detected."""
        return bool(self.added or self.deleted or self.modified)

    @property
    def status(self) -> str:
        """Return a machine-readable integrity status string."""
        return "drift_detected" if self.has_changes else "intact"

    def to_dict(self) -> dict[str, object]:
        """Serialize check results to a JSON-compatible report dictionary."""
        return {
            "status": self.status,
            "checked_at": self.checked_at,
            "root_path": self.root_path,
            "baseline_path": self.baseline_path,
            "algorithm": self.algorithm,
            "summary": {
                "added": len(self.added),
                "deleted": len(self.deleted),
                "modified": len(self.modified),
                "unchanged": self.unchanged,
                "total_baseline": self.total_baseline,
                "total_current": self.total_current,
            },
            "added": list(self.added),
            "deleted": list(self.deleted),
            "modified": [item.to_dict() for item in self.modified],
        }


def _resolve_baseline_path(path: str | Path) -> str:
    """Resolve a baseline path string, wrapping filesystem errors in FIMError."""
    try:
        return str(Path(path).resolve())
    except OSError as exc:
        raise FIMError(f"Unable to resolve baseline file '{path}': {exc}") from exc


def save_baseline(baseline: Baseline, path: str | Path) -> Path:
    """Atomically write ``baseline`` as formatted UTF-8 JSON to ``path``."""
    target = Path(path)

    try:
        if target.exists() and target.is_dir():
            raise FIMError(f"Baseline path points to a directory, not a file: '{path}'")

        target.parent.mkdir(parents=True, exist_ok=True)
        resolved_target = target.resolve()
        serialized = json.dumps(baseline.to_dict(), indent=2, ensure_ascii=False) + "\n"

        fd, tmp_name = tempfile.mkstemp(
            prefix=".fim-baseline-",
            suffix=".tmp",
            dir=str(resolved_target.parent),
        )
        tmp_path = Path(tmp_name)
        try:
            with os.fdopen(fd, "w", encoding="utf-8", newline="\n") as handle:
                handle.write(serialized)
            os.replace(tmp_path, resolved_target)
        except Exception:
            try:
                tmp_path.unlink(missing_ok=True)
            except OSError:
                pass
            raise
    except FIMError:
        raise
    except OSError as exc:
        raise FIMError(f"Unable to write baseline file '{path}': {exc}") from exc

    return resolved_target


def load_baseline(path: str | Path) -> Baseline:
    """Load and validate a baseline JSON file from disk."""
    target = Path(path)
    try:
        exists = target.exists()
        is_file = target.is_file() if exists else False
    except OSError as exc:
        raise FIMError(f"Unable to access baseline file '{path}': {exc}") from exc

    if not exists:
        raise FIMError(f"Baseline file does not exist: '{path}'")
    if not is_file:
        raise FIMError(f"Baseline path is not a regular file: '{path}'")

    try:
        raw_text = target.read_text(encoding="utf-8")
    except OSError as exc:
        raise FIMError(f"Unable to read baseline file '{path}': {exc}") from exc
    except UnicodeDecodeError as exc:
        raise FIMError(f"Baseline file '{path}' is not valid UTF-8: {exc}") from exc

    try:
        parsed = json.loads(raw_text)
    except json.JSONDecodeError as exc:
        raise FIMError(f"Invalid JSON in baseline file '{path}': {exc}") from exc

    return Baseline.from_dict(parsed)


def compare_records(
    baseline_files: dict[str, FileRecord],
    current_files: dict[str, FileRecord],
    *,
    root_path: str,
    baseline_path: str,
    algorithm: str = HASH_ALGORITHM,
) -> CheckResult:
    """Compare baseline file records against freshly scanned filesystem records."""
    baseline_keys = set(baseline_files)
    current_keys = set(current_files)

    added = sorted(current_keys - baseline_keys)
    deleted = sorted(baseline_keys - current_keys)

    modified: list[ModifiedFile] = []
    unchanged = 0

    for rel_path in sorted(baseline_keys & current_keys):
        expected = baseline_files[rel_path]
        actual = current_files[rel_path]
        if expected.sha256 != actual.sha256:
            modified.append(
                ModifiedFile(
                    path=rel_path,
                    expected_sha256=expected.sha256,
                    actual_sha256=actual.sha256,
                    expected_size=expected.size,
                    actual_size=actual.size,
                )
            )
        else:
            unchanged += 1

    return CheckResult(
        root_path=root_path,
        baseline_path=baseline_path,
        checked_at=utc_now_iso(),
        algorithm=algorithm,
        added=added,
        deleted=deleted,
        modified=modified,
        unchanged=unchanged,
        total_baseline=len(baseline_files),
        total_current=len(current_files),
    )


def init_baseline(
    directory: str | Path,
    baseline_path: str | Path,
    exclude_patterns: Sequence[str] | None = None,
) -> tuple[Baseline, Path]:
    """Scan ``directory`` and write a new baseline JSON file."""
    norm_patterns = normalize_patterns(exclude_patterns)
    root_resolved, files = scan_directory(
        directory,
        exclude_patterns=norm_patterns,
        baseline_path=baseline_path,
    )
    baseline = Baseline(
        schema_version=SCHEMA_VERSION,
        created_at=utc_now_iso(),
        root_path=str(root_resolved),
        algorithm=HASH_ALGORITHM,
        exclude_patterns=norm_patterns,
        files=files,
    )
    saved_path = save_baseline(baseline, baseline_path)
    return baseline, saved_path


def check_directory(
    directory: str | Path,
    baseline_path: str | Path,
    exclude_patterns: Sequence[str] | None = None,
) -> CheckResult:
    """Compare ``directory`` against an existing baseline JSON file.

    Baseline exclusions and check-time ``--exclude`` patterns are merged and applied
    consistently to both the current scan and the baseline record set so excluded
    files do not trigger false drift.
    """
    baseline = load_baseline(baseline_path)
    cli_patterns = normalize_patterns(exclude_patterns)
    effective_patterns = normalize_patterns([*baseline.exclude_patterns, *cli_patterns])

    root_resolved, current_files = scan_directory(
        directory,
        exclude_patterns=effective_patterns,
        baseline_path=baseline_path,
    )

    if effective_patterns:
        expected_files = {
            rel_path: record
            for rel_path, record in baseline.files.items()
            if not is_excluded(rel_path, effective_patterns)
        }
    else:
        expected_files = baseline.files

    return compare_records(
        expected_files,
        current_files,
        root_path=str(root_resolved),
        baseline_path=_resolve_baseline_path(baseline_path),
        algorithm=baseline.algorithm,
    )


def update_baseline(
    directory: str | Path,
    baseline_path: str | Path,
    exclude_patterns: Sequence[str] | None = None,
) -> tuple[Baseline, CheckResult, Path]:
    """Refresh an existing baseline after authorized filesystem changes."""
    existing = load_baseline(baseline_path)
    effective_patterns = normalize_patterns([*existing.exclude_patterns, *(exclude_patterns or [])])

    root_resolved, current_files = scan_directory(
        directory,
        exclude_patterns=effective_patterns,
        baseline_path=baseline_path,
    )

    resolved_baseline_str = _resolve_baseline_path(baseline_path)
    diff_result = compare_records(
        existing.files,
        current_files,
        root_path=str(root_resolved),
        baseline_path=resolved_baseline_str,
        algorithm=existing.algorithm,
    )

    updated = Baseline(
        schema_version=SCHEMA_VERSION,
        created_at=existing.created_at,
        updated_at=utc_now_iso(),
        root_path=str(root_resolved),
        algorithm=HASH_ALGORITHM,
        exclude_patterns=effective_patterns,
        files=current_files,
    )
    saved_path = save_baseline(updated, baseline_path)
    return updated, diff_result, saved_path
