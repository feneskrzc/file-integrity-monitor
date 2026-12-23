"""Filesystem scanning and SHA-256 streaming file hashing."""

from __future__ import annotations

import fnmatch
import hashlib
import os
from dataclasses import dataclass
from pathlib import Path
from typing import Iterable, Sequence

CHUNK_SIZE = 65_536  # 64 KiB streaming buffer
HASH_ALGORITHM = "sha256"


class FIMError(Exception):
    """Raised when a file integrity monitoring operation fails."""


@dataclass(frozen=True, slots=True)
class FileRecord:
    """Integrity metadata recorded for a single file."""

    sha256: str
    size: int
    mtime_ns: int

    def to_dict(self) -> dict[str, str | int]:
        """Serialize record to a JSON-compatible dictionary."""
        return {
            "sha256": self.sha256,
            "size": self.size,
            "mtime_ns": self.mtime_ns,
        }

    @classmethod
    def from_dict(cls, data: object, path: str) -> FileRecord:
        """Validate and deserialize a FileRecord from parsed JSON data."""
        if not isinstance(data, dict):
            raise FIMError(f"Invalid baseline record for '{path}': expected an object.")

        sha256 = data.get("sha256")
        size = data.get("size")
        mtime_ns = data.get("mtime_ns")

        if not isinstance(sha256, str) or len(sha256) != 64:
            raise FIMError(f"Invalid 'sha256' value for '{path}' in baseline.")
        if not isinstance(size, int) or isinstance(size, bool) or size < 0:
            raise FIMError(f"Invalid 'size' value for '{path}' in baseline.")
        if not isinstance(mtime_ns, int) or isinstance(mtime_ns, bool):
            raise FIMError(f"Invalid 'mtime_ns' value for '{path}' in baseline.")

        return cls(sha256=sha256, size=size, mtime_ns=mtime_ns)


def normalize_patterns(patterns: Iterable[str] | None) -> list[str]:
    """Normalize and deduplicate exclude glob patterns while preserving order."""
    if not patterns:
        return []

    seen: set[str] = set()
    normalized: list[str] = []
    for raw in patterns:
        cleaned = raw.strip().replace("\\", "/")
        while cleaned.startswith("./"):
            cleaned = cleaned[2:]
        cleaned = cleaned.lstrip("/")
        if cleaned and cleaned not in seen:
            seen.add(cleaned)
            normalized.append(cleaned)
    return normalized


def _expand_glob_candidates(pattern: str) -> list[str]:
    """Expand leading '**/' and internal '/**/' for zero-segment glob matching."""
    candidates: list[str] = [pattern]
    seen: set[str] = {pattern}
    idx = 0
    while idx < len(candidates) and len(candidates) < 64:
        current = candidates[idx]
        idx += 1
        variants: list[str] = []
        if current.startswith("**/"):
            variants.append(current[3:])
        pos = current.find("/**/")
        while pos != -1:
            variants.append(current[:pos] + "/" + current[pos + 4 :])
            pos = current.find("/**/", pos + 1)
        for variant in variants:
            if variant and variant not in seen and len(candidates) < 64:
                seen.add(variant)
                candidates.append(variant)
    return candidates


def is_excluded(rel_posix: str, patterns: Sequence[str]) -> bool:
    """Return True if a normalized relative POSIX path matches any exclude pattern."""
    if not patterns:
        return False

    parts = rel_posix.split("/")
    for pattern in patterns:
        trimmed = pattern.rstrip("/")
        if not trimmed:
            continue

        for candidate in _expand_glob_candidates(trimmed):
            if fnmatch.fnmatchcase(rel_posix, candidate):
                return True

            if "/" not in candidate:
                if any(fnmatch.fnmatchcase(part, candidate) for part in parts):
                    return True
            else:
                if fnmatch.fnmatchcase(rel_posix, f"{candidate}/*"):
                    return True

    return False


def hash_file(path: Path, chunk_size: int = CHUNK_SIZE) -> str:
    """Compute the SHA-256 hex digest of a file using streaming reads."""
    digest = hashlib.sha256()
    try:
        with path.open("rb") as handle:
            while chunk := handle.read(chunk_size):
                digest.update(chunk)
    except OSError as exc:
        raise FIMError(f"Unable to read file '{path}': {exc}") from exc
    return digest.hexdigest()


def resolve_monitored_root(directory: str | Path) -> Path:
    """Validate and resolve the target directory to monitor."""
    root = Path(directory)
    try:
        exists = root.exists()
        is_dir = root.is_dir() if exists else False
    except OSError as exc:
        raise FIMError(f"Unable to access directory '{directory}': {exc}") from exc

    if not exists:
        raise FIMError(f"Directory does not exist: '{directory}'")
    if not is_dir:
        raise FIMError(f"Path is not a directory: '{directory}'")
    try:
        return root.resolve()
    except OSError as exc:
        raise FIMError(f"Unable to resolve directory '{directory}': {exc}") from exc


def _resolve_baseline_exclusion(root_resolved: Path, baseline_path: str | Path | None) -> Path | None:
    """Return the resolved baseline path if it resides inside ``root_resolved``."""
    if baseline_path is None:
        return None
    try:
        resolved_baseline = Path(baseline_path).resolve()
        resolved_baseline.relative_to(root_resolved)
    except ValueError:
        return None
    except OSError:
        return None
    return resolved_baseline


def scan_directory(
    directory: str | Path,
    exclude_patterns: Sequence[str] | None = None,
    baseline_path: str | Path | None = None,
) -> tuple[Path, dict[str, FileRecord]]:
    """Recursively scan ``directory`` without following symlinks and hash regular files.

    Automatically excludes ``baseline_path`` if it resides inside ``directory``.
    Returns ``(resolved_root, records)`` keyed by normalized relative POSIX paths.
    """
    root_resolved = resolve_monitored_root(directory)
    norm_patterns = normalize_patterns(exclude_patterns)
    excluded_baseline = _resolve_baseline_exclusion(root_resolved, baseline_path)

    records: dict[str, FileRecord] = {}

    def _on_walk_error(exc: OSError) -> None:
        raise FIMError(
            f"Error traversing directory '{exc.filename or root_resolved}': {exc}"
        ) from exc

    try:
        for dirpath, dirnames, filenames in os.walk(
            root_resolved,
            topdown=True,
            followlinks=False,
            onerror=_on_walk_error,
        ):
            current_dir = Path(dirpath)
            dirnames.sort()
            filenames.sort()

            kept_dirs: list[str] = []
            for dirname in dirnames:
                candidate_dir = current_dir / dirname
                rel_dir_posix = candidate_dir.relative_to(root_resolved).as_posix()
                if is_excluded(rel_dir_posix, norm_patterns):
                    continue
                try:
                    if candidate_dir.is_symlink():
                        continue
                except OSError as exc:
                    raise FIMError(f"Unable to access directory '{candidate_dir}': {exc}") from exc
                kept_dirs.append(dirname)
            dirnames[:] = kept_dirs

            for filename in filenames:
                file_path = current_dir / filename
                rel_posix = file_path.relative_to(root_resolved).as_posix()
                if is_excluded(rel_posix, norm_patterns):
                    continue

                try:
                    if file_path.is_symlink():
                        continue
                    if excluded_baseline is not None and file_path.resolve() == excluded_baseline:
                        continue
                    if not file_path.is_file():
                        continue
                except OSError as exc:
                    raise FIMError(f"Unable to access file '{file_path}': {exc}") from exc

                try:
                    stat_result = file_path.stat()
                except OSError as exc:
                    raise FIMError(f"Unable to stat file '{file_path}': {exc}") from exc

                file_hash = hash_file(file_path)
                records[rel_posix] = FileRecord(
                    sha256=file_hash,
                    size=stat_result.st_size,
                    mtime_ns=stat_result.st_mtime_ns,
                )
    except FIMError:
        raise
    except OSError as exc:
        raise FIMError(
            f"Error traversing directory '{exc.filename or root_resolved}': {exc}"
        ) from exc

    sorted_records = dict(sorted(records.items()))
    return root_resolved, sorted_records
