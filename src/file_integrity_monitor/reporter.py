"""Output formatting and report writing for CLI commands."""

from __future__ import annotations

import json
from pathlib import Path

from .baseline import Baseline, CheckResult
from .scanner import FIMError


def format_init_summary(baseline: Baseline, baseline_path: Path) -> str:
    """Format a concise summary after baseline initialization."""
    lines = [
        f"Baseline initialized: {baseline_path}",
        f"Root directory : {baseline.root_path}",
        f"Algorithm      : {baseline.algorithm}",
        f"Files recorded : {len(baseline.files)}",
    ]
    if baseline.exclude_patterns:
        lines.append(f"Exclusions     : {', '.join(baseline.exclude_patterns)}")
    return "\n".join(lines)


def format_update_summary(
    baseline: Baseline,
    diff: CheckResult,
    baseline_path: Path,
) -> str:
    """Format a concise summary after updating an existing baseline."""
    lines = [
        f"Baseline updated: {baseline_path}",
        f"Root directory : {baseline.root_path}",
        (
            f"Changes        : added={len(diff.added)}, deleted={len(diff.deleted)}, "
            f"modified={len(diff.modified)}, unchanged={diff.unchanged}"
        ),
        f"Total files    : {len(baseline.files)}",
    ]
    if baseline.exclude_patterns:
        lines.append(f"Exclusions     : {', '.join(baseline.exclude_patterns)}")
    return "\n".join(lines)


def format_check_text(result: CheckResult) -> str:
    """Format a CheckResult as a human-readable text report."""
    header = (
        "ALERT: File integrity changes detected."
        if result.has_changes
        else "OK: No file integrity changes detected."
    )
    lines = [
        header,
        f"Root directory : {result.root_path}",
        f"Baseline file  : {result.baseline_path}",
        f"Checked at     : {result.checked_at}",
        (
            f"Summary        : added={len(result.added)}, deleted={len(result.deleted)}, "
            f"modified={len(result.modified)}, unchanged={result.unchanged}"
        ),
    ]

    if result.added:
        lines.append("")
        lines.append(f"Added files ({len(result.added)}):")
        for rel_path in result.added:
            lines.append(f"  + {rel_path}")

    if result.deleted:
        lines.append("")
        lines.append(f"Deleted files ({len(result.deleted)}):")
        for rel_path in result.deleted:
            lines.append(f"  - {rel_path}")

    if result.modified:
        lines.append("")
        lines.append(f"Modified files ({len(result.modified)}):")
        for item in result.modified:
            lines.append(f"  ~ {item.path}")
            lines.append(f"      expected sha256: {item.expected_sha256}")
            lines.append(f"      actual   sha256: {item.actual_sha256}")

    return "\n".join(lines)


def format_check_json(result: CheckResult) -> str:
    """Format a CheckResult as pretty-printed JSON."""
    return json.dumps(result.to_dict(), indent=2, ensure_ascii=False)


def format_check_report(result: CheckResult, output_format: str) -> str:
    """Format a CheckResult according to the requested format (``text`` or ``json``)."""
    if output_format == "json":
        return format_check_json(result)
    if output_format == "text":
        return format_check_text(result)
    raise FIMError(f"Unsupported output format: '{output_format}'")


def write_report_file(content: str, output_path: str | Path) -> Path:
    """Write formatted report content to ``output_path`` using UTF-8 encoding."""
    target = Path(output_path)
    try:
        if target.exists() and target.is_dir():
            raise FIMError(f"Output path points to a directory, not a file: '{output_path}'")
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(content + "\n", encoding="utf-8", newline="\n")
        return target.resolve()
    except FIMError:
        raise
    except OSError as exc:
        raise FIMError(f"Unable to write report file '{output_path}': {exc}") from exc
