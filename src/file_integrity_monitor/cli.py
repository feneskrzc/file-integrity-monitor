"""Command-line interface for the File Integrity Monitor (fim)."""

from __future__ import annotations

import argparse
import sys
from typing import Sequence

from . import __version__
from .baseline import check_directory, init_baseline, update_baseline
from .reporter import (
    format_check_report,
    format_init_summary,
    format_update_summary,
    write_report_file,
)
from .scanner import FIMError

EXIT_OK = 0
EXIT_CHANGES = 1
EXIT_ERROR = 2


def build_parser() -> argparse.ArgumentParser:
    """Build the top-level argument parser and subcommands."""
    parser = argparse.ArgumentParser(
        prog="fim",
        description="File Integrity Monitor — SHA-256 baseline creation and drift detection.",
    )
    parser.add_argument(
        "--version",
        action="version",
        version=f"%(prog)s {__version__}",
    )

    subparsers = parser.add_subparsers(dest="command", required=True, metavar="COMMAND")

    # init
    init_parser = subparsers.add_parser(
        "init",
        help="Scan a directory and create a new SHA-256 baseline file.",
    )
    init_parser.add_argument(
        "directory",
        help="Target directory to monitor recursively.",
    )
    init_parser.add_argument(
        "--baseline",
        required=True,
        metavar="FILE",
        help="Path where the baseline JSON file will be written.",
    )
    init_parser.add_argument(
        "--exclude",
        action="append",
        default=[],
        metavar="GLOB",
        help="Glob pattern to exclude (repeatable).",
    )

    # check
    check_parser = subparsers.add_parser(
        "check",
        help="Compare a directory against an existing baseline file.",
    )
    check_parser.add_argument(
        "directory",
        help="Target directory to verify.",
    )
    check_parser.add_argument(
        "--baseline",
        required=True,
        metavar="FILE",
        help="Path to the baseline JSON file.",
    )
    check_parser.add_argument(
        "--exclude",
        action="append",
        default=[],
        metavar="GLOB",
        help="Additional glob pattern to exclude (repeatable).",
    )
    check_parser.add_argument(
        "--format",
        choices=("text", "json"),
        default="text",
        dest="output_format",
        help="Report output format (default: text).",
    )
    check_parser.add_argument(
        "--output",
        metavar="FILE",
        help="Optional file path to write the report instead of stdout.",
    )

    # update
    update_parser = subparsers.add_parser(
        "update",
        help="Update an existing baseline file after authorized changes.",
    )
    update_parser.add_argument(
        "directory",
        help="Target directory to re-scan.",
    )
    update_parser.add_argument(
        "--baseline",
        required=True,
        metavar="FILE",
        help="Path to the existing baseline JSON file to update.",
    )
    update_parser.add_argument(
        "--exclude",
        action="append",
        default=[],
        metavar="GLOB",
        help="Additional glob pattern to exclude and store in baseline (repeatable).",
    )

    return parser


def main(argv: Sequence[str] | None = None) -> int:
    """Run the CLI and return a POSIX exit code (0=ok, 1=changes, 2=error)."""
    parser = build_parser()
    args = parser.parse_args(argv)

    try:
        if args.command == "init":
            baseline, saved_path = init_baseline(
                args.directory,
                args.baseline,
                exclude_patterns=args.exclude,
            )
            print(format_init_summary(baseline, saved_path))
            return EXIT_OK

        if args.command == "check":
            result = check_directory(
                args.directory,
                args.baseline,
                exclude_patterns=args.exclude,
            )
            report = format_check_report(result, args.output_format)
            if args.output:
                written = write_report_file(report, args.output)
                print(f"Report written to: {written}", file=sys.stderr)
            else:
                print(report)
            return EXIT_CHANGES if result.has_changes else EXIT_OK

        if args.command == "update":
            updated, diff, saved_path = update_baseline(
                args.directory,
                args.baseline,
                exclude_patterns=args.exclude,
            )
            print(format_update_summary(updated, diff, saved_path))
            return EXIT_OK

        raise FIMError(f"Unknown command: {args.command!r}")

    except FIMError as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return EXIT_ERROR
    except OSError as exc:
        print(f"Error: Filesystem operation failed: {exc}", file=sys.stderr)
        return EXIT_ERROR
    except KeyboardInterrupt:
        print("Error: Operation cancelled by user.", file=sys.stderr)
        return EXIT_ERROR


if __name__ == "__main__":
    sys.exit(main())
