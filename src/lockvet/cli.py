"""Command-line entry point for lockvet."""

from __future__ import annotations

import argparse
import os
import sys
from datetime import datetime, timezone
from pathlib import Path
from typing import Callable, List, Optional, Sequence

from lockvet import __version__
from lockvet.analyze import aggregate, analyze
from lockvet.discovery import discover
from lockvet.models import Dependency
from lockvet.errors import LockfileError
from lockvet.osv import OsvClient, OsvError
from lockvet.parsers import parse_file
from lockvet.report import (
    render_cyclonedx,
    render_json,
    render_sarif,
    render_table,
    summarize,
    threshold_failed,
)

FAIL_ON_CHOICES = ("any", "low", "medium", "high", "critical", "never")


class CommandError(Exception):
    """A user-facing CLI failure that is not a lockfile or API problem."""


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="lockvet",
        description="Scan dependency lockfiles for known vulnerabilities using OSV.dev.",
    )
    parser.add_argument("--version", action="version", version=f"lockvet {__version__}")
    sub = parser.add_subparsers(dest="command", required=True)

    scan = sub.add_parser("scan", help="scan lockfiles and report known vulnerabilities")
    scan.add_argument("paths", nargs="*", default=["."], help="lockfile or directory to scan (default: .)")
    scan.add_argument("--format", choices=("table", "json", "sarif"), default="table", help="output format (default: table)")
    scan.add_argument("-o", "--output", metavar="FILE", help="write the report to FILE instead of stdout")
    scan.add_argument(
        "--fail-on",
        choices=FAIL_ON_CHOICES,
        default="high",
        help="exit with status 1 when a finding at or above this severity exists (default: high)",
    )
    scan.add_argument("--ignore", action="append", default=[], metavar="ID", help="ignore a vulnerability ID or alias (repeatable, comma-separated)")
    scan.add_argument("--no-color", action="store_true", help="disable ANSI colors in table output")
    scan.add_argument("--timeout", type=float, default=30.0, help="OSV API request timeout in seconds (default: 30)")

    sbom = sub.add_parser("sbom", help="emit a CycloneDX SBOM from the packages resolved in lockfiles")
    sbom.add_argument("paths", nargs="*", default=["."], help="lockfile or directory to scan (default: .)")
    sbom.add_argument("-o", "--output", metavar="FILE", help="write the SBOM to FILE instead of stdout")
    for command in (scan, sbom):
        command.add_argument(
            "--exclude", action="append", default=[], metavar="GLOB",
            help="skip matching paths before parsing (relative to each directory, repeatable)",
        )
    return parser


def _load_dependencies(paths: Sequence[str], exclude: Sequence[str]) -> List[Dependency]:
    dependencies: List[Dependency] = []
    for path, kind, source in discover(paths, exclude=exclude):
        dependencies.extend(parse_file(path, kind, source))
    return dependencies


def _write_output(text: str, output: Optional[str]) -> None:
    if not text.endswith("\n"):
        text += "\n"
    if output:
        try:
            Path(output).write_text(text, encoding="utf-8")
        except OSError as exc:
            raise CommandError(f"cannot write {output}: {exc}") from exc
        return
    sys.stdout.write(text)


def _err(message: str) -> None:
    print(message, file=sys.stderr)


def _enable_ansi() -> bool:
    if not sys.stdout.isatty():
        return False
    if os.name != "nt":
        return True
    try:
        import ctypes

        kernel32 = ctypes.windll.kernel32
        handle = kernel32.GetStdHandle(-11)
        mode = ctypes.c_uint32()
        if not kernel32.GetConsoleMode(handle, ctypes.byref(mode)):
            return False
        return bool(kernel32.SetConsoleMode(handle, mode.value | 0x0004))
    except Exception:
        return False


def _run_scan(args, client_factory: Optional[Callable[[float], OsvClient]]) -> int:
    dependencies = _load_dependencies(args.paths, args.exclude)
    factory = client_factory or (lambda timeout: OsvClient(timeout=timeout))
    client = factory(args.timeout)
    ignore = [item for chunk in args.ignore for item in chunk.split(",") if item.strip()]
    report = analyze(dependencies, client, ignore)

    if args.format == "table":
        color = not args.no_color and args.output is None and "NO_COLOR" not in os.environ and _enable_ansi()
        text = render_table(report, color=color)
    elif args.format == "json":
        text = render_json(report)
    else:
        text = render_sarif(report)

    _write_output(text, args.output)
    if args.format != "table" or args.output is not None:
        _err(f"lockvet: {summarize(report)}")
    return 1 if threshold_failed(report, args.fail_on) else 0


def _run_sbom(args) -> int:
    dependencies = _load_dependencies(args.paths, args.exclude)
    packages = aggregate(dependencies)
    timestamp = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    text = render_cyclonedx(packages, timestamp)
    _write_output(text, args.output)
    destination = f" written to {args.output}" if args.output else ""
    _err(f"lockvet: CycloneDX SBOM with {len(packages)} components{destination}")
    return 0


def main(argv: Optional[Sequence[str]] = None, client_factory: Optional[Callable[[float], OsvClient]] = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    try:
        if args.command == "scan":
            return _run_scan(args, client_factory)
        if args.command == "sbom":
            return _run_sbom(args)
    except (LockfileError, OsvError, CommandError) as exc:
        _err(f"lockvet: error: {exc}")
        return 2
    except KeyboardInterrupt:
        return 130
    except BrokenPipeError:
        return 0
    return 2


if __name__ == "__main__":  # pragma: no cover
    sys.exit(main())
