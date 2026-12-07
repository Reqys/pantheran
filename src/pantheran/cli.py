"""Command line interface: ``pantheran scan <domain>`` and ``pantheran modules``."""

from __future__ import annotations

import argparse
import re
import sys
from urllib.parse import urlsplit

from pantheran import __version__
from pantheran.core.models import ScanContext
from pantheran.core.runner import run_scan
from pantheran.modules import MODULES, load_modules
from pantheran.output.console import ConsoleReporter, use_color
from pantheran.output.jsonout import append_jsonl, build_report, write_report

DOMAIN_RE = re.compile(r"^(?=.{1,253}$)([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$")


def normalize_domain(value: str) -> str:
    """Accept 'Example.com', 'https://example.com/path' or 'example.com.'."""
    value = value.strip().lower()
    if "://" in value:
        value = urlsplit(value).hostname or ""
    value = value.split("/")[0].split(":")[0].rstrip(".")
    try:
        value = value.encode("idna").decode("ascii")
    except UnicodeError:
        pass
    if not DOMAIN_RE.match(value):
        raise argparse.ArgumentTypeError(f"not a valid domain: {value!r}")
    return value


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="pantheran",
        description="Attack surface recon that tells you what to look at first.",
    )
    parser.add_argument("--version", action="version", version=f"pantheran {__version__}")
    sub = parser.add_subparsers(dest="command", required=True)

    scan = sub.add_parser("scan", help="scan a domain")
    scan.add_argument("domain", type=normalize_domain, help="target domain, e.g. example.com")
    scan.add_argument(
        "-m", "--modules",
        help="comma-separated modules to run (default: all passive). See 'pantheran modules'.",
    )
    scan.add_argument("--json", metavar="PATH", help="write the full report as JSON")
    scan.add_argument("--jsonl", metavar="PATH", help="append one JSON line per finding (for SIEMs)")
    scan.add_argument("--no-color", action="store_true", help="disable colored output")
    scan.add_argument("-q", "--quiet", action="store_true", help="hide module progress")

    sub.add_parser("modules", help="list available modules")
    return parser


def cmd_modules() -> int:
    for name, cls in MODULES.items():
        kind = "passive" if cls.passive else "ACTIVE"
        print(f"{name:<12} {kind:<8} {cls.description}")
    return 0


def cmd_scan(args: argparse.Namespace) -> int:
    names = [n.strip() for n in args.modules.split(",") if n.strip()] if args.modules else None
    try:
        modules = load_modules(names)
    except ValueError as exc:
        print(f"pantheran: {exc}", file=sys.stderr)
        return 2

    reporter = ConsoleReporter(color=use_color(sys.stdout, args.no_color), quiet=args.quiet)
    ctx = ScanContext(domain=args.domain)
    findings = run_scan(ctx, modules, on_event=reporter.on_event)
    reporter.report(ctx, findings)

    if args.json:
        write_report(args.json, build_report(ctx, findings, [m.name for m in modules]))
    if args.jsonl:
        append_jsonl(args.jsonl, findings)

    # Every module failed: nothing useful was produced.
    return 1 if len(ctx.errors) == len(modules) else 0


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    if args.command == "modules":
        return cmd_modules()
    return cmd_scan(args)


if __name__ == "__main__":
    sys.exit(main())
