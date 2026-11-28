"""AspmSeeker CLI — ``aspm audit <path>``.

Exit codes: 0 = SHIP (or report written), 1 = NOT YET / score below
--fail-under, 2 = usage error (bad path, bad option).
"""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

from . import __version__
from .engine import audit, render_json, render_text

CATEGORIES = ("dependencies", "secrets", "iac", "sast")
BANNER = (
    "AspmSeeker — one-command application security posture audit.\n"
    "Authorized use only — audit only codebases you own or have permission to audit."
)


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="aspm",
        description="AspmSeeker: run a full security posture audit in one command "
                    "(dependencies, secrets, IaC, SAST-lite) and get a 0-100 score.",
        epilog="Authorized use only — audit only codebases you own or have permission to audit.",
    )
    p.add_argument("--version", action="version", version=f"AspmSeeker {__version__}")
    sub = p.add_subparsers(dest="command")

    a = sub.add_parser("audit", help="Audit a codebase directory")
    a.add_argument("path", help="Directory to audit")
    a.add_argument("--json", action="store_true", help="Print the report as JSON")
    a.add_argument("--output", "-o", help="Write the report to this file (JSON if --json, else text)")
    a.add_argument("--only", help="Comma-separated categories to run, e.g. --only secrets,iac")
    a.add_argument("--exclude", action="append", default=[],
                   help="Substring to exclude from the walk (repeatable)")
    a.add_argument("--fail-under", type=int, default=None,
                   help="Exit 1 if the posture score is below this number")
    a.add_argument("--quiet", "-q", action="store_true", help="Print only the score and verdict")
    return p


def parse_categories(raw: str | None) -> tuple[str, ...]:
    if not raw:
        return CATEGORIES
    cats = tuple(c.strip().lower() for c in raw.split(",") if c.strip())
    unknown = [c for c in cats if c not in CATEGORIES]
    if unknown:
        raise ValueError(f"unknown category: {', '.join(unknown)} (choose from {', '.join(CATEGORIES)})")
    if not cats:
        raise ValueError("no categories selected")
    return cats


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    if args.command != "audit":
        parser.print_help()
        return 2
    try:
        categories = parse_categories(args.only)
    except ValueError as exc:
        print(f"aspm: error: {exc}", file=sys.stderr)
        return 2
    root = Path(args.path)
    if not root.exists():
        print(f"aspm: error: path does not exist: {root}", file=sys.stderr)
        return 2
    if not root.is_dir():
        print(f"aspm: error: not a directory: {root}", file=sys.stderr)
        return 2
    try:
        report = audit(root, categories=categories, exclude=tuple(args.exclude))
    except (FileNotFoundError, NotADirectoryError) as exc:
        print(f"aspm: error: {exc}", file=sys.stderr)
        return 2

    if args.quiet:
        text = f"{report['score']}/100 {report['verdict']}"
    elif args.json:
        text = render_json(report)
    else:
        text = render_text(report)

    if args.output:
        Path(args.output).write_text(text + "\n", encoding="utf-8")
        print(f"Report written to {args.output}")
    else:
        print(text)

    if args.fail_under is not None and report["score"] < args.fail_under:
        return 1
    return 0 if report["verdict"] == "SHIP" else 1


if __name__ == "__main__":
    raise SystemExit(main())
