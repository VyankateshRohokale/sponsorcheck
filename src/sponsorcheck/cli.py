"""Command line: sponsorcheck PATH [--lintian FILE] [--json]."""

from __future__ import annotations

import argparse
import sys
from pathlib import Path
from typing import Sequence

from . import __version__
from .report import review, to_json, to_markdown
from .source import SourceError, load


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="sponsorcheck",
        description="Preflight review of a Debian source package. "
        "Offline and deterministic: fixed rules, no network, no AI.",
    )
    parser.add_argument("path", help="source directory (with debian/) or a .dsc file")
    parser.add_argument("--lintian", metavar="FILE",
                        help="a saved lintian output to group and include")
    parser.add_argument("--json", action="store_true", help="JSON instead of Markdown")
    parser.add_argument("--version", action="version", version=__version__)
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    try:
        source = load(args.path)
        text = None
        if args.lintian:
            text = Path(args.lintian).read_text(encoding="utf-8", errors="replace")
    except (SourceError, OSError) as error:
        print(f"sponsorcheck: {error}", file=sys.stderr)
        return 2
    result = review(source, text, args.lintian or "")
    sys.stdout.write(to_json(result) if args.json else to_markdown(result))
    return result.exit_code
