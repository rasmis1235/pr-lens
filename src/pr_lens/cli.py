"""Command-line interface for pr-lens."""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

from pr_lens import __version__
from pr_lens.analyzer import RISK_ORDER, analyze_unified_diff
from pr_lens.formatters import format_json, format_markdown, format_text
from pr_lens.git_io import read_git_diff, read_patch_file


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="pr-lens",
        description="Zero-LLM deterministic git diff summarizer and risky-change PR checklist generator.",
    )
    parser.add_argument(
        "base_ref",
        nargs="?",
        default="HEAD",
        help="Git ref to diff working tree against (default: HEAD).",
    )
    parser.add_argument(
        "--cwd",
        default=".",
        help="Git repository directory (default: current directory).",
    )
    parser.add_argument(
        "--diff-file",
        default=None,
        help="Analyze an existing unified diff patch file instead of invoking git.",
    )
    parser.add_argument(
        "--format",
        choices=("text", "markdown", "json"),
        default="text",
        help="Output format (default: text).",
    )
    parser.add_argument(
        "--fail-on",
        choices=("low", "medium", "high"),
        default=None,
        help="Exit with code 1 when highest detected risk is >= this threshold.",
    )
    parser.add_argument(
        "--version",
        action="version",
        version=f"pr-lens {__version__}",
    )
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)

    try:
        if args.diff_file is not None:
            diff_text = read_patch_file(Path(args.diff_file))
            label = Path(args.diff_file).name
        else:
            diff_text = read_git_diff(Path(args.cwd), args.base_ref)
            label = args.base_ref
    except (FileNotFoundError, ValueError, RuntimeError) as exc:
        print(f"pr-lens error: {exc}", file=sys.stderr)
        return 2

    summary = analyze_unified_diff(diff_text, base_ref=label)
    if args.format == "markdown":
        print(format_markdown(summary))
    elif args.format == "json":
        print(format_json(summary))
    else:
        print(format_text(summary))

    if args.fail_on and RISK_ORDER[summary.highest_risk] >= RISK_ORDER[args.fail_on]:
        return 1
    return 0
