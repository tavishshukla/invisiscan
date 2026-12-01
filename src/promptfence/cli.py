"""Command-line interface for PromptFence."""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

from .detector import scan_text
from .redaction import redact_text
from .report import format_json_report, format_text_report


def _read_input(path: str) -> str:
    if path == "-":
        return sys.stdin.read()
    return Path(path).read_text(encoding="utf-8")


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="promptfence",
        description="Scan text locally for likely secrets and personal information.",
    )
    subparsers = parser.add_subparsers(dest="command", required=True)
    scan_parser = subparsers.add_parser("scan", help="scan a text file or standard input")
    scan_parser.add_argument("source", help="path to a UTF-8 text file, or - for stdin")
    scan_parser.add_argument("--json", action="store_true", help="print a JSON report")
    scan_parser.add_argument("--redact-to", metavar="PATH",
                             help="write a redacted copy to this separate file")
    scan_parser.add_argument(
        "--engine",
        choices=("promptfence", "combined"),
        default="promptfence",
        help="use PromptFence rules alone or combine them with the optional SecretShield engine",
    )
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)

    source_path = None if args.source == "-" else Path(args.source)
    destination = Path(args.redact_to) if args.redact_to else None
    if source_path is not None and destination is not None:
        try:
            if source_path.resolve() == destination.resolve():
                print("PromptFence: redacted output must not overwrite the source file.",
                      file=sys.stderr)
                return 2
        except OSError as error:
            print(f"PromptFence: could not compare input/output paths: {error}",
                  file=sys.stderr)
            return 2

    try:
        original = _read_input(args.source)
    except (OSError, UnicodeError) as error:
        print(f"PromptFence: could not read input: {error}", file=sys.stderr)
        return 2

    if args.engine == "combined":
        from .secretshield_adapter import (
            SecretShieldBackendError,
            SecretShieldUnavailable,
            scan_combined,
        )
        try:
            findings = scan_combined(original)
        except (SecretShieldUnavailable, SecretShieldBackendError) as error:
            print(f"PromptFence: {error}", file=sys.stderr)
            return 2
    else:
        findings = scan_text(original)

    print(format_json_report(findings) if args.json else format_text_report(findings))

    if destination is not None:
        try:
            destination.write_text(redact_text(original, findings), encoding="utf-8")
        except OSError as error:
            print(f"PromptFence: could not write redacted file: {error}", file=sys.stderr)
            return 2
        print(f"\nRedacted copy written to: {destination}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
