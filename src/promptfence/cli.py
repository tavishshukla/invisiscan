"""Command-line interface for PromptFence."""

from __future__ import annotations

import argparse
import os
import sys
import tempfile
from pathlib import Path

from .config import ConfigurationError, load_config
from .detector import scan_text
from .git_scan import scan_staged_changes
from .redaction import redact_text
from .report import format_json_report, format_sarif_report, format_text_report
from .scanner import DEFAULT_MAX_FILE_BYTES, ScanResult, read_text_file, scan_path
from .secretshield_adapter import SecretShieldBackendError, SecretShieldUnavailable, scan_combined


def _positive_int(value: str) -> int:
    try:
        parsed = int(value)
    except ValueError as error:
        raise argparse.ArgumentTypeError("must be an integer") from error
    if parsed < 1 or parsed > 50 * 1024 * 1024:
        raise argparse.ArgumentTypeError("must be between 1 and 52428800")
    return parsed


def _read_stdin(max_bytes: int) -> str:
    binary_stream = getattr(sys.stdin, "buffer", None)
    if binary_stream is not None:
        data = binary_stream.read(max_bytes + 1)
        if len(data) > max_bytes:
            raise ValueError(f"standard input exceeds the {max_bytes}-byte limit")
        if b"\x00" in data[:8192]:
            raise ValueError("standard input looks like binary data")
        try:
            return data.decode("utf-8-sig")
        except UnicodeDecodeError as error:
            raise ValueError("standard input is not valid UTF-8") from error

    text = sys.stdin.read(max_bytes + 1)
    if len(text.encode("utf-8")) > max_bytes:
        raise ValueError(f"standard input exceeds the {max_bytes}-byte limit")
    if "\x00" in text[:8192]:
        raise ValueError("standard input looks like binary data")
    return text


def _scan_source_text(text: str, source: str, engine: str, config: dict[str, object] | None):
    if engine == "combined":
        return scan_combined(text, config=config, source_path=source)
    return scan_text(text, config=config, source=source)


def _same_file(source: Path | None, destination: Path) -> bool:
    if source is None:
        return False
    try:
        if source.resolve() == destination.resolve():
            return True
        return source.exists() and destination.exists() and os.path.samefile(source, destination)
    except OSError:
        return True


def _write_redacted(destination: Path, text: str, overwrite: bool) -> None:
    if destination.is_symlink():
        raise ValueError("redacted output must not be a symlink")
    if not destination.parent.exists() or not destination.parent.is_dir():
        raise ValueError("redacted output directory does not exist")
    if not overwrite:
        try:
            with destination.open("x", encoding="utf-8", newline="") as handle:
                handle.write(text)
            return
        except FileExistsError as error:
            raise ValueError("redacted output already exists; choose another path or pass --overwrite") from error
        except OSError as error:
            raise ValueError("redacted output could not be written") from error

    temporary_name = None
    try:
        with tempfile.NamedTemporaryFile(
            mode="w", encoding="utf-8", newline="",
            prefix=".promptfence-", suffix=".tmp",
            dir=destination.parent, delete=False,
        ) as handle:
            temporary_name = handle.name
            handle.write(text)
        os.replace(temporary_name, destination)
    except OSError as error:
        if temporary_name:
            try:
                os.unlink(temporary_name)
            except OSError:
                pass
        raise ValueError("redacted output could not be written") from error


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="promptfence",
        description="Scan text locally for likely secrets and personal information.",
    )
    subparsers = parser.add_subparsers(dest="command", required=True)
    scan_parser = subparsers.add_parser("scan", help="scan a text file, directory, or standard input")
    scan_parser.add_argument("source", help="path to a UTF-8 text file or directory, or - for stdin")
    scan_parser.add_argument("--json", action="store_true", help="print a JSON report")
    scan_parser.add_argument("--sarif", action="store_true", help="print a SARIF 2.1.0 report")
    scan_parser.add_argument("--redact-to", metavar="PATH", help="write a redacted copy (file/stdin only)")
    scan_parser.add_argument("--overwrite", action="store_true", help="allow replacing an existing redacted output file")
    scan_parser.add_argument(
        "--engine", choices=("promptfence", "combined"), default=None,
        help="select the built-in or optional combined detector (config/default if omitted)",
    )
    scan_parser.add_argument("--config", metavar="PATH", help="load a validated JSON configuration file")
    scan_parser.add_argument("--recursive", action="store_true", help="scan supported files recursively in a directory")
    scan_parser.add_argument("--exclude", action="append", default=[], metavar="GLOB", help="exclude a relative path matching this glob (repeatable)")
    scan_parser.add_argument(
        "--max-file-bytes", type=_positive_int, default=DEFAULT_MAX_FILE_BYTES,
        help="maximum input size per file (default: 5242880; max: 52428800)",
    )
    scan_parser.add_argument("--fail-on-findings", action="store_true", help="return exit code 1 when findings are present")

    git_parser = subparsers.add_parser("scan-git", help="scan added and modified files staged in a Git repository")
    git_parser.add_argument("repository", nargs="?", default=".", help="path inside the Git repository (default: current directory)")
    git_parser.add_argument("--json", action="store_true", help="print a JSON report")
    git_parser.add_argument("--sarif", action="store_true", help="print a SARIF 2.1.0 report")
    git_parser.add_argument("--config", metavar="PATH", help="load a validated JSON configuration file")
    git_parser.add_argument(
        "--max-file-bytes", type=_positive_int, default=DEFAULT_MAX_FILE_BYTES,
        help="maximum staged input size per file (default: 5242880; max: 52428800)",
    )
    git_parser.add_argument("--fail-on-findings", action="store_true", help="return exit code 1 when findings are present")
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    if args.json and args.sarif:
        parser.error("--json and --sarif cannot be used together")

    if args.command == "scan-git":
        try:
            config = load_config(args.config) if args.config else None
        except ConfigurationError as error:
            print(f"PromptFence: invalid configuration: {error}", file=sys.stderr)
            return 2
        result = scan_staged_changes(
            args.repository, config=config, max_file_bytes=args.max_file_bytes,
        )
        findings = result.findings
        scan_summary = {
            "files_scanned": result.files_scanned,
            "files_skipped": result.files_skipped,
            "issues": [{"path": issue.path, "reason": issue.reason} for issue in result.issues],
        }
        if args.sarif:
            output = format_sarif_report(findings)
        elif args.json:
            output = format_json_report(findings, scan_summary)
        else:
            output = format_text_report(findings, scan_summary)
        print(output)
        if result.issues:
            return 2
        if args.fail_on_findings and findings:
            return 1
        return 0

    try:
        config = load_config(args.config) if args.config else None
    except ConfigurationError as error:
        print(f"PromptFence: invalid configuration: {error}", file=sys.stderr)
        return 2
    configured_engine = config.get("engine") if config else None
    engine = args.engine or configured_engine or "promptfence"

    source_path = None if args.source == "-" else Path(args.source)
    destination = Path(args.redact_to) if args.redact_to else None
    if destination is not None and source_path is not None and source_path.is_dir():
        print("PromptFence: --redact-to currently supports a single file or stdin, not a directory.", file=sys.stderr)
        return 2
    if destination is not None and _same_file(source_path, destination):
        print("PromptFence: redacted output must not overwrite the source file.", file=sys.stderr)
        return 2
    if args.overwrite and destination is None:
        parser.error("--overwrite requires --redact-to")

    original: str | None = None
    if args.source == "-":
        try:
            original = _read_stdin(args.max_file_bytes)
            findings = _scan_source_text(original, "<stdin>", engine, config)
        except (OSError, UnicodeError, ValueError, SecretShieldUnavailable, SecretShieldBackendError) as error:
            print(f"PromptFence: input or detection failed: {error}", file=sys.stderr)
            return 2
        result = ScanResult(findings=findings, files_scanned=1)
    elif destination is not None and source_path is not None and source_path.is_file():
        try:
            original = read_text_file(source_path, args.max_file_bytes)
            findings = _scan_source_text(original, str(source_path), engine, config)
        except (OSError, UnicodeError, ValueError, SecretShieldUnavailable, SecretShieldBackendError) as error:
            print(f"PromptFence: input or detection failed: {error}", file=sys.stderr)
            return 2
        result = ScanResult(findings=findings, files_scanned=1)
    else:
        result = scan_path(
            source_path, engine=engine, config=config, recursive=args.recursive,
            excludes=tuple(args.exclude), max_file_bytes=args.max_file_bytes,
        )
        findings = result.findings

    scan_summary = {
        "files_scanned": result.files_scanned,
        "files_skipped": result.files_skipped,
        "issues": [{"path": issue.path, "reason": issue.reason} for issue in result.issues],
    }
    if args.sarif:
        output = format_sarif_report(findings)
    elif args.json:
        output = format_json_report(findings, scan_summary)
    else:
        output = format_text_report(findings, scan_summary)
    print(output)

    if destination is not None:
        if result.issues:
            print("PromptFence: redaction skipped because the scan was incomplete.", file=sys.stderr)
            return 2
        if original is None:
            print("PromptFence: redacted source text is unavailable.", file=sys.stderr)
            return 2
        try:
            _write_redacted(destination, redact_text(original, findings), args.overwrite)
        except ValueError as error:
            print(f"PromptFence: {error}", file=sys.stderr)
            return 2
        confirmation_stream = sys.stderr if args.json or args.sarif else sys.stdout
        print(f"\nRedacted copy written to: {destination}", file=confirmation_stream)

    if result.issues:
        return 2
    if args.fail_on_findings and findings:
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
