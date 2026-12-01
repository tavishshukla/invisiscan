"""Bounded file and directory scanning adapters."""

from __future__ import annotations

from dataclasses import dataclass, field
import fnmatch
import os
from pathlib import Path

from .detector import Finding, scan_text


DEFAULT_MAX_FILE_BYTES = 5 * 1024 * 1024
MAX_DIRECTORY_ENTRIES = 5000
SUPPORTED_SUFFIXES = {
    ".txt", ".log", ".json", ".jsonl", ".yaml", ".yml", ".toml", ".ini",
    ".cfg", ".conf", ".env", ".py", ".js", ".jsx", ".ts", ".tsx", ".java",
    ".go", ".rs", ".md", ".rst", ".xml", ".html", ".css", ".sh", ".ps1",
    ".bat", ".cmd", ".sql", ".properties", ".gradle", ".tf", ".hcl",
}
SUPPORTED_NAMES = {
    ".env", ".env.local", ".env.example", "dockerfile", "makefile",
    "procfile", "requirements.txt", "pyproject.toml", "gemfile",
}
DEFAULT_EXCLUDED_DIRS = {
    ".git", ".hg", ".svn", ".venv", "venv", "env", "node_modules",
    "__pycache__", ".mypy_cache", ".pytest_cache", ".tox", "dist", "build",
}


@dataclass(frozen=True)
class ScanIssue:
    path: str
    reason: str


@dataclass
class ScanResult:
    findings: list[Finding] = field(default_factory=list)
    files_scanned: int = 0
    files_skipped: int = 0
    issues: list[ScanIssue] = field(default_factory=list)


def read_text_file(path: Path, max_bytes: int = DEFAULT_MAX_FILE_BYTES) -> str:
    """Read one bounded UTF-8 file and reject common binary-file markers."""
    if path.is_symlink():
        raise ValueError("symlink files are skipped")
    if max_bytes < 1:
        raise ValueError("file size limit must be positive")
    try:
        with path.open("rb") as handle:
            data = handle.read(max_bytes + 1)
    except OSError as error:
        raise ValueError("file could not be read") from error
    if len(data) > max_bytes:
        raise ValueError(f"file exceeds the {max_bytes}-byte limit")
    if b"\x00" in data[:8192]:
        raise ValueError("binary-looking file is skipped")
    try:
        return data.decode("utf-8-sig")
    except UnicodeDecodeError as error:
        raise ValueError("file is not valid UTF-8") from error


def _is_supported(path: Path, configured_types: list[str] | None = None) -> bool:
    if configured_types is not None:
        accepted = set(configured_types)
        return path.name.lower() in accepted or path.suffix.lower() in accepted
    return path.name.lower() in SUPPORTED_NAMES or path.suffix.lower() in SUPPORTED_SUFFIXES


def _excluded(relative_path: str, patterns: tuple[str, ...]) -> bool:
    return any(fnmatch.fnmatchcase(relative_path, pattern) for pattern in patterns)


def _scan_text(text: str, source: str, engine: str, config: dict[str, object] | None) -> list[Finding]:
    if engine == "promptfence":
        return scan_text(text, config=config, source=source)
    if engine == "combined":
        from .secretshield_adapter import scan_combined
        return scan_combined(text, config=config, source_path=source)
    raise ValueError("unsupported detection engine")


def _directory_candidates(
    root: Path,
    *,
    recursive: bool,
    excludes: tuple[str, ...],
    configured_types: list[str] | None,
    result: ScanResult,
) -> list[tuple[Path, str]]:
    """Enumerate at most MAX_DIRECTORY_ENTRIES entries without following symlinks."""
    candidates: list[tuple[Path, str]] = []
    pending: list[tuple[Path, str]] = [(root, "")]
    visited = 0
    limit_reached = False

    while pending and not limit_reached:
        directory, relative_directory = pending.pop()
        entries = []
        try:
            with os.scandir(directory) as iterator:
                for entry in iterator:
                    visited += 1
                    if visited > MAX_DIRECTORY_ENTRIES:
                        result.issues.append(ScanIssue(
                            str(root),
                            f"directory entry limit ({MAX_DIRECTORY_ENTRIES}) reached; scan is incomplete",
                        ))
                        limit_reached = True
                        break
                    entries.append(entry)
        except OSError:
            display_path = relative_directory or str(root)
            result.issues.append(ScanIssue(display_path, "directory could not be listed"))
            continue

        entries.sort(key=lambda entry: entry.name.lower())
        child_directories: list[tuple[Path, str]] = []
        for entry in entries:
            relative = f"{relative_directory}/{entry.name}" if relative_directory else entry.name
            try:
                if entry.is_symlink():
                    result.files_skipped += 1
                elif entry.is_dir(follow_symlinks=False):
                    if (
                        recursive
                        and entry.name.lower() not in DEFAULT_EXCLUDED_DIRS
                        and not _excluded(relative, excludes)
                    ):
                        child_directories.append((Path(entry.path), relative))
                elif entry.is_file(follow_symlinks=False):
                    file_path = Path(entry.path)
                    if _excluded(relative, excludes) or not _is_supported(file_path, configured_types):
                        result.files_skipped += 1
                    else:
                        candidates.append((file_path, relative))
            except OSError:
                result.files_skipped += 1
                result.issues.append(ScanIssue(relative, "directory entry could not be inspected"))

        for child in reversed(child_directories):
            pending.append(child)

    return candidates


def scan_path(
    path: str | Path,
    *,
    engine: str = "promptfence",
    config: dict[str, object] | None = None,
    recursive: bool = False,
    excludes: tuple[str, ...] = (),
    max_file_bytes: int = DEFAULT_MAX_FILE_BYTES,
) -> ScanResult:
    """Scan a single file or a directory without following symlinks."""
    target = Path(path)
    result = ScanResult()
    if max_file_bytes < 1 or max_file_bytes > 50 * 1024 * 1024:
        result.issues.append(ScanIssue(str(target), "file size limit must be between 1 byte and 50 MiB"))
        return result
    configured_types = config.get("file_types") if isinstance(config, dict) else None
    if configured_types is not None and (
        not isinstance(configured_types, list)
        or any(not isinstance(entry, str) for entry in configured_types)
    ):
        result.issues.append(ScanIssue(str(target), "invalid configured file types"))
        return result

    if target.is_symlink():
        result.files_skipped = 1
        result.issues.append(ScanIssue(str(target), "symlink input is not followed"))
        return result

    if target.is_file():
        candidates = [(target, str(target))]
    elif target.is_dir():
        candidates = _directory_candidates(
            target, recursive=recursive, excludes=tuple(excludes),
            configured_types=configured_types, result=result,
        )
    else:
        result.issues.append(ScanIssue(str(target), "input path does not exist or is not a regular file/directory"))
        return result

    for file_path, display_path in candidates:
        try:
            text = read_text_file(file_path, max_file_bytes)
            relative_source = display_path.replace(os.sep, "/")
            findings = _scan_text(text, relative_source, engine, config)
        except (OSError, ValueError) as error:
            result.files_skipped += 1
            result.issues.append(ScanIssue(display_path, str(error)))
            continue
        except RuntimeError:
            result.files_skipped += 1
            result.issues.append(ScanIssue(display_path, "detection engine failed; this file was not reported clean"))
            continue
        result.files_scanned += 1
        result.findings.extend(findings)

    if target.is_dir() and not candidates and not result.issues:
        result.issues.append(ScanIssue(str(target), "no supported text files were found"))
    return result
