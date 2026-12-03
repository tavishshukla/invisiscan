"""Read-only scanning of staged Git index contents."""

from __future__ import annotations

import os
import subprocess
from pathlib import Path, PurePosixPath

from .scanner import DEFAULT_MAX_FILE_BYTES, ScanIssue, ScanResult, _is_supported, scan_source_text

MAX_STAGED_FILES = 1000
GIT_COMMAND_TIMEOUT_SECONDS = 15


def _git(root: Path, *arguments: str) -> subprocess.CompletedProcess[bytes]:
    """Run a fixed Git command without a shell or user-controlled options."""
    return subprocess.run(
        ["git", "-C", str(root), *arguments],
        capture_output=True,
        check=False,
        timeout=GIT_COMMAND_TIMEOUT_SECONDS,
    )


def scan_staged_changes(
    repository: str | Path = ".",
    *,
    config: dict[str, object] | None = None,
    max_file_bytes: int = DEFAULT_MAX_FILE_BYTES,
) -> ScanResult:
    """Scan added/modified staged file contents from the Git index, not the worktree."""
    result = ScanResult()
    if max_file_bytes < 1 or max_file_bytes > 50 * 1024 * 1024:
        result.issues.append(ScanIssue(str(repository), "file size limit must be between 1 byte and 50 MiB"))
        return result

    try:
        requested_root = Path(repository).resolve(strict=True)
        root_result = _git(requested_root, "rev-parse", "--show-toplevel")
    except (OSError, subprocess.TimeoutExpired):
        result.issues.append(ScanIssue(str(repository), "Git repository could not be inspected"))
        return result
    if root_result.returncode != 0:
        result.issues.append(ScanIssue(str(repository), "path is not inside a Git repository"))
        return result

    root = Path(os.fsdecode(root_result.stdout.removesuffix(b"\n"))).resolve()
    try:
        changed_result = _git(
            root, "diff", "--cached", "--name-only", "--diff-filter=ACMR", "-z", "--",
        )
    except subprocess.TimeoutExpired:
        result.issues.append(ScanIssue(str(root), "Git staged-change listing timed out"))
        return result
    if changed_result.returncode != 0:
        result.issues.append(ScanIssue(str(root), "Git could not list staged changes"))
        return result

    staged_paths = [
        os.fsdecode(item)
        for item in changed_result.stdout.split(b"\x00")
        if item
    ]
    if not staged_paths:
        result.issues.append(ScanIssue(str(root), "no added or modified staged files were found"))
        return result
    if len(staged_paths) > MAX_STAGED_FILES:
        result.issues.append(ScanIssue(
            str(root),
            f"staged file limit ({MAX_STAGED_FILES}) reached; scan is incomplete",
        ))
        staged_paths = staged_paths[:MAX_STAGED_FILES]

    configured_types = config.get("file_types") if config else None
    engine = (config or {}).get("engine") or "invisiscan"
    for relative in staged_paths:
        path_parts = PurePosixPath(relative)
        if path_parts.is_absolute() or ".." in path_parts.parts:
            result.files_skipped += 1
            result.issues.append(ScanIssue(relative, "unsafe staged path was skipped"))
            continue
        if not _is_supported(Path(relative), configured_types):
            result.files_skipped += 1
            continue

        literal_pathspec = f":(literal){relative}"
        try:
            index_result = _git(root, "ls-files", "--stage", "-z", "--", literal_pathspec)
            if index_result.returncode != 0:
                raise ValueError("Git could not inspect the staged file mode")
            index_entry = index_result.stdout.split(b"\x00", 1)[0]
            metadata = index_entry.split(b"\t", 1)[0].split()
            if len(metadata) != 3 or metadata[2] != b"0":
                raise ValueError("staged file entry was unavailable")
            mode, object_id, _stage = metadata
            if mode not in {b"100644", b"100755"}:
                result.files_skipped += 1
                result.issues.append(ScanIssue(relative, "non-regular staged file was skipped"))
                continue

            # Size and content must refer to the same immutable staged blob.
            blob = object_id.decode("ascii")
            size_result = _git(root, "cat-file", "-s", blob)
            if size_result.returncode != 0:
                raise ValueError("staged file content could not be read")
            size = int(size_result.stdout.strip())
            if size > max_file_bytes:
                raise ValueError(f"staged file exceeds the {max_file_bytes}-byte limit")

            content_result = _git(root, "cat-file", "blob", blob)
            if content_result.returncode != 0:
                raise ValueError("staged file content could not be read")
            data = content_result.stdout
            if len(data) > max_file_bytes:
                raise ValueError(f"staged file exceeds the {max_file_bytes}-byte limit")
        except subprocess.TimeoutExpired:
            result.files_skipped += 1
            result.issues.append(ScanIssue(relative, "Git staged-file read timed out"))
            continue
        except ValueError as error:
            result.files_skipped += 1
            result.issues.append(ScanIssue(relative, str(error)))
            continue
        except OSError:
            result.files_skipped += 1
            result.issues.append(ScanIssue(relative, "staged file could not be safely read"))
            continue

        if b"\x00" in data[:8192]:
            result.files_skipped += 1
            result.issues.append(ScanIssue(relative, "binary-looking staged file was skipped"))
            continue
        try:
            text = data.decode("utf-8-sig")
        except UnicodeDecodeError:
            result.files_skipped += 1
            result.issues.append(ScanIssue(relative, "staged file is not valid UTF-8"))
            continue

        try:
            result.findings.extend(scan_source_text(text, relative, engine, config))
        except (ValueError, RuntimeError):
            result.files_skipped += 1
            result.issues.append(ScanIssue(relative, "detection engine failed; this file was not reported clean"))
            continue
        result.files_scanned += 1

    return result
