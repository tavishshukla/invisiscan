"""Synthetic micro-benchmarks for the PromptFence scanner.

Run after installing the package:
    python benchmarks/benchmark_scan.py
    python benchmarks/benchmark_scan.py --combined
"""

from __future__ import annotations

import argparse
import platform
import statistics
import tempfile
import time
from pathlib import Path

from promptfence.detector import scan_text
from promptfence.scanner import scan_path


def measure(label: str, operation, iterations: int) -> None:
    samples = []
    findings = 0
    for _ in range(iterations):
        started = time.perf_counter()
        result = operation()
        samples.append(time.perf_counter() - started)
        if isinstance(result, list):
            findings = len(result)
        elif hasattr(result, "findings"):
            findings = len(result.findings)
    average_ms = statistics.mean(samples) * 1000
    print(f"{label:24} {average_ms:10.2f} ms avg  findings={findings}")


def main() -> int:
    parser = argparse.ArgumentParser(description="Measure synthetic PromptFence scan workloads.")
    parser.add_argument("--iterations", type=int, default=3)
    parser.add_argument("--combined", action="store_true", help="also measure the optional SecretShield engine")
    args = parser.parse_args()
    if args.iterations < 1 or args.iterations > 20:
        parser.error("--iterations must be between 1 and 20")

    small = "Please explain this harmless synthetic error message.\n"
    large_log = "".join(
        f"2026-01-01T00:00:{index % 60:02d}Z INFO worker={index} request completed\n"
        for index in range(30_000)
    )
    large_source = ("def example(value):\n    return value + 1\n\n" * 30_000)
    dense = "".join(f"API_KEY=synthetic_secret_value_{index:06d}\n" for index in range(1500))
    overlapping = "".join(
        f"password=synthetic_overlap_value_{index:06d}@example.test\n"
        for index in range(500)
    )

    print(f"Python: {platform.python_version()} | OS: {platform.platform()}")
    measure("small prompt", lambda: scan_text(small), args.iterations)
    measure("large log", lambda: scan_text(large_log), args.iterations)
    measure("large source", lambda: scan_text(large_source), args.iterations)
    measure("many findings", lambda: scan_text(dense), args.iterations)
    measure("overlapping findings", lambda: scan_text(overlapping), args.iterations)

    with tempfile.TemporaryDirectory() as folder:
        root = Path(folder)
        for index in range(100):
            (root / f"worker-{index:03d}.log").write_text(
                "INFO request completed\nAPI_KEY=synthetic_log_secret_123456\n",
                encoding="utf-8",
            )
        measure("many files", lambda: scan_path(root, recursive=True), args.iterations)

    if args.combined:
        try:
            from promptfence.secretshield_adapter import scan_combined
            measure("combined engine", lambda: scan_combined(small), args.iterations)
        except RuntimeError as error:
            print(f"combined engine unavailable: {error}")
            return 2
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
