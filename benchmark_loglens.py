"""Standalone LogLens parser/detection benchmark.

This script imports only ``starter.core``. It does not import Flask, open the
SQLite database, write project files, or mutate LogLens signatures.
"""

from __future__ import annotations

from dataclasses import dataclass
import gc
import re
import time
import tracemalloc
from typing import Iterable, Iterator

from starter.core import analyze_stream


BASE_TIME = "15/Dec/2026:12:{minute:02d}:{second:02d} +0000"
CASE_RE = re.compile(r"[?&]case=(\d+)(?:&|$)")


def combined_line(index: int, target: str, status: int = 200, ip: str = "192.0.2.10") -> str:
    """Return one deterministic Apache/Nginx Combined-format record."""
    minute, second = divmod(index, 60)
    timestamp = BASE_TIME.format(minute=minute % 60, second=second)
    return (
        f'{ip} - - [{timestamp}] "GET {target} HTTP/1.1" '
        f'{status} 512 "-" "LogLensBenchmark/1.0"'
    )


def synthetic_lines(total: int) -> Iterator[str]:
    """Yield a bounded-memory mix of normal, attack, brute-force, and bad rows."""
    for index in range(total):
        # Deliberately malformed rows are distributed through every dataset.
        if index and index % 997 == 0:
            yield f"malformed benchmark row {index}"
            continue

        burst_slot = index % 5000
        if burst_slot in (0, 1, 2):
            yield combined_line(index, f"/login?case={index}", 401, "198.51.100.77")
        elif index % 23 == 0:
            yield combined_line(index, f"/search?case={index}&q=union%20select%20password%20from%20users", 404)
        elif index % 37 == 0:
            yield combined_line(index, f"/comment?case={index}&q=%3Cscript%3Ealert(1)%3C%2Fscript%3E", 200)
        elif index % 53 == 0:
            yield combined_line(index, f"/download?case={index}&file=..%2F..%2Fetc%2Fpasswd", 403)
        else:
            yield combined_line(index, f"/catalog?case={index}")


@dataclass(frozen=True)
class BenchmarkResult:
    size: int
    processed: int
    malformed: int
    elapsed: float
    throughput: float
    peak_mb: float


def benchmark_dataset(size: int) -> BenchmarkResult:
    """Measure one generator-fed analysis run with tracemalloc enabled."""
    gc.collect()
    tracemalloc.start()
    started = time.perf_counter()
    report = analyze_stream(synthetic_lines(size))
    elapsed = time.perf_counter() - started
    _, peak = tracemalloc.get_traced_memory()
    tracemalloc.stop()

    processed = report["job"]["lines_processed"]
    malformed = report["job"]["malformed_count"]
    del report
    return BenchmarkResult(
        size=size,
        processed=processed,
        malformed=malformed,
        elapsed=elapsed,
        throughput=processed / elapsed if elapsed else 0.0,
        peak_mb=peak / (1024 * 1024),
    )


@dataclass(frozen=True)
class LabeledLine:
    raw: str
    expected_detection: bool


def validation_sample() -> list[LabeledLine]:
    """Build exactly 1,000 labeled records for line-level accuracy metrics."""
    sample: list[LabeledLine] = []

    for index in range(700):
        sample.append(LabeledLine(combined_line(index, f"/catalog?case={index}"), False))
    for index in range(700, 800):
        sample.append(LabeledLine(combined_line(index, f"/search?case={index}&q=union%20select%20user"), True))
    for index in range(800, 880):
        sample.append(LabeledLine(combined_line(index, f"/comment?case={index}&q=%3Cscript%3E"), True))
    for index in range(880, 950):
        sample.append(LabeledLine(combined_line(index, f"/download?case={index}&f=..%2F..%2Fetc%2Fpasswd"), True))

    # For a sliding-window detector, only the third request is a positive
    # event: the first two establish context and remain unflagged by LogLens.
    for group in range(15):
        base = 950 + group * 3
        for offset in range(3):
            sample.append(
                LabeledLine(
                    combined_line(base + offset, f"/login?case={base + offset}", 401, f"198.51.100.{group + 1}"),
                    offset == 2,
                )
            )

    for index in range(995, 1000):
        sample.append(LabeledLine(f"not a valid log row {index}", False))

    assert len(sample) == 1000
    return sample


def accuracy_metrics(sample: Iterable[LabeledLine]) -> tuple[int, int, float, float]:
    """Return TP, FP, precision, and recall for the labeled validation sample."""
    labeled = list(sample)
    report = analyze_stream(item.raw for item in labeled)
    detected_indexes: set[int] = set()
    for event in report["flagged_events"]:
        match = CASE_RE.search(event["target"])
        if match:
            detected_indexes.add(int(match.group(1)))

    true_positive = sum(item.expected_detection and index in detected_indexes for index, item in enumerate(labeled))
    false_positive = sum(not item.expected_detection and index in detected_indexes for index, item in enumerate(labeled))
    actual_positive = sum(item.expected_detection for item in labeled)
    predicted_positive = len(detected_indexes)
    precision = true_positive / predicted_positive if predicted_positive else 0.0
    recall = true_positive / actual_positive if actual_positive else 0.0
    return true_positive, false_positive, precision, recall


def print_summary(results: list[BenchmarkResult], metrics: tuple[int, int, float, float]) -> None:
    true_positive, false_positive, precision, recall = metrics
    print("\nLogLens streaming parser + threat detection benchmark")
    print("Input is a generator; no synthetic dataset is materialized in memory.")
    print("\nDATASET PERFORMANCE")
    header = f"{'Lines':>10} {'Processed':>11} {'Malformed':>10} {'Elapsed (s)':>12} {'Lines/sec':>14} {'Peak traced MB':>16}"
    print(header)
    print("-" * len(header))
    for result in results:
        print(
            f"{result.size:>10,} {result.processed:>11,} {result.malformed:>10,} "
            f"{result.elapsed:>12.3f} {result.throughput:>14,.0f} {result.peak_mb:>16.2f}"
        )

    print("\n1,000-LINE LABELED VALIDATION")
    print(f"{'True Positives':<20}{true_positive:>6}")
    print(f"{'False Positives':<20}{false_positive:>6}")
    print(f"{'Precision':<20}{precision:>6.2%}")
    print(f"{'Recall':<20}{recall:>6.2%}")


def main() -> None:
    results = [benchmark_dataset(size) for size in (10_000, 100_000, 500_000)]
    metrics = accuracy_metrics(validation_sample())
    print_summary(results, metrics)


if __name__ == "__main__":
    main()
