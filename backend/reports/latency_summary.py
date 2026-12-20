"""Summarize observed scan durations; does not perform scans or optimize runtime."""
from dataclasses import dataclass
from math import isfinite
from statistics import median, mean
from typing import Iterable


@dataclass(frozen=True)
class LatencySummary:
    count: int
    minimum_ms: float
    maximum_ms: float
    mean_ms: float
    median_ms: float


def summarize_latency_ms(values: Iterable[float]) -> LatencySummary:
    samples = []
    for value in values:
        if isinstance(value, bool) or not isinstance(value, (int, float)):
            raise ValueError("Each sample must be a number in milliseconds")
        try:
            sample = float(value)
        except OverflowError as exc:
            raise ValueError("Each sample must be finite") from exc
        if not isfinite(sample) or sample < 0:
            raise ValueError("Each sample must be finite and non-negative")
        samples.append(sample)
    if not samples:
        raise ValueError("At least one measured sample is required")
    return LatencySummary(len(samples), min(samples), max(samples), mean(samples), median(samples))


def reduction_percent(baseline_ms: float, candidate_ms: float) -> float:
    """Compare like-for-like measurements only; negative means slower."""
    baseline = summarize_latency_ms([baseline_ms]).mean_ms
    candidate = summarize_latency_ms([candidate_ms]).mean_ms
    if baseline == 0:
        raise ValueError("Baseline must be positive")
    return (1 - candidate / baseline) * 100
