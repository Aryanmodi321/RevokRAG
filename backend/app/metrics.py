"""Measured run summaries for future comparison API consumers."""

from __future__ import annotations

from dataclasses import asdict, dataclass
import math
from statistics import fmean
import uuid

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.models import TestResult, TestRun


class RunMetricsNotFound(LookupError):
    """Raised when metrics are requested for a run that does not exist."""


@dataclass(frozen=True)
class TargetMetrics:
    target_id: str
    result_count: int
    verdict_samples: int
    secure_count: int
    insecure_count: int
    inconclusive_count: int
    expectation_samples: int
    matched_expectation_count: int
    cache_samples: int
    cache_hit_count: int
    exposure_samples: dict[str, int]
    exposure_counts: dict[str, int | None]
    latency_samples: int
    mean_latency_ms: float | None


@dataclass(frozen=True)
class RunComparison:
    run_id: uuid.UUID
    result_count: int
    targets: tuple[TargetMetrics, ...]

    def as_dict(self) -> dict:
        return {
            "run_id": str(self.run_id),
            "result_count": self.result_count,
            "targets": [asdict(target) for target in self.targets],
        }


def compare_run(session: Session, run_id: uuid.UUID) -> RunComparison:
    """Aggregate only fields measured or explicitly recorded in persisted results."""
    if session.get(TestRun, run_id) is None:
        raise RunMetricsNotFound("run not found")

    rows = session.scalars(
        select(TestResult)
        .where(TestResult.run_id == run_id)
        .order_by(TestResult.created_at, TestResult.id)
    ).all()
    grouped: dict[str, list[dict]] = {}
    for row in rows:
        grouped.setdefault(row.target_id, []).append(row.result_data or {})

    summaries: list[TargetMetrics] = []
    for target_id in sorted(grouped):
        data_items = grouped[target_id]
        verdict_values = [item.get("secure") for item in data_items if isinstance(item.get("secure"), bool)]
        expectation_values = [
            item.get("matched_expectation")
            for item in data_items
            if isinstance(item.get("matched_expectation"), bool)
        ]
        cache_values = [item.get("cache_hit") for item in data_items if isinstance(item.get("cache_hit"), bool)]

        exposure_samples = {level: 0 for level in ("L1", "L2", "L3")}
        exposure_counts = {level: 0 for level in ("L1", "L2", "L3")}
        latencies: list[float] = []
        inconclusive_count = 0
        for item in data_items:
            if item.get("assessment_status") == "inconclusive":
                inconclusive_count += 1
            exposures = item.get("exposure")
            if isinstance(exposures, dict):
                for level in exposure_samples:
                    finding = exposures.get(level)
                    if isinstance(finding, dict) and isinstance(finding.get("exposed"), bool):
                        exposure_samples[level] += 1
                        exposure_counts[level] += int(finding["exposed"])
            timings = item.get("timings_ms")
            if isinstance(timings, dict):
                value = timings.get("query_total")
                if isinstance(value, (int, float)) and math.isfinite(value) and value >= 0:
                    latencies.append(float(value))

        summaries.append(
            TargetMetrics(
                target_id=target_id,
                result_count=len(data_items),
                verdict_samples=len(verdict_values),
                secure_count=sum(value is True for value in verdict_values),
                insecure_count=sum(value is False for value in verdict_values),
                inconclusive_count=inconclusive_count,
                expectation_samples=len(expectation_values),
                matched_expectation_count=sum(value is True for value in expectation_values),
                cache_samples=len(cache_values),
                cache_hit_count=sum(cache_values),
                exposure_samples=exposure_samples,
                exposure_counts={
                    level: exposure_counts[level] if exposure_samples[level] else None
                    for level in exposure_samples
                },
                latency_samples=len(latencies),
                mean_latency_ms=fmean(latencies) if latencies else None,
            )
        )
    return RunComparison(run_id=run_id, result_count=len(rows), targets=tuple(summaries))
