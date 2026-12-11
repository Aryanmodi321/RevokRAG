"""Provenance for every value the auditor records.

`origin` says who asserted the value: `target_reported` (untrusted, from the
adapter), `auditor_measured` (clock/latency taken by the auditor) or
`auditor_derived` (computed by the auditor from its own ground truth and
detections). Verdicts must never rest on `target_reported` values alone.
"""
from __future__ import annotations

from dataclasses import asdict, dataclass
from typing import Any


@dataclass(frozen=True)
class Provenance:
    target: str              # redacted base URL (no credentials)
    method: str
    path: str
    status: int
    received_at: float       # unix time, auditor clock
    body_sha256: str


@dataclass(frozen=True)
class Evidence:
    value: Any
    origin: str              # target_reported | auditor_measured | auditor_derived
    provenance: Provenance | None = None

    def to_dict(self) -> dict:
        return {"value": self.value, "origin": self.origin,
                "provenance": asdict(self.provenance) if self.provenance else None}
