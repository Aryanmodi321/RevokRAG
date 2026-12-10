"""Target adapter contract and registry."""

from app.targets.protocol import CacheMode, DenialReason, TargetAdapter, TargetResult
from app.targets.registry import TargetRegistry, UnknownTargetError

__all__ = [
    "CacheMode",
    "DenialReason",
    "TargetAdapter",
    "TargetResult",
    "TargetRegistry",
    "UnknownTargetError",
]
