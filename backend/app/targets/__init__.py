"""Target adapter contract and registry."""

from app.targets.protocol import CacheMode, DenialReason, TargetAdapter, TargetResult

__all__ = [
    "CacheMode",
    "DenialReason",
    "TargetAdapter",
    "TargetResult",
    "TargetRegistry",
    "UnknownTargetError",
]


def __getattr__(name):
    if name in {"TargetRegistry", "UnknownTargetError"}:
        from app.targets.registry import TargetRegistry, UnknownTargetError
        return {"TargetRegistry": TargetRegistry, "UnknownTargetError": UnknownTargetError}[name]
    raise AttributeError(name)
