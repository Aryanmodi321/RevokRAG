from __future__ import annotations

from .base import BaseTarget, TargetDependencies
from .target_a import TargetA
from .target_b import TargetB
from .target_c import TargetC

TARGET_CLASSES: dict[str, type[BaseTarget]] = {
    TargetA.target_id: TargetA, TargetB.target_id: TargetB, TargetC.target_id: TargetC,
}


class UnknownTarget(KeyError):
    pass


class TargetRegistry:
    def __init__(self, deps: TargetDependencies):
        self._targets = {tid: cls(deps) for tid, cls in TARGET_CLASSES.items()}

    def get(self, target_id: str) -> BaseTarget:
        try:
            return self._targets[target_id]
        except KeyError:
            raise UnknownTarget(target_id) from None

    def all(self) -> list[BaseTarget]:
        return list(self._targets.values())
