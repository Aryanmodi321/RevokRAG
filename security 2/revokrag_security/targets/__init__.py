from .base import BaseTarget, TargetDependencies
from .registry import TARGET_CLASSES, TargetRegistry, UnknownTarget
from .target_a import TargetA
from .target_b import TargetB
from .target_c import TargetC

__all__ = ["BaseTarget", "TargetDependencies", "TargetRegistry", "UnknownTarget",
           "TARGET_CLASSES", "TargetA", "TargetB", "TargetC"]
