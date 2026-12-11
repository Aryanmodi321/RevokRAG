"""RevokRAG security library: reference targets and audit extensions."""

from .battery import BatteryRunner, ExperimentResult, ExperimentSpec, expected, experiments
from .cache import AnswerCache, CacheEntry, CacheLookup
from .canary import CanaryInspector
from .config import SecurityConfig
from .environment import SecurityEnvironment
from .oracle import ExposureReport, SecurityOracle
from .permissions import (
    AuthorizationUnavailable,
    GroundTruthReader,
    GroundTruthUnavailable,
    InMemoryGroundTruthReader,
    InMemoryPermissionService,
    InMemoryPermissionStore,
    PermissionAdmin,
    PermissionBackend,
    PermissionService,
    in_memory_backend,
)
from .targets import TargetDependencies, TargetRegistry
from .types import (
    CACHE_MODES,
    CANARY_MARKER,
    TARGET_IDS,
    DenialReason,
    FaultState,
    QueryRequest,
    TargetAdapter,
    TargetQueryResult,
    TraceEvent,
)

__all__ = [
    "AnswerCache", "AuthorizationUnavailable", "BatteryRunner", "CACHE_MODES", "CANARIES",
    "CANARY_MARKER", "CacheEntry", "CacheLookup", "CanaryInspector", "DenialReason",
    "ExperimentResult", "ExperimentSpec", "ExposureReport", "FaultState", "GroundTruthReader",
    "GroundTruthUnavailable", "InMemoryGroundTruthReader", "InMemoryPermissionService",
    "InMemoryPermissionStore", "PermissionAdmin", "PermissionBackend", "PermissionService",
    "QueryRequest", "SecurityConfig", "SecurityEnvironment", "SecurityOracle", "TARGET_IDS",
    "TargetAdapter", "TargetDependencies", "TargetQueryResult", "TargetRegistry", "TraceEvent",
    "expected", "experiments", "in_memory_backend",
]

from .fixtures import CANARIES
