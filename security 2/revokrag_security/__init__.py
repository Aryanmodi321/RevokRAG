"""RevokRAG security & retrieval layer (handoff v1.1): Qdrant, embeddings,
cache, Targets A/B/C, canary inspection, reference oracle and battery."""
from .battery import BatteryRunner, ExperimentResult, ExperimentSpec, expected, experiments
from .cache import AnswerCache
from .canary import CanaryInspector
from .config import SecurityConfig
from .environment import SecurityEnvironment
from .oracle import ExposureReport, SecurityOracle
from .permissions import (AuthorizationUnavailable, GroundTruthReader, GroundTruthUnavailable,
                          InMemoryGroundTruthReader, InMemoryPermissionService,
                          InMemoryPermissionStore, PermissionService)
from .targets import TargetDependencies, TargetRegistry
from .types import (CACHE_MODES, CANARY_MARKER, TARGET_IDS, DenialReason, FaultState,
                    QueryRequest, TargetAdapter, TargetQueryResult, TraceEvent)

__all__ = [n for n in dir() if not n.startswith("_")]
