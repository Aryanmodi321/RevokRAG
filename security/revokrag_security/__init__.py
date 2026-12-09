"""RevokRAG security & retrieval layer: Qdrant, embeddings, cache, Targets A/B/C."""
from .cache import AnswerCache
from .config import SecurityConfig
from .environment import SecurityEnvironment
from .exposure import evaluate_exposure
from .permissions import AuthorizationUnavailable, InMemoryPermissionStub, PermissionService
from .targets import TargetDependencies, TargetRegistry
from .types import (CACHE_MODES, TARGET_IDS, DenialReason, FaultState, QueryRequest,
                    TargetAdapter, TargetQueryResult, TraceEvent)

__all__ = [n for n in dir() if not n.startswith("_")]
