"""SQLAlchemy model registry."""

from app.models.entities import (
    Document,
    EvidenceEvent,
    Permission,
    TestResult,
    TestRun,
    User,
)

__all__ = ["User", "Document", "Permission", "TestRun", "TestResult", "EvidenceEvent"]
