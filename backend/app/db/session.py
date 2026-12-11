from collections.abc import Iterator

from sqlalchemy import Engine, create_engine
from sqlalchemy.orm import Session, sessionmaker

from app.core.config import get_settings

_engine: Engine | None = None
_session_factory: sessionmaker[Session] | None = None
_oracle_engine: Engine | None = None


def get_engine() -> Engine:
    """Create the engine lazily; create_engine does not connect."""
    global _engine, _session_factory
    if _engine is None:
        settings = get_settings()
        _engine = create_engine(
            settings.database_url,
            pool_pre_ping=True,
            connect_args={"connect_timeout": settings.db_connect_timeout_s},
        )
        _session_factory = sessionmaker(bind=_engine, autoflush=False, expire_on_commit=False)
    return _engine


def get_oracle_engine() -> Engine:
    """Engine for the independent oracle's ground-truth reads.

    Uses the separate read-only login when ORACLE_POSTGRES_USER and
    ORACLE_POSTGRES_PASSWORD are configured; otherwise falls back to the
    application engine (shared login, reported by oracle_role_separated()).
    """
    global _oracle_engine
    settings = get_settings()
    url = settings.oracle_database_url
    if url is None:
        return get_engine()
    if _oracle_engine is None:
        _oracle_engine = create_engine(
            url,
            pool_pre_ping=True,
            connect_args={"connect_timeout": settings.db_connect_timeout_s},
        )
    return _oracle_engine


def oracle_role_separated() -> bool:
    return get_settings().oracle_database_url is not None


def get_db() -> Iterator[Session]:
    """FastAPI dependency: one session per request, always closed."""
    get_engine()
    assert _session_factory is not None
    session = _session_factory()
    try:
        yield session
    finally:
        session.close()
