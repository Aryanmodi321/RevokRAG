import os

import pytest
from sqlalchemy import create_engine, inspect
from sqlalchemy.exc import IntegrityError
from sqlalchemy.engine import make_url
from sqlalchemy.orm import Session


MIGRATION_URL = os.environ.get("TEST_MIGRATION_DATABASE_URL")


@pytest.mark.skipif(
    MIGRATION_URL is None,
    reason="TEST_MIGRATION_DATABASE_URL must point to a dedicated empty PostgreSQL database",
)
def test_initial_migration_from_an_empty_postgres_database(monkeypatch):
    from alembic import command
    from alembic.autogenerate import compare_metadata
    from alembic.config import Config
    from alembic.migration import MigrationContext
    from app.db.base import Base
    import app.models  # noqa: F401 - register model metadata
    from app.models import Document, Permission, User

    url = make_url(MIGRATION_URL)
    engine = create_engine(url)
    try:
        with engine.connect() as connection:
            existing = set(inspect(connection).get_table_names())
        if existing:
            pytest.skip(
                "Migration database is not empty; refusing to alter an existing database: "
                + ", ".join(sorted(existing))
            )
    finally:
        engine.dispose()

    monkeypatch.setenv("ALEMBIC_DATABASE_URL", url.render_as_string(hide_password=False))
    command.upgrade(Config("alembic.ini"), "head")
    engine = create_engine(url)
    try:
        with engine.connect() as connection:
            table_names = set(inspect(connection).get_table_names())
            assert {
                "alembic_version",
                "users",
                "documents",
                "permissions",
                "test_runs",
                "test_results",
                "evidence_events",
            }.issubset(table_names)
            indexes = inspect(connection).get_indexes("permissions")
            active_idx = next(index for index in indexes if index["name"] == "uq_active_permission")
            assert active_idx["unique"] is True
            assert active_idx["dialect_options"]["postgresql_where"]
            migration_context = MigrationContext.configure(connection)
            assert compare_metadata(migration_context, Base.metadata) == []
            with Session(connection, expire_on_commit=False) as session:
                user = User(name="migration-index-check")
                document = Document(title="migration-index-check")
                session.add_all([user, document])
                session.commit()
                session.add(Permission(user_id=user.id, document_id=document.id))
                session.commit()
                session.add(Permission(user_id=user.id, document_id=document.id))
                with pytest.raises(IntegrityError):
                    session.commit()
                session.rollback()
    finally:
        engine.dispose()
