import os
import uuid

import pytest
from sqlalchemy import create_engine, inspect, text
from sqlalchemy.exc import IntegrityError
from sqlalchemy.engine import make_url
from sqlalchemy.orm import Session


MIGRATION_URL = os.environ.get("TEST_MIGRATION_DATABASE_URL")


def test_initial_migration_from_an_empty_postgres_database(monkeypatch):
    from alembic import command
    from alembic.autogenerate import compare_metadata
    from alembic.config import Config
    from alembic.migration import MigrationContext
    from app.db.base import Base
    import app.models  # noqa: F401 - register model metadata
    from app.models import Document, Permission, User

    if not MIGRATION_URL:
        pytest.fail("TEST_MIGRATION_DATABASE_URL was not loaded before test collection")

    url = make_url(MIGRATION_URL)
    schema = "revokrag_migration_test_" + uuid.uuid4().hex[:12]
    admin_engine = create_engine(url)
    isolated_engine = None
    created = False
    try:
        with admin_engine.begin() as connection:
            connection.execute(text(f'CREATE SCHEMA "{schema}"'))
        created = True
        isolated_url = url.update_query_dict({"options": f"-csearch_path={schema}"})
        monkeypatch.setenv("ALEMBIC_DATABASE_URL", isolated_url.render_as_string(hide_password=False))
        command.upgrade(Config("alembic.ini"), "head")
        isolated_engine = create_engine(isolated_url)
        with isolated_engine.connect() as connection:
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
        if isolated_engine is not None:
            isolated_engine.dispose()
        if created:
            with admin_engine.begin() as connection:
                connection.execute(text(f'DROP SCHEMA "{schema}" CASCADE'))
        admin_engine.dispose()
