"""The oracle's optional separate login can read ground truth and cannot write.

Runs scripts/create_oracle_role.sql (adapted to a disposable schema and role
name) against TEST_DATABASE_URL. Skips when the test login may not create roles.
"""

from __future__ import annotations

import os
from pathlib import Path
import secrets
import uuid

import pytest
from sqlalchemy import create_engine, text
from sqlalchemy.engine import make_url
from sqlalchemy.exc import DBAPIError, ProgrammingError
from sqlalchemy.orm import Session, sessionmaker

from app.core.config import Settings
from app.db import session as db_session
from app.db.base import Base
from app.models import Document, Permission, User
from app.security.oracle import BackendGroundTruthReader

DATABASE_URL = os.environ.get("TEST_DATABASE_URL")
SCRIPT = Path(__file__).resolve().parents[1] / "scripts" / "create_oracle_role.sql"

pytestmark = pytest.mark.skipif(not DATABASE_URL, reason="TEST_DATABASE_URL not set")


def _script_for(schema: str, role: str) -> list[str]:
    body = SCRIPT.read_text(encoding="utf-8")
    body = "\n".join(line for line in body.splitlines() if not line.lstrip().startswith("--"))
    body = body.replace("revokrag_oracle", role).replace("public.", f'"{schema}".').replace(
        "SCHEMA public", f'SCHEMA "{schema}"')
    # psql variable syntax is not available through SQLAlchemy; the password is
    # bound separately below.
    body = body.replace(f"ALTER ROLE {role} PASSWORD :oracle_password;", "")
    statements, buffer, in_block = [], [], False
    for line in body.splitlines():
        if line.strip().startswith("DO $$"):
            in_block = True
        buffer.append(line)
        if in_block and line.strip() == "$$;":
            in_block = False
        if not in_block and line.strip().endswith(";"):
            statements.append("\n".join(buffer).strip())
            buffer = []
    return [s for s in statements if s]


@pytest.fixture()
def oracle_schema():
    base_url = make_url(DATABASE_URL)
    admin = create_engine(base_url)
    schema = "revokrag_oracle_test_" + uuid.uuid4().hex[:10]
    role = "revokrag_oracle_t_" + uuid.uuid4().hex[:10]
    password = secrets.token_urlsafe(16)
    with admin.connect() as conn:
        can_create = conn.execute(text(
            "SELECT rolsuper OR rolcreaterole FROM pg_roles WHERE rolname = current_user")).scalar()
    if not can_create:
        admin.dispose()
        pytest.skip("test login cannot create roles")
    with admin.begin() as conn:
        conn.execute(text(f'CREATE SCHEMA "{schema}"'))
    app_engine = create_engine(base_url.update_query_dict({"options": f"-csearch_path={schema}"}))
    Base.metadata.create_all(app_engine)
    try:
        with admin.begin() as conn:
            for statement in _script_for(schema, role):
                conn.execute(text(statement))
            conn.execute(text(f"ALTER ROLE {role} PASSWORD '{password}'"))
        oracle_url = base_url.set(username=role, password=password).update_query_dict(
            {"options": f"-csearch_path={schema}"})
        yield app_engine, create_engine(oracle_url), schema
    finally:
        app_engine.dispose()
        with admin.begin() as conn:
            conn.execute(text(f'DROP SCHEMA IF EXISTS "{schema}" CASCADE'))
            conn.execute(text(f"DROP OWNED BY {role}"))
            conn.execute(text(f"DROP ROLE IF EXISTS {role}"))
        admin.dispose()


def test_oracle_login_reads_ground_truth_and_cannot_write(oracle_schema):
    app_engine, oracle_engine, _schema = oracle_schema
    user_id, doc_id = uuid.uuid4(), uuid.uuid4()
    with Session(app_engine) as s:
        s.add(User(id=user_id, name="alice-oracle-test"))
        s.add(Document(id=doc_id, title="t", content="no canary here"))
        s.flush()
        s.add(Permission(user_id=user_id, document_id=doc_id, is_active=True))
        s.commit()
    try:
        reader = BackendGroundTruthReader(sessionmaker(bind=oracle_engine))
        assert reader.authorized_docs(str(user_id)) == {str(doc_id)}
        with oracle_engine.connect() as conn:
            with pytest.raises((ProgrammingError, DBAPIError)):
                conn.execute(text("UPDATE permissions SET is_active = false"))
        with oracle_engine.connect() as conn:
            with pytest.raises((ProgrammingError, DBAPIError)):
                conn.execute(text("SELECT count(*) FROM test_runs")).scalar()
    finally:
        oracle_engine.dispose()


def test_oracle_engine_uses_separate_login_only_when_configured(monkeypatch):
    shared = Settings(postgres_password="x")
    assert shared.oracle_database_url is None
    separate = Settings(postgres_password="x", oracle_postgres_user="ro", oracle_postgres_password="y")
    assert separate.oracle_database_url.username == "ro"

    monkeypatch.setattr(db_session, "get_settings", lambda: separate)
    monkeypatch.setattr(db_session, "_oracle_engine", None)
    engine = db_session.get_oracle_engine()
    try:
        assert engine.url.username == "ro"
        assert db_session.oracle_role_separated() is True
    finally:
        engine.dispose()
        monkeypatch.setattr(db_session, "_oracle_engine", None)
