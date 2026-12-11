import logging

from fastapi import APIRouter, Depends
from fastapi.responses import JSONResponse
from sqlalchemy import text
from sqlalchemy.exc import SQLAlchemyError
from sqlalchemy.orm import Session

from app.db.session import get_db, oracle_role_separated

logger = logging.getLogger(__name__)
router = APIRouter(tags=["health"])


@router.get("/health")
def health(db: Session = Depends(get_db)) -> JSONResponse:
    """Liveness plus a lightweight PostgreSQL connectivity check."""
    try:
        db.execute(text("SELECT 1"))
        database = "healthy"
    except SQLAlchemyError as exc:
        # Log only the exception type: messages can contain connection details.
        logger.warning("Database health check failed: %s", type(exc).__name__)
        database = "unhealthy"

    ok = database == "healthy"
    return JSONResponse(
        status_code=200 if ok else 503,
        content={
            "status": "ok" if ok else "degraded",
            "components": {"application": "healthy", "database": database},
            # Whether the independent oracle reads ground truth through its own
            # read-only login ("separate") or the application login ("shared").
            "oracle_login": "separate" if oracle_role_separated() else "shared",
        },
    )
