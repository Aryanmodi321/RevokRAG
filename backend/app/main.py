from fastapi import FastAPI, Request
from fastapi.responses import JSONResponse

from app.api.v1.endpoints import health
from app.core.config import get_settings
from app.core.logging import configure_logging
from app.core.run_lock import OperationConflict


def create_app() -> FastAPI:
    settings = get_settings()
    configure_logging(settings.log_level)
    app = FastAPI(title="RevokRAG Backend", version="0.1.0")

    @app.exception_handler(OperationConflict)
    async def operation_conflict_handler(request: Request, exc: OperationConflict) -> JSONResponse:
        return JSONResponse(status_code=409, content={"detail": str(exc)})

    app.include_router(health.router)  # /health is intentionally unversioned
    return app


app = create_app()
