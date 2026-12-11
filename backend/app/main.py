from fastapi import FastAPI, Request
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse
from fastapi.middleware.cors import CORSMiddleware
from starlette.exceptions import HTTPException as StarletteHTTPException

from app.api.v1.endpoints import api, health
from app.api.v1.schemas import ErrorResponse
from app.contracts import ErrorCode, Verdict
from app.core.config import get_settings
from app.core.logging import configure_logging
from app.core.run_lock import OperationConflict


def create_app() -> FastAPI:
    settings = get_settings()
    configure_logging(settings.log_level)
    app = FastAPI(
        title="RevokRAG Backend",
        version="0.1.0",
        responses={422: {"model": ErrorResponse}},
    )
    app.add_middleware(
        CORSMiddleware,
        allow_origins=[settings.frontend_origin],
        allow_credentials=True,
        allow_methods=["GET", "POST"],
        allow_headers=["Content-Type", "Authorization"],
    )

    @app.exception_handler(OperationConflict)
    async def operation_conflict_handler(request: Request, exc: OperationConflict) -> JSONResponse:
        return JSONResponse(
            status_code=409,
            content={"detail": "Operation conflicts with a running battery", "code": ErrorCode.CONFLICT.value},
        )

    @app.exception_handler(RequestValidationError)
    async def request_validation_handler(request: Request, exc: RequestValidationError) -> JSONResponse:
        # Do not echo invalid request values, which may contain protected text or canaries.
        return JSONResponse(
            status_code=422,
            content={"detail": "Request validation failed", "code": ErrorCode.VALIDATION_ERROR.value},
        )

    @app.exception_handler(StarletteHTTPException)
    async def safe_http_error_handler(request: Request, exc: StarletteHTTPException) -> JSONResponse:
        code = ErrorCode.REQUEST_ERROR
        verdict = None
        if exc.status_code == 503:
            code = ErrorCode.INFRASTRUCTURE_FAILURE
            verdict = Verdict.INFRASTRUCTURE_FAILURE
            detail = "Backend infrastructure is unavailable"
        elif exc.status_code == 404:
            code = ErrorCode.NOT_FOUND
            safe_details = {
                "Scenario not found",
                "User or document not found",
                "Target not found",
                "Run not found",
                "Result not found",
            }
            detail = exc.detail if isinstance(exc.detail, str) and exc.detail in safe_details else "Resource not found"
        elif exc.status_code == 422:
            code = ErrorCode.VALIDATION_ERROR
            detail = exc.detail if exc.detail == "Unknown target" else "Request is invalid"
        else:
            detail = "Request could not be completed"
        content = {"detail": detail, "code": code.value}
        if verdict is not None:
            content["verdict"] = verdict.value
        return JSONResponse(status_code=exc.status_code, content=content, headers=exc.headers)

    @app.exception_handler(Exception)
    async def safe_unhandled_error_handler(request: Request, exc: Exception) -> JSONResponse:
        # Do not expose exception messages, which may contain credentials or protected data.
        import logging

        logging.getLogger(__name__).warning(
            "Unhandled API failure: %s", type(exc).__name__
        )
        return JSONResponse(
            status_code=500,
            content={
                "detail": "Backend request failed",
                "code": ErrorCode.INFRASTRUCTURE_FAILURE.value,
                "verdict": Verdict.INFRASTRUCTURE_FAILURE.value,
            },
        )

    app.include_router(health.router)  # /health is intentionally unversioned
    app.include_router(api.router)
    return app


app = create_app()
