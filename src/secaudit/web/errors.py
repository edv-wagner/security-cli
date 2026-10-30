"""Uniform error body: {"error": {"code", "message", "errors": [...]}} and exception → HTTP status mapping."""

from __future__ import annotations

from typing import Any

from fastapi import FastAPI, Request
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse

from secaudit.config.loader import ConfigError
from secaudit.masking import mask
from secaudit.services.errors import (
    BadRequest,
    Conflict,
    Forbidden,
    GateRejected,
    NotFound,
    ReadOnly,
    ServiceError,
    ValidationFailed,
)


class NoConfig(ServiceError):
    """No secaudit.yaml found: the UI shows the setup wizard."""


def body(code: str, message: str, errors: list[dict[str, Any]] | None = None, **extra: Any) -> dict[str, Any]:
    e: dict[str, Any] = {"code": code, "message": mask(message)}
    if errors is not None:
        e["errors"] = errors
    e.update(extra)
    return {"error": e}


def install(app: FastAPI) -> None:
    @app.exception_handler(ValidationFailed)
    async def _vf(_: Request, e: ValidationFailed) -> JSONResponse:
        return JSONResponse(body("validation", str(e), e.errors), status_code=422)

    @app.exception_handler(GateRejected)
    async def _gr(_: Request, e: GateRejected) -> JSONResponse:
        return JSONResponse(body("gate_rejected", str(e), None, reasons=e.reasons), status_code=422)

    @app.exception_handler(NotFound)
    async def _nf(_: Request, e: NotFound) -> JSONResponse:
        return JSONResponse(body("not_found", str(e)), status_code=404)

    @app.exception_handler(Conflict)
    async def _cf(_: Request, e: Conflict) -> JSONResponse:
        return JSONResponse(body("conflict", str(e)), status_code=409)

    @app.exception_handler(Forbidden)
    async def _fb(_: Request, e: Forbidden) -> JSONResponse:
        return JSONResponse(body("forbidden", str(e)), status_code=403)

    @app.exception_handler(ReadOnly)
    async def _ro(_: Request, e: ReadOnly) -> JSONResponse:
        return JSONResponse(body("read_only", str(e)), status_code=403)

    @app.exception_handler(BadRequest)
    async def _br(_: Request, e: BadRequest) -> JSONResponse:
        return JSONResponse(body("bad_request", str(e)), status_code=400)

    @app.exception_handler(NoConfig)
    async def _nc(_: Request, e: NoConfig) -> JSONResponse:
        return JSONResponse(body("no_config", str(e)), status_code=409)

    @app.exception_handler(ConfigError)
    async def _ce(_: Request, e: ConfigError) -> JSONResponse:
        return JSONResponse(body("config", str(e)), status_code=422)

    @app.exception_handler(KeyError)
    async def _ke(_: Request, e: KeyError) -> JSONResponse:
        return JSONResponse(body("not_found", f"not found: {e.args[0] if e.args else ''}"), status_code=404)

    @app.exception_handler(RequestValidationError)
    async def _rv(_: Request, e: RequestValidationError) -> JSONResponse:
        errs = [{"loc": ".".join(str(x) for x in err["loc"]), "msg": str(err["msg"])} for err in e.errors()]
        return JSONResponse(body("validation", "invalid request", errs), status_code=422)
