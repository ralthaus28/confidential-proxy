"""ASGI application.

M0 scope: ``GET /healthz`` (FR-A-04) and deny-by-default 404 for every other
path (FR-P-05). Proxy routes arrive in M1.
"""

from __future__ import annotations

import logging

from starlette.applications import Starlette
from starlette.exceptions import HTTPException
from starlette.requests import Request
from starlette.responses import JSONResponse, Response
from starlette.routing import Route

from confidential_proxy.config import Config

log = logging.getLogger(__name__)


def anthropic_error(status: int, error_type: str, message: str) -> JSONResponse:
    """Error body in the shape Claude Code expects from the Messages API."""
    return JSONResponse(
        {"type": "error", "error": {"type": error_type, "message": message}},
        status_code=status,
    )


async def healthz(_request: Request) -> Response:
    """Liveness only. Readiness (vault unlocked, detectors up) is ``/readyz`` (M2+)."""
    return JSONResponse({"status": "ok"})


async def _http_exception(request: Request, exc: Exception) -> Response:
    if not isinstance(exc, HTTPException):  # registered for HTTPException only
        raise exc
    if exc.status_code == 404:
        # FR-P-05: log the rejected path. Never the query string: it is client data.
        log.info("rejected unknown path: %s %s", request.method, request.url.path)
        return anthropic_error(404, "not_found_error", "path not served by confidential-proxy")
    if exc.status_code == 405:
        return anthropic_error(405, "invalid_request_error", "method not allowed")
    return anthropic_error(exc.status_code, "api_error", "request rejected")


def create_app(config: Config) -> Starlette:
    app = Starlette(
        routes=[Route("/healthz", healthz, methods=["GET"])],
        exception_handlers={HTTPException: _http_exception},
    )
    app.state.config = config
    return app
