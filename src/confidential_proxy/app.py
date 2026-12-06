"""ASGI application: routes, request guards and the upstream relay.

Request flow for content-bearing endpoints (FR-S-01):
token check -> engagement -> body decode -> sanitizer (fail closed) -> upstream ->
restore (JSON or SSE, ``/v1/messages`` 2xx only; errors are forwarded verbatim, FR-P-11).
"""

from __future__ import annotations

import hmac
import json
import logging
import time
import uuid
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from dataclasses import dataclass

import httpx
from starlette.applications import Starlette
from starlette.exceptions import HTTPException
from starlette.requests import Request
from starlette.responses import JSONResponse, Response, StreamingResponse
from starlette.routing import Route

from confidential_proxy.audit import AuditLog
from confidential_proxy.config import Config
from confidential_proxy.detectors.ner import NerDetector, build_ner_detector
from confidential_proxy.engagement import (
    ENGAGEMENT_HEADER,
    EngagementError,
    Engagements,
    resolve_engagement,
)
from confidential_proxy.restore.json import restore_message
from confidential_proxy.restore.sse import SseParser, SseRestorer
from confidential_proxy.restore.text import unknown_pseudonyms
from confidential_proxy.sanitize.pipeline import (
    Endpoint,
    PipelineBlocked,
    RequestContext,
    Sanitizer,
    VaultSanitizer,
    sanitize_or_block,
)
from confidential_proxy.upstream import create_client, request_headers, response_headers
from confidential_proxy.vault.matcher import VaultMatcher

log = logging.getLogger(__name__)

TOKEN_HEADER = "x-cp-token"  # noqa: S105 - header name, not a secret
REQUEST_ID_HEADER = b"x-cp-request-id"
SESSION_HEADER = "x-claude-code-session-id"
PASSTHROUGH_METHODS = ["GET", "POST", "PUT", "PATCH", "DELETE"]

STREAM_ERROR_EVENT = (
    b"event: error\ndata: "
    + json.dumps(
        {
            "type": "error",
            "error": {
                "type": "api_error",
                "message": "confidential-proxy: upstream stream interrupted",
            },
        }
    ).encode()
    + b"\n\n"
)


def anthropic_error(
    status: int, error_type: str, message: str, request_id: str | None = None
) -> JSONResponse:
    """Error body in the shape Claude Code expects from the Messages API."""
    resp = JSONResponse(
        {"type": "error", "error": {"type": error_type, "message": message}},
        status_code=status,
    )
    if request_id:
        resp.raw_headers.append((REQUEST_ID_HEADER, request_id.encode()))
    return resp


@dataclass
class _State:
    config: Config
    sanitizer: Sanitizer
    engagements: Engagements
    audit: AuditLog
    client: httpx.AsyncClient | None = None
    reported_dropped: set[str] | None = None


def _state(request: Request) -> _State:
    state: _State = request.app.state.proxy
    return state


def _new_request_id() -> str:
    return "cp_" + uuid.uuid4().hex[:20]


def _check_token(request: Request, config: Config) -> bool:
    """FR-C-06: constant-time comparison of x-cp-token with the shared secret."""
    secret = config.listen.shared_secret
    if secret is None:
        return True
    given = request.headers.get(TOKEN_HEADER, "")
    return hmac.compare_digest(given.encode(), secret.get_secret_value().encode())


async def healthz(_request: Request) -> Response:
    """Liveness only. Readiness (vault unlocked, detectors up) is ``/readyz`` (M2+)."""
    return JSONResponse({"status": "ok"})


async def api_hello(_request: Request) -> Response:
    """FR-P-04: Claude Code's connection-warming probe, answered locally."""
    return Response(status_code=200)


async def messages(request: Request) -> Response:
    return await _content_endpoint(request, "messages")


async def count_tokens(request: Request) -> Response:
    return await _content_endpoint(request, "count_tokens")


async def _content_endpoint(request: Request, endpoint: Endpoint) -> Response:
    st = _state(request)
    rid = _new_request_id()
    rec: dict[str, object] = {
        "request_id": rid,
        "endpoint": endpoint,
        "session_id": request.headers.get(SESSION_HEADER),
    }

    def blocked(engagement: str | None, status: int, reason: str, err: str, msg: str) -> Response:
        st.audit.record(engagement, {**rec, "engagement": engagement, "status": status,
                                     "outcome": f"blocked:{reason}"})  # fmt: skip
        return anthropic_error(status, err, msg, rid)

    if not _check_token(request, st.config):
        return blocked(None, 401, "token", "authentication_error", "invalid or missing x-cp-token")
    try:
        engagement = resolve_engagement(request.headers.get(ENGAGEMENT_HEADER), st.config)
    except EngagementError as exc:
        return blocked(None, 400, "engagement", "invalid_request_error", str(exc))

    if endpoint == "count_tokens" and st.config.policies.count_tokens == "reject":
        # D-26: 404 so Claude Code treats the endpoint as unavailable.
        return blocked(engagement, 404, "count_tokens_policy", "not_found_error",
                       "count_tokens disabled by proxy policy")  # fmt: skip

    body = await request.body()
    # FR-S-12: decode failure aborts like a post-check hit (422).
    try:
        parsed = json.loads(body)
    except (ValueError, UnicodeDecodeError):
        return blocked(engagement, 422, "decode_error", "invalid_request_error",
                       "request body is not valid JSON")  # fmt: skip
    if not isinstance(parsed, dict):
        return blocked(engagement, 422, "decode_error", "invalid_request_error",
                       "request body must be a JSON object")  # fmt: skip
    if isinstance(parsed.get("model"), str):
        rec["model"] = parsed["model"]

    ctx = RequestContext(request_id=rid, engagement=engagement, endpoint=endpoint)
    try:
        sanitized = await sanitize_or_block(st.sanitizer, body, ctx)
    except PipelineBlocked as exc:
        log.warning("request %s blocked: %s", rid, exc.reason)
        error_type = "api_error" if exc.status >= 500 else "invalid_request_error"
        owner = None if exc.reason == "unknown_engagement" else engagement
        return blocked(owner, exc.status, exc.reason, error_type,
                       f"blocked by confidential-proxy: {exc.reason}")  # fmt: skip
    report = sanitized.report
    rec |= {
        "engagement": engagement,
        "new_entries": report.new_entries,
        "replacements": report.replacements,
        "ignored": report.ignored,
        "degraded": report.degraded,
        "ner_chunks": report.ner_chunks,
        "cache": {"hits": report.cache_hits, "misses": report.cache_misses},
        "durations_ms": {k: round(v, 1) for k, v in report.durations_ms.items()},
    }
    st.audit.capture(engagement, rid, sanitized.body)
    matcher = sanitized.matcher if endpoint == "messages" else None
    meta: dict[str, object] = {}
    response = await _forward(request, st, rid, sanitized.body, engagement, matcher, meta)
    st.audit.record(engagement, {**rec, **meta, "outcome": "forwarded"})
    return response


async def models(request: Request) -> Response:
    """FR-P-03: pass through unchanged."""
    return await _guarded_passthrough(request)


async def passthrough(request: Request) -> Response:
    """FR-P-05: explicitly configured paths, forwarded unchanged (body included)."""
    return await _guarded_passthrough(request)


async def _guarded_passthrough(request: Request) -> Response:
    st = _state(request)
    rid = _new_request_id()
    if not _check_token(request, st.config):
        return anthropic_error(401, "authentication_error", "invalid or missing x-cp-token", rid)
    body = await request.body()
    return await _forward(request, st, rid, body, engagement=None)


async def _forward(
    request: Request,
    st: _State,
    rid: str,
    body: bytes,
    engagement: str | None,
    matcher: VaultMatcher | None = None,
    meta: dict[str, object] | None = None,
) -> Response:
    meta = meta if meta is not None else {}
    assert st.client is not None, "lifespan did not start"  # noqa: S101 - programming error
    started = time.monotonic()
    url = st.config.upstream.base_url + request.url.path
    if request.url.query:
        url += "?" + request.url.query
    headers, dropped = request_headers(request.headers.raw, st.config)
    _report_dropped(st, dropped)

    upstream_req = st.client.build_request(request.method, url, headers=headers, content=body)
    try:
        resp = await st.client.send(upstream_req, stream=True)
    except httpx.TimeoutException:
        log.warning("request %s: upstream timeout", rid)
        meta["status"] = 504
        return anthropic_error(504, "api_error", "confidential-proxy: upstream timeout", rid)
    except httpx.HTTPError as exc:
        log.warning("request %s: upstream unreachable (%s)", rid, type(exc).__name__)
        meta["status"] = 502
        return anthropic_error(502, "api_error", "confidential-proxy: upstream unreachable", rid)

    out_headers = response_headers(resp.headers.raw)
    out_headers.append((REQUEST_ID_HEADER, rid.encode()))
    meta |= {
        "status": resp.status_code,
        "upstream_request_id": resp.headers.get("request-id"),
        "ttfb_ms": round((time.monotonic() - started) * 1000, 1),
    }
    log.info(
        "%s %s %s -> %d engagement=%s upstream_request_id=%s ttfb_ms=%d",
        rid,
        request.method,
        request.url.path,
        resp.status_code,
        engagement or "-",
        resp.headers.get("request-id", "-"),
        (time.monotonic() - started) * 1000,
    )

    content_type = resp.headers.get("content-type", "")
    restore = matcher if 200 <= resp.status_code < 300 else None
    if content_type.startswith("text/event-stream"):
        streaming = StreamingResponse(_relay_sse(resp, rid, restore), status_code=resp.status_code)
        streaming.raw_headers = out_headers
        return streaming

    try:
        content = await resp.aread()
    except httpx.HTTPError as exc:
        log.warning("request %s: upstream body read failed (%s)", rid, type(exc).__name__)
        return anthropic_error(
            502, "api_error", "confidential-proxy: upstream body read failed", rid
        )
    finally:
        await resp.aclose()
    if restore is not None and content_type.startswith("application/json"):
        content = _restore_json(content, restore, rid)
    plain = Response(content, status_code=resp.status_code)
    plain.raw_headers = [*out_headers, (b"content-length", str(len(content)).encode())]
    return plain


def _restore_json(content: bytes, matcher: VaultMatcher, rid: str) -> bytes:
    """FR-R-04: restore a non-streaming response; unparseable bodies pass unchanged."""
    try:
        message = json.loads(content)
    except (ValueError, UnicodeDecodeError):
        log.warning("request %s: response body not JSON; not restored", rid)
        return content
    if not isinstance(message, dict):
        return content
    _log_unknown(rid, unknown_pseudonyms(content.decode("utf-8", "replace"), matcher))
    restored = restore_message(message, matcher)
    return json.dumps(restored, ensure_ascii=False, separators=(",", ":")).encode()


def _log_unknown(rid: str, tokens: list[str]) -> None:
    """FR-R-07: invented pseudonyms are left as they are and logged."""
    if tokens:
        log.warning("request %s: unknown_pseudonym x%d: %s", rid, len(tokens),
                    ", ".join(sorted(set(tokens))[:10]))  # fmt: skip


async def _relay_sse(
    resp: httpx.Response, rid: str, matcher: VaultMatcher | None
) -> AsyncIterator[bytes]:
    """Relay SSE events as soon as they are complete (FR-P-12), restoring them (FR-R-05)."""
    parser = SseParser()
    restorer = SseRestorer(matcher) if matcher is not None else None
    try:
        async for chunk in resp.aiter_bytes():
            events = parser.feed(chunk)
            if not events:
                continue
            if restorer is None:
                yield b"".join(e.raw for e in events)
            else:
                out = b"".join(frame for e in events for frame in restorer.process(e))
                if out:
                    yield out
        tail = parser.pending()
        if tail.strip():
            log.warning("request %s: upstream stream ended inside an event", rid)
            yield STREAM_ERROR_EVENT
        elif tail:
            yield tail
    except httpx.HTTPError as exc:
        log.warning("request %s: upstream stream interrupted (%s)", rid, type(exc).__name__)
        yield STREAM_ERROR_EVENT
    finally:
        await resp.aclose()
        if restorer is not None:
            _log_unknown(rid, restorer.unknown)


def _report_dropped(st: _State, dropped: list[str]) -> None:
    """Log each dropped request header name once per process (names only, D-24)."""
    if st.reported_dropped is None:
        st.reported_dropped = set()
    for name in dropped:
        if name not in st.reported_dropped:
            st.reported_dropped.add(name)
            log.info("dropping request header not in forward policy: %s", name)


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


def create_app(
    config: Config,
    *,
    engagements: Engagements | None = None,
    sanitizer: Sanitizer | None = None,
    ner: NerDetector | None = None,
    audit: AuditLog | None = None,
) -> Starlette:
    """Build the app. Raises ``NerError`` if NER is enabled but cannot run (D-43)."""
    engagements = engagements or Engagements(config)
    if ner is None and sanitizer is None:
        ner = build_ner_detector(config)
    state = _State(
        config=config,
        sanitizer=sanitizer or VaultSanitizer(config, engagements, ner=ner),
        engagements=engagements,
        audit=audit or AuditLog(config),
    )

    @asynccontextmanager
    async def lifespan(_app: Starlette) -> AsyncIterator[None]:
        if config.vault.unlock == "startup":
            locked = engagements.unlock_all()  # FR-E-04
            for name in locked:
                log.warning("engagement %s is locked; its requests will be rejected", name)
        state.audit.prune()
        state.client = create_client(config)
        try:
            yield
        finally:
            await state.client.aclose()
            if ner is not None:
                ner.close()
            engagements.close()

    routes = [
        Route("/healthz", healthz, methods=["GET"]),
        Route("/api/hello", api_hello, methods=["HEAD"]),
        Route("/v1/messages", messages, methods=["POST"]),
        Route("/v1/messages/count_tokens", count_tokens, methods=["POST"]),
        Route("/v1/models", models, methods=["GET"]),
        *(Route(p, passthrough, methods=PASSTHROUGH_METHODS) for p in config.passthrough_paths),
    ]
    app = Starlette(
        routes=routes,
        exception_handlers={HTTPException: _http_exception},
        lifespan=lifespan,
    )
    app.state.proxy = state
    app.state.config = config
    return app
