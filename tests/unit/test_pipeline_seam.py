"""Fail-closed wrapper around the sanitizer (FR-S-01, FR-S-12)."""

from __future__ import annotations

import asyncio
import logging

import pytest

from confidential_proxy.sanitize.pipeline import (
    PipelineBlocked,
    RequestContext,
    Sanitized,
    sanitize_or_block,
)

CTX = RequestContext(request_id="cp_test", engagement="demo", endpoint="messages")


class _Exploding:
    name = "exploding"

    def __init__(self, exc: BaseException) -> None:
        self.exc = exc

    async def sanitize(self, body: bytes, ctx: RequestContext) -> Sanitized:
        raise self.exc


class _WrongType:
    name = "wrong"

    async def sanitize(self, body: bytes, ctx: RequestContext) -> Sanitized:
        return "not a result"  # type: ignore[return-value]


class _Ok:
    name = "ok"

    async def sanitize(self, body: bytes, ctx: RequestContext) -> Sanitized:
        return Sanitized(body, None)


def test_result_passed_through() -> None:
    assert asyncio.run(sanitize_or_block(_Ok(), b"{}", CTX)).body == b"{}"


def test_internal_error_blocks_without_leaking_message(
    caplog: pytest.LogCaptureFixture, canaries: list[str]
) -> None:  # FR-S-12, FR-A-02
    with caplog.at_level(logging.DEBUG), pytest.raises(PipelineBlocked) as info:
        asyncio.run(sanitize_or_block(_Exploding(ValueError(canaries[0])), b"{}", CTX))
    assert info.value.status == 422
    assert info.value.reason == "internal_error"
    assert info.value.__cause__ is None
    assert info.value.__suppress_context__
    assert canaries[0] not in caplog.text
    assert canaries[0] not in str(info.value)
    assert "ValueError" in caplog.text


def test_wrong_return_type_blocks() -> None:
    with pytest.raises(PipelineBlocked, match="internal_error"):
        asyncio.run(sanitize_or_block(_WrongType(), b"{}", CTX))


def test_blocked_from_sanitizer_propagates_unchanged() -> None:
    with pytest.raises(PipelineBlocked) as info:
        asyncio.run(sanitize_or_block(_Exploding(PipelineBlocked("post_check", 422)), b"{}", CTX))
    assert info.value.reason == "post_check"
