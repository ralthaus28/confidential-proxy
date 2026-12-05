"""Sanitizer seam and its fail-closed wrapper (FR-S-01, FR-S-12, D-23)."""

from __future__ import annotations

import asyncio
import logging

import pytest

from confidential_proxy.sanitize.pipeline import (
    UNSAFE_PASSTHROUGH_ENV,
    PipelineBlocked,
    RequestContext,
    UnavailableSanitizer,
    UnsafePassthroughSanitizer,
    sanitize_or_block,
    select_sanitizer,
)

CTX = RequestContext(request_id="cp_test", engagement="demo", endpoint="messages")


def run(coro):  # type: ignore[no-untyped-def]
    return asyncio.run(coro)


def test_default_selection_fails_closed() -> None:
    sanitizer = select_sanitizer({})
    assert isinstance(sanitizer, UnavailableSanitizer)
    with pytest.raises(PipelineBlocked) as info:
        run(sanitize_or_block(sanitizer, b"{}", CTX))
    assert info.value.status == 503
    assert info.value.reason == "no_sanitizer"


@pytest.mark.parametrize("value", ["", "0", "true", "yes", " 1", "1 "])
def test_only_exact_flag_enables_passthrough(value: str) -> None:
    assert isinstance(select_sanitizer({UNSAFE_PASSTHROUGH_ENV: value}), UnavailableSanitizer)


def test_unsafe_passthrough_is_identity_and_warns(caplog: pytest.LogCaptureFixture) -> None:
    with caplog.at_level(logging.WARNING):
        sanitizer = select_sanitizer({UNSAFE_PASSTHROUGH_ENV: "1"})
    assert isinstance(sanitizer, UnsafePassthroughSanitizer)
    assert "UNSAFE" in caplog.text
    body = b'{"messages": [{"role": "user", "content": "x"}]}'
    assert run(sanitize_or_block(sanitizer, body, CTX)) is body


class _Exploding:
    name = "exploding"

    def __init__(self, exc: BaseException) -> None:
        self.exc = exc

    async def sanitize(self, body: bytes, ctx: RequestContext) -> bytes:
        raise self.exc


class _WrongType:
    name = "wrong"

    async def sanitize(self, body: bytes, ctx: RequestContext) -> bytes:
        return "not bytes"  # type: ignore[return-value]


def test_internal_error_blocks_without_leaking_message(
    caplog: pytest.LogCaptureFixture, canaries: list[str]
) -> None:  # FR-S-12, FR-A-02
    with caplog.at_level(logging.DEBUG), pytest.raises(PipelineBlocked) as info:
        run(sanitize_or_block(_Exploding(ValueError(canaries[0])), b"{}", CTX))
    assert info.value.status == 422
    assert info.value.reason == "internal_error"
    assert info.value.__cause__ is None
    assert info.value.__suppress_context__
    assert canaries[0] not in caplog.text
    assert canaries[0] not in str(info.value)
    assert "ValueError" in caplog.text


def test_wrong_return_type_blocks() -> None:
    with pytest.raises(PipelineBlocked, match="internal_error"):
        run(sanitize_or_block(_WrongType(), b"{}", CTX))


def test_blocked_from_sanitizer_propagates_unchanged() -> None:
    with pytest.raises(PipelineBlocked) as info:
        run(sanitize_or_block(_Exploding(PipelineBlocked("post_check", 422)), b"{}", CTX))
    assert info.value.reason == "post_check"
