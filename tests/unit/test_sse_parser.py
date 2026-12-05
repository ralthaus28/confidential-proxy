"""SSE event framing for the streaming relay (FR-P-12, FR-R-05, FR-R-08)."""

from __future__ import annotations

from confidential_proxy.restore.sse import SseParser


def feed_all(chunks: list[bytes]) -> tuple[list[bytes], bytes]:
    parser = SseParser()
    raws = [e.raw for c in chunks for e in parser.feed(c)]
    return raws, parser.pending()


def test_single_event_fields() -> None:
    parser = SseParser()
    events = parser.feed(b'event: ping\ndata: {"type": "ping"}\n\n')
    assert len(events) == 1
    assert events[0].event == "ping"
    assert events[0].data == '{"type": "ping"}'
    assert events[0].raw == b'event: ping\ndata: {"type": "ping"}\n\n'
    assert parser.pending() == b""


def test_event_split_across_chunks_is_emitted_once_complete() -> None:
    parser = SseParser()
    assert parser.feed(b"event: message_start\nda") == []
    assert parser.feed(b"ta: {}\n") == []
    events = parser.feed(b"\nevent: ping\n")
    assert [e.event for e in events] == ["message_start"]
    assert parser.pending() == b"event: ping\n"


def test_crlf_and_cr_line_endings_kept_verbatim() -> None:
    raw = b"event: a\r\ndata: 1\r\n\r\nevent: b\rdata: 2\r\rx"
    raws, pending = feed_all([raw])
    assert raws == [b"event: a\r\ndata: 1\r\n\r\n", b"event: b\rdata: 2\r\r"]
    assert pending == b"x"


def test_cr_at_chunk_end_waits_for_possible_lf() -> None:
    parser = SseParser()
    assert parser.feed(b"data: x\r\n\r") == []
    events = parser.feed(b"\nnext")
    assert [e.raw for e in events] == [b"data: x\r\n\r\n"]
    assert parser.pending() == b"next"


def test_multiline_data_comments_and_field_without_space() -> None:
    parser = SseParser()
    [event] = parser.feed(b": keepalive comment\ndata:first\ndata: second\nid: 7\n\n")
    assert event.event is None
    assert event.data == "first\nsecond"


def test_invalid_utf8_does_not_break_framing() -> None:
    parser = SseParser()
    [event] = parser.feed(b"data: \xff\xfe\n\n")
    assert event.raw == b"data: \xff\xfe\n\n"
