"""Property: SSE framing is lossless and independent of chunking (FR-R-08, T-02)."""

from __future__ import annotations

import itertools

from hypothesis import given
from hypothesis import strategies as st

from confidential_proxy.restore.sse import SseParser

EOL = st.sampled_from([b"\n", b"\r\n", b"\r"])
TEXT = st.text(
    alphabet=st.characters(blacklist_characters="\r\n", blacklist_categories=("Cs",)), max_size=20
)


@st.composite
def sse_streams(draw: st.DrawFn) -> bytes:
    out = b""
    for _ in range(draw(st.integers(0, 6))):
        lines = draw(
            st.lists(
                st.tuples(st.sampled_from(["event", "data", "id", ""]), TEXT),
                min_size=1,
                max_size=4,
            )
        )
        for field, value in lines:
            sep = draw(st.sampled_from([": ", ":"]))
            out += (field + sep + value).encode() + draw(EOL)
        out += draw(EOL)
    if draw(st.booleans()):  # trailing incomplete event
        out += b"data: tail"
    return out


@st.composite
def chunkings(draw: st.DrawFn) -> tuple[bytes, list[bytes]]:
    stream = draw(sse_streams())
    cuts = sorted(draw(st.lists(st.integers(0, len(stream)), max_size=12)))
    bounds = [0, *cuts, len(stream)]
    return stream, [stream[a:b] for a, b in itertools.pairwise(bounds)]


@given(chunkings())
def test_framing_lossless_for_any_chunking(case: tuple[bytes, list[bytes]]) -> None:
    stream, chunks = case
    whole = SseParser()
    expected = [(e.raw, e.event, e.data) for e in whole.feed(stream)]

    parser = SseParser()
    got = [(e.raw, e.event, e.data) for c in chunks for e in parser.feed(c)]
    tail = parser.pending()

    assert got == expected
    assert b"".join(raw for raw, _, _ in got) + tail == stream
