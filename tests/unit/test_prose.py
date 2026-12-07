"""Which text NER sees (D-45)."""

from __future__ import annotations

import pytest

from confidential_proxy.detectors.prose import MAX_CHUNK, prose_chunks, prose_strings

PROSE = [
    "During the kickoff, Quirin Faulk asked whether the backup server is in scope.",
    "Im Rahmen des Audits wurde festgestellt, dass Frau Lindqvist Zugriff hat.",
    "please ask tobias about the finding",
    "Contact: Svea Kobalt",
    "- **Customer:** Hofmatt Versicherung",
    "    12→The report was reviewed by Quirin Faulk.",
    "ask Quirin",
    "Danke, Svea!",
]
NOT_PROSE = [
    "def handler(request, client):",
    "    return self.client.get(url, timeout=5)",
    "const user = await db.users.findOne({ id });",
    '{"name": "Django", "version": "5.0"}',
    "445/tcp open  microsoft-ds Windows Server 2022",
    "SMB  10.0.0.5  445  DC01  [+] ACME\\x:y",
    "drwxr-xr-x. 3 root root 4096 Dec  6 17:54 models",
    "import os, sys",
    "| 12 | 34 | ok |",
    "----------------------",
    "x = 1",
    "",
]


@pytest.mark.parametrize("line", PROSE)
def test_prose_lines(line: str) -> None:
    assert prose_chunks(line)


@pytest.mark.parametrize("line", NOT_PROSE)
def test_other_lines(line: str) -> None:
    assert prose_chunks(line) == []


def test_mixed_text_yields_only_the_prose_parts() -> None:
    text = "\n".join([PROSE[0], NOT_PROSE[0], NOT_PROSE[1], PROSE[1]])
    joined = "\n".join(prose_chunks(text))
    assert "Quirin Faulk" in joined and "Lindqvist" in joined and "def handler" not in joined


def test_chunks_are_bounded_and_complete() -> None:
    sentence = "Quirin Faulk and Svea Kobalt discussed the migration plan in detail. "
    for text in (sentence * 40, (sentence + "\n") * 40, "word " * 900):
        chunks = prose_chunks(text)
        assert max(map(len, chunks)) <= MAX_CHUNK
        assert sum(c.count("Svea Kobalt") for c in chunks) >= text.count("Svea Kobalt")


def test_chunks_are_stable_when_text_is_appended() -> None:  # cache reuse
    para = "\n\n".join(f"Paragraph {i} describes the finding in some detail." for i in range(30))
    before = prose_chunks(para)
    after = prose_chunks(para + "\n\nOne more paragraph was added here.")
    assert len(set(after) - set(before)) <= 1


def test_strings_taken_from_the_request() -> None:
    body = {
        "system": [{"type": "text", "text": "system prompt"}],
        "tools": [{"name": "t", "description": "tool description"}],
        "messages": [
            {"role": "user", "content": "plain prompt"},
            {
                "role": "assistant",
                "content": [
                    {"type": "thinking", "thinking": "hidden", "signature": "s"},
                    {"type": "text", "text": "assistant text"},
                    {"type": "tool_use", "id": "1", "name": "t", "input": {"a": "tool input"}},
                ],
            },
            {
                "role": "user",
                "content": [
                    {"type": "tool_result", "tool_use_id": "1", "content": "result string"},
                    {"type": "tool_result", "content": [{"type": "text", "text": "result block"}]},
                    {"type": "document", "source": {"type": "text", "data": "document text"}},
                    {"type": "image", "source": {"type": "base64", "data": "AAAA"}},
                ],
            },
        ],
    }
    assert list(prose_strings(body)) == [
        "plain prompt", "assistant text", "result string", "result block", "document text",
    ]  # fmt: skip
    assert list(prose_strings({"messages": [None, {"content": 5}, {"content": [None]}]})) == []
