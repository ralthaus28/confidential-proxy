"""Select the prose that the NER detector reads (D-45).

NER models mislabel code and tool output, and they are slow on a CPU. Only lines that
read like natural language are passed on, grouped into chunks. Chunks end at blank lines,
so that editing one paragraph leaves the others, and their cached results, unchanged.
"""

from __future__ import annotations

import re
from collections.abc import Iterator
from typing import Any

MAX_CHUNK = 400
"""Characters per chunk: the fastest size measured for GLiNER on a CPU."""
OVERLAP = 60
"""Carried over when a long sentence must be cut, so that a name at the cut stays whole."""

_LINE_PREFIX = re.compile(r"^\s*(?:\d+\s*[→\t|]\s?)?\s*(?:[-*+>]|#{1,6}|\d{1,3}[.)])?\s*")
_MARKUP = re.compile(r"\*\*|__|`")
_WORD = re.compile(r"[^\W\d_]+(?:['’-][^\W\d_]+)*")
_CODE = re.compile(
    r"[^\s.!?:]\s{2,}\S|[;{}]\s*$|=>|->|::|==|!=|&&|\|\||[\w\])]\(|\w\.\w+\(|^\s*[\w.\[\]]+\s*[:+-]?=\s|</?\w+>"
    r"|^\s*(?:def|class|import|from\s+\S+\s+import|return|const|let|var|function|func|fn|pub|"
    r"if|elif|else|for|while|try|except|public|private|static|package|using|#include)\b.*[:;({,]"
    r"|^\s*import\s"
)
_SENTENCE_END = re.compile(r"(?<=[.!?:;])\s+")


def _is_prose(line: str) -> bool:
    if _CODE.search(line):
        return False
    words = [w for w in _WORD.findall(line) if len(w) > 1]
    if len(words) < 2:
        return False
    dense = re.sub(r"\s", "", line)
    letters = sum(c.isalpha() for c in dense)
    symbols = sum(not c.isalnum() and c not in ".,;:!?'\"()-’“”„" for c in dense)
    return letters / len(dense) >= 0.75 and symbols / len(dense) <= 0.08


def prose_chunks(text: str) -> list[str]:
    """Prose parts of ``text`` in pieces of at most ``MAX_CHUNK`` characters."""
    chunks: list[str] = []
    current = ""

    def flush() -> None:
        nonlocal current
        if current.strip():
            chunks.append(current.strip())
        current = ""

    for raw in text.splitlines():
        line = _MARKUP.sub("", _LINE_PREFIX.sub("", raw, count=1)).strip()
        if not line or not _is_prose(line):
            flush()
            continue
        for piece in _pieces(line):
            if len(current) + len(piece) + 1 > MAX_CHUNK:
                flush()
            current = f"{current} {piece}" if current else piece
    flush()
    return chunks


def _pieces(line: str) -> Iterator[str]:
    """Sentences; longer ones are cut at spaces with an overlap."""
    for sentence in _SENTENCE_END.split(line):
        rest = sentence
        while len(rest) > MAX_CHUNK:
            cut = rest.rfind(" ", OVERLAP * 2, MAX_CHUNK)
            cut = cut if cut > 0 else MAX_CHUNK
            yield rest[:cut]
            back = rest.find(" ", cut - OVERLAP, cut)
            rest = rest[back + 1 if back > 0 else cut :]
        if rest:
            yield rest


def prose_strings(body: dict[str, Any]) -> Iterator[str]:
    """Strings NER may read: prompts, assistant text, tool results and text documents.

    System prompt, tool definitions and tool inputs are covered by the vault and the regex
    detector only; thinking blocks are never touched.
    """
    messages = body.get("messages")
    for message in messages if isinstance(messages, list) else []:
        if isinstance(message, dict):
            yield from _content(message.get("content"))


def _content(content: Any) -> Iterator[str]:
    if isinstance(content, str):
        yield content
        return
    for block in content if isinstance(content, list) else []:
        if not isinstance(block, dict):
            continue
        kind = block.get("type")
        if kind == "text" and isinstance(block.get("text"), str):
            yield block["text"]
        elif kind == "tool_result":
            yield from _content(block.get("content"))
        elif kind == "document" and isinstance(block.get("source"), dict):
            source = block["source"]
            if source.get("type") == "text" and isinstance(source.get("data"), str):
                yield source["data"]
            else:
                yield from _content(source.get("content"))
