"""Deny-by-default walk over a Messages API request body (FR-S-02..FR-S-07, D-28, D-29).

Every string is sanitized unless it sits at a known structural position:
message ``role``; block ``type``/``id``/``tool_use_id``/``signature``/``cache_control``;
base64 ``source.data``; tool definition ``type``/``cache_control``; top-level ``model``.
Inside free-form payloads (tool input, input schemas, metadata, unknown fields)
keys are scanned as well, and nothing is exempt.

Thinking blocks are forwarded unchanged (FR-S-05). Each top-level block's
result is cached by (engagement, vault version, content hash) (FR-S-07). Every
replaced string is re-scanned immediately (post-check, FR-S-11).
"""

from __future__ import annotations

import hashlib
import json
import marshal
import re
from collections import Counter, OrderedDict
from typing import Any

from confidential_proxy.sanitize.pipeline import PipelineBlocked
from confidential_proxy.sanitize.spans import Span
from confidential_proxy.sanitize.text import (
    TextDetector,
    UnmappedFinding,
    post_check,
    sanitize_text,
)
from confidential_proxy.vault.matcher import VaultMatcher

MODEL_NOTICE = (
    "Note from confidential-proxy: identifiers in this conversation (hosts, IP addresses, "
    "domains, user accounts, organisations, people, secrets) are consistent pseudonyms, "
    "for example h0007.org03.invalid, 240.0.7.5, ORG03\\user0012 or SECRET-0005. They are "
    "translated back to real values locally. Reproduce them exactly as written, including "
    "in commands, file paths and tool calls; do not alter their spelling, expand them or "
    "guess the real values."
)

THINKING_TYPES = frozenset({"thinking", "redacted_thinking"})
TOOL_CALL_TYPES = frozenset({"tool_use", "server_tool_use", "mcp_tool_use"})
BLOCK_EXEMPT = frozenset({"type", "id", "tool_use_id", "signature", "cache_control"})
TOOL_DEF_EXEMPT = frozenset({"type", "cache_control"})
TOP_EXEMPT = frozenset({"model"})
TOOL_NAME = re.compile(r"^[a-zA-Z0-9_-]{1,64}$")

Json = Any


class BlockCache:
    """LRU of sanitized blocks keyed by (engagement, vault version, kind, sha256)."""

    def __init__(self, max_entries: int = 50_000) -> None:
        self._data: OrderedDict[tuple[str, int, str, str], Json] = OrderedDict()
        self.max_entries = max_entries
        self.hits = 0
        self.misses = 0

    def get(self, key: tuple[str, int, str, str]) -> tuple[bool, Json]:
        if key in self._data:
            self._data.move_to_end(key)
            self.hits += 1
            return True, self._data[key]
        self.misses += 1
        return False, None

    def contains(self, key: tuple[str, int, str, str]) -> bool:
        return key in self._data

    def put(self, key: tuple[str, int, str, str], value: Json) -> None:
        self._data[key] = value
        self._data.move_to_end(key)
        while len(self._data) > self.max_entries:
            self._data.popitem(last=False)


class RequestWalker:
    def __init__(
        self,
        matcher: VaultMatcher,
        *,
        engagement: str,
        version: int,
        cache: BlockCache,
        model_notice: bool = True,
        attribution_pattern: str | None = None,
        detector: TextDetector | None = None,
        stats: Counter[tuple[str, str]] | None = None,
        digests: dict[int, str] | None = None,
        fingerprint: str = "",
    ) -> None:
        self._m = matcher
        self._fingerprint = fingerprint
        self._digests = digests if digests is not None else {}
        self.encoded: dict[int, str] = {}
        """id(output block) -> its JSON encoding, for ``encode_json`` (cached across requests)."""
        self._detector = detector
        self.stats: Counter[tuple[str, str]] = stats if stats is not None else Counter()
        self._engagement = engagement
        self._version = version
        self._cache = cache
        self._notice = model_notice
        self._attribution = re.compile(attribution_pattern) if attribution_pattern else None

    # --- entry point -----------------------------------------------------------------------

    def walk(self, body: dict[str, Json]) -> dict[str, Json]:
        out: dict[str, Json] = {}
        for key, value in body.items():
            if key in TOP_EXEMPT:
                out[key] = value
            elif key == "system":
                out[key] = self._system(value)
            elif key == "messages" and isinstance(value, list):
                out[key] = [self._cached("message", m, self._message) for m in value]
            elif key == "tools" and isinstance(value, list):
                out[key] = [self._cached("tool", t, self._tool_def) for t in value]
            elif key == "tool_choice" and isinstance(value, dict):
                out[key] = self._tool_choice(value)
            else:
                out[key] = self._free(value)
        if self._notice:
            out["system"] = self._with_notice(out.get("system"))
        return out

    # --- structure -------------------------------------------------------------------------

    def _system(self, value: Json) -> Json:
        if isinstance(value, str):
            return self._cached("system-str", value, self._text)
        if not isinstance(value, list):
            return self._free(value)
        out = []
        for i, block in enumerate(value):
            if (
                i == 0
                and self._attribution is not None
                and isinstance(block, dict)
                and isinstance(block.get("text"), str)
                and self._attribution.search(block["text"])
            ):
                out.append(block)  # FR-S-04: attribution block stays byte-identical
            else:
                out.append(self._cached("block", block, self._block))
        return out

    def _with_notice(self, system: Json) -> Json:
        if system is None:
            return [{"type": "text", "text": MODEL_NOTICE}]
        if isinstance(system, str):
            return system + "\n\n" + MODEL_NOTICE
        if isinstance(system, list):
            return [*system, {"type": "text", "text": MODEL_NOTICE}]
        return system

    def _message(self, msg: Json) -> Json:
        if not isinstance(msg, dict):
            return self._free(msg)
        out = {}
        for key, value in msg.items():
            if key == "role":
                out[key] = value
            elif key == "content":
                out[key] = self._content(value)
            else:
                out[key] = self._free(value)
        return out

    def _content(self, value: Json) -> Json:
        if isinstance(value, str):
            return self._text(value)
        if isinstance(value, list):
            return [self._block(b) for b in value]
        return self._free(value)

    def _block(self, block: Json) -> Json:
        if not isinstance(block, dict):
            return self._free(block)
        btype = block.get("type")
        if btype in THINKING_TYPES:
            return block
        out = {}
        for key, value in block.items():
            if key in BLOCK_EXEMPT:
                out[key] = value
            elif key == "name" and btype in TOOL_CALL_TYPES and isinstance(value, str):
                out[key] = self._tool_name(value)
            elif key == "content":
                out[key] = self._content(value)
            elif key == "source" and isinstance(value, dict):
                out[key] = self._source(value)
            else:
                out[key] = self._free(value)
        return out

    def _source(self, src: dict[str, Json]) -> Json:
        stype = src.get("type")
        out = {}
        for key, value in src.items():
            if key in ("type", "media_type"):
                out[key] = value
            elif key == "data" and stype == "base64":
                out[key] = value  # binary payload; image/document policy is FR-S-06 (M6)
            elif key == "content":
                out[key] = self._content(value)
            else:
                out[key] = self._free(value)
        return out

    def _tool_def(self, tool: Json) -> Json:
        if not isinstance(tool, dict):
            return self._free(tool)
        out = {}
        for key, value in tool.items():
            if key in TOOL_DEF_EXEMPT:
                out[key] = value
            elif key == "name" and isinstance(value, str):
                out[key] = self._tool_name(value)
            else:
                out[key] = self._free(value)
        return out

    def _tool_choice(self, choice: dict[str, Json]) -> Json:
        out = {}
        for key, value in choice.items():
            if key == "type":
                out[key] = value
            elif key == "name" and isinstance(value, str):
                out[key] = self._tool_name(value)
            else:
                out[key] = self._free(value)
        return out

    # --- leaves ----------------------------------------------------------------------------

    def _free(self, value: Json) -> Json:
        if isinstance(value, str):
            return self._text(value)
        if isinstance(value, list):
            return [self._free(v) for v in value]
        if isinstance(value, dict):
            out: dict[str, Json] = {}
            for k, v in value.items():
                new_key = self._text(k)
                if new_key in out:
                    raise PipelineBlocked("key_collision")
                out[new_key] = self._free(v)
            return out
        return value

    def _text(self, text: str) -> str:
        try:
            out = sanitize_text(text, self._m, self._detector, self.stats)
        except UnmappedFinding:
            raise PipelineBlocked("post_check") from None
        if post_check(out, self._m, self._detector):
            raise PipelineBlocked("post_check")
        return out

    def _tool_name(self, name: str) -> str:
        out = self._text(name)
        if out != name and not TOOL_NAME.fullmatch(out):
            # D-28: tool names must stay valid; never forward the real name instead.
            raise PipelineBlocked("tool_name")
        return out

    def _digest(self, value: Json) -> str:
        """sha256 of a block, computed once per request object (shared between passes)."""
        digest = self._digests.get(id(value))
        if digest is None:
            # marshal format 2 has no object references, so equal JSON values always
            # serialize identically; it is ~3x faster than json.dumps. In-memory keys only.
            digest = hashlib.sha256(marshal.dumps(value, 2)).hexdigest()
            self._digests[id(value)] = digest
        return digest

    def _cache_key(self, kind: str, value: Json) -> tuple[str, int, str, str]:
        return (self._engagement, self._version, self._kind(kind), self._digest(value))

    def _kind(self, kind: str) -> str:
        """Results are only valid for the detector state that produced them (D-48)."""
        return f"{kind}:{self._fingerprint}"

    def _cached(self, kind: str, value: Json, fn: Any) -> Json:
        key = self._cache_key(kind, value)
        hit, cached = self._cache.get(key)
        if hit:
            result, delta, encoded = cached
            self.stats.update(delta)
            self.encoded[id(result)] = encoded
            return result
        before = Counter(self.stats)
        result = fn(value)
        encoded = json.dumps(result, ensure_ascii=False, separators=(",", ":"))
        self._cache.put(key, (result, self.stats - before, encoded))
        self.encoded[id(result)] = encoded
        return result


def encode_json(value: Json, encoded: dict[int, str]) -> str:
    """``json.dumps(value, ensure_ascii=False, separators=(",", ":"))``, reusing the
    encodings of cached blocks instead of serializing them again."""
    pre = encoded.get(id(value))
    if pre is not None:
        return pre
    if isinstance(value, dict):
        return (
            "{"
            + ",".join(
                json.dumps(k, ensure_ascii=False) + ":" + encode_json(v, encoded)
                for k, v in value.items()
            )
            + "}"
        )
    if isinstance(value, list):
        return "[" + ",".join(encode_json(v, encoded) for v in value) + "]"
    return json.dumps(value, ensure_ascii=False, separators=(",", ":"))


class DetectWalker(RequestWalker):
    """Pass 1 (D-41): visit exactly the strings pass 2 sanitizes, collect detector findings.

    Blocks scanned once are remembered per content hash and detector fingerprint
    (independent of the vault version), but only after their findings were stored
    (``commit``).
    """

    def __init__(
        self,
        matcher: VaultMatcher,
        *,
        engagement: str,
        version: int,
        cache: BlockCache,
        detector: TextDetector,
        digests: dict[int, str],
        attribution_pattern: str | None = None,
        fingerprint: str = "",
    ) -> None:
        super().__init__(matcher, engagement=engagement, version=-1, cache=cache,
                         model_notice=False, attribution_pattern=attribution_pattern,
                         detector=detector, digests=digests, fingerprint=fingerprint)  # fmt: skip
        self._sanitized_version = version
        self.findings: dict[tuple[str, str], Span] = {}
        self._pending: list[tuple[str, int, str, str]] = []

    def _text(self, text: str) -> str:
        assert self._detector is not None  # noqa: S101 - set in __init__
        masks = [h for h, _ in self._m.find_pseudonyms(text)] + self._m.find_allowlisted(text)
        for span in self._detector.detect_sync(text):
            if any(span.start < h.end and h.start < span.end for h in masks):
                continue  # FR-S-09 / FR-S-10: pseudonyms and allowlisted values are no findings
            value = text[span.start : span.end]
            self.findings.setdefault((span.type, value), span)
        return text

    def _tool_name(self, name: str) -> str:
        return self._text(name)

    def _cached(self, kind: str, value: Json, fn: Any) -> Json:
        digest = self._digest(value)
        done = (self._engagement, self._sanitized_version, self._kind(kind), digest)
        if self._cache.contains(done):
            return value  # fully sanitized at this vault version: its findings are stored
        key = (self._engagement, -1, "detect:" + self._kind(kind), digest)
        hit, _ = self._cache.get(key)
        if not hit:
            fn(value)
            self._pending.append(key)
        return value

    def commit(self) -> None:
        for key in self._pending:
            self._cache.put(key, True)
        self._pending.clear()
