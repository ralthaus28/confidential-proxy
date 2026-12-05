"""Seed files and automatic typing for ``cproxy seed`` / ``allow`` (FR-CLI, D-41)."""

from __future__ import annotations

import csv
import io
from pathlib import Path
from typing import get_args

import yaml

from confidential_proxy.config import EntityType
from confidential_proxy.sanitize.spans import merge_spans
from confidential_proxy.sanitize.text import TextDetector

ENTITY_TYPES: frozenset[str] = frozenset(get_args(EntityType))


class SeedFileError(ValueError):
    """Message names the line or entry, never the value."""


def auto_type(value: str, detector: TextDetector | None) -> EntityType:
    """Type of a bare value: the detector span covering all of it, else ``generic``."""
    text = value.strip()
    if detector is not None:
        whole = [s for s in detector.detect_sync(text) if s.start == 0 and s.end == len(text)]
        if whole:
            return merge_spans(whole)[0].type  # type: ignore[return-value]
    return "generic"


def _typed(etype: str | None, value: str, where: str) -> tuple[EntityType | None, str]:
    if etype is not None and etype not in ENTITY_TYPES:
        raise SeedFileError(f"{where}: unknown type")
    if not value.strip():
        raise SeedFileError(f"{where}: empty value")
    return etype, value.strip()  # type: ignore[return-value]


def parse_seed_file(path: Path) -> list[tuple[EntityType | None, str]]:
    text = path.read_text(encoding="utf-8")
    suffix = path.suffix.lower()
    if suffix in (".yaml", ".yml"):
        return _parse_yaml(text)
    if suffix == ".csv":
        return _parse_csv(text)
    return _parse_txt(text)


def _parse_txt(text: str) -> list[tuple[EntityType | None, str]]:
    out = []
    for lineno, raw in enumerate(text.splitlines(), start=1):
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        head, sep, rest = line.partition(":")
        if sep and head.strip() in ENTITY_TYPES:
            out.append(_typed(head.strip(), rest, f"line {lineno}"))
        else:
            out.append(_typed(None, line, f"line {lineno}"))
    return out


def _parse_csv(text: str) -> list[tuple[EntityType | None, str]]:
    out = []
    for lineno, row in enumerate(csv.reader(io.StringIO(text)), start=1):
        cells = [c.strip() for c in row]
        if not cells or not any(cells) or cells[0].startswith("#"):
            continue
        if lineno == 1 and [c.lower() for c in cells] == ["type", "value"]:
            continue
        if len(cells) == 1:
            out.append(_typed(None, cells[0], f"line {lineno}"))
        elif len(cells) == 2:
            out.append(_typed(cells[0] or None, cells[1], f"line {lineno}"))
        else:
            raise SeedFileError(f"line {lineno}: expected 'type,value'")
    return out


def _parse_yaml(text: str) -> list[tuple[EntityType | None, str]]:
    try:
        data = yaml.safe_load(text)
    except yaml.YAMLError:
        raise SeedFileError("not valid YAML") from None
    out: list[tuple[EntityType | None, str]] = []
    if isinstance(data, dict):
        for etype, values in data.items():
            if not isinstance(values, list):
                raise SeedFileError(f"entry {etype}: expected a list")
            out += [_typed(str(etype), str(v), f"entry {etype}") for v in values]
    elif isinstance(data, list):
        for i, item in enumerate(data, start=1):
            if isinstance(item, (str, int, float)) and not isinstance(item, bool):
                out.append(_typed(None, str(item), f"item {i}"))
            elif isinstance(item, dict) and "value" in item:
                etype = item.get("type")
                out.append(
                    _typed(None if etype is None else str(etype), str(item["value"]), f"item {i}")
                )
            else:
                raise SeedFileError(f"item {i}: expected a string or {{type, value}}")
    elif data is not None:
        raise SeedFileError("expected a list or a mapping")
    return out
