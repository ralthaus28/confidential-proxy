"""Detector quality benchmark (T-08): recall and precision per type on the labelled corpus.

    uv run python scripts/benchmark.py                      regex only
    uv run --extra ner python scripts/benchmark.py --ner    regex + NER (needs the model)
    ... --check tests/fixtures/corpus/baseline.json         fail on a regression
    ... --update tests/fixtures/corpus/baseline.json        record the current numbers
    ... --holdout                                           the set never used for tuning
    ... --verbose                                           list misses and false positives

Each file runs through the real pipeline with an empty vault. A label counts as found if
every character of it is replaced, whatever the type: that is what decides about a leak.
A replacement counts as correct if it overlaps a label.
"""

from __future__ import annotations

import argparse
import asyncio
import json
import re
import sys
import tempfile
from collections import Counter
from pathlib import Path

import confidential_proxy.vault.store as store
from confidential_proxy.config import Config, default_data_dir
from confidential_proxy.detectors.ner import NerDetector, build_ner_detector
from confidential_proxy.engagement import Engagements
from confidential_proxy.sanitize.pipeline import (
    RequestContext,
    VaultSanitizer,
    build_regex_detector,
)
from confidential_proxy.sanitize.spans import merge_spans
from confidential_proxy.sanitize.text import find_spans
from confidential_proxy.vault.keys import KdfParams

CORPUS = Path(__file__).resolve().parent.parent / "tests" / "fixtures" / "corpus"
LABEL = re.compile(r"\[\[([a-z0-9_]+):(.+?)\]\]", re.DOTALL)
PASS = "benchmark passphrase"  # noqa: S105 - throwaway vault
Span = tuple[int, int, str]


def load(path: Path) -> tuple[str, list[Span]]:
    out, labels, pos, length = [], [], 0, 0
    raw = path.read_text(encoding="utf-8")
    for m in LABEL.finditer(raw):
        out.append(raw[pos : m.start()])
        length += m.start() - pos
        labels.append((length, length + len(m.group(2)), m.group(1)))
        out.append(m.group(2))
        length += len(m.group(2))
        pos = m.end()
    out.append(raw[pos:])
    return "".join(out), labels


def replaced(text: str, ner: NerDetector | None) -> list[Span]:
    with tempfile.TemporaryDirectory() as tmp:
        cfg = Config(vault={"data_dir": tmp}, policies={"model_notice": False})
        eng = Engagements(cfg, passphrases={"bench": PASS})
        eng.create("bench", passphrase=PASS).close()
        body = json.dumps({"messages": [{"role": "user", "content": text}]}).encode()
        san = VaultSanitizer(cfg, eng, ner=ner)
        asyncio.run(san.sanitize(body, RequestContext("bench", "bench", "messages")))
        matcher = eng.snapshot("bench").matcher
        pseudonyms = eng.open("bench").pseudonyms
        detector = build_regex_detector(cfg, eng.overrides("bench"), matcher, pseudonyms)
        spans, _ = find_spans(text, matcher, detector)
        eng.close()
        return [(s.start, s.end, s.type) for s in merge_spans(spans)]


def main() -> int:
    parser = argparse.ArgumentParser(description=(__doc__ or "").split("\n")[0])
    parser.add_argument("--ner", action="store_true")
    parser.add_argument("--backend", choices=["gliner", "presidio"], default="gliner")
    parser.add_argument("--holdout", action="store_true")
    parser.add_argument("--data-dir", type=Path, default=default_data_dir())
    parser.add_argument("--check", type=Path)
    parser.add_argument("--update", type=Path)
    parser.add_argument("--verbose", action="store_true")
    args = parser.parse_args()
    store.DEFAULT_KDF = KdfParams(n=2**10)
    ner = None
    if args.ner:
        cfg = Config(
            vault={"data_dir": str(args.data_dir)},
            detectors={"ner": {"enabled": True, "backend": args.backend}},
        )
        ner = build_ner_detector(cfg)

    total: Counter[str] = Counter()
    found: Counter[str] = Counter()
    predicted: Counter[str] = Counter()
    correct: Counter[str] = Counter()
    corpus = CORPUS / "holdout" if args.holdout else CORPUS
    for path in sorted(corpus.glob("*.txt")):
        text, labels = load(path)
        spans = replaced(text, ner)
        covered = {i for start, end, _ in spans for i in range(start, end)}
        for start, end, etype in labels:
            total[etype] += 1
            # separators inside a label may stay ("Beat Zurfluh" as two names)
            if all(i in covered for i in range(start, end) if text[i].isalnum()):
                found[etype] += 1
            elif args.verbose:
                print(f"MISS  {path.name:20s} {etype:10s} {text[start:end][:60]!r}")
        for start, end, etype in spans:
            predicted[etype] += 1
            if any(start < b and a < end for a, b, _ in labels):
                correct[etype] += 1
            elif args.verbose:
                print(f"FALSE {path.name:20s} {etype:10s} {text[start:end][:60]!r}")
    if ner is not None:
        ner.close()

    result = {}
    print(f"{'type':12s} {'labels':>6s} {'recall':>7s} {'found':>6s} {'precision':>9s}")
    for etype in sorted(total | predicted):
        recall = found[etype] / total[etype] if total[etype] else 1.0
        precision = correct[etype] / predicted[etype] if predicted[etype] else 1.0
        result[etype] = {"recall": round(recall, 3), "precision": round(precision, 3)}
        print(f"{etype:12s} {total[etype]:6d} {recall:7.3f} {predicted[etype]:6d} {precision:9.3f}")
    recall = sum(found.values()) / sum(total.values())
    precision = sum(correct.values()) / sum(predicted.values())
    result["all"] = {"recall": round(recall, 3), "precision": round(precision, 3)}
    labels_n, spans_n = sum(total.values()), sum(predicted.values())
    print(f"{'all':12s} {labels_n:6d} {recall:7.3f} {spans_n:6d} {precision:9.3f}")

    mode = ("holdout:" if args.holdout else "") + (f"regex+{args.backend}" if args.ner else "regex")
    if args.update:
        baseline = json.loads(args.update.read_text()) if args.update.exists() else {}
        baseline[mode] = result
        args.update.write_text(json.dumps(baseline, indent=2, sort_keys=True) + "\n")
    if args.check:
        baseline = json.loads(args.check.read_text())[mode]
        worse = [
            f"{etype} {metric}: {result.get(etype, {}).get(metric, 0.0)} < {value}"
            for etype, metrics in baseline.items()
            for metric, value in metrics.items()
            if result.get(etype, {}).get(metric, 0.0) < value
        ]
        for line in worse:
            print(f"REGRESSION {line}", file=sys.stderr)
        return 1 if worse else 0
    return 0


if __name__ == "__main__":
    sys.exit(main())
