"""Named entity recognition for people, organisations and locations (FR-D-05, D-43..D-49).

The model runs locally and is loaded from disk only: nothing in the request path may reach
the network (FR-P-18). ``download_model`` is called solely by ``cproxy ner download``.
"""

from __future__ import annotations

import asyncio
import logging
import os
import re
import shutil
import time
from collections.abc import Iterable, Sequence
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Protocol

from confidential_proxy.config import Config, NerDetectorConfig, default_data_dir
from confidential_proxy.detectors.prose import prose_chunks
from confidential_proxy.vault.allocator import WELL_KNOWN_ACCOUNTS
from confidential_proxy.vault.normalize import AMBIGUOUS_NAMES
from confidential_proxy.vault.store import Finding, Vault

log = logging.getLogger(__name__)

NAME = "ner"
FLOOR = 0.3
"""Scores below this are not even kept; between it and the threshold they are logged."""
BATCH = 8

# Revision of the default model that the benchmark (T-08) was measured with.
PINNED_REVISIONS = {"urchade/gliner_multi_pii-v1": "1fcf13e85f4eef5394e1fcd406cf2ca9ea82351d"}
_GLINER_LABELS = {"person": "person", "org": "organization", "location": "location"}
_PRESIDIO_LABELS = {"person": "PERSON", "org": "ORGANIZATION", "location": "LOCATION"}


class NerError(Exception):
    """NER cannot be used. Messages never contain scanned text."""


class NerBackend(Protocol):
    fingerprint: str
    """Identifies model and labels; results are cached per fingerprint."""

    def predict(self, texts: Sequence[str]) -> list[list[Finding]]: ...


# --- filtering -------------------------------------------------------------------------------

_TITLES = re.compile(
    r"^(?:(?:herrn?|frau|mr|mrs|ms|miss|dr|prof|ing|dipl|mag|lic|sir|hr|fr)\b[.\s-]*)+",
    re.IGNORECASE,
)
_ARTICLES = re.compile(
    r"^(?:the|an?|our|your|their|der|die|das|dem|den|des|eine?[mnrs]?|unsere?[mnrs]?|firma)\s+",
    re.IGNORECASE,
)
_DEPARTMENT = re.compile(r"(?:abteilung|department|division|team|server|service)$", re.IGNORECASE)
MIN_SURNAME_LEN = 4
_TRIM = " \t\n.,;:!?'\"()[]<>*_`’“”„-"
_NAME_CHARS = re.compile(r"^[^\W_][\w .,&'’+()/-]*$")

# Roles and products that models report as people or organisations ("~": space).
NOT_NAMES = frozenset(
    """
    admin administrators assistant attacker auditor author claude client clients colleague
    consultant contact customer customers developer domain engineer employee employees guest
    helpdesk host it manager me operator owner pentester people person red team root server
    audit betriebsrat board compliance controlling einkauf finance geschäftsleitung
    geschäftsführung hr legal management marketing operations personal procurement revision sales
    security vertrieb verwaltung vorstand
    staff support system team tester testers they user users vendor victim we you angreifer
    anwender auftraggeber auftragnehmer benutzer ansprechpartner berater entwickler firma ich
    kunde kunden kundin mitarbeiter mitarbeitende nutzer prüfer team tester unternehmen wir
    active~directory adobe amazon android anthropic apache apple atlassian aws azure bloodhound
    bitlocker burp~suite burp burpsuite chrome cisco citrix claude~code cloudflare confluence
    crowdstrike debian defender django docker edge elasticsearch entra entra~id exchange
    f5 firefox fortinet git github gitlab gitea google gcp grafana hashcat hashicorp ibm iis
    impacket intel intune ios java javascript jenkins jira john~the~ripper kali kali~linux
    kerberos kubernetes linux macos mcafee metasploit meta microsoft microsoft~365 mimikatz
    microsoft~defender mitre mongodb mozilla mysql nessus netexec nginx nist nmap node.js npm
    office~365 okta openai openssh openssl oracle outlook owasp palo~alto palo~alto~networks
    php postgres postgresql powershell python qualys react red~hat redis responder ruby rust
    salesforce samba sap servicenow sharepoint slack sophos splunk sql~server sysreptor teams
    tenable terraform tomcat trellix ubuntu veeam vmware windows windows~server wireshark
    wordpress zoom
    """.split()  # noqa: SIM905 - readable word list
)  # fmt: skip
_NOT_NAMES = frozenset(n.replace("~", " ") for n in NOT_NAMES) | WELL_KNOWN_ACCOUNTS


def clean_value(etype: str, value: str) -> str | None:
    """The name itself, without titles and punctuation; None if it cannot be a name."""
    out = _ARTICLES.sub("", value.strip(_TRIM))
    if etype == "person":
        out = _TITLES.sub("", out).strip(_TRIM)
    out = re.sub(r"['’]s$", "", out)
    if len(out) < 3 or not _NAME_CHARS.match(out) or sum(c.isalpha() for c in out) < 3:
        return None
    if out.lower() in _NOT_NAMES or (etype == "org" and _DEPARTMENT.search(out)):
        return None
    return out


def _with_surname(etype: str, name: str) -> list[str]:
    """People are named in full once and by surname afterwards (D-49)."""
    last = name.split()[-1]
    if etype != "person" or last == name or len(last) < MIN_SURNAME_LEN or not last.isalpha():
        return [name]
    ordinary = last.lower() in AMBIGUOUS_NAMES or last.lower() in _NOT_NAMES
    return [name] if ordinary or last[0].islower() else [name, last]


def _spellings(value: str, text: str) -> set[str]:
    """``value`` plus spellings in ``text`` that differ in line breaks or markup."""
    out = {value}
    words = value.split()
    if len(words) > 1:
        gap = r"[\s*_`>#]+"
        for m in re.finditer(gap.join(map(re.escape, words)), text):
            if re.search(r"[\s*_`>#]{2,}|[*_`>#]", m.group(0)):
                out.add(m.group(0))
    return out


# --- detector --------------------------------------------------------------------------------


@dataclass
class NerResult:
    findings: dict[tuple[str, str], float] = field(default_factory=dict)
    """(type, value) -> score, at or above the threshold."""
    ignored: list[Finding] = field(default_factory=list)
    """Newly scanned findings below the threshold (FR-D-16). Contains real text."""
    scanned_chunks: int = 0
    cached_chunks: int = 0


class NerDetector:
    name = NAME

    def __init__(self, config: NerDetectorConfig, backend: NerBackend) -> None:
        self._config = config
        self._backend = backend
        # One worker: the model already uses several cores per batch.
        self._pool = ThreadPoolExecutor(max_workers=1, thread_name_prefix="ner")

    def close(self) -> None:
        self._pool.shutdown(wait=False, cancel_futures=True)

    async def scan(
        self,
        texts: Iterable[str],
        vault: Vault,
        *,
        cached_only: bool = False,
        store: bool = True,
    ) -> NerResult:
        """Names in the prose parts of ``texts``.

        Raises ``TimeoutError`` after ``timeout_s`` and ``NerError`` if the model fails.
        Finished batches are stored first, so a retry continues where this call stopped.
        ``cached_only`` uses stored results and never runs the model.
        """
        deadline = time.monotonic() + self._config.timeout_s
        sources = {t: prose_chunks(t) for t in dict.fromkeys(texts)}
        chunks = list(dict.fromkeys(c for cs in sources.values() for c in cs))
        fingerprint = self._backend.fingerprint
        known = vault.cached_findings(fingerprint, chunks)
        todo = [] if cached_only else [c for c in chunks if c not in known]
        result = NerResult(scanned_chunks=len(todo), cached_chunks=len(known))
        loop = asyncio.get_running_loop()
        for i in range(0, len(todo), BATCH):
            batch = todo[i : i + BATCH]
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise TimeoutError
            try:
                found = await asyncio.wait_for(
                    loop.run_in_executor(self._pool, self._backend.predict, batch), remaining
                )
            except TimeoutError:
                raise
            except Exception as exc:
                raise NerError(f"model failed ({type(exc).__name__})") from None
            if len(found) != len(batch):
                raise NerError("model returned an incomplete result")
            fresh = dict(zip(batch, found, strict=True))
            if store:
                vault.store_findings(fingerprint, fresh)
            known |= fresh
            result.ignored += [f for fs in found for f in fs if not self._accepted(f)]
        for text, parts in sources.items():
            for etype, value, score in (
                f for c in parts for f in known.get(c, ()) if self._accepted(f)
            ):
                name = clean_value(etype, value)
                for part in _with_surname(etype, name) if name else ():
                    for spelling in _spellings(part, text):
                        key = (etype, spelling)
                        result.findings[key] = max(score, result.findings.get(key, 0.0))
        return result

    def _accepted(self, finding: Finding) -> bool:
        etype, _, score = finding
        return any(
            t == etype and score >= self._config.threshold_for(t) for t in self._config.types
        )


# --- backends --------------------------------------------------------------------------------


def model_dir(config: Config) -> Path:
    """Where ``cproxy ner download`` puts the model. ``_`` keeps it apart from engagements."""
    root = config.vault.data_dir or default_data_dir()
    return root / "_models" / re.sub(r"[^A-Za-z0-9._-]+", "--", config.detectors.ner.model)


def _force_offline() -> None:
    os.environ["HF_HUB_OFFLINE"] = "1"
    os.environ["TRANSFORMERS_OFFLINE"] = "1"
    os.environ["HF_HUB_DISABLE_TELEMETRY"] = "1"


class GlinerBackend:
    def __init__(self, path: Path, config: NerDetectorConfig) -> None:
        # Without this check GLiNER would take a missing path for a model name to download.
        if not (path / "model.safetensors").is_file():
            raise NerError("NER model not found; run `cproxy ner download` first")
        _force_offline()
        try:
            from gliner import GLiNER
        except ImportError:
            raise NerError("the [ner] extra is not installed") from None
        try:
            self._model = GLiNER.from_pretrained(str(path), local_files_only=True).eval()
        except Exception as exc:
            raise NerError(f"cannot load the NER model ({type(exc).__name__})") from None
        self._labels = {_GLINER_LABELS[t]: t for t in sorted(config.types)}
        revision = (path / "REVISION").read_text().strip() if (path / "REVISION").exists() else "?"
        self.fingerprint = f"gliner:{config.model}@{revision}:{','.join(self._labels.values())}:1"

    def predict(self, texts: Sequence[str]) -> list[list[Finding]]:
        import torch

        with torch.inference_mode():
            raw = self._model.inference(
                list(texts), list(self._labels), threshold=FLOOR, batch_size=BATCH
            )
        return [
            [(self._labels[e["label"]], str(e["text"]), round(float(e["score"]), 3)) for e in found]
            for found in raw
        ]


class PresidioBackend:
    def __init__(self, config: NerDetectorConfig) -> None:
        try:
            import spacy.util
            from presidio_analyzer import AnalyzerEngine
            from presidio_analyzer.nlp_engine import NlpEngineProvider
        except ImportError:
            raise NerError("the [presidio] extra is not installed") from None
        for package in config.presidio_models.values():
            if not spacy.util.is_package(package):  # Presidio would download it
                raise NerError(f"spaCy model {package} is not installed")
        models = [
            {"lang_code": lang, "model_name": name} for lang, name in config.presidio_models.items()
        ]
        nlp = {
            "nlp_engine_name": "spacy",
            "models": models,
            "ner_model_configuration": {
                "model_to_presidio_entity_mapping": {
                    "PER": "PERSON", "PERSON": "PERSON", "ORG": "ORGANIZATION",
                    "LOC": "LOCATION", "GPE": "LOCATION",
                },
                "labels_to_ignore": ["MISC"],
            },
        }  # fmt: skip
        self._languages = list(config.presidio_models)
        self._labels = {_PRESIDIO_LABELS[t]: t for t in sorted(config.types)}
        self._engine: Any = AnalyzerEngine(
            nlp_engine=NlpEngineProvider(nlp_configuration=nlp).create_engine(),
            supported_languages=self._languages,
        )
        names = ",".join(f"{k}={v}" for k, v in sorted(config.presidio_models.items()))
        self.fingerprint = f"presidio:{names}:{','.join(self._labels.values())}:1"

    def predict(self, texts: Sequence[str]) -> list[list[Finding]]:
        out = []
        for text in texts:
            found: dict[tuple[str, str], float] = {}
            for language in self._languages:
                for r in self._engine.analyze(
                    text=text, language=language, entities=list(self._labels), score_threshold=FLOOR
                ):
                    key = (self._labels[r.entity_type], text[r.start : r.end])
                    found[key] = max(found.get(key, 0.0), float(r.score))
            out.append([(t, v, s) for (t, v), s in found.items()])
        return out


def build_ner_detector(config: Config) -> NerDetector | None:
    """The configured detector, or None if NER is off. Raises ``NerError`` if it cannot run."""
    cfg = config.detectors.ner
    if not cfg.enabled:
        return None
    if cfg.backend == "presidio":
        return NerDetector(cfg, PresidioBackend(cfg))
    return NerDetector(cfg, GlinerBackend(model_dir(config), cfg))


def download_model(config: Config) -> Path:
    """Fetch the GLiNER model and store a self-contained copy (network access!).

    The published weights are a pickle and lack the tokenizer. The copy has safetensors
    weights and everything else needed to load it offline.
    """
    try:
        from gliner import GLiNER
        from huggingface_hub import snapshot_download
    except ImportError:
        raise NerError("the [ner] extra is not installed") from None
    target = model_dir(config)
    name = config.detectors.ner.model
    revision = PINNED_REVISIONS.get(name, "main")
    tmp = target.with_name(target.name + ".partial")
    shutil.rmtree(tmp, ignore_errors=True)
    tmp.mkdir(parents=True, mode=0o700)
    try:
        source = snapshot_download(name, revision=revision, local_dir=tmp / "download")
        GLiNER.from_pretrained(source).save_pretrained(tmp / "model", safe_serialization=True)
        (tmp / "model" / "REVISION").write_text(revision + "\n")
        shutil.rmtree(target, ignore_errors=True)
        (tmp / "model").rename(target)
    finally:
        shutil.rmtree(tmp, ignore_errors=True)
    return target
