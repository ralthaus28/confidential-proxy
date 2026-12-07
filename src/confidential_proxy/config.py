"""Configuration model and loading (FR-C-01 .. FR-C-06).

Precedence, highest first: ``CPROXY_*`` environment variables (nested keys use
``__``, e.g. ``CPROXY_UPSTREAM__BASE_URL``), then the YAML file, then built-in
defaults (D-20). Any invalid value refuses start-up (FR-C-01).

Validation errors are rendered without the offending input value, so a
mistyped config can never echo confidential material into a terminal or log.
"""

from __future__ import annotations

import difflib
import ipaddress
import os
import re
from pathlib import Path
from types import UnionType
from typing import Annotated, Any, Literal, Union, get_args, get_origin
from urllib.parse import urlsplit

import yaml
from pydantic import (
    AfterValidator,
    BaseModel,
    ConfigDict,
    Field,
    SecretStr,
    ValidationError,
    field_validator,
    model_validator,
)
from pydantic_settings import BaseSettings, PydanticBaseSettingsSource, SettingsConfigDict

APP_DIR_NAME = "confidential-proxy"

EntityType = Literal[
    "ipv4",
    "ipv4_cidr",
    "ipv6",
    "domain",
    "hostname",
    "url",
    "email",
    "upn",
    "ad_account",
    "username",
    "org",
    "person",
    "location",
    "mac",
    "secret",
    "hash",
    "blob",
    "generic",
]
"""Pseudonym types of section 6.3.1."""

_ENGAGEMENT_NAME = re.compile(r"^[a-z0-9][a-z0-9_-]{0,63}$")


class ConfigError(Exception):
    """Raised when the configuration cannot be loaded. Message never contains input values."""


def _is_loopback_host(host: str) -> bool:
    if host.lower() == "localhost":
        return True
    try:
        return ipaddress.ip_address(host.strip("[]")).is_loopback
    except ValueError:
        return False


def _check_regex(value: str) -> str:
    try:
        re.compile(value)
    except re.error as exc:
        # Do not include the pattern itself in the message.
        raise ValueError(f"invalid regular expression ({exc.msg})") from None
    return value


Regex = Annotated[str, AfterValidator(_check_regex)]


def validate_engagement_name(name: str) -> str:
    """Engagement names become directory names, so they are restricted (FR-V-01)."""
    if not _ENGAGEMENT_NAME.fullmatch(name):
        raise ValueError(
            "engagement name must be 1-64 chars of lowercase letters, digits, '-' or '_', "
            "starting with a letter or digit"
        )
    return name


class _Strict(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)


class ListenConfig(_Strict):
    host: str = "127.0.0.1"
    port: int = Field(default=8787, ge=1, le=65535)
    shared_secret: SecretStr | None = None
    """FR-C-06: if set, clients must send ``x-cp-token``. Required off loopback."""


_HEADER_NAME = re.compile(r"^[a-z0-9!#$%&'*+.^_`|~-]+$")
TRANSPORT_HEADERS = frozenset(
    {
        "host",
        "content-length",
        "connection",
        "keep-alive",
        "proxy-connection",
        "proxy-authorization",
        "te",
        "trailer",
        "transfer-encoding",
        "upgrade",
        "accept-encoding",
    }
)
"""Request headers that describe the client->proxy hop; never forwarded (see upstream.py)."""

BUILTIN_PATHS = frozenset(
    {"/healthz", "/api/hello", "/v1/messages", "/v1/messages/count_tokens", "/v1/models"}
)
_PASSTHROUGH_PATH = re.compile(r"^/[A-Za-z0-9._~/-]*$")


class UpstreamConfig(_Strict):
    base_url: str = "https://api.anthropic.com"
    timeout_s: float = Field(default=600.0, gt=0)
    extra_request_headers: list[str] = Field(default_factory=list)
    """D-24: additional request header names forwarded upstream (case-insensitive)."""

    @field_validator("extra_request_headers")
    @classmethod
    def _headers(cls, value: list[str]) -> list[str]:
        out = []
        for name in value:
            lower = name.strip().lower()
            if not _HEADER_NAME.fullmatch(lower):
                raise ValueError("invalid header name")
            if lower in TRANSPORT_HEADERS or lower.startswith("x-cp-"):
                raise ValueError("header is managed by the proxy and cannot be forwarded")
            out.append(lower)
        return out

    @field_validator("base_url")
    @classmethod
    def _url(cls, value: str) -> str:
        parts = urlsplit(value)
        if parts.scheme not in ("https", "http") or not parts.hostname:
            raise ValueError("base_url must be an absolute http(s) URL")
        if parts.scheme == "http" and not _is_loopback_host(parts.hostname):
            # D-21: plain HTTP only to a loopback upstream (mock upstream, local relay).
            raise ValueError("plain http upstream is only allowed on a loopback host")
        if parts.query or parts.fragment or parts.username or parts.password:
            raise ValueError("base_url must not contain credentials, query or fragment")
        return value.rstrip("/")


class PoliciesConfig(_Strict):
    images: Literal["strip", "pass", "block"] = "strip"
    count_tokens: Literal["sanitize", "reject"] = "sanitize"
    model_notice: bool = True
    forward_hint_headers: bool = False
    attribution_pattern: Regex | None = r"^x-anthropic-billing-header:"
    """FR-S-04: first system block kept byte-identical if its text matches; null = sanitize."""


class RegexPatternConfig(_Strict):
    pattern: Regex
    type: EntityType
    name: str | None = None


class RegexDetectorConfig(_Strict):
    enabled: bool = True
    extra_patterns: list[RegexPatternConfig] = Field(default_factory=list)


NameType = Literal["person", "org", "location"]


class NerDetectorConfig(_Strict):
    # D-19: off in built-in defaults; config.example.yaml shows the full setup.
    enabled: bool = False
    backend: Literal["gliner", "presidio"] = "gliner"
    model: str = "urchade/gliner_multi_pii-v1"
    """GLiNER model name; fetched by ``cproxy ner download``, never at runtime (D-43)."""
    types: tuple[NameType, ...] = Field(default=("person", "org"), min_length=1)
    threshold: float = Field(default=0.6, ge=0.0, le=1.0)
    thresholds: dict[NameType, Annotated[float, Field(ge=0.0, le=1.0)]] = Field(
        default_factory=dict
    )
    """FR-D-16: per type, else ``threshold``. ``org`` defaults to 0.8 (measured, T-08)."""
    timeout_s: float = Field(default=120.0, gt=0)
    on_error: Literal["block", "degrade"] = "block"
    presidio_models: dict[str, str] = Field(
        default_factory=lambda: {"en": "en_core_web_lg", "de": "de_core_news_lg"}, min_length=1
    )
    """Installed spaCy packages per language, for ``backend: presidio``."""

    def threshold_for(self, etype: NameType) -> float:
        default = max(self.threshold, 0.8) if etype == "org" else self.threshold
        return self.thresholds.get(etype, default)


class LlmDetectorConfig(_Strict):
    # D-19: off in built-in defaults; config.example.yaml shows the full setup.
    enabled: bool = False
    base_url: str = "http://127.0.0.1:11434/v1"
    model: str = "qwen3:14b"
    timeout_s: float = Field(default=60.0, gt=0)
    concurrency: int = Field(default=2, ge=1)
    chunk_tokens: int = Field(default=2000, ge=1)
    overlap_tokens: int = Field(default=200, ge=0)
    on_error: Literal["block", "degrade"] = "block"

    @model_validator(mode="after")
    def _overlap(self) -> LlmDetectorConfig:
        if self.overlap_tokens >= self.chunk_tokens:
            raise ValueError("overlap_tokens must be smaller than chunk_tokens")
        return self


class DetectorsConfig(_Strict):
    regex: RegexDetectorConfig = Field(default_factory=RegexDetectorConfig)
    ner: NerDetectorConfig = Field(default_factory=NerDetectorConfig)
    llm: LlmDetectorConfig = Field(default_factory=LlmDetectorConfig)


class PseudonymsConfig(_Strict):
    ipv4_pool: ipaddress.IPv4Network = ipaddress.IPv4Network("240.0.0.0/4")
    ipv4_keep_host_octet: bool = True
    domain_suffix: str = Field(default="invalid", pattern=r"^[a-z0-9-]+(\.[a-z0-9-]+)*$")
    alias_short_hostnames: bool = True
    restore: dict[EntityType, bool] = Field(default_factory=dict)
    """FR-V-10: per-type restore flag; types not listed default to ``true``."""

    @field_validator("ipv4_pool")
    @classmethod
    def _pool(cls, value: ipaddress.IPv4Network) -> ipaddress.IPv4Network:
        if value.prefixlen > 16:
            raise ValueError("ipv4_pool must be /16 or larger to hold pseudo /24 subnets")
        return value

    def restores(self, entity_type: EntityType) -> bool:
        return self.restore.get(entity_type, True)


class AllowlistConfig(_Strict):
    values: list[str] = Field(default_factory=list)
    patterns: list[Regex] = Field(default_factory=list)


class AuditConfig(_Strict):
    capture_sanitized_bodies: bool = True
    retention_days: int = Field(default=30, ge=0)
    dir: Path | None = None
    """Audit/capture root; default $XDG_STATE_HOME/confidential-proxy (D-41)."""


class EngagementOverrides(_Strict):
    """FR-C-02: ``<data_dir>/<engagement>/engagement.yaml``."""

    allowlist: AllowlistConfig = Field(default_factory=AllowlistConfig)
    extra_patterns: list[RegexPatternConfig] = Field(default_factory=list)


class VaultConfig(_Strict):
    unlock: Literal["startup", "lazy"] = "startup"
    """FR-E-04: unlock vault keys at proxy start or on first use."""
    data_dir: Path | None = None
    """FR-V-01: engagements live in <data_dir>/<engagement>/ (default: XDG data home)."""


class Config(BaseSettings):
    """Root configuration. Field names mirror ``config.example.yaml``."""

    model_config = SettingsConfigDict(
        env_prefix="CPROXY_",
        env_nested_delimiter="__",
        extra="forbid",
        frozen=True,
    )

    listen: ListenConfig = Field(default_factory=ListenConfig)
    upstream: UpstreamConfig = Field(default_factory=UpstreamConfig)
    default_engagement: str | None = None
    passthrough_paths: list[str] = Field(default_factory=list)
    """FR-P-05: extra paths forwarded unchanged. Empty = deny everything else."""
    log_level: Literal["DEBUG", "INFO", "WARNING", "ERROR"] = "INFO"
    policies: PoliciesConfig = Field(default_factory=PoliciesConfig)
    detectors: DetectorsConfig = Field(default_factory=DetectorsConfig)
    pseudonyms: PseudonymsConfig = Field(default_factory=PseudonymsConfig)
    allowlist: AllowlistConfig = Field(default_factory=AllowlistConfig)
    audit: AuditConfig = Field(default_factory=AuditConfig)
    vault: VaultConfig = Field(default_factory=VaultConfig)

    @field_validator("default_engagement")
    @classmethod
    def _engagement(cls, value: str | None) -> str | None:
        return None if value is None else validate_engagement_name(value)

    @field_validator("passthrough_paths")
    @classmethod
    def _paths(cls, value: list[str]) -> list[str]:
        for path in value:
            if not _PASSTHROUGH_PATH.fullmatch(path):
                raise ValueError(
                    "passthrough paths must be absolute paths of letters, digits and ._~/-"
                )
            if path in BUILTIN_PATHS:
                raise ValueError("passthrough paths cannot override built-in routes")
        return value

    @model_validator(mode="after")
    def _non_loopback_needs_secret(self) -> Config:
        # FR-P-16 / FR-C-06
        if not _is_loopback_host(self.listen.host) and self.listen.shared_secret is None:
            raise ValueError("listen.shared_secret is required when binding to a non-loopback host")
        return self

    @classmethod
    def settings_customise_sources(
        cls,
        settings_cls: type[BaseSettings],
        init_settings: PydanticBaseSettingsSource,
        env_settings: PydanticBaseSettingsSource,
        dotenv_settings: PydanticBaseSettingsSource,
        file_secret_settings: PydanticBaseSettingsSource,
    ) -> tuple[PydanticBaseSettingsSource, ...]:
        # YAML content arrives as init kwargs; env vars override it (D-20).
        # No .env or secrets-dir sources: config comes from exactly two places.
        return (env_settings, init_settings)


def default_state_dir() -> Path:
    base = os.environ.get("XDG_STATE_HOME") or str(Path.home() / ".local" / "state")
    return Path(base) / APP_DIR_NAME


def default_data_dir() -> Path:
    base = os.environ.get("XDG_DATA_HOME") or str(Path.home() / ".local" / "share")
    return Path(base) / APP_DIR_NAME


def default_config_path() -> Path:
    base = os.environ.get("XDG_CONFIG_HOME") or str(Path.home() / ".config")
    return Path(base) / APP_DIR_NAME / "config.yaml"


def _model_fields(model: type[BaseModel]) -> dict[str, type[BaseModel] | None]:
    """Field name -> nested config model (or None for leaf fields)."""
    return {name: _nested_model(f.annotation) for name, f in model.model_fields.items()}


def _nested_model(ann: Any) -> type[BaseModel] | None:
    """The config model inside ``X``, ``list[X]`` or ``X | None``, if any."""
    if isinstance(ann, type) and issubclass(ann, BaseModel):
        return ann
    if get_origin(ann) in (list, Union, UnionType):
        for arg in get_args(ann):
            found = _nested_model(arg)
            if found is not None:
                return found
    return None


def _safe_location(loc: tuple[int | str, ...], is_unknown_key: bool) -> tuple[str, str]:
    """Render an error location without user-supplied text (FR-A-02).

    Only known config field names and list indices are shown. Mapping keys and
    unknown keys come from the input, so they are replaced by placeholders.
    Returns (location, hint).
    """
    parts: list[str] = []
    model: type[BaseModel] | None = Config
    hint = ""
    for i, seg in enumerate(loc):
        last = i == len(loc) - 1
        fields = _model_fields(model) if model is not None else {}
        if isinstance(seg, int):
            parts.append(str(seg))  # list index: stay on the element model
        elif seg in fields and not (last and is_unknown_key):
            parts.append(seg)
            model = fields[seg]
        elif last and is_unknown_key:
            close = difflib.get_close_matches(seg, list(fields), n=1)
            hint = f" (did you mean '{close[0]}'?)" if close else ""
        elif seg == "[key]":
            parts.append(seg)
        else:
            parts.append("<key>")
            model = None
    return ".".join(parts) or "<root>", hint


def _format_validation_error(exc: ValidationError) -> str:
    lines = []
    for err in exc.errors(include_input=False, include_url=False, include_context=False):
        unknown = err["type"] == "extra_forbidden"
        loc, hint = _safe_location(err["loc"], unknown)
        msg = "unknown key" if unknown else err["msg"]
        lines.append(f"  {loc}: {msg}{hint}")
    return "invalid configuration:\n" + "\n".join(lines)


def _read_yaml(path: Path) -> dict[str, Any]:
    try:
        text = path.read_text(encoding="utf-8")
    except OSError as exc:
        raise ConfigError(f"cannot read config file {path}: {exc.strerror}") from None
    try:
        data = yaml.safe_load(text)
    except yaml.YAMLError as exc:
        mark = getattr(exc, "problem_mark", None)
        where = f" at line {mark.line + 1}" if mark is not None else ""
        raise ConfigError(f"config file {path} is not valid YAML{where}") from None
    if data is None:
        return {}
    if not isinstance(data, dict):
        raise ConfigError(f"config file {path} must contain a mapping at the top level")
    return data


def load_config(path: Path | None = None) -> Config:
    """Load the configuration.

    ``path`` given explicitly (``--config``) must exist. Without it, the XDG
    default location is used if present, otherwise built-in defaults apply.
    """
    if path is not None:
        data = _read_yaml(path)
    else:
        default = default_config_path()
        data = _read_yaml(default) if default.is_file() else {}
    try:
        return Config(**data)
    except ValidationError as exc:
        raise ConfigError(_format_validation_error(exc)) from None
