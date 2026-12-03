"""Config model and loading (FR-C-01, FR-C-05, FR-C-06, FR-P-16, FR-P-17, D-19, D-20)."""

from __future__ import annotations

import ipaddress
from pathlib import Path
from tempfile import TemporaryDirectory

import pytest
import yaml

from confidential_proxy.config import (
    Config,
    ConfigError,
    default_config_path,
    load_config,
    validate_engagement_name,
)
from tests.conftest import ROOT


def write(tmp_path: Path, text: str) -> Path:
    path = tmp_path / "config.yaml"
    path.write_text(text, encoding="utf-8")
    return path


def test_builtin_defaults_bind_loopback_and_disable_optional_detectors() -> None:
    cfg = load_config()
    assert cfg.listen.host == "127.0.0.1"  # FR-P-16
    assert cfg.listen.port == 8787
    assert cfg.upstream.base_url == "https://api.anthropic.com"  # FR-P-17
    assert cfg.detectors.regex.enabled is True
    assert cfg.detectors.ner.enabled is False  # D-19
    assert cfg.detectors.llm.enabled is False  # D-19
    assert cfg.detectors.llm.on_error == "block"  # D-14
    assert cfg.policies.images == "strip"  # D-11
    assert cfg.policies.model_notice is True  # D-12
    assert cfg.policies.forward_hint_headers is False  # FR-P-09
    assert cfg.audit.capture_sanitized_bodies is True  # D-13
    assert cfg.audit.retention_days == 30
    assert cfg.pseudonyms.ipv4_pool == ipaddress.IPv4Network("240.0.0.0/4")  # D-09
    assert cfg.passthrough_paths == []  # FR-P-05
    assert cfg.vault.unlock == "startup"


def test_example_config_ships_and_loads() -> None:
    cfg = load_config(ROOT / "config.example.yaml")
    assert cfg.detectors.ner.enabled is True
    assert cfg.detectors.llm.enabled is True
    assert cfg.detectors.llm.model == "qwen3:14b"
    assert cfg.pseudonyms.restores("secret") is True
    assert cfg.pseudonyms.restores("hash") is True


def test_restore_flag_defaults_true_per_type() -> None:  # FR-V-10
    cfg = Config(pseudonyms={"restore": {"secret": False}})
    assert cfg.pseudonyms.restores("secret") is False
    assert cfg.pseudonyms.restores("ipv4") is True


def test_default_xdg_location_is_used(tmp_path: Path) -> None:
    path = default_config_path()
    assert path == tmp_path / "xdg-config" / "confidential-proxy" / "config.yaml"
    path.parent.mkdir(parents=True)
    path.write_text("listen: { port: 9001 }\n", encoding="utf-8")
    assert load_config().listen.port == 9001


def test_explicit_missing_file_refuses(tmp_path: Path) -> None:
    with pytest.raises(ConfigError, match="cannot read config file"):
        load_config(tmp_path / "nope.yaml")


def test_empty_file_gives_defaults(tmp_path: Path) -> None:
    assert load_config(write(tmp_path, "")) == Config()


@pytest.mark.parametrize(
    ("text", "fragment"),
    [
        ("listen: [1, 2\n", "not valid YAML"),
        ("- a\n- b\n", "mapping at the top level"),
        ("unknown_key: 1\n", "<root>: unknown key"),
        ("policies: { imagez: strip }\n", "did you mean 'images'"),
        ("policies: { images: maybe }\n", "policies.images"),
        ("listen: { port: 70000 }\n", "listen.port"),
        ("detectors: { llm: { chunk_tokens: 100, overlap_tokens: 100 } }\n", "overlap_tokens"),
        ("detectors: { llm: { concurrency: 0 } }\n", "concurrency"),
        ("pseudonyms: { ipv4_pool: 240.0.0.0/24 }\n", "ipv4_pool"),
        ("pseudonyms: { restore: { notatype: true } }\n", "pseudonyms.restore"),
        ("allowlist: { patterns: ['(unclosed'] }\n", "allowlist.patterns"),
        ("detectors: { regex: { extra_patterns: [{pattern: 'x', type: bogus}] } }\n", "type"),
        ("default_engagement: ../etc\n", "default_engagement"),
        ("passthrough_paths: ['v1/x']\n", "passthrough_paths"),
        ("passthrough_paths: ['/v1/{x}']\n", "passthrough_paths"),
        ("passthrough_paths: ['/v1/messages']\n", "built-in routes"),
        ("log_level: LOUD\n", "log_level"),
    ],
)
def test_invalid_config_refuses(tmp_path: Path, text: str, fragment: str) -> None:  # FR-C-01
    with pytest.raises(ConfigError) as info:
        load_config(write(tmp_path, text))
    assert fragment in str(info.value)


@pytest.mark.parametrize(
    "url",
    [
        "http://api.anthropic.com",  # plain http off loopback (D-21)
        "ftp://127.0.0.1",
        "api.anthropic.com",
        "https://user:pw@api.anthropic.com",
        "https://api.anthropic.com/?x=1",
    ],
)
def test_upstream_url_rejected(url: str) -> None:  # FR-P-17
    with pytest.raises(ConfigError, match=r"upstream\.base_url"):
        load_config_from({"upstream": {"base_url": url}})


@pytest.mark.parametrize("url", ["http://127.0.0.1:9999", "http://localhost:1", "http://[::1]:2"])
def test_upstream_plain_http_allowed_on_loopback(url: str) -> None:
    assert Config(upstream={"base_url": url}).upstream.base_url == url


def test_upstream_trailing_slash_stripped() -> None:
    assert Config(upstream={"base_url": "https://x.test/"}).upstream.base_url == "https://x.test"


@pytest.mark.parametrize("host", ["0.0.0.0", "192.0.2.10", "::", "proxy.example"])  # noqa: S104
def test_non_loopback_bind_requires_shared_secret(host: str) -> None:  # FR-P-16, FR-C-06
    with pytest.raises(ConfigError, match="shared_secret is required"):
        load_config_from({"listen": {"host": host}})
    cfg = Config(listen={"host": host, "shared_secret": "s3cr3t-token-value"})
    assert cfg.listen.shared_secret is not None


@pytest.mark.parametrize("host", ["127.0.0.1", "127.0.0.2", "::1", "localhost"])
def test_loopback_bind_needs_no_secret(host: str) -> None:
    assert Config(listen={"host": host}).listen.host == host


def test_shared_secret_is_masked() -> None:
    cfg = Config(listen={"shared_secret": "s3cr3t-token-value"})
    assert "s3cr3t-token-value" not in repr(cfg)
    assert "s3cr3t-token-value" not in str(cfg)
    assert cfg.listen.shared_secret is not None
    assert cfg.listen.shared_secret.get_secret_value() == "s3cr3t-token-value"


def test_env_overrides_yaml(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:  # D-20
    path = write(tmp_path, "listen: { port: 9001 }\nupstream: { timeout_s: 5 }\n")
    monkeypatch.setenv("CPROXY_LISTEN__PORT", "9002")
    monkeypatch.setenv("CPROXY_POLICIES__IMAGES", "block")
    monkeypatch.setenv("CPROXY_ALLOWLIST__VALUES", '["example.org"]')
    cfg = load_config(path)
    assert cfg.listen.port == 9002
    assert cfg.upstream.timeout_s == 5  # sibling key from YAML survives the merge
    assert cfg.policies.images == "block"
    assert cfg.allowlist.values == ["example.org"]


def test_invalid_env_refuses(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("CPROXY_LISTEN__PORT", "not-a-port")
    with pytest.raises(ConfigError, match=r"listen\.port"):
        load_config()


def test_errors_never_echo_input_values(tmp_path: Path, canaries: list[str]) -> None:  # FR-A-02
    canary = canaries[0]
    for text in (
        f"default_engagement: '{canary}'\n",
        f"policies: {{ images: '{canary}' }}\n",
        f"listen: {{ port: '{canary}' }}\n",
        f"allowlist: {{ patterns: ['({canary}'] }}\n",
        f"upstream: {{ base_url: 'http://{canary}' }}\n",
        f"'{canary}': 1\n",
        f"policies: {{ '{canary}': 1 }}\n",
        f"pseudonyms: {{ restore: {{ '{canary}': true }} }}\n",
        f"detectors: {{ regex: {{ extra_patterns: [{{pattern: x, type: x, '{canary}': 1}}] }} }}\n",
    ):
        with pytest.raises(ConfigError) as info:
            load_config(write(tmp_path, text))
        message = str(info.value)
        assert canary not in message, text
        assert info.value.__cause__ is None
        assert info.value.__suppress_context__


@pytest.mark.parametrize("name", ["acme-2026", "a", "x_1", "0abc"])
def test_engagement_name_valid(name: str) -> None:
    assert validate_engagement_name(name) == name


@pytest.mark.parametrize("name", ["", "Acme", "-x", "a/b", "..", "a" * 65, "a b"])
def test_engagement_name_invalid(name: str) -> None:
    with pytest.raises(ValueError, match="engagement name"):
        validate_engagement_name(name)


def load_config_from(data: dict[str, object]) -> Config:
    """Validate a dict through the same error path as a YAML file."""
    with TemporaryDirectory() as tmp:
        return load_config(write(Path(tmp), yaml.safe_dump(data)))
