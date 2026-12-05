"""CLI skeleton (section 6.9)."""

from __future__ import annotations

import logging
from pathlib import Path
from typing import Any

import pytest
from typer.testing import CliRunner

from confidential_proxy import cli

runner = CliRunner()


def test_help_lists_command_tree() -> None:
    result = runner.invoke(cli.app, ["--help"])
    assert result.exit_code == 0
    for name in ("serve", "engagement", "seed", "vault", "allow", "scan", "review", "doctor"):
        assert name in result.output


def test_version() -> None:
    result = runner.invoke(cli.app, ["--version"])
    assert result.exit_code == 0
    assert result.output.startswith("cproxy ")


@pytest.mark.parametrize(
    "argv",
    [
        ["engagement", "create", "demo"],
        ["engagement", "list"],
        ["engagement", "destroy", "demo"],
        ["engagement", "export", "demo"],
        ["engagement", "import", "demo"],
        ["seed", "add", "demo", "--type", "ipv4", "192.0.2.1"],
        ["seed", "import", "demo", "scope.txt"],
        ["vault", "list", "demo"],
        ["allow", "demo", "example.org"],
        ["scan", "demo", "file.txt"],
        ["review", "demo"],
        ["doctor"],
    ],
)
def test_stub_commands_exit_not_implemented(argv: list[str]) -> None:
    result = runner.invoke(cli.app, argv)
    assert result.exit_code == cli.EXIT_NOT_IMPLEMENTED
    assert "not implemented" in result.output


def test_serve_invalid_config_exits_without_echoing_value(
    tmp_path: Path, canaries: list[str]
) -> None:  # FR-C-01, FR-A-02
    path = tmp_path / "c.yaml"
    path.write_text(f"policies: {{ images: '{canaries[0]}' }}\n", encoding="utf-8")
    result = runner.invoke(cli.app, ["serve", "--config", str(path)])
    assert result.exit_code == cli.EXIT_CONFIG_ERROR
    assert "policies.images" in result.output
    assert canaries[0] not in result.output


def test_serve_runs_uvicorn_with_config(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    calls: list[dict[str, Any]] = []

    def fake_run(app: object, **kwargs: Any) -> None:
        calls.append(kwargs)

    monkeypatch.setattr("uvicorn.run", fake_run)
    path = tmp_path / "c.yaml"
    path.write_text("listen: { port: 9123 }\n", encoding="utf-8")
    result = runner.invoke(cli.app, ["serve", "--config", str(path)])
    assert result.exit_code == 0, result.output
    assert logging.getLogger("httpx").level == logging.WARNING  # no URLs in logs
    assert calls == [
        {
            "host": "127.0.0.1",
            "port": 9123,
            "log_level": "info",
            "access_log": False,
            "server_header": False,
            "proxy_headers": False,
        }
    ]
