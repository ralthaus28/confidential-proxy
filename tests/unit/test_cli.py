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
        ["seed", "import", "demo", "--source", "cherrytree"],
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
            "log_config": None,
        }
    ]


def test_engagement_lifecycle(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:  # FR-V-11
    import confidential_proxy.vault.store as store_mod
    from confidential_proxy.vault.keys import KdfParams

    monkeypatch.setattr(store_mod, "DEFAULT_KDF", KdfParams(n=2**10))
    cfg = tmp_path / "c.yaml"
    cfg.write_text(f"vault: {{ data_dir: '{tmp_path / 'data'}' }}\n", encoding="utf-8")
    monkeypatch.setenv("CPROXY_VAULT_PASSPHRASE", "a long enough passphrase")
    result = runner.invoke(
        cli.app, ["engagement", "create", "demo", "-c", str(cfg), "--passphrase"]
    )
    assert result.exit_code == 0, result.output
    assert "passphrase" in result.output
    assert runner.invoke(cli.app, ["engagement", "create", "demo", "-c", str(cfg)]).exit_code == 3
    assert (
        runner.invoke(cli.app, ["engagement", "create", "Bad/Name", "-c", str(cfg)]).exit_code == 3
    )
    listed = runner.invoke(cli.app, ["engagement", "list", "-c", str(cfg)])
    assert listed.output.strip() == "demo\tpassphrase"
    destroyed = runner.invoke(cli.app, ["engagement", "destroy", "demo", "-c", str(cfg), "--yes"])
    assert destroyed.exit_code == 0
    assert not (tmp_path / "data" / "demo").exists()
    assert runner.invoke(cli.app, ["engagement", "list", "-c", str(cfg)]).output == ""


def test_engagement_create_uses_keyring(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    from tests.vault_helpers import use_memory_keyring

    backend = use_memory_keyring()
    cfg = tmp_path / "c.yaml"
    cfg.write_text(f"vault: {{ data_dir: '{tmp_path / 'data'}' }}\n", encoding="utf-8")
    result = runner.invoke(cli.app, ["engagement", "create", "kr", "-c", str(cfg)])
    assert result.exit_code == 0, result.output
    assert "(keyring)" in result.output
    assert len(backend.data) == 1
    runner.invoke(cli.app, ["engagement", "destroy", "kr", "-c", str(cfg), "--yes"])
    assert backend.data == {}


@pytest.fixture
def cfgfile(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    import confidential_proxy.vault.store as store_mod
    from confidential_proxy.vault.keys import KdfParams

    monkeypatch.setattr(store_mod, "DEFAULT_KDF", KdfParams(n=2**10))
    monkeypatch.setenv("CPROXY_VAULT_PASSPHRASE", "a long enough passphrase")
    monkeypatch.setenv("CPROXY_EXPORT_PASSPHRASE", "an export passphrase")
    cfg = tmp_path / "c.yaml"
    cfg.write_text(f"vault: {{ data_dir: '{tmp_path / 'data'}' }}\n", encoding="utf-8")
    result = runner.invoke(
        cli.app, ["engagement", "create", "demo", "-c", str(cfg), "--passphrase"]
    )
    assert result.exit_code == 0, result.output
    return cfg


def test_seed_add_prints_pseudonym_only(cfgfile: Path) -> None:
    out = runner.invoke(cli.app, ["seed", "add", "demo", "10.61.0.5", "-c", str(cfgfile)])
    assert out.exit_code == 0, out.output
    assert out.output.startswith("ipv4\t240.") and "new" in out.output
    assert "10.61.0.5" not in out.output
    again = runner.invoke(cli.app, ["seed", "add", "demo", "10.61.0.5", "-c", str(cfgfile)])
    assert "existing" in again.output
    typed = runner.invoke(cli.app, ["seed", "add", "demo", "Seed Canary GmbH", "--type", "org",
                                    "-c", str(cfgfile)])  # fmt: skip
    assert typed.output.startswith("org\tORG-")
    bad = runner.invoke(cli.app, ["seed", "add", "demo", "x", "--type", "nope", "-c", str(cfgfile)])
    assert bad.exit_code == 3


def test_seed_import_and_vault_list(cfgfile: Path, tmp_path: Path) -> None:
    scope = tmp_path / "scope.txt"
    scope.write_text("# scope\n10.61.0.0/24\nhostname: web.seed-canary.lan\nperson: Seed Person\n")
    out = runner.invoke(cli.app, ["seed", "import", "demo", str(scope), "-c", str(cfgfile)])
    assert out.exit_code == 0, out.output
    assert "1\tipv4_cidr" in out.output and "1\tperson" in out.output
    listed = runner.invoke(cli.app, ["vault", "list", "demo", "-c", str(cfgfile)])
    assert "seed-canary" not in listed.output and "Seed Person" not in listed.output
    revealed = runner.invoke(cli.app, ["vault", "list", "demo", "--reveal", "--type", "person",
                                       "-c", str(cfgfile)])  # fmt: skip
    assert revealed.output.strip().endswith("Seed Person")
    assert (
        runner.invoke(cli.app, ["vault", "list", "demo", "--new", "-c", str(cfgfile)]).output == ""
    )


def test_seed_import_rejects_bad_file(cfgfile: Path, tmp_path: Path) -> None:
    bad = tmp_path / "bad.csv"
    bad.write_text("nope,value\n")
    out = runner.invoke(cli.app, ["seed", "import", "demo", str(bad), "-c", str(cfgfile)])
    assert out.exit_code == 3 and "line 1: unknown type" in out.output


def test_allow_and_scan(cfgfile: Path, tmp_path: Path) -> None:
    runner.invoke(cli.app, ["seed", "add", "demo", "db1.scan-canary.lan", "-c", str(cfgfile)])
    notes = tmp_path / "notes.txt"
    notes.write_text("host db1.scan-canary.lan\nnew 10.61.9.9 and build.scan-canary.lan\n")
    out = runner.invoke(cli.app, ["scan", "demo", str(notes), "-c", str(cfgfile)])
    assert out.exit_code == 0, out.output
    assert "scan-canary" not in out.output and "10.61.9.9" not in out.output
    assert "1:6\thostname\th" in out.output
    assert "(new)" in out.output
    assert out.output.strip().endswith("3 findings (1 in vault, 2 new)")
    revealed = runner.invoke(cli.app, ["scan", "demo", str(notes), "--reveal", "-c", str(cfgfile)])
    assert "10.61.9.9" in revealed.output
    allowed = runner.invoke(cli.app, ["allow", "demo", "build.scan-canary.lan", "-c", str(cfgfile)])
    assert allowed.output.startswith("allowlisted hostname")
    after = runner.invoke(cli.app, ["scan", "demo", str(notes), "-c", str(cfgfile)])
    assert after.output.strip().endswith("2 findings (1 in vault, 1 new)"), after.output
    # scan never writes
    listed = runner.invoke(cli.app, ["vault", "list", "demo", "--type", "ipv4", "-c", str(cfgfile)])
    assert listed.output == ""


def test_export_import(cfgfile: Path, tmp_path: Path) -> None:  # FR-V-11
    runner.invoke(cli.app, ["seed", "add", "demo", "10.61.0.7", "-c", str(cfgfile)])
    dump = tmp_path / "demo.cpvault"
    out = runner.invoke(cli.app, ["engagement", "export", "demo", str(dump), "-c", str(cfgfile)])
    assert out.exit_code == 0, out.output
    imp = runner.invoke(cli.app, ["engagement", "import", "copy", str(dump), "--passphrase",
                                  "-c", str(cfgfile)])  # fmt: skip
    assert imp.exit_code == 0, imp.output
    assert "1 entries" in imp.output
    again = runner.invoke(cli.app, ["engagement", "import", "copy", str(dump), "-c", str(cfgfile)])
    assert again.exit_code == 3


def test_serve_refuses_ner_without_model(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr("uvicorn.run", lambda *a, **k: pytest.fail("server started"))
    cfg = tmp_path / "c.yaml"
    cfg.write_text(
        f"vault: {{ data_dir: '{tmp_path}' }}\ndetectors: {{ ner: {{ enabled: true }} }}\n"
    )
    result = runner.invoke(cli.app, ["serve", "-c", str(cfg)])
    assert result.exit_code == cli.EXIT_CONFIG_ERROR
    assert "cproxy ner download" in result.output


def test_scan_includes_names(
    cfgfile: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from confidential_proxy.config import NerDetectorConfig
    from confidential_proxy.detectors.ner import NerDetector
    from tests.ner_helpers import FakeNer

    fake = FakeNer({"Quirin Faulk": ("person", 0.9)})
    monkeypatch.setattr(cli, "build_ner_detector", lambda c: NerDetector(NerDetectorConfig(), fake))
    notes = tmp_path / "n.txt"
    notes.write_text("Please ask Quirin Faulk about it.\n")
    for _ in range(2):  # nothing is stored, so the second run scans again
        out = runner.invoke(cli.app, ["scan", "demo", str(notes), "-c", str(cfgfile)])
        assert "1:12\tperson\t(new)\tner" in out.output, out.output
        assert "Quirin" not in out.output
    assert len(fake.seen) == 2


def test_ner_download_errors(
    cfgfile: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    def fail(_cfg: object) -> None:
        raise OSError("no route to host")

    monkeypatch.setattr(cli, "download_model", fail)
    out = runner.invoke(cli.app, ["ner", "download", "-c", str(cfgfile)])
    assert out.exit_code == cli.EXIT_USAGE and "download failed (OSError)" in out.output
    monkeypatch.setenv("CPROXY_DETECTORS__NER__BACKEND", "presidio")
    assert "install spaCy" in runner.invoke(cli.app, ["ner", "download", "-c", str(cfgfile)]).output
