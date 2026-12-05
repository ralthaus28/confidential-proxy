"""``cproxy`` command-line interface (section 6.9, D-16).

Commands not implemented yet exit with code 2 and name their milestone.
"""

from __future__ import annotations

import logging
import os
import sys
from pathlib import Path
from typing import Annotated, NoReturn

import typer

from confidential_proxy import __version__
from confidential_proxy.config import Config, ConfigError, load_config, validate_engagement_name
from confidential_proxy.engagement import PASSPHRASE_ENV, Engagements
from confidential_proxy.vault.keys import VaultKeyError
from confidential_proxy.vault.store import Vault

EXIT_CONFIG_ERROR = 1
EXIT_NOT_IMPLEMENTED = 2
EXIT_USAGE = 3

app = typer.Typer(
    name="cproxy",
    help="Pseudonymizing reverse proxy between Claude Code and the Anthropic API.",
    no_args_is_help=True,
    add_completion=False,
    pretty_exceptions_enable=False,  # tracebacks with locals could expose real values
)
engagement_app = typer.Typer(help="Engagement lifecycle.", no_args_is_help=True)
seed_app = typer.Typer(help="Seed known sensitive values into a vault.", no_args_is_help=True)
vault_app = typer.Typer(help="Inspect vault entries.", no_args_is_help=True)
app.add_typer(engagement_app, name="engagement")
app.add_typer(seed_app, name="seed")
app.add_typer(vault_app, name="vault")

ConfigOpt = Annotated[
    Path | None,
    typer.Option("--config", "-c", help="Config YAML (default: XDG config location)."),
]
NameArg = Annotated[str, typer.Argument(help="Engagement name.")]


def _not_implemented(milestone: str) -> NoReturn:
    typer.echo(f"not implemented yet (planned for {milestone})", err=True)
    raise typer.Exit(EXIT_NOT_IMPLEMENTED)


def _version_callback(value: bool) -> None:
    if value:
        typer.echo(f"cproxy {__version__}")
        raise typer.Exit()


@app.callback()
def _root(
    version: Annotated[
        bool,
        typer.Option("--version", callback=_version_callback, is_eager=True, help="Show version."),
    ] = False,
) -> None:
    pass


def _load(config: Path | None) -> Config:
    try:
        return load_config(config)
    except ConfigError as exc:
        typer.echo(f"cproxy: {exc}", err=True)
        raise typer.Exit(EXIT_CONFIG_ERROR) from None


def _startup_passphrases(engagements: Engagements) -> dict[str, str]:
    """Prompt once per passphrase-protected engagement when no env passphrase is set."""
    if os.environ.get(PASSPHRASE_ENV) or not sys.stdin.isatty():
        return {}
    out = {}
    for name in engagements.names():
        if Vault.key_source(engagements.path(name)) == "passphrase":
            out[name] = typer.prompt(f"Passphrase for engagement {name}", hide_input=True)
    return out


@app.command()
def serve(config: ConfigOpt = None) -> None:
    """Start the proxy."""
    cfg = _load(config)

    import uvicorn

    from confidential_proxy.app import create_app

    logging.basicConfig(
        level=cfg.log_level, format="%(asctime)s %(levelname)s %(name)s %(message)s"
    )
    # httpx logs every request URL incl. query string at INFO; we log our own summary.
    for noisy in ("httpx", "httpcore"):
        logging.getLogger(noisy).setLevel(logging.WARNING)
    engagements = Engagements(cfg)
    if cfg.vault.unlock == "startup":
        engagements = Engagements(cfg, passphrases=_startup_passphrases(engagements))
    uvicorn.run(
        create_app(cfg, engagements=engagements),
        host=cfg.listen.host,
        port=cfg.listen.port,
        log_level=cfg.log_level.lower(),
        # uvicorn's access log prints full request lines incl. query strings.
        access_log=False,
        server_header=False,
        proxy_headers=False,
    )


@engagement_app.command("create")
def engagement_create(
    name: NameArg,
    config: ConfigOpt = None,
    passphrase: Annotated[
        bool,
        typer.Option("--passphrase", help="Protect with a passphrase instead of the OS keyring."),
    ] = False,
) -> None:
    """Create an engagement and its vault (D-07: OS keyring, passphrase fallback)."""
    cfg = _load(config)
    try:
        validate_engagement_name(name)
    except ValueError as exc:
        typer.echo(f"cproxy: {exc}", err=True)
        raise typer.Exit(EXIT_USAGE) from None
    engagements = Engagements(cfg)
    if engagements.exists(name):
        typer.echo(f"cproxy: engagement {name} already exists", err=True)
        raise typer.Exit(EXIT_USAGE)
    secret = _new_passphrase() if passphrase else None
    try:
        vault = engagements.create(name, passphrase=secret)
    except VaultKeyError as exc:
        typer.echo(f"cproxy: {exc}; falling back to a passphrase", err=True)
        vault = engagements.create(name, passphrase=_new_passphrase())
    source = Vault.key_source(vault.path)
    vault.close()
    typer.echo(f"created engagement {name} ({source}) at {vault.path.parent}")


def _new_passphrase() -> str:
    env = os.environ.get(PASSPHRASE_ENV)
    if env:
        return env
    value: str = typer.prompt("New vault passphrase", hide_input=True, confirmation_prompt=True)
    if len(value) < 12:
        typer.echo("cproxy: passphrase must be at least 12 characters", err=True)
        raise typer.Exit(EXIT_USAGE)
    return value


@engagement_app.command("list")
def engagement_list(config: ConfigOpt = None) -> None:
    """List engagements."""
    engagements = Engagements(_load(config))
    for name in engagements.names():
        typer.echo(f"{name}\t{Vault.key_source(engagements.path(name))}")


@engagement_app.command("destroy")
def engagement_destroy(
    name: NameArg,
    config: ConfigOpt = None,
    yes: Annotated[bool, typer.Option("--yes", help="Do not ask for confirmation.")] = False,
) -> None:
    """Securely delete an engagement, its vault and its keyring entry (FR-V-11)."""
    engagements = Engagements(_load(config))
    if not engagements.exists(name):
        typer.echo(f"cproxy: engagement {name} not found", err=True)
        raise typer.Exit(EXIT_USAGE)
    if not yes and not typer.confirm(f"Permanently destroy engagement {name}?"):
        raise typer.Exit(EXIT_USAGE)
    engagements.destroy(name)
    typer.echo(f"destroyed engagement {name}")


@engagement_app.command("export")
def engagement_export(name: NameArg) -> None:
    """Export an engagement vault (encrypted)."""
    _not_implemented("M3")


@engagement_app.command("import")
def engagement_import(name: NameArg) -> None:
    """Import an engagement vault (encrypted)."""
    _not_implemented("M3")


@seed_app.command("add")
def seed_add(
    name: NameArg,
    value: Annotated[str, typer.Argument(help="The real value.")],
    type_: Annotated[str, typer.Option("--type", help="Entity type.")],
) -> None:
    """Add a known value."""
    _not_implemented("M3")


@seed_app.command("import")
def seed_import(
    name: NameArg,
    file: Annotated[Path | None, typer.Argument(help="YAML/CSV/TXT scope file.")] = None,
    source: Annotated[str | None, typer.Option("--source", help="Seed-source plugin.")] = None,
) -> None:
    """Import values from a scope file or a seed-source plugin."""
    _not_implemented("M3 (file) / M6 (--source)")


@vault_app.command("list")
def vault_list(
    name: NameArg,
    new: Annotated[bool, typer.Option("--new", help="Only entries not yet reviewed.")] = False,
    type_: Annotated[str | None, typer.Option("--type", help="Filter by type.")] = None,
    reveal: Annotated[bool, typer.Option("--reveal", help="Show real values.")] = False,
) -> None:
    """Show vault entries."""
    _not_implemented("M3")


@app.command()
def allow(name: NameArg, value: Annotated[str, typer.Argument(help="Value to allowlist.")]) -> None:
    """Allowlist a false positive."""
    _not_implemented("M3")


@app.command()
def scan(name: NameArg, file: Annotated[Path, typer.Argument(help="File to scan.")]) -> None:
    """Offline dry run: print what would be replaced."""
    _not_implemented("M3")


@app.command()
def review(name: NameArg) -> None:
    """Review entries added by detectors since the last review."""
    _not_implemented("M5")


@app.command()
def doctor(config: ConfigOpt = None) -> None:
    """Check config, vault, detectors, upstream and Claude Code setup."""
    _not_implemented("M6")


def main() -> None:
    app()
