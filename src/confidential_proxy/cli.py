"""``cproxy`` command-line interface (section 6.9, D-16).

M0 provides the full command tree. Only ``serve`` is functional; the other
commands exit with code 2 until their milestone lands.
"""

from __future__ import annotations

import logging
from pathlib import Path
from typing import Annotated, NoReturn

import typer

from confidential_proxy import __version__
from confidential_proxy.config import ConfigError, load_config

EXIT_CONFIG_ERROR = 1
EXIT_NOT_IMPLEMENTED = 2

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


@app.command()
def serve(config: ConfigOpt = None) -> None:
    """Start the proxy."""
    try:
        cfg = load_config(config)
    except ConfigError as exc:
        typer.echo(f"cproxy: {exc}", err=True)
        raise typer.Exit(EXIT_CONFIG_ERROR) from None

    import uvicorn

    from confidential_proxy.app import create_app

    logging.basicConfig(
        level=cfg.log_level, format="%(asctime)s %(levelname)s %(name)s %(message)s"
    )
    # httpx logs every request URL incl. query string at INFO; we log our own summary.
    for noisy in ("httpx", "httpcore"):
        logging.getLogger(noisy).setLevel(logging.WARNING)
    uvicorn.run(
        create_app(cfg),
        host=cfg.listen.host,
        port=cfg.listen.port,
        log_level=cfg.log_level.lower(),
        # uvicorn's access log prints full request lines incl. query strings.
        access_log=False,
        server_header=False,
        proxy_headers=False,
    )


@engagement_app.command("create")
def engagement_create(name: NameArg) -> None:
    """Create an engagement and its vault."""
    _not_implemented("M2")


@engagement_app.command("list")
def engagement_list() -> None:
    """List engagements."""
    _not_implemented("M2")


@engagement_app.command("destroy")
def engagement_destroy(name: NameArg) -> None:
    """Securely delete an engagement and its vault."""
    _not_implemented("M2")


@engagement_app.command("export")
def engagement_export(name: NameArg) -> None:
    """Export an engagement vault (encrypted)."""
    _not_implemented("M2")


@engagement_app.command("import")
def engagement_import(name: NameArg) -> None:
    """Import an engagement vault (encrypted)."""
    _not_implemented("M2")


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
