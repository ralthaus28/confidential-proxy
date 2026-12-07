"""``cproxy`` command-line interface (section 6.9, D-16).

Commands not implemented yet exit with code 2 and name their milestone.
"""

from __future__ import annotations

import asyncio
import datetime as dt
import logging
import os
import re
import sys
from collections import Counter
from pathlib import Path
from typing import Annotated, NoReturn

import typer

from confidential_proxy import __version__
from confidential_proxy.audit import VaultLogFilter
from confidential_proxy.config import (
    Config,
    ConfigError,
    EngagementOverrides,
    EntityType,
    load_config,
    validate_engagement_name,
)
from confidential_proxy.detectors.ner import NerError, build_ner_detector, download_model
from confidential_proxy.detectors.regex import RegexDetector
from confidential_proxy.engagement import PASSPHRASE_ENV, Engagements
from confidential_proxy.sanitize.pipeline import build_allowlist, build_regex_detector, is_new_name
from confidential_proxy.sanitize.spans import Span, merge_spans
from confidential_proxy.sanitize.text import find_spans
from confidential_proxy.seeding import ENTITY_TYPES, SeedFileError, auto_type, parse_seed_file
from confidential_proxy.vault.keys import VaultKeyError
from confidential_proxy.vault.matcher import VaultMatcher
from confidential_proxy.vault.store import Entry, Vault, VaultError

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
ner_app = typer.Typer(help="Model for the NER detector.", no_args_is_help=True)
app.add_typer(ner_app, name="ner")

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
    log_filter = VaultLogFilter(engagements.matchers)  # FR-A-02
    for handler in logging.getLogger().handlers:
        handler.addFilter(log_filter)
    if cfg.detectors.llm.enabled:
        logging.getLogger(__name__).warning(
            "detectors.llm.enabled has no effect yet: the LLM checker arrives in M5"
        )
    try:
        application = create_app(cfg, engagements=engagements)
    except NerError as exc:
        typer.echo(f"cproxy: {exc} (or set detectors.ner.enabled: false)", err=True)
        raise typer.Exit(EXIT_CONFIG_ERROR) from None
    uvicorn.run(
        application,
        host=cfg.listen.host,
        port=cfg.listen.port,
        log_level=cfg.log_level.lower(),
        # uvicorn's access log prints full request lines incl. query strings.
        access_log=False,
        server_header=False,
        proxy_headers=False,
        log_config=None,  # uvicorn logs go through the filtered root handler
    )


@ner_app.command("download")
def ner_download(config: ConfigOpt = None) -> None:
    """Download the NER model once (about 1.2 GB). The proxy itself never does (D-43)."""
    cfg = _load(config)
    if cfg.detectors.ner.backend != "gliner":
        typer.echo("cproxy: only for backend gliner; install spaCy models as packages", err=True)
        raise typer.Exit(EXIT_USAGE)
    typer.echo(f"downloading {cfg.detectors.ner.model} from huggingface.co ...")
    try:
        path = download_model(cfg)
    except NerError as exc:
        typer.echo(f"cproxy: {exc}", err=True)
        raise typer.Exit(EXIT_USAGE) from None
    except Exception as exc:
        typer.echo(f"cproxy: download failed ({type(exc).__name__})", err=True)
        raise typer.Exit(EXIT_USAGE) from None
    typer.echo(f"model ready at {path}")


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


EXPORT_PASSPHRASE_ENV = "CPROXY_EXPORT_PASSPHRASE"  # noqa: S105 - env var name


def _open_vault(cfg: Config, name: str) -> tuple[Engagements, Vault]:
    engagements = Engagements(cfg)
    try:
        exists = engagements.exists(name)
    except ValueError as exc:
        typer.echo(f"cproxy: {exc}", err=True)
        raise typer.Exit(EXIT_USAGE) from None
    if not exists:
        typer.echo(f"cproxy: engagement {name} not found", err=True)
        raise typer.Exit(EXIT_USAGE)
    path = engagements.path(name)
    passphrase = None
    if Vault.key_source(path) == "passphrase":
        passphrase = os.environ.get(PASSPHRASE_ENV) or typer.prompt(
            f"Passphrase for engagement {name}", hide_input=True
        )
    try:
        return engagements, Vault.open(path, passphrase=passphrase)
    except VaultKeyError as exc:
        typer.echo(f"cproxy: {exc}", err=True)
        raise typer.Exit(EXIT_USAGE) from None


def _detector(
    cfg: Config, engagements: Engagements, name: str, vault: Vault
) -> RegexDetector | None:
    matcher = VaultMatcher(vault.entries())
    return build_regex_detector(cfg, engagements.overrides(name), matcher, vault.pseudonyms)


def _export_passphrase(confirm: bool) -> str:
    env = os.environ.get(EXPORT_PASSPHRASE_ENV)
    if env:
        return env
    value: str = typer.prompt("Export passphrase", hide_input=True, confirmation_prompt=confirm)
    if confirm and len(value) < 12:
        typer.echo("cproxy: passphrase must be at least 12 characters", err=True)
        raise typer.Exit(EXIT_USAGE)
    return value


@engagement_app.command("export")
def engagement_export(
    name: NameArg,
    file: Annotated[Path, typer.Argument(help="Output file (must not exist).")],
    config: ConfigOpt = None,
) -> None:
    """Export an engagement vault, encrypted with its own passphrase (FR-V-11)."""
    _, vault = _open_vault(_load(config), name)
    try:
        vault.export(file, passphrase=_export_passphrase(confirm=True))
    except VaultError as exc:
        typer.echo(f"cproxy: {exc}", err=True)
        raise typer.Exit(EXIT_USAGE) from None
    typer.echo(f"exported engagement {name} to {file}")


@engagement_app.command("import")
def engagement_import(
    name: NameArg,
    file: Annotated[Path, typer.Argument(help="File written by `engagement export`.")],
    config: ConfigOpt = None,
    passphrase: Annotated[
        bool, typer.Option("--passphrase", help="Protect with a passphrase, not the OS keyring.")
    ] = False,
) -> None:
    """Import an exported vault as a new engagement (FR-V-11)."""
    cfg = _load(config)
    engagements = Engagements(cfg)
    try:
        validate_engagement_name(name)
    except ValueError as exc:
        typer.echo(f"cproxy: {exc}", err=True)
        raise typer.Exit(EXIT_USAGE) from None
    if engagements.exists(name):
        typer.echo(f"cproxy: engagement {name} already exists", err=True)
        raise typer.Exit(EXIT_USAGE)
    secret = _new_passphrase() if passphrase else None
    try:
        vault = Vault.import_file(
            file, engagements.path(name), name=name,
            import_passphrase=_export_passphrase(confirm=False), passphrase=secret,
        )  # fmt: skip
    except (VaultError, VaultKeyError) as exc:
        typer.echo(f"cproxy: {exc}", err=True)
        raise typer.Exit(EXIT_USAGE) from None
    typer.echo(f"imported engagement {name} ({len(vault.entries())} entries)")


def _add(vault: Vault, etype: EntityType, value: str) -> tuple[Entry, bool] | None:
    before = vault.version
    try:
        entry = vault.add(etype, value, source="seed")
    except ValueError as exc:
        typer.echo(f"cproxy: {exc}", err=True)
        return None
    except VaultError as exc:
        typer.echo(f"cproxy: {type(exc).__name__}: {exc}", err=True)
        return None
    return entry, vault.version != before


@seed_app.command("add")
def seed_add(
    name: NameArg,
    value: Annotated[str, typer.Argument(help="The real value.")],
    type_: Annotated[
        str | None, typer.Option("--type", help="Entity type (default: detect).")
    ] = None,
    config: ConfigOpt = None,
) -> None:
    """Add a known value; prints its pseudonym, never the value."""
    cfg = _load(config)
    engagements, vault = _open_vault(cfg, name)
    etype = _entity_type(type_) or auto_type(value, _detector(cfg, engagements, name, vault))
    result = _add(vault, etype, value)
    if result is None:
        raise typer.Exit(EXIT_USAGE)
    entry, created = result
    typer.echo(f"{entry.type}\t{entry.pseudonym}\t{'new' if created else 'existing'}")


def _entity_type(value: str | None) -> EntityType | None:
    if value is None:
        return None
    if value not in ENTITY_TYPES:
        typer.echo(f"cproxy: unknown type; one of: {', '.join(sorted(ENTITY_TYPES))}", err=True)
        raise typer.Exit(EXIT_USAGE)
    return value  # type: ignore[return-value]


@seed_app.command("import")
def seed_import(
    name: NameArg,
    file: Annotated[Path | None, typer.Argument(help="YAML/CSV/TXT scope file.")] = None,
    source: Annotated[str | None, typer.Option("--source", help="Seed-source plugin.")] = None,
    config: ConfigOpt = None,
) -> None:
    """Import values from a scope file (TXT, CSV or YAML)."""
    if source is not None or file is None:
        _not_implemented("M6 (--source plugins)")
    cfg = _load(config)
    try:
        items = parse_seed_file(file)
    except (OSError, SeedFileError) as exc:
        typer.echo(f"cproxy: {file}: {exc}", err=True)
        raise typer.Exit(EXIT_USAGE) from None
    engagements, vault = _open_vault(cfg, name)
    detector = _detector(cfg, engagements, name, vault)
    counts: Counter[str] = Counter()
    failed = 0
    for etype, value in items:
        result = _add(vault, etype or auto_type(value, detector), value)
        if result is None:
            failed += 1
            continue
        entry, created = result
        counts[f"{entry.type}{'' if created else ' (existing)'}"] += 1
    for key, n in sorted(counts.items()):
        typer.echo(f"{n}\t{key}")
    if failed:
        typer.echo(f"cproxy: {failed} value(s) rejected", err=True)
        raise typer.Exit(EXIT_USAGE)


@vault_app.command("list")
def vault_list(
    name: NameArg,
    new: Annotated[bool, typer.Option("--new", help="Only entries added by detectors.")] = False,
    type_: Annotated[str | None, typer.Option("--type", help="Filter by type.")] = None,
    reveal: Annotated[bool, typer.Option("--reveal", help="Show real values.")] = False,
    config: ConfigOpt = None,
) -> None:
    """Show vault entries; real values only with --reveal."""
    _, vault = _open_vault(_load(config), name)
    wanted = _entity_type(type_)
    for e in vault.entries():
        if (new and not e.source.startswith("detector:")) or (wanted and e.type != wanted):
            continue
        created = dt.datetime.fromtimestamp(e.created_at, dt.UTC).strftime("%Y-%m-%d %H:%M")
        row = [e.pseudonym, e.type, e.source, e.status, created]
        if reveal:
            row.append(e.real.reveal())
        typer.echo("\t".join(row))


@app.command()
def allow(
    name: NameArg,
    value: Annotated[str, typer.Argument(help="Value to allowlist.")],
    type_: Annotated[
        str | None, typer.Option("--type", help="Entity type (default: detect).")
    ] = None,
    config: ConfigOpt = None,
) -> None:
    """Allowlist a false positive: it is never replaced again (FR-S-10)."""
    cfg = _load(config)
    engagements, vault = _open_vault(cfg, name)
    etype = _entity_type(type_) or auto_type(value, _detector(cfg, engagements, name, vault))
    try:
        entry = vault.allowlist(etype, value)
    except (ValueError, VaultError) as exc:
        typer.echo(f"cproxy: {exc}", err=True)
        raise typer.Exit(EXIT_USAGE) from None
    typer.echo(f"allowlisted {entry.type} {entry.pseudonym}")


def _scan_names(
    cfg: Config,
    overrides: EngagementOverrides,
    vault: Vault,
    matcher: VaultMatcher,
    detector: RegexDetector | None,
    text: str,
) -> list[Span]:
    """NER findings for ``scan``, with positions. Stores nothing."""
    try:
        ner = build_ner_detector(cfg)
        if ner is None:
            return []
        try:
            found = asyncio.run(ner.scan([text], vault, store=False)).findings
        finally:
            ner.close()
    except (NerError, TimeoutError) as exc:
        typer.echo(f"cproxy: NER failed: {exc or 'timeout'}", err=True)
        raise typer.Exit(EXIT_USAGE) from None
    allow = build_allowlist(cfg, overrides, matcher)
    out = []
    for (etype, value), score in found.items():
        if is_new_name(etype, value, matcher, detector, allow):
            for m in re.finditer(rf"(?<!\w){re.escape(value)}(?!\w)", text, re.IGNORECASE):
                out.append(Span(m.start(), m.end(), etype, score, "ner"))
    return out


@app.command()
def scan(
    name: NameArg,
    file: Annotated[Path, typer.Argument(help="File to scan.")],
    reveal: Annotated[bool, typer.Option("--reveal", help="Show real values.")] = False,
    config: ConfigOpt = None,
) -> None:
    """Offline dry run: show what would be replaced. No network, no vault writes."""
    cfg = _load(config)
    engagements, vault = _open_vault(cfg, name)
    matcher = VaultMatcher(vault.entries())
    detector = build_regex_detector(cfg, engagements.overrides(name), matcher, vault.pseudonyms)
    try:
        text = file.read_text(encoding="utf-8", errors="replace")
    except OSError as exc:
        typer.echo(f"cproxy: {file}: {exc.strerror}", err=True)
        raise typer.Exit(EXIT_USAGE) from None
    spans, unmapped = find_spans(text, matcher, detector)
    unmapped += _scan_names(cfg, engagements.overrides(name), vault, matcher, detector, text)
    existing = new = 0
    for s in merge_spans(spans + unmapped):
        line = text.count("\n", 0, s.start) + 1
        col = s.start - (text.rfind("\n", 0, s.start) + 1) + 1
        entry = s.ref if isinstance(s.ref, Entry) else None
        if entry is None:
            new += 1
        else:
            existing += 1
        row = [f"{line}:{col}", s.type, entry.pseudonym if entry else "(new)", s.detector]
        if reveal:
            row.append(text[s.start : s.end])
        typer.echo("\t".join(row))
    typer.echo(f"{existing + new} findings ({existing} in vault, {new} new)")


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
