"""Command-line interface."""

from __future__ import annotations

from pathlib import Path
import getpass
import sys
from typing import Annotated, Optional

import typer
from rich.console import Console

from . import __version__, credentials, pipeline
from .config import DEFAULT_MODEL, DEFAULT_PROVIDER, Config
from .ingest import IngestError
from .llm import LLMError, available_providers, get_provider
from .report import write_outputs
from .report.console import ConsoleUI

app = typer.Typer(
    name="intel2sigma",
    help="Turn threat intelligence reports into validated Sigma rules with AI.",
    no_args_is_help=True,
    add_completion=False,
    rich_markup_mode="rich",
)


def _version(value: bool) -> None:
    if value:
        typer.echo(f"intel2sigma {__version__}")
        raise typer.Exit()


@app.callback()
def main(
    version: Annotated[
        Optional[bool],
        typer.Option("--version", callback=_version, is_eager=True, help="Show version and exit."),
    ] = None,
) -> None:
    pass


@app.command()
def generate(
    source: Annotated[str, typer.Argument(help="URL of a report, or path to a PDF/HTML/text file.")],
    output: Annotated[Path, typer.Option("--output", "-o", help="Output directory.")] = Path(
        "intel2sigma-output"
    ),
    model: Annotated[str, typer.Option("--model", "-m", help="Model for all AI stages.")] = DEFAULT_MODEL,
    provider: Annotated[
        str, typer.Option("--provider", "-p", help="LLM provider.")
    ] = DEFAULT_PROVIDER,
    extract_model: Annotated[
        Optional[str], typer.Option(help="Override the model for the extraction stage.")
    ] = None,
    generate_model: Annotated[
        Optional[str], typer.Option(help="Override the model for the rule generation stage.")
    ] = None,
    author: Annotated[str, typer.Option(help="Value of the 'author' field in rules.")] = "intel2sigma",
    max_retries: Annotated[
        int, typer.Option(min=0, max=5, help="Repair attempts for a rule that fails validation.")
    ] = 2,
    ioc_rules: Annotated[
        bool, typer.Option("--ioc-rules/--no-ioc-rules", help="Write one rule per IOC type.")
    ] = True,
    include_unknown_iocs: Annotated[
        bool, typer.Option(help="Also put IOCs with an 'unknown' verdict into IOC rules.")
    ] = False,
    knowledge_rules: Annotated[
        bool,
        typer.Option(
            "--knowledge-rules",
            help="Also write rules for behaviors the report only names, using the model's "
            "own detection knowledge. These rules are marked 'enriched'.",
        ),
    ] = False,
    virustotal: Annotated[
        bool,
        typer.Option(
            "--virustotal", "--vt",
            help="Look up indicators on VirusTotal and add detection counts to the IOC list. "
            "Needs a key: intel2sigma auth login --provider virustotal",
        ),
    ] = False,
    vt_max: Annotated[
        int, typer.Option(min=1, help="Most indicators to look up on VirusTotal per report.")
    ] = 50,
    vt_rate: Annotated[
        int, typer.Option(min=1, help="VirusTotal requests per minute (free API: 4).")
    ] = 4,
    show_rules: Annotated[
        bool, typer.Option("--show-rules", "-s", help="Print the generated rules to the terminal.")
    ] = False,
) -> None:
    """Read a report and write a Sigma rule pack plus an HTML/Markdown report."""
    cfg = Config(
        provider=provider,
        model=model,
        extract_model=extract_model,
        generate_model=generate_model,
        output_dir=output,
        author=author,
        max_retries=max_retries,
        ioc_rules=ioc_rules,
        include_unknown_iocs=include_unknown_iocs,
        knowledge_rules=knowledge_rules,
        virustotal=virustotal,
        vt_max=vt_max,
        vt_per_minute=vt_rate,
    )
    ui = ConsoleUI(Console())
    ui.banner(source, cfg)
    if cfg.virustotal and not credentials.lookup("virustotal")[0]:
        ui.error(
            "--virustotal needs a VirusTotal API key.\n"
            "Store one with: intel2sigma auth login --provider virustotal"
        )
        raise typer.Exit(1)
    try:
        llm = get_provider(cfg.provider, cfg.model)
        result = pipeline.run(source, cfg, llm, ui)
        paths = write_outputs(result, cfg.output_dir)
    except (IngestError, LLMError) as exc:
        ui.error(str(exc))
        raise typer.Exit(1) from None
    ui.summary(result, paths, show_rules=show_rules)


@app.command()
def batch(
    sources_file: Annotated[
        Path, typer.Argument(help="Text file with one URL or file path per line (# for comments).")
    ],
    output: Annotated[Path, typer.Option("--output", "-o", help="Output directory.")] = Path(
        "intel2sigma-batch"
    ),
    ingest_only: Annotated[
        bool,
        typer.Option(
            "--ingest-only",
            help="Only fetch and parse the reports and scan for IOCs. No AI, no API key, no cost.",
        ),
    ] = False,
    model: Annotated[str, typer.Option("--model", "-m", help="Model for all AI stages.")] = DEFAULT_MODEL,
    provider: Annotated[
        str, typer.Option("--provider", "-p", help="LLM provider.")
    ] = DEFAULT_PROVIDER,
    knowledge_rules: Annotated[
        bool, typer.Option("--knowledge-rules", help="Also write knowledge-based rules.")
    ] = False,
    max_retries: Annotated[int, typer.Option(min=0, max=5)] = 2,
    virustotal: Annotated[
        bool, typer.Option("--virustotal", "--vt", help="Look up indicators on VirusTotal.")
    ] = False,
) -> None:
    """Run several reports and bundle the diagnostics into one zip file."""
    from rich import box
    from rich.table import Table

    from . import batch as batch_mod

    console = Console()
    ui = ConsoleUI(console)
    if not sources_file.is_file():
        ui.error(f"File not found: {sources_file}")
        raise typer.Exit(1)
    sources = batch_mod.read_sources(sources_file)
    if not sources:
        ui.error(f"No sources found in {sources_file}")
        raise typer.Exit(1)

    cfg = Config(provider=provider, model=model, output_dir=output,
                 knowledge_rules=knowledge_rules, max_retries=max_retries,
                 virustotal=virustotal and not ingest_only)  # fmt: skip
    if cfg.virustotal and not credentials.lookup("virustotal")[0]:
        ui.error("--virustotal needs a key: intel2sigma auth login --provider virustotal")
        raise typer.Exit(1)
    llm = None
    if not ingest_only:
        try:
            llm = get_provider(cfg.provider, cfg.model)
        except LLMError as exc:
            ui.error(str(exc))
            raise typer.Exit(1) from None

    mode = "ingest only, no AI" if ingest_only else f"{cfg.model} ({cfg.provider})"
    console.print(f"[bold]intel2sigma batch[/bold]  {len(sources)} sources, {mode}\n")
    items = []
    for n, source in enumerate(sources, 1):
        console.rule(f"[{n}/{len(sources)}] {source}", align="left", style="dim")
        folder = output / batch_mod.folder_name(n, source)
        item = batch_mod.run_one(source, folder, cfg, llm, None if ingest_only else ui)
        items.append(item)
        if item.error:
            console.print(f"[red]✗ {item.error}[/red]")
        elif ingest_only:
            console.print(f"[green]✓[/green] {item.words:,} words, {item.iocs} regex IOCs "
                          f"[dim]({item.extractor}, {item.seconds}s)[/dim]")  # fmt: skip
        for note in item.notes:
            console.print(f"  [yellow]note:[/yellow] {note}")
        console.print()

    paths = batch_mod.write_summary(items, output, ingest_only)

    table = Table(title="Batch summary", title_justify="left", title_style="bold",
                  box=box.SIMPLE_HEAD, header_style="dim", expand=True)  # fmt: skip
    table.add_column("#", justify="right", no_wrap=True)
    table.add_column("Report", ratio=3, overflow="fold")
    table.add_column("Words", justify="right", no_wrap=True)
    if ingest_only:
        table.add_column("IOCs", justify="right", no_wrap=True)
        table.add_column("Extractor", no_wrap=True, style="dim")
    else:
        for name in ("Valid", "Enr.", "Rev.", "Rej.", "Sugg.", "Cost"):
            table.add_column(name, justify="right", no_wrap=True)
    table.add_column("Notes", ratio=2, overflow="fold")
    for n, i in enumerate(items, 1):
        name = i.title or i.source
        notes = f"[red]{i.error}[/red]" if i.error else "; ".join(i.notes)
        if ingest_only:
            table.add_row(str(n), name, f"{i.words:,}", str(i.iocs), i.extractor, notes)
        else:
            cost = "n/a" if i.cost_usd is None else f"${i.cost_usd:.2f}"
            table.add_row(str(n), name, f"{i.words:,}", str(i.valid), str(i.enriched),
                          str(i.review), str(i.rejected), str(i.suggestions), cost, notes)  # fmt: skip
    console.print(table)
    failed = sum(1 for i in items if i.error)
    total = sum(i.cost_usd or 0 for i in items)
    console.print(f"{len(items) - failed} of {len(items)} sources processed"
                  + ("" if ingest_only else f", total cost ${total:.2f}"))  # fmt: skip
    console.print(f"Summary:      {paths['summary']}")
    console.print(f"Diagnostics:  {paths['bundle']}  [dim](extracted text and run records; no API key)[/dim]")


auth_app = typer.Typer(
    help="Store, check or remove the API key. Keys are kept in the OS credential store.",
    no_args_is_help=True,
)
app.add_typer(auth_app, name="auth")

ProviderOpt = Annotated[
    str, typer.Option("--provider", "-p", help="LLM provider, or 'virustotal'.")
]


@auth_app.command("login")
def auth_login(
    provider: ProviderOpt = DEFAULT_PROVIDER,
    verify: Annotated[
        bool, typer.Option("--verify/--no-verify", help="Check the key with the provider.")
    ] = True,
) -> None:
    """Ask for the API key with hidden input and store it securely."""
    console = Console()
    if provider not in (*available_providers(), *credentials.SERVICES):
        console.print(f"[red]Unknown provider '{provider}'.[/red]")
        raise typer.Exit(1)
    if not sys.stdin.isatty():
        console.print(
            "[red]`auth login` needs an interactive terminal so the key can be typed "
            f"without being shown.[/red]\nIn CI, set {credentials.env_var(provider)} "
            "from your secret store instead."
        )
        raise typer.Exit(1)

    console.print(
        f"Paste your [bold]{provider}[/bold] API key and press Enter. "
        "Nothing will be shown while you type or paste."
    )
    try:
        key = getpass.getpass("API key: ").strip()
    except (EOFError, KeyboardInterrupt):
        console.print("\nCancelled.")
        raise typer.Exit(1) from None
    if not key or any(ch.isspace() for ch in key):
        console.print("[red]That does not look like an API key. Nothing was saved.[/red]")
        raise typer.Exit(1)

    if verify and provider == "claude":
        from .llm.claude import ClaudeProvider

        with console.status("Checking the key…"):
            ok, reason = ClaudeProvider.verify_key(key)
        if ok is False:
            console.print(f"[red]{reason} Nothing was saved.[/red]")
            raise typer.Exit(1)
        if ok is None:
            console.print(f"[yellow]{reason} Saving it anyway.[/yellow]")

    where = credentials.store(provider, key)
    del key
    if where == "keychain":
        console.print("[green]✓ Key saved in your operating system's credential store.[/green]")
    else:
        console.print(
            f"[green]✓ Key saved to {where}[/green]\n"
            "[yellow]No OS credential store was found on this machine, so the key is in a "
            "private file that only your user account can read.[/yellow]"
        )
    if credentials.lookup(provider)[1] == "env":
        console.print(
            f"[yellow]Note: {credentials.env_var(provider)} is set in this shell and takes "
            "priority over the stored key.[/yellow]"
        )


@auth_app.command("status")
def auth_status(provider: ProviderOpt = DEFAULT_PROVIDER) -> None:
    """Show where the API key comes from, without revealing it."""
    console = Console()
    key, source = credentials.lookup(provider)
    if not key:
        console.print(f"No API key stored for [bold]{provider}[/bold]. Run `intel2sigma auth login`.")
        raise typer.Exit(1)
    label = {
        "env": f"environment variable {credentials.env_var(provider)}",
        "keychain": "operating system credential store",
        "file": f"private file {credentials.credentials_file()}",
    }[source]
    console.print(f"[bold]{provider}[/bold] key {credentials.mask(key)} from {label}")


@auth_app.command("logout")
def auth_logout(provider: ProviderOpt = DEFAULT_PROVIDER) -> None:
    """Delete the stored API key."""
    console = Console()
    removed = credentials.delete(provider)
    if removed:
        console.print(f"[green]✓ Removed the {provider} key from: {', '.join(removed)}[/green]")
    else:
        console.print(f"No stored key for {provider}.")
    if credentials.lookup(provider)[1] == "env":
        console.print(
            f"[yellow]{credentials.env_var(provider)} is still set in this shell.[/yellow]"
        )


@app.command()
def providers() -> None:
    """List the available LLM providers."""
    for name in available_providers():
        typer.echo(name)


if __name__ == "__main__":
    app()
