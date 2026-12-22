"""Terminal output built on rich."""

from __future__ import annotations

import time
from contextlib import contextmanager
from pathlib import Path
from typing import Iterator

from rich import box
from rich.console import Console, Group
from rich.panel import Panel
from rich.progress import BarColumn, MofNCompleteColumn, Progress, SpinnerColumn, TextColumn
from rich.syntax import Syntax
from rich.table import Table
from rich.text import Text

from .. import __version__
from ..config import Config
from ..models import RuleResult, RuleStatus, RunResult

ACCENT = "bright_blue"
STATUS_STYLE = {
    RuleStatus.VALID: ("VALID", "bold green"),
    RuleStatus.ENRICHED: ("ENRICHED", "bold cyan"),
    RuleStatus.REVIEW: ("REVIEW", "bold yellow"),
    RuleStatus.REJECTED: ("REJECTED", "bold red"),
}
LEVEL_STYLE = {
    "critical": "bold red", "high": "red", "medium": "yellow",
    "low": "green", "informational": "dim",
}  # fmt: skip


def _money(value: float | None) -> str:
    return "n/a" if value is None else f"${value:.4f}"


class _ConsoleStep:
    def __init__(self, ui: "ConsoleUI", label: str, total: int | None) -> None:
        self.ui, self.label, self.total = ui, label, total
        self.detail = ""
        self.started = time.monotonic()
        self.progress: Progress | None = None
        self.task = None

    def start(self) -> None:
        columns = [SpinnerColumn(style=ACCENT), TextColumn("{task.description}")]
        if self.total:
            columns += [BarColumn(bar_width=24, complete_style=ACCENT), MofNCompleteColumn()]
        columns.append(TextColumn("[dim]{task.fields[current]}"))
        self.progress = Progress(*columns, console=self.ui.console, transient=True)
        self.progress.start()
        self.task = self.progress.add_task(self.label, total=self.total, current="")

    def advance(self, label: str = "") -> None:
        """Called when work on the next item starts."""
        if self.progress is not None and self.task is not None:
            short = label if len(label) <= 48 else label[:47] + "…"
            self.progress.update(self.task, completed=self.started_items, current=short)
            self.started_items += 1

    started_items = 0

    def done(self, detail: str = "") -> None:
        self.detail = detail

    def stop(self, failed: bool) -> None:
        if self.progress is not None:
            self.progress.stop()
        elapsed = time.monotonic() - self.started
        mark = Text("✗ ", style="bold red") if failed else Text("✓ ", style="bold green")
        line = Text.assemble(mark, (self.label, "bold"))
        if self.detail:
            line.append(f"  {self.detail}", style="default")
        line.append(f"  {elapsed:.1f}s", style="dim")
        self.ui.console.print(line)


class ConsoleUI:
    """Implements the pipeline's UI protocol and renders the final summary."""

    def __init__(self, console: Console | None = None) -> None:
        self.console = console or Console()

    def banner(self, source: str, cfg: Config) -> None:
        title = Text.assemble(("intel2sigma", f"bold {ACCENT}"), (f"  v{__version__}", "dim"))
        grid = Table.grid(padding=(0, 2))
        grid.add_column(style="dim", no_wrap=True)
        grid.add_column(overflow="fold")
        grid.add_row("Source", source)
        grid.add_row("Model", f"{cfg.model} ({cfg.provider})")
        grid.add_row("Output", str(cfg.output_dir))
        self.console.print(Panel(grid, title=title, title_align="left", border_style=ACCENT,
                                 box=box.ROUNDED, padding=(1, 2)))  # fmt: skip
        self.console.print()

    @contextmanager
    def step(self, label: str, total: int | None = None) -> Iterator[_ConsoleStep]:
        step = _ConsoleStep(self, label, total)
        step.start()
        failed = True
        try:
            yield step
            failed = False
        finally:
            step.stop(failed)

    def error(self, message: str) -> None:
        self.console.print()
        self.console.print(Panel(message, title="Error", title_align="left",
                                 border_style="red", box=box.ROUNDED))  # fmt: skip

    def summary(self, res: RunResult, paths: dict[str, Path], show_rules: bool = False) -> None:
        c = self.console
        valid = res.rules_with(RuleStatus.VALID)
        enriched = res.rules_with(RuleStatus.ENRICHED)
        review = res.rules_with(RuleStatus.REVIEW)
        rejected = res.rules_with(RuleStatus.REJECTED)
        c.print()

        if res.rules:
            table = Table(title="Rules", title_justify="left", title_style="bold",
                          box=box.SIMPLE_HEAD, header_style="dim", expand=True)  # fmt: skip
            table.add_column("Status", no_wrap=True)
            table.add_column("Title", ratio=3, overflow="fold")
            table.add_column("Log source", ratio=2, overflow="fold", style="dim")
            table.add_column("Level", no_wrap=True)
            table.add_column("From report", justify="right", no_wrap=True, style="dim")
            table.add_column("Tries", justify="right", no_wrap=True, style="dim")
            for r in valid + enriched + review + rejected:
                label, style = STATUS_STYLE[r.status]
                level = str(r.rule.get("level", "?"))
                table.add_row(
                    Text(label, style=style),
                    Text(r.title),
                    _logsource(r),
                    Text(level, style=LEVEL_STYLE.get(level, "")),
                    f"{r.report_values}/{r.total_values}" if r.kind == "behavior" else "-",
                    str(r.attempts) if r.kind == "behavior" else "-",
                )
            c.print(table)
            for r in enriched:
                c.print(Text(f"  {r.title}", style="bold cyan"))
                for a in r.additions:
                    if a.is_variant:
                        continue
                    c.print(Text(f"    Added from model knowledge: {', '.join(a.values)}", style="cyan"))
                    c.print(Text(f"      {a.reason}", style="dim"))
                    if a.source:
                        c.print(Text(f"      Source stated by the model (not verified): {a.source}",
                                     style="dim"))  # fmt: skip
            for r in review + rejected:
                issues = list(dict.fromkeys(r.errors or r.warnings))
                style = "red" if r.status == RuleStatus.REJECTED else "yellow"
                c.print(Text(f"  {r.title}", style=f"bold {style}"))
                for issue in issues[:6]:
                    c.print(Text(f"    {issue}", style=style))
                if len(issues) > 6:
                    c.print(Text(f"    … and {len(issues) - 6} more (see the report)", style="dim"))
            if enriched or review or rejected:
                c.print()
        else:
            c.print(Panel(
                f"The model saw {res.document.word_count:,} words of text (saved as "
                f"{paths['source']}).\nIf the article is longer than that, the page was only "
                "partly extracted: save it as a PDF and run intel2sigma on the PDF.\n"
                "Otherwise the report has no concrete observables; see the skipped candidates.",
                title="No rules were generated", title_align="left",
                border_style="yellow", box=box.ROUNDED))  # fmt: skip

        if res.suggestions:
            table = Table(title="Knowledge-based suggestions (not generated)", title_justify="left",
                          title_style="bold", box=box.SIMPLE_HEAD, header_style="dim", expand=True)  # fmt: skip
            table.add_column("Behavior", ratio=2, overflow="fold")
            table.add_column("Why a rule is possible", ratio=3, overflow="fold", style="dim")
            for cand in res.suggestions:
                table.add_row(cand.title, cand.reason)
            c.print(table)
            c.print(Text("  The report gives no values to match on for these. "
                         "Add --knowledge-rules to generate them.\n", style="dim"))  # fmt: skip

        if res.skipped:
            table = Table(title="Skipped candidates", title_justify="left", title_style="bold",
                          box=box.SIMPLE_HEAD, header_style="dim", expand=True)  # fmt: skip
            table.add_column("Candidate", ratio=2, overflow="fold")
            table.add_column("Reason", ratio=3, overflow="fold", style="dim")
            for cand in res.skipped:
                table.add_row(cand.title, cand.reason)
            c.print(table)

        if res.usage:
            total = res.total_usage
            table = Table(title="Token usage", title_justify="left", title_style="bold",
                          box=box.SIMPLE_HEAD, header_style="dim")  # fmt: skip
            for name, justify in (("Stage", "left"), ("Calls", "right"), ("Input", "right"),
                                  ("Cache read", "right"), ("Output", "right"), ("Cost", "right")):  # fmt: skip
                table.add_column(name, justify=justify, no_wrap=True)
            for name, u in res.usage.items():
                table.add_row(name, str(u.calls), f"{u.input_tokens + u.cache_write_tokens:,}",
                              f"{u.cache_read_tokens:,}", f"{u.output_tokens:,}", _money(u.cost_usd))  # fmt: skip
            table.add_section()
            table.add_row("total", str(total.calls),
                          f"{total.input_tokens + total.cache_write_tokens:,}",
                          f"{total.cache_read_tokens:,}", f"{total.output_tokens:,}",
                          _money(total.cost_usd), style="bold")  # fmt: skip
            c.print(table)

        if show_rules:
            for r in valid + enriched + review:
                c.print(Panel(Syntax(r.yaml.rstrip(), "yaml", theme="ansi_dark", word_wrap=True),
                              title=r.path or r.title, title_align="left",
                              border_style={RuleStatus.VALID: "green", RuleStatus.ENRICHED: "cyan"}.get(
                                  r.status, "yellow"),
                              box=box.ROUNDED))  # fmt: skip

        counts = Text.assemble(
            (f"{len(valid)} valid", "bold green"), "   ",
            (f"{len(enriched)} enriched", "bold cyan" if enriched else "dim"), "   ",
            (f"{len(review)} need review", "bold yellow" if review else "dim"), "   ",
            (f"{len(rejected)} rejected", "bold red" if rejected else "dim"), "   ",
            (f"{res.duration_s}s", "dim"),
        )  # fmt: skip
        grid = Table.grid(padding=(0, 2))
        grid.add_column(style="dim", no_wrap=True)
        grid.add_column(overflow="fold")
        grid.add_row("Rules", str(paths["rules"]))
        grid.add_row("Report", str(paths["report_html"]))
        grid.add_row("IOCs", str(paths["iocs"]))
        c.print(Panel(Group(counts, Text(), grid), title="Done", title_align="left",
                      border_style="green" if not rejected else "yellow",
                      box=box.ROUNDED, padding=(1, 2)))  # fmt: skip


def _logsource(r: RuleResult) -> str:
    ls = r.rule.get("logsource") or {}
    return " / ".join(str(ls[k]) for k in ("product", "category", "service") if ls.get(k))
