"""Run several reports in one go and bundle the diagnostics.

Used for testing the tool across publishers: each source gets its own output
folder, failures do not stop the run, and ``diagnostics.zip`` collects what is
needed to debug a bad result (the extracted text and the run record; never the
API key).
"""

from __future__ import annotations

import json
import time
import zipfile
from pathlib import Path
from typing import Any

from pydantic import BaseModel, Field

from . import ingest, pipeline
from .config import Config
from .extract import extract_iocs
from .ingest import IngestError
from .llm import LLMError, LLMProvider
from .models import RuleStatus
from .report import write_outputs
from .rulefmt import slugify

SHORT_TEXT_WORDS = 300


class BatchItem(BaseModel):
    source: str
    folder: str = ""
    title: str = ""
    kind: str = ""
    words: int = 0
    extractor: str = ""
    iocs: int = 0
    behaviors: int = 0
    suggestions: int = 0
    valid: int = 0
    enriched: int = 0
    review: int = 0
    rejected: int = 0
    cost_usd: float | None = None
    seconds: float = 0.0
    error: str = ""
    notes: list[str] = Field(default_factory=list)


def read_sources(path: Path) -> list[str]:
    """One source per line; blank lines and lines starting with # are ignored."""
    sources = []
    for line in path.read_text(encoding="utf-8").splitlines():
        line = line.strip()
        if line and not line.startswith("#"):
            sources.append(line)
    return list(dict.fromkeys(sources))


def _notes(item: BatchItem, meta: dict[str, Any]) -> list[str]:
    notes = []
    if item.words < SHORT_TEXT_WORDS:
        notes.append(f"only {item.words} words extracted; the page may be cut off or need JavaScript")
    if meta.get("extractor") == "structural":
        notes.append(
            "fallback extractor used (primary returned "
            f"{meta.get('trafilatura_chars', 0):,} of {meta.get('structural_chars', 0):,} characters)"
        )
    removed = meta.get("header_footer_lines_removed")
    if removed:
        notes.append(f"{removed} header/footer lines removed from the PDF")
    return notes


def run_one(
    source: str,
    folder: Path,
    cfg: Config,
    provider: LLMProvider | None,
    ui: Any = None,
) -> BatchItem:
    """Process one source. ``provider=None`` means ingest only (no AI, no cost)."""
    item = BatchItem(source=source, folder=folder.name)
    started = time.monotonic()
    try:
        if provider is None:
            doc = ingest.load(source)
            iocs = extract_iocs(doc.text, doc.reference or doc.source)
            folder.mkdir(parents=True, exist_ok=True)
            (folder / "source.txt").write_text(doc.text + "\n", encoding="utf-8")
            record = {
                "source": doc.source, "origin": doc.origin, "title": doc.title, "kind": doc.kind,
                "words": doc.word_count, "meta": doc.meta,
                "iocs": [i.model_dump(mode="json") for i in iocs],
            }  # fmt: skip
            (folder / "ingest.json").write_text(json.dumps(record, indent=2), encoding="utf-8")
            item.iocs = len(iocs)
        else:
            run_cfg = cfg.model_copy(update={"output_dir": folder})
            res = pipeline.run(source, run_cfg, provider, ui)
            write_outputs(res, folder)
            doc = res.document
            behavior = [r for r in res.rules if r.kind == "behavior"]
            item.iocs = len(res.indicators)
            item.behaviors = len(behavior)
            item.suggestions = len(res.suggestions)
            item.valid = len(res.rules_with(RuleStatus.VALID))
            item.enriched = len(res.rules_with(RuleStatus.ENRICHED))
            item.review = len(res.rules_with(RuleStatus.REVIEW))
            item.rejected = len(res.rules_with(RuleStatus.REJECTED))
            item.cost_usd = res.total_usage.cost_usd
        item.title, item.kind, item.words = doc.title, doc.kind, doc.word_count
        item.extractor = str(doc.meta.get("extractor", ""))
        item.notes = _notes(item, doc.meta)
    except (IngestError, LLMError) as exc:
        item.error = str(exc)
    except Exception as exc:  # one broken report must not stop the batch
        item.error = f"{type(exc).__name__}: {exc}"
    item.seconds = round(time.monotonic() - started, 1)
    return item


def folder_name(index: int, source: str) -> str:
    tail = source.rstrip("/").split("/")[-1] or source
    return f"{index:02d}-{slugify(Path(tail).stem or tail, 40)}"


def write_summary(items: list[BatchItem], out: Path, ingest_only: bool) -> dict[str, Path]:
    out.mkdir(parents=True, exist_ok=True)
    summary_json = out / "summary.json"
    summary_json.write_text(
        json.dumps([i.model_dump() for i in items], indent=2), encoding="utf-8"
    )

    lines = ["# intel2sigma batch summary", ""]
    if ingest_only:
        lines += ["Ingest only: no AI stage was run.", "",
                  "| # | Source | Words | Extractor | Regex IOCs | Notes |", "|---|---|---|---|---|---|"]  # fmt: skip
        for n, i in enumerate(items, 1):
            notes = f"ERROR: {i.error}" if i.error else "; ".join(i.notes)
            lines.append(f"| {n} | {i.source} | {i.words:,} | {i.extractor} | {i.iocs} | {notes} |")
    else:
        lines += ["| # | Source | Words | Valid | Enriched | Review | Rejected | Suggestions | Cost | Notes |",
                  "|---|---|---|---|---|---|---|---|---|---|"]  # fmt: skip
        for n, i in enumerate(items, 1):
            notes = f"ERROR: {i.error}" if i.error else "; ".join(i.notes)
            cost = "n/a" if i.cost_usd is None else f"${i.cost_usd:.4f}"
            lines.append(
                f"| {n} | {i.source} | {i.words:,} | {i.valid} | {i.enriched} | {i.review} "
                f"| {i.rejected} | {i.suggestions} | {cost} | {notes} |"
            )
    summary_md = out / "summary.md"
    summary_md.write_text("\n".join(lines) + "\n", encoding="utf-8")

    # Everything needed to debug a result, and nothing else.
    bundle = out / "diagnostics.zip"
    wanted = ("run.json", "source.txt", "ingest.json")
    with zipfile.ZipFile(bundle, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.write(summary_json, summary_json.name)
        zf.write(summary_md, summary_md.name)
        for i in items:
            for name in wanted:
                f = out / i.folder / name
                if f.is_file():
                    zf.write(f, f"{i.folder}/{name}")
    return {"summary": summary_md, "bundle": bundle}
