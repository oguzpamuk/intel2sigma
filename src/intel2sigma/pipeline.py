"""The end-to-end pipeline: ingest -> extract -> generate -> validate."""

from __future__ import annotations

import datetime as dt
import time
from contextlib import contextmanager
from typing import Iterator, Protocol

from . import ingest
from .config import Config
from .extract import extract_behaviors, extract_iocs
from .generate import build_ioc_rules, generate_behavior_rule
from .llm import LLMProvider
from .llm.pricing import UsageTracker
from .models import Document, RuleResult, RuleStatus, RunResult, Verdict
from .rulefmt import clean_tags, finalize, to_yaml
from .validate import fingerprint, validate_rule


class Step(Protocol):
    def advance(self, label: str = "") -> None: ...
    def done(self, detail: str = "") -> None: ...


class UI(Protocol):
    """What the pipeline needs from a front end. The CLI implements it with rich."""

    def step(self, label: str, total: int | None = None): ...  # noqa: ANN201


class _NullStep:
    def advance(self, label: str = "") -> None:
        pass

    def done(self, detail: str = "") -> None:
        pass


class NullUI:
    @contextmanager
    def step(self, label: str, total: int | None = None) -> Iterator[_NullStep]:
        yield _NullStep()


def run(
    source: str,
    cfg: Config,
    provider: LLMProvider,
    ui: UI | None = None,
    document: Document | None = None,
    vt_client: object | None = None,
) -> RunResult:
    ui = ui or NullUI()
    tracker = UsageTracker()
    started = time.monotonic()

    with ui.step("Ingest and parse") as step:
        doc = document or ingest.load(source)
        step.done(f"{doc.kind}, {doc.word_count:,} words")

    with ui.step("Scan for atomic IOCs") as step:
        iocs = extract_iocs(doc.text, doc.reference or doc.source)
        step.done(f"{len(iocs)} candidate values")

    with ui.step("Extract and triage behaviors (AI)") as step:
        candidates = extract_behaviors(doc, iocs, provider, cfg, tracker)
        selected = [c for c in candidates if c.sigma_worthy]
        worthy = [c for c in selected if c.basis == "report" or cfg.knowledge_rules]
        held = len(selected) - len(worthy)
        malicious = sum(1 for i in iocs if i.verdict == Verdict.MALICIOUS)
        benign = sum(1 for i in iocs if i.verdict == Verdict.BENIGN)
        step.done(
            f"{len(worthy)} of {len(candidates)} behaviors selected"
            + (f" ({held} knowledge-based suggestions held back)" if held else "")
            + f", {malicious} malicious IOCs, {benign} values excluded as benign"
        )

    if cfg.virustotal:
        _virustotal_step(iocs, cfg, ui, vt_client)

    rules: list[RuleResult] = []
    with ui.step("Generate and validate Sigma rules (AI)", total=len(worthy)) as step:
        for cand in worthy:
            step.advance(cand.title)
            rules.append(generate_behavior_rule(cand, doc, provider, cfg, tracker))
        ok = sum(1 for r in rules if r.status != RuleStatus.REJECTED)
        step.done(f"{ok} of {len(rules)} rules passed validation")

    if cfg.ioc_rules:
        with ui.step("Build IOC rules") as step:
            ioc_rules = []
            for raw in build_ioc_rules(iocs, doc, cfg):
                raw["tags"], _ = clean_tags(raw.get("tags", []))
                rule = finalize(raw, doc, cfg)
                check = validate_rule(rule)
                ioc_rules.append(
                    RuleResult(
                        kind="ioc",
                        title=rule["title"],
                        rule=rule,
                        yaml=to_yaml(rule),
                        errors=check.errors,
                        warnings=check.warnings + check.style,
                        status=RuleStatus.VALID if check.ok else RuleStatus.REJECTED,
                    )
                )
            rules.extend(ioc_rules)
            step.done(f"{len(ioc_rules)} rules")

    _reject_duplicates(rules)

    return RunResult(
        document=doc,
        model=cfg.model,
        provider=provider.name,
        iocs=iocs,
        candidates=candidates,
        rules=rules,
        usage=tracker.stages,
        duration_s=round(time.monotonic() - started, 1),
        generated_at=dt.datetime.now().astimezone().isoformat(timespec="seconds"),
    )


def _virustotal_step(iocs: list, cfg: Config, ui: UI, vt_client: object | None) -> None:
    from . import credentials
    from .enrich.virustotal import VirusTotal, enrich

    candidates = [i for i in iocs if i.verdict != Verdict.BENIGN]
    total = min(len(candidates), cfg.vt_max)
    with ui.step("Look up indicators on VirusTotal", total=total or None) as step:
        if vt_client is None:
            key, _ = credentials.lookup("virustotal")
            if not key:
                step.done("skipped: no VirusTotal API key stored")
                return
            vt_client = VirusTotal(key, per_minute=cfg.vt_per_minute)
        note = enrich(iocs, vt_client, limit=cfg.vt_max, on_progress=lambda i: step.advance(i.value))
        done = [i.vt for i in iocs if i.vt and i.vt.queried]
        flagged = sum(1 for v in done if v.found and v.malicious > 0)
        unseen = sum(1 for v in done if not v.found)
        detail = f"{len(done)} looked up, {flagged} flagged by at least one engine, {unseen} not found"
        step.done(detail + (f"; {note}" if note else ""))


def _reject_duplicates(rules: list[RuleResult]) -> None:
    seen: dict[str, str] = {}
    for r in rules:
        if r.status == RuleStatus.REJECTED:
            continue
        fp = fingerprint(r.rule)
        if fp in seen:
            r.status = RuleStatus.REJECTED
            r.errors.append(f"Duplicate of '{seen[fp]}' (identical log source and detection).")
        else:
            seen[fp] = r.title
