"""Stage 2b: AI extraction of behaviors, triage, and IOC verdicts (one call per chunk)."""

from __future__ import annotations

import json
from importlib import resources

from ..config import Config
from ..ingest.normalize import chunk, refang
from ..llm import LLMProvider
from ..llm.pricing import UsageTracker
from ..models import IOC, Candidate, Document, LogSource, Verdict

TOOL_NAME = "report_findings"

SCHEMA = {
    "type": "object",
    "properties": {
        "candidates": {
            "type": "array",
            "items": {
                "type": "object",
                "properties": {
                    "title": {"type": "string"},
                    "description": {"type": "string"},
                    "logsource": {
                        "type": "object",
                        "properties": {
                            "category": {"type": "string"},
                            "product": {"type": "string"},
                            "service": {"type": "string"},
                        },
                    },
                    "attack_techniques": {"type": "array", "items": {"type": "string"}},
                    "evidence": {"type": "string"},
                    "observables": {"type": "array", "items": {"type": "string"}},
                    "basis": {"type": "string", "enum": ["report", "knowledge"]},
                    "sigma_worthy": {"type": "boolean"},
                    "reason": {"type": "string"},
                },
                "required": [
                    "title", "description", "logsource", "evidence",
                    "observables", "sigma_worthy", "reason",
                ],  # fmt: skip
            },
        },
        "ioc_verdicts": {
            "type": "array",
            "items": {
                "type": "object",
                "properties": {
                    "value": {"type": "string"},
                    "verdict": {"type": "string", "enum": ["malicious", "benign", "unknown"]},
                    "reason": {"type": "string"},
                },
                "required": ["value", "verdict"],
            },
        },
    },
    "required": ["candidates", "ioc_verdicts"],
}


def system_prompt() -> str:
    return resources.files("intel2sigma.prompts").joinpath("extract.md").read_text("utf-8")


def extract_behaviors(
    doc: Document,
    iocs: list[IOC],
    provider: LLMProvider,
    cfg: Config,
    tracker: UsageTracker,
) -> list[Candidate]:
    """Return detection candidates and update ``iocs`` verdicts in place."""
    system = system_prompt()
    model = cfg.model_for("extract")
    text = refang(doc.text)
    by_value = {i.value.lower(): i for i in iocs}
    candidates: list[Candidate] = []
    seen_titles: set[str] = set()

    pieces = chunk(text, cfg.chunk_chars)
    for n, piece in enumerate(pieces, 1):
        lowered = piece.lower()
        squashed = " ".join(lowered.split())
        in_chunk = [i for i in iocs if i.value.lower() in lowered]
        ioc_block = json.dumps(
            [{"type": i.type.value, "value": i.value, "context": i.context} for i in in_chunk],
            indent=1,
        )
        user = (
            f"Report title: {doc.title}\n"
            f"Source: {doc.source}\n"
            f"Part {n} of {len(pieces)}\n\n"
            f"<report>\n{piece}\n</report>\n\n"
            f"<extracted_iocs>\n{ioc_block}\n</extracted_iocs>"
        )
        resp = provider.structured(
            system=system,
            user=user,
            tool_name=TOOL_NAME,
            tool_description="Report detection candidates and IOC verdicts found in the report.",
            schema=SCHEMA,
            max_tokens=cfg.extract_max_tokens,
            model=model,
        )
        tracker.add("extract", resp.model or model, resp.usage)

        for raw in resp.data.get("candidates", []):
            cand = _to_candidate(raw, squashed)
            if cand is None:
                continue
            key = cand.title.strip().lower()
            if key in seen_titles:
                continue
            seen_titles.add(key)
            cand.id = f"C{len(candidates) + 1:02d}"
            candidates.append(cand)

        for raw in resp.data.get("ioc_verdicts", []):
            ioc = by_value.get(str(raw.get("value", "")).strip().lower())
            if ioc is None:
                continue  # the model may only label what the regex found
            try:
                ioc.verdict = Verdict(raw.get("verdict", "unknown"))
            except ValueError:
                continue
            ioc.verdict_reason = str(raw.get("reason", ""))[:300]

    return candidates


def _to_candidate(raw: dict, chunk_squashed: str) -> Candidate | None:
    try:
        ls = raw.get("logsource") or {}
        cand = Candidate(
            title=str(raw["title"]).strip(),
            description=str(raw.get("description", "")).strip(),
            logsource=LogSource(
                category=ls.get("category") or None,
                product=ls.get("product") or None,
                service=ls.get("service") or None,
            ),
            attack_techniques=[str(t).strip().upper() for t in raw.get("attack_techniques", [])],
            evidence=str(raw.get("evidence", "")).strip(),
            observables=[str(o) for o in raw.get("observables", [])],
            sigma_worthy=bool(raw.get("sigma_worthy", False)),
            reason=str(raw.get("reason", "")).strip(),
            basis="knowledge" if raw.get("basis") == "knowledge" else "report",
        )
    except (KeyError, TypeError, ValueError):
        return None

    # Keep only observables that really occur in the report.
    # Compare with whitespace removed as well: reports and PDFs wrap and space commands
    # differently ("a.dll, Export" vs "a.dll,Export") without changing what was written.
    compact = "".join(chunk_squashed.split())
    grounded = [
        o for o in cand.observables
        if " ".join(o.lower().split()) in chunk_squashed
        or (len("".join(o.split())) >= 6 and "".join(o.lower().split()) in compact)
    ]
    dropped = len(cand.observables) - len(grounded)
    cand.observables = grounded
    if cand.sigma_worthy and not grounded and cand.basis == "report":
        if cand.observables or dropped:
            cand.sigma_worthy = False
            cand.reason = "No observable could be traced back to the report text."
        else:
            cand.basis = "knowledge"  # nothing literal to match on; rely on known detections
    elif dropped:
        cand.reason += f" ({dropped} observable(s) not found in the report were dropped.)"
    return cand

