"""Markdown report."""

from __future__ import annotations

from ..enrich.virustotal import gui_link
from ..models import RuleResult, RuleStatus, RunResult


def _money(value: float | None) -> str:
    return "n/a" if value is None else f"${value:.4f}"


def _esc(text: str) -> str:
    return " ".join(str(text).split()).replace("|", "\\|")


def _logsource(r: RuleResult) -> str:
    ls = r.rule.get("logsource") or {}
    return " / ".join(str(ls[k]) for k in ("product", "category", "service") if ls.get(k))


def render_markdown(res: RunResult) -> str:
    valid = res.rules_with(RuleStatus.VALID)
    enriched = res.rules_with(RuleStatus.ENRICHED)
    review = res.rules_with(RuleStatus.REVIEW)
    rejected = res.rules_with(RuleStatus.REJECTED)
    total = res.total_usage
    doc = res.document
    lines: list[str] = [
        "# intel2sigma report",
        "",
        f"**Source:** {doc.title}  ",
        f"**Location:** {doc.source}  ",
        f"**Extracted text:** {doc.word_count:,} words (see `source.txt`)  ",
        f"**Generated:** {res.generated_at} with `{res.model}` in {res.duration_s}s",
        "",
        "## Summary",
        "",
        "| Valid rules | Enriched | Needs review | Rejected | Skipped candidates | IOCs | Cost |",
        "|---|---|---|---|---|---|---|",
        f"| {len(valid)} | {len(enriched)} | {len(review)} | {len(rejected)} | {len(res.skipped)} "
        f"| {len(res.indicators)} | {_money(total.cost_usd)} |",
        "",
    ]

    def rule_block(r: RuleResult) -> None:
        lines.extend([f"### {r.title}", ""])
        meta = [f"`{r.kind}`", f"level `{r.rule.get('level', '?')}`", f"`{_logsource(r)}`"]
        if r.path:
            meta.append(f"file `{r.path}`")
        if r.attempts > 1:
            meta.append(f"{r.attempts} attempts")
        lines.extend([" · ".join(meta), ""])
        if r.evidence:
            lines.extend([f"> {_esc(r.evidence)}", ""])
        if r.kind == "behavior" and r.total_values:
            lines.extend([f"{r.report_values} of {r.total_values} matched values are in the report.", ""])
        for a in r.additions:
            values = ", ".join(f"`{v}`" for v in a.values)
            if a.is_variant:
                lines.append(f"- Variant of `{a.of}` from the report: {values}. {a.reason}")
            else:
                src = f" Source stated by the model (not verified): {a.source}." if a.source else ""
                lines.append(f"- Added from model knowledge: {values}. {a.reason}{src}")
        if r.additions:
            lines.append("")
        for e in r.errors:
            lines.append(f"- **Error:** {e}")
        for w in r.warnings:
            lines.append(f"- Warning: {w}")
        if r.errors or r.warnings:
            lines.append("")
        lines.extend(["```yaml", r.yaml.rstrip(), "```", ""])

    for heading, group, note in (
        (
            "Rules",
            valid,
            "Built on values from the report. Where a rule lists variants, they are other "
            "spellings or encodings of a report value.",
        ),
        (
            "Enriched rules",
            enriched,
            "These add detection content the report does not mention, from the model's own "
            "knowledge. Each added value is listed with the model's reason and, where given, "
            "its source. Sources are stated by the model and are not verified.",
        ),
        (
            "Rules that need review",
            review,
            "These are valid Sigma, but contain values that are neither in the report "
            "nor explained by the model.",
        ),
        ("Rejected rules", rejected, "These failed validation after all retries."),
    ):
        if not group:
            continue
        lines.extend([f"## {heading}", ""])
        if note:
            lines.extend([note, ""])
        for r in group:
            rule_block(r)

    if res.suggestions:
        lines.extend(
            [
                "## Knowledge-based suggestions (not generated)",
                "",
                "The report names these behaviors without giving values to match on. "
                "Run again with `--knowledge-rules` to have rules written for them from the "
                "model's own detection knowledge.",
                "",
                "| Behavior | Why a rule is possible |",
                "|---|---|",
            ]
        )
        lines.extend(f"| {_esc(c.title)} | {_esc(c.reason)} |" for c in res.suggestions)
        lines.append("")

    if res.skipped:
        lines.extend(
            ["## Skipped candidates", "", "| Candidate | Why it was skipped |", "|---|---|"]
        )
        lines.extend(f"| {_esc(c.title)} | {_esc(c.reason)} |" for c in res.skipped)
        lines.append("")

    if res.indicators:
        lines.extend(
            [
                "## Indicators",
                "",
                "| Type | Value | Verdict | Reason | VirusTotal |",
                "|---|---|---|---|---|",
            ]
        )
        for i in res.indicators:
            link = i.vt.link if i.vt and i.vt.link else gui_link(i)
            text = (i.vt.summary if i.vt else "") or "open"
            lines.append(
                f"| {i.type.value} | `{i.value}` | {i.verdict.value} | {_esc(i.verdict_reason)} "
                f"| [{_esc(text)}]({link}) |"
            )
        lines.append("")

    if res.excluded_values:
        lines.extend(
            [
                "## Excluded values",
                "",
                "These matched an indicator pattern but are references or legitimate "
                "services. They are not indicators and are not used in any rule.",
                "",
                "| Type | Value | Why it was excluded |",
                "|---|---|---|",
            ]
        )
        for i in res.excluded_values:
            lines.append(f"| {i.type.value} | `{i.value}` | {_esc(i.verdict_reason)} |")
        lines.append("")

    if res.usage:
        lines.extend(
            [
                "## Token usage",
                "",
                "| Stage | Calls | Input | Cache write | Cache read | Output | Cost |",
                "|---|---|---|---|---|---|---|",
            ]
        )
        for name, u in list(res.usage.items()) + [("**total**", total)]:
            lines.append(
                f"| {name} | {u.calls} | {u.input_tokens:,} | {u.cache_write_tokens:,} "
                f"| {u.cache_read_tokens:,} | {u.output_tokens:,} | {_money(u.cost_usd)} |"
            )
        lines.append("")

    lines.extend(
        [
            "---",
            "",
            "Rules are generated by an AI model and marked `experimental`. "
            "Test them against your own telemetry before deploying.",
            "",
        ]
    )
    return "\n".join(lines)
