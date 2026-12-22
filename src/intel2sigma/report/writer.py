"""Write the rule pack and the reports to disk."""

from __future__ import annotations

import csv
from pathlib import Path

from ..enrich.virustotal import gui_link
from ..models import RuleResult, RuleStatus, RunResult
from ..rulefmt import slugify
from .html import render_html
from .markdown import render_markdown

# File name prefixes follow the SigmaHQ filename convention.
_OS = {"windows": "win", "linux": "lnx", "macos": "macos"}
_CATEGORY_WITH_OS = {
    "process_creation": "proc_creation", "process_access": "proc_access",
    "network_connection": "net_connection", "dns_query": "dns_query",
    "driver_load": "driver_load", "file_event": "file_event", "file_access": "file_access",
    "file_change": "file_change", "file_delete": "file_delete", "file_rename": "file_rename",
    "create_remote_thread": "create_remote_thread",
}  # fmt: skip
_CATEGORY_PLAIN = {
    "ps_script": "posh_ps", "ps_module": "posh_pm", "ps_classic_start": "posh_pc",
    "dns": "net_dns", "firewall": "net_firewall", "webserver": "web", "proxy": "proxy",
    "antivirus": "av",
}  # fmt: skip
_PRODUCT = {"m365": "microsoft365"}


def _prefix(logsource: dict) -> str:
    category = logsource.get("category") or ""
    product = logsource.get("product") or ""
    service = (logsource.get("service") or "").replace("-", "_")
    if category in _CATEGORY_WITH_OS:
        return "_".join(p for p in (_CATEGORY_WITH_OS[category], _OS.get(product, product)) if p)
    if category:
        return _CATEGORY_PLAIN.get(category, category)
    if product in _OS:
        return "_".join(p for p in (_OS[product], service) if p)
    return "_".join(p for p in (_PRODUCT.get(product, product), service) if p) or "rule"


def _filename(result: RuleResult, taken: set[str]) -> str:
    prefix = slugify(_prefix(result.rule.get("logsource") or {}), 40)
    title = result.title.split(" - ")[0] if result.kind == "ioc" else result.title
    stem = f"{prefix}_{slugify(title, 85 - len(prefix))}"
    name, n = stem, 2
    while name in taken:
        name, n = f"{stem}_{n}", n + 1
    taken.add(name)
    return f"{name}.yml"


def write_outputs(result: RunResult, out: Path) -> dict[str, Path]:
    """Persist everything and return the interesting paths."""
    dirs = {
        "behavior": out / "rules" / "behavior",
        "ioc": out / "rules" / "ioc",
        "rejected": out / "rejected",
    }
    out.mkdir(parents=True, exist_ok=True)
    # A second run into the same folder must not leave rules of the previous run behind.
    for folder in dirs.values():
        if folder.is_dir():
            for stale in folder.glob("*.yml"):
                stale.unlink()
    taken: set[str] = set()
    for r in result.rules:
        target = dirs["rejected"] if r.status == RuleStatus.REJECTED else dirs[r.kind]
        target.mkdir(parents=True, exist_ok=True)
        path = target / _filename(r, taken)
        header = ""
        if r.status == RuleStatus.REJECTED:
            header = "# REJECTED by intel2sigma validation:\n" + "".join(
                f"#  - {e}\n" for e in r.errors
            )
        extensions = [a for a in r.additions if not a.is_variant]
        if extensions:
            header += "# intel2sigma: this rule adds detection content that is not in the source report.\n"
            for a in extensions:
                header += f"#  - Added from model knowledge: {', '.join(a.values)}\n"
                header += f"#    Reason: {a.reason}\n"
                if a.source:
                    header += f"#    Source stated by the model (not verified): {a.source}\n"
        if r.status == RuleStatus.REVIEW:
            header += "# intel2sigma: REVIEW before use.\n" + "".join(
                f"#  - {w}\n" for w in r.warnings
            )
        path.write_text(header + r.yaml, encoding="utf-8")
        r.path = str(path.relative_to(out))

    iocs_csv = out / "iocs.csv"
    with iocs_csv.open("w", newline="", encoding="utf-8") as fh:
        w = csv.writer(fh)
        w.writerow(["type", "value", "verdict", "reason", "virustotal", "vt_malicious",
                    "vt_total", "vt_label", "virustotal_link", "defanged_in_source", "context"])  # fmt: skip
        for i in result.indicators:
            vt = i.vt
            queried = bool(vt and vt.queried and vt.found)
            w.writerow([i.type.value, i.value, i.verdict.value, i.verdict_reason,
                        vt.summary if vt else "", vt.malicious if queried else "",
                        vt.total if queried else "", vt.label if vt else "",
                        (vt.link if vt and vt.link else gui_link(i)), i.defanged, i.context])  # fmt: skip

    source_txt = out / "source.txt"
    source_txt.write_text(result.document.text + "\n", encoding="utf-8")

    report_md = out / "report.md"
    report_md.write_text(render_markdown(result), encoding="utf-8")
    report_html = out / "report.html"
    report_html.write_text(render_html(result), encoding="utf-8")
    run_json = out / "run.json"
    run_json.write_text(result.model_dump_json(indent=2), encoding="utf-8")

    return {
        "rules": out / "rules",
        "report_html": report_html,
        "report_md": report_md,
        "iocs": iocs_csv,
        "source": source_txt,
        "run": run_json,
    }
