"""Stage 3b: AI generation of one Sigma rule per behavior, with a validation retry loop."""

from __future__ import annotations

import json
from importlib import resources
from typing import Any

from ..config import Config
from ..ingest.normalize import refang
from ..llm import LLMProvider
from ..llm.pricing import UsageTracker
from ..models import Addition, Candidate, Document, RuleResult, RuleStatus
from ..rulefmt import clean_tags, dedupe_values, finalize, to_yaml
from ..validate import normalize_value, validate_rule

TOOL_NAME = "emit_sigma_rule"

SCHEMA = {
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
        "detection": {
            "type": "object",
            "description": "Named selections plus a 'condition' string.",
        },
        "falsepositives": {"type": "array", "items": {"type": "string"}},
        "level": {"type": "string", "enum": ["low", "medium", "high", "critical"]},
        "tags": {"type": "array", "items": {"type": "string"}},
        "added_values": {
            "type": "array",
            "description": (
                "Every detection value that is not literally in the candidate's observables "
                "or evidence, grouped by reason."
            ),
            "items": {
                "type": "object",
                "properties": {
                    "values": {"type": "array", "items": {"type": "string"}},
                    "kind": {"type": "string", "enum": ["variant", "extension"]},
                    "of": {
                        "type": "string",
                        "description": "For a variant: the exact text from the report it derives from.",
                    },
                    "reason": {"type": "string"},
                    "source": {"type": "string"},
                },
                "required": ["values", "kind", "reason"],
            },
        },
    },
    "required": ["title", "description", "logsource", "detection", "falsepositives", "level"],
}


def system_prompt() -> str:
    return resources.files("intel2sigma.prompts").joinpath("generate.md").read_text("utf-8")


def generate_behavior_rule(
    cand: Candidate,
    doc: Document,
    provider: LLMProvider,
    cfg: Config,
    tracker: UsageTracker,
) -> RuleResult:
    """Generate, validate, and (if needed) repair one rule.

    A detection value that is not in the report must be declared by the model as
    either a ``variant`` (another spelling or encoding of something the report
    names) or an ``extension`` (detection content the report does not mention).

    * Rules for report-based candidates may contain variants only. Extensions and
      undeclared values trigger a repair attempt.
    * Rules for knowledge-based candidates (``--knowledge-rules``) may contain
      extensions and are then marked ``enriched``.
    """
    system = system_prompt()
    model = cfg.model_for("generate")
    source_text = refang(doc.text)
    haystack = " ".join(source_text.lower().split())
    allow_extensions = cand.basis == "knowledge"
    payload = cand.model_dump(include={"title", "description", "attack_techniques",
                                       "evidence", "observables", "basis"})  # fmt: skip
    payload["logsource"] = cand.logsource.model_dump(exclude_none=True)
    base_user = (
        f"Report: {doc.title}\n\n"
        f"<candidate>\n{json.dumps(payload, indent=1)}\n</candidate>"
    )

    user = base_user
    last = cfg.max_retries + 1
    for attempt in range(1, last + 1):
        resp = provider.structured(
            system=system,
            user=user,
            tool_name=TOOL_NAME,
            tool_description="Return the finished Sigma rule.",
            schema=SCHEMA,
            max_tokens=cfg.generate_max_tokens,
            model=model,
        )
        tracker.add("generate" if attempt == 1 else "retry", resp.model or model, resp.usage)

        rule, tag_notes = _assemble(resp.data, cand, doc, cfg)
        check = validate_rule(rule, source_text)
        ungrounded: dict[str, list[str]] = {}
        for u in check.ungrounded:
            ungrounded.setdefault(normalize_value(u), []).append(u)
        additions, declared = _additions(resp.data, ungrounded, haystack)
        undeclared = [raw for key, raws in ungrounded.items() if key not in declared for raw in raws]
        extensions = [v for a in additions if not a.is_variant for v in a.values]
        beyond_report = bool(extensions) and not allow_extensions

        result = RuleResult(
            kind="behavior",
            title=str(rule.get("title", cand.title)),
            rule=rule,
            yaml=to_yaml(rule),
            errors=list(check.errors),
            warnings=list(check.warnings) + tag_notes,
            attempts=attempt,
            additions=additions,
            report_values=check.grounded,
            total_values=check.grounded + len(check.ungrounded),
            candidate_id=cand.id,
            evidence=cand.evidence,
        )
        if check.ok and not undeclared and not beyond_report and not check.style:
            result.status = RuleStatus.ENRICHED if extensions else RuleStatus.VALID
            return result

        if attempt == last:
            if not check.ok or not (check.grounded or additions):
                result.status = RuleStatus.REJECTED
                if check.ok:
                    result.errors.append(
                        "No detection value comes from the report and none was justified: "
                        + ", ".join(repr(u) for u in undeclared[:8])
                    )
            elif undeclared:
                result.warnings += [f"SigmaHQ convention: {x}" for x in check.style]
                result.status = RuleStatus.REVIEW
                result.warnings += [
                    f"Value is not in the report and the model gave no reason for it: {u!r}"
                    for u in undeclared
                ]
            else:
                # Only convention issues and/or declared extensions are left.
                result.warnings += [f"SigmaHQ convention: {x}" for x in check.style]
                if beyond_report:
                    result.warnings.append(
                        "The model kept detection content that the report does not mention."
                    )
                result.status = RuleStatus.ENRICHED if extensions else RuleStatus.VALID
            return result

        problems = list(check.errors)
        problems += [f"SigmaHQ convention: {x}" for x in check.style]
        if undeclared:
            problems.append(
                "These detection values are neither in the report nor listed in added_values: "
                + ", ".join(repr(u) for u in undeclared[:12])
                + ". Remove them, or list each one in added_values."
            )
        if beyond_report:
            problems.append(
                "This rule must stay within what the report describes. These values add "
                "detection content the report does not mention (or their `of` text is not in "
                "the report): "
                + ", ".join(repr(u) for u in extensions[:12])
                + ". Remove them. Keep only report values and true variants of them."
            )
        user = (
            f"{base_user}\n\n"
            f"Your previous rule was rejected by the validator.\n\n"
            f"<previous_rule>\n{json.dumps(resp.data, indent=1, default=str)}\n</previous_rule>\n\n"
            f"<validation_errors>\n- " + "\n- ".join(problems) + "\n</validation_errors>\n\n"
            "Fix every error and return the corrected rule."
        )
    raise AssertionError("unreachable")


def _additions(
    data: dict[str, Any], ungrounded: dict[str, list[str]], haystack: str
) -> tuple[list[Addition], set[str]]:
    """Keep only declarations for values that are really used and really absent from the
    report. A declared variant whose ``of`` text is not in the report counts as an extension."""
    additions: list[Addition] = []
    declared: set[str] = set()
    for raw in data.get("added_values") or []:
        if not isinstance(raw, dict):
            continue
        reason = " ".join(str(raw.get("reason", "")).split())
        if not reason:
            continue
        used = []
        for value in raw.get("values") or []:
            key = normalize_value(str(value))
            if key in ungrounded and key not in declared:
                declared.add(key)
                used.extend(ungrounded[key])
        if not used:
            continue
        of = " ".join(str(raw.get("of", "")).split())
        of_key = normalize_value(of)
        is_variant = raw.get("kind") == "variant" and len(of_key) >= 3 and of_key in haystack
        additions.append(
            Addition(
                values=used,
                kind="variant" if is_variant else "extension",
                of=of[:200] if is_variant else "",
                reason=reason[:400],
                source=" ".join(str(raw.get("source", "")).split())[:200],
            )
        )
    return additions, declared


def _assemble(
    data: dict[str, Any], cand: Candidate, doc: Document, cfg: Config
) -> tuple[dict[str, Any], list[str]]:
    logsource = {k: v for k, v in (data.get("logsource") or {}).items() if v}
    detection = data.get("detection") or {}
    tags, notes = clean_tags(data.get("tags") or [], cand.attack_techniques)
    rule = {
        "title": " ".join(str(data.get("title", "")).split()).rstrip("."),
        "description": " ".join(str(data.get("description", "")).split()),
        "tags": tags,
        "logsource": logsource,
        "detection": dedupe_values(detection) if isinstance(detection, dict) else detection,
        "falsepositives": [str(f) for f in (data.get("falsepositives") or ["Unknown"])],
        "level": data.get("level", "medium"),
    }
    return finalize(rule, doc, cfg), notes
