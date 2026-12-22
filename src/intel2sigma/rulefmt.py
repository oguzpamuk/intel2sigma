"""Sigma rule formatting helpers shared by the generators and the validator."""

from __future__ import annotations

import datetime as dt
import json
import re
import uuid
from functools import lru_cache
from importlib import resources
from typing import Any

import yaml

from .config import Config
from .models import Document

FIELD_ORDER = [
    "title", "id", "status", "description", "references", "author", "date",
    "tags", "logsource", "detection", "falsepositives", "level",
]  # fmt: skip
LEVELS = {"informational", "low", "medium", "high", "critical"}
_TAG = re.compile(
    r"^(attack\.(t\d{4}(\.\d{3})?|[sg]\d{4}|[a-z][a-z0-9_-]+)|cve\.\d{4}[.-]\d+|"
    r"detection\.[a-z-]+|car\.[\d-]+|tlp\.[a-z]+)$"
)
_TECHNIQUE = re.compile(r"^T\d{4}(\.\d{3})?$")


class _Dumper(yaml.SafeDumper):
    def increase_indent(self, flow: bool = False, indentless: bool = False):  # noqa: ANN201
        return super().increase_indent(flow, False)


def to_yaml(rule: dict[str, Any]) -> str:
    return yaml.dump(
        rule, Dumper=_Dumper, sort_keys=False, allow_unicode=True, width=10_000, indent=4
    )


def slugify(text: str, max_len: int = 70) -> str:
    slug = re.sub(r"[^a-z0-9]+", "_", text.lower()).strip("_")
    return slug[:max_len].rstrip("_") or "rule"


_TRAILING_WORDS = {
    "a", "an", "the", "in", "on", "of", "to", "for", "with", "and", "or", "by", "at", "from",
    "new", "recent", "its", "their", "against", "via", "using", "into",
}


def short_title(doc: Document, max_len: int = 48) -> str:
    """A compact name for the report, for use inside rule titles."""
    title = " ".join(doc.title.split())
    for sep in (": ", " - ", " | ", " – ", " — "):
        head = title.split(sep)[0]
        if 12 <= len(head) < len(title):
            title = head
            break
    if len(title) > max_len:
        words = title[:max_len].rsplit(" ", 1)[0].rstrip(" ,;:-").split()
        while len(words) > 2 and words[-1].lower() in _TRAILING_WORDS:
            words.pop()  # do not end on "… Deployed in Recent"
        title = " ".join(words)
    return title


@lru_cache(maxsize=1)
def attack_data() -> dict[str, Any]:
    """Bundled MITRE ATT&CK technique-to-tactic mapping (see scripts/update_attack_data.py)."""
    raw = resources.files("intel2sigma.data").joinpath("attack_tactics.json").read_text("utf-8")
    return json.loads(raw)


def clean_tags(tags: list[str], techniques: list[str] | None = None) -> tuple[list[str], list[str]]:
    """Build the rule's tags the way SigmaHQ expects them.

    * Technique tags are checked against the bundled ATT&CK data; unknown or
      retired IDs are dropped.
    * Every tactic a technique belongs to is added (SigmaHQ requires the tactic
      next to the technique).
    * Tactic tags that do not exist in the current ATT&CK version (for example
      the former ``defense-evasion``) are dropped.

    Returns ``(tags, notes)``; the notes say what was dropped.
    """
    data = attack_data()
    known_tactics, known_techniques = set(data["tactics"]), data["techniques"]
    tactics: list[str] = []
    techs: list[str] = []
    other: list[str] = []
    notes: list[str] = []

    candidates = [f"attack.{t.strip().lower()}" for t in techniques or []]
    candidates += [str(t).strip().lower().replace(" ", "-").replace("_", "-") for t in tags or []]
    for tag in candidates:
        if not tag.startswith("attack."):
            if _TAG.match(tag):
                other.append(tag)
            elif tag:
                notes.append(f"Dropped malformed tag '{tag}'.")
            continue
        name = tag.split(".", 1)[1]
        if re.fullmatch(r"t\d{4}(\.\d{3})?", name):
            if name in known_techniques:
                techs.append(f"attack.{name}")
                tactics.extend(f"attack.{t}" for t in known_techniques[name])
            else:
                notes.append(
                    f"Dropped '{tag}': not a technique in MITRE ATT&CK v{data['version']}."
                )
        elif re.fullmatch(r"[gs]\d{4}", name):
            other.append(tag)
        elif name in known_tactics:
            tactics.append(tag)
        else:
            notes.append(f"Dropped '{tag}': not a tactic in MITRE ATT&CK v{data['version']}.")
    ordered = list(dict.fromkeys(tactics)) + list(dict.fromkeys(techs)) + list(dict.fromkeys(other))
    return ordered, list(dict.fromkeys(notes))


def dedupe_values(node: Any, cased: bool = False) -> Any:
    """Remove list entries that differ only by letter case.

    Sigma matches case-insensitively, so '..%2f' and '..%2F' are the same value.
    Fields using |cased, |re or a base64 modifier are left alone.
    """
    if isinstance(node, dict):
        out = {}
        for key, value in node.items():
            mods = str(key).lower().split("|")[1:]
            keep_case = cased or any(m in ("cased", "re") or m.startswith("base64") for m in mods)
            out[key] = dedupe_values(value, keep_case)
        return out
    if isinstance(node, list):
        seen: set[Any] = set()
        result = []
        for item in node:
            if isinstance(item, str):
                marker = item if cased else item.lower()
                if marker in seen:
                    continue
                seen.add(marker)
                result.append(item)
            else:
                result.append(dedupe_values(item, cased))
        return result
    return node


def finalize(rule: dict[str, Any], doc: Document, cfg: Config) -> dict[str, Any]:
    """Fill in the metadata we never leave to the model and fix the field order."""
    rule = dict(rule)
    rule["id"] = str(uuid.uuid4())
    rule["status"] = "experimental"
    rule["references"] = [doc.reference] if doc.reference else []
    rule["author"] = cfg.author
    rule["date"] = dt.date.today()
    if not rule.get("references"):
        rule.pop("references")
    if not rule.get("tags"):
        rule.pop("tags", None)
    ordered = {k: rule[k] for k in FIELD_ORDER if k in rule}
    ordered.update({k: v for k, v in rule.items() if k not in ordered})
    return ordered
