"""The prompts make claims about Sigma: log sources, field names, tags, example rules.
These tests check those claims against SigmaHQ's own validator data, so an edit to a
prompt cannot silently teach the model something SigmaHQ would reject."""

import json
import re
import uuid

import pytest

from intel2sigma.config import Config
from intel2sigma.generate.behavior_rules import _assemble, system_prompt
from intel2sigma.models import Candidate, Document
from intel2sigma.rulefmt import attack_data
from intel2sigma.validate import _convention_validators, validate_rule

pytestmark = pytest.mark.skipif(
    len(_convention_validators()) < 70, reason="pysigma-validators-sigmahq is not installed"
)
PROMPT = system_prompt()
OS = {"windows": ["windows"], "linux": ["linux"], "macos": ["macos"]}


def _rule(logsource, detection):
    return {
        "title": "Test Rule For The Prompt Check", "id": str(uuid.uuid4()), "status": "experimental",
        "description": "Detects a test condition used to check the prompt.", "author": "x",
        "date": "2026-12-21", "tags": ["attack.execution"], "logsource": logsource,
        "detection": detection, "falsepositives": ["Unknown"], "level": "medium",
    }  # fmt: skip


def _problems(logsource, detection):
    v = validate_rule(_rule(logsource, detection))
    return [x for x in v.errors + v.style + v.warnings
            if "field name" in x.lower() or "taxonomy" in x.lower()]  # fmt: skip


def _field_claims():
    """(category, product, field) for every line of the prompt's field list."""
    block = PROMPT.split("Use only the field names of that log source:")[1].split("- Registry paths")[0]
    for line in block.strip().splitlines():
        head, _, tail = line.partition(":")
        categories = re.findall(r"`([a-z_]+)`", head)
        fields = re.findall(r"`([A-Za-z_-]+)`", tail)
        assert categories and fields, line
        hint = head.lower()
        products = [p for name, ps in OS.items() if name in hint for p in ps]
        for category in categories:
            if not products:
                generic = category in ("proxy", "webserver", "firewall", "dns")
                products_for = [None] if generic else ["windows"]
            else:
                products_for = products
            for product in products_for:
                for name in fields:
                    yield category, product, name


def test_every_field_the_prompt_names_exists_for_its_log_source():
    claims = list(_field_claims())
    assert len(claims) > 60
    bad = []
    for category, product, name in claims:
        logsource = {"category": category, **({"product": product} if product else {})}
        if _problems(logsource, {"selection": {f"{name}|contains": "value-x"}, "condition": "selection"}):
            bad.append((category, product, name))
    assert not bad, bad


def test_every_log_source_the_prompt_names_is_in_the_taxonomy():
    block = PROMPT.split("Use a log source from the Sigma taxonomy.")[1].split("- Do not put a `service`")[0]
    lines = block.strip().splitlines()
    cats = lambda line: re.findall(r"`([a-z_]+)`", line.split(":", 2)[-1])  # noqa: E731
    combos = [(c, p) for c in cats(lines[0]) for p in ("windows", "linux", "macos")]
    combos += [(c, p) for c in cats(lines[1]) for p in ("windows", "linux")]
    combos += [(c, "windows") for c in cats(lines[2])]
    combos += [(c, None) for c in cats(lines[3])]
    assert len(combos) > 30
    bad = [(c, p) for c, p in combos
           if any("taxonomy" in x.lower() for x in _problems(
               {"category": c, **({"product": p} if p else {})},
               {"keywords": ["value-x", "value-y"], "condition": "keywords"}))]  # fmt: skip
    assert not bad, bad

    pairs = []
    for chunk in lines[4].split(":", 1)[1].split(";"):
        names = re.findall(r"`([a-z0-9._-]+)`", chunk.split("(")[0])
        pairs += [(names[0], service) for service in names[1:]]
    assert len(pairs) > 15
    bad = [pair for pair in pairs
           if _problems({"product": pair[0], "service": pair[1]},
                        {"keywords": ["value-x", "value-y"], "condition": "keywords"})]  # fmt: skip
    assert not bad, bad


def test_example_rules_in_the_prompt_are_exemplary():
    blocks = re.findall(r"```json\n(.*?)\n```", PROMPT, re.S)
    assert len(blocks) == 4
    doc = Document(source="https://example.com/report", title="Example", text="x")
    for cand_json, rule_json in zip(blocks[0::2], blocks[1::2]):
        cand = json.loads(cand_json)
        rule, notes = _assemble(
            json.loads(rule_json),
            Candidate(title=cand["title"], description=cand["description"],
                      attack_techniques=cand["attack_techniques"]),
            doc, Config(),
        )  # fmt: skip
        check = validate_rule(rule)
        assert check.ok and not check.style and not notes, (rule["title"], check.style, notes)
        assert any(t.startswith("attack.t") for t in rule["tags"])


def test_tactic_names_in_the_prompt_are_current():
    tactics = set(attack_data()["tactics"])
    named = set(re.findall(r"`attack\.([a-z-]+)`", PROMPT)) - {"defense-evasion"}
    assert named and named <= tactics, named - tactics
    assert "defense-evasion" not in tactics  # the prompt tells the model it was replaced
