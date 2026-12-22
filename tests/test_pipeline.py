import yaml

from intel2sigma import pipeline
from intel2sigma.config import Config
from intel2sigma.models import RuleStatus, Verdict
from intel2sigma.report import write_outputs


def test_end_to_end(provider, sample_path, tmp_path):
    cfg = Config(output_dir=tmp_path, author="tester")
    res = pipeline.run(str(sample_path), cfg, provider)

    # Triage: generic candidate skipped by the model, hallucinated one by the grounding check.
    assert {c.title for c in res.skipped} == {"Heavy use of PowerShell", "Lateral movement"}
    # Knowledge-based candidates are held back unless asked for.
    assert [c.title for c in res.suggestions] == ["ISO attachment delivering a shortcut"]

    behavior = {r.title: r for r in res.rules if r.kind == "behavior"}
    assert "Process Started From Mounted ISO Image" not in behavior
    assert not res.rules_with(RuleStatus.ENRICHED)

    # valid: everything is in the report.
    rundll = behavior["Rundll32 Execution Of Lantern DLL StartW Export"]
    assert rundll.status == RuleStatus.VALID and not rundll.additions
    assert (rundll.report_values, rundll.total_values) == (2, 2)
    task = behavior["Scheduled Task LanternUpdate Created"]
    assert task.status == RuleStatus.VALID and task.attempts == 2

    # A report-based rule that widens itself is sent back; the narrow version with a
    # true variant is valid.
    defender = behavior["Defender Exclusion Added For LanternSvc Directory"]
    assert defender.status == RuleStatus.VALID and defender.attempts == 2
    assert [(a.kind, a.of, a.values) for a in defender.additions] == [
        ("variant", "powershell.exe", ["\\pwsh.exe"])
    ]
    asked = [c["user"] for c in provider.calls if "validation_errors" in c["user"]]
    assert any("must stay within what the report describes" in u and "Set-MpPreference" in u
               for u in asked)

    # review: a value that is never explained survives all retries.
    run = behavior["Run Key Persistence Via LanternSvc Value"]
    assert run.status == RuleStatus.REVIEW and run.attempts == cfg.max_retries + 1
    assert any("EvilCorp" in w for w in run.warnings)

    # rejected: nothing from the report and nothing explained.
    pipe = behavior["Suspicious Named Pipe"]
    assert pipe.status == RuleStatus.REJECTED and pipe.attempts == cfg.max_retries + 1

    # Metadata is set by us, not by the model; malformed tags are dropped.
    r = rundll.rule
    assert r["author"] == "tester" and r["status"] == "experimental"
    # Tactics come from the bundled ATT&CK data; the retired "defense-evasion" is replaced.
    assert r["tags"] == ["attack.stealth", "attack.t1218.011"]
    assert any("defense-evasion" in w for w in rundll.warnings)
    assert any("not-a-tag" in w for w in rundll.warnings)
    assert any("unknown selection 'selection_cli'" in u for u in asked)

    # IOC rules: one per type, only malicious indicators, never model-invented values.
    ioc = [r for r in res.rules if r.kind == "ioc"]
    assert len(ioc) == 4 and all(r.status == RuleStatus.VALID for r in ioc)
    text = "\n".join(r.yaml for r in ioc)
    assert "cdn-lantern-update.com" in text and "203.0.113.45" in text
    assert "microsoft.com" not in text and "not-in-the-report" not in text
    assert all(i.value != "not-in-the-report.example" for i in res.iocs)
    assert any(i.verdict == Verdict.BENIGN for i in res.iocs)

    # Usage: 1 extract, 5 first attempts, retries: task 1 + defender 1 + run key 2 + pipe 2.
    assert res.usage["extract"].calls == 1
    assert res.usage["generate"].calls == 5
    assert res.usage["retry"].calls == 6

    stale = tmp_path / "rules" / "behavior" / "from_an_earlier_run.yml"
    stale.parent.mkdir(parents=True)
    stale.write_text("title: old\n")
    paths = write_outputs(res, tmp_path)
    assert not stale.exists()  # rules of a previous run are not left behind
    rule_files = list((tmp_path / "rules").rglob("*.yml"))
    assert len(rule_files) == 8
    for f in rule_files:
        assert yaml.safe_load(f.read_text())["detection"]["condition"]
    assert len(list((tmp_path / "rejected").glob("*.yml"))) == 1
    _assert_sigmahq_clean(rule_files)
    html = paths["report_html"].read_text()
    assert "Knowledge-based suggestions" in html and "Variants of report values" in html
    md = paths["report_md"].read_text()
    assert "--knowledge-rules" in md and "Skipped candidates" in md
    assert (tmp_path / "iocs.csv").exists() and (tmp_path / "run.json").exists()


def test_knowledge_rules_are_opt_in(provider, sample_path, tmp_path):
    cfg = Config(output_dir=tmp_path, knowledge_rules=True)
    res = pipeline.run(str(sample_path), cfg, provider)
    assert not res.suggestions

    iso = next(r for r in res.rules if r.title == "Process Started From Mounted ISO Image")
    assert iso.status == RuleStatus.ENRICHED and iso.attempts == 1
    added = iso.additions[0]
    assert added.kind == "extension" and added.source == "MITRE ATT&CK T1553.005"
    assert "\\never-used.exe" not in added.values  # declared but not in the rule
    assert (iso.report_values, iso.total_values) == (0, 3)
    # Case variants of the same value are merged.
    assert iso.rule["detection"]["selection"]["Image|endswith"] == ["\\regsvr32.exe", "\\mshta.exe"]

    write_outputs(res, tmp_path)
    iso_file = next(f for f in (tmp_path / "rules").rglob("*mounted_iso*")).read_text()
    assert "Added from model knowledge" in iso_file and "not verified" in iso_file
    assert yaml.safe_load(iso_file)["title"] == iso.title


def _assert_sigmahq_clean(rule_files):
    """Every written rule passes the official SigmaHQ validators, file name rules included."""
    from sigma.collection import SigmaCollection
    from sigma.validation import SigmaValidator
    from sigma.validators.sigmahq.filename import (
        SigmahqFilenameConventionValidator,
        SigmahqFilenamePrefixValidator,
    )

    from intel2sigma.validate import _convention_validators

    validators = _convention_validators() + [
        SigmahqFilenameConventionValidator, SigmahqFilenamePrefixValidator,
    ]  # fmt: skip
    assert len(validators) > 70
    collection = SigmaCollection.load_ruleset(list(rule_files), collect_errors=True)
    issues = [i for cls in validators for i in SigmaValidator([cls]).validate_rules(collection)]
    assert not issues, [f"{type(i).__name__}: {i.rules[0].title}" for i in issues]
