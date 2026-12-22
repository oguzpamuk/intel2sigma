import uuid

from intel2sigma.validate import detection_values, validate_rule


def rule(**over):
    base = {
        "title": "Test Rule",
        "id": str(uuid.uuid4()),
        "status": "experimental",
        "description": "Detects a test.",
        "logsource": {"category": "process_creation", "product": "windows"},
        "detection": {
            "selection": {"Image|endswith": "\\evil.exe", "CommandLine|contains": "-enc"},
            "condition": "selection",
        },
        "falsepositives": ["Unknown"],
        "level": "high",
    }
    base.update(over)
    return base


def test_valid_rule_passes():
    v = validate_rule(rule(), "the dropper runs evil.exe -enc AAAA")
    assert v.ok and not v.warnings and not v.ungrounded


def test_missing_field_and_bad_level():
    assert not validate_rule(rule(level="severe")).ok
    r = rule()
    del r["detection"]
    assert not validate_rule(r).ok


def test_condition_must_match_selections():
    bad = rule(detection={"selection": {"Image": "a.exe"}, "condition": "selection and filter"})
    assert any("unknown selection" in e for e in validate_rule(bad).errors)
    unused = rule(detection={"sel_a": {"Image": "a.exe"}, "sel_b": {"Image": "b.exe"},
                             "condition": "sel_a"})
    assert any("never used" in e for e in validate_rule(unused).errors)
    ok = rule(detection={"sel_a": {"Image": "a.exe"}, "sel_b": {"Image": "b.exe"},
                         "condition": "1 of sel_*"})
    assert validate_rule(ok).ok


def test_grounding_sorts_values():
    text = "It launches PowerShell and writes C:\\Users\\Public\\x.dat"
    partly = rule(detection={
        "selection": {"Image|endswith": "\\powershell.exe",
                      "TargetFilename|endswith": ["\\Users\\Public\\x.dat", "\\made\\up.bin"]},
        "condition": "selection"})
    v = validate_rule(partly, text)
    assert v.ok and v.grounded == 2 and v.ungrounded == ["\\made\\up.bin"]

    nothing = rule(detection={"selection": {"Image|endswith": "\\mimikatz.exe"},
                              "condition": "selection"})
    v = validate_rule(nothing, text)
    assert v.ok and v.grounded == 0 and v.ungrounded == ["\\mimikatz.exe"]


def test_dedupe_values_is_case_insensitive_except_cased():
    from intel2sigma.rulefmt import dedupe_values

    det = {"sel": {"cs-uri|contains": ["..%2f", "..%2F", "..%5c", "..%5C"],
                   "Field|cased": ["Abc", "abc"], "Other|re": ["A", "a"]},
           "list": [{"x": ["Q", "q"]}], "condition": "sel"}
    out = dedupe_values(det)
    assert out["sel"]["cs-uri|contains"] == ["..%2f", "..%5c"]
    assert out["sel"]["Field|cased"] == ["Abc", "abc"] and out["sel"]["Other|re"] == ["A", "a"]
    assert out["list"] == [{"x": ["Q"]}] and out["condition"] == "sel"


def test_detection_values_skips_condition():
    det = {"a": {"x": ["1", "2"]}, "b": [{"y": "3"}], "condition": "a and b"}
    assert detection_values(det) == ["1", "2", "3"]


def test_grounding_ignores_spacing_differences():
    text = "cmd /c rundll32 undersets.dll,\nRunDllEntryPointW and a path C:\\Temp\\ a.dat"
    r = rule(detection={"selection": {"CommandLine|contains": "undersets.dll,RunDllEntryPointW"},
                        "condition": "selection"})
    v = validate_rule(r, text)
    assert v.grounded == 1 and not v.ungrounded


def test_tags_follow_current_attack_and_sigmahq_rules():
    from intel2sigma.rulefmt import attack_data, clean_tags

    assert "stealth" in attack_data()["tactics"] and "defense-evasion" not in attack_data()["tactics"]
    tags, notes = clean_tags(
        ["attack.defense-evasion", "attack.T1218.011", "cve.2024-21412",
         "detection.emerging-threats", "bogus tag!"],
        ["T1053.005", "T9999"],
    )
    # every tactic of every technique, tactics first, then techniques, then the rest
    assert tags == [
        "attack.execution", "attack.persistence", "attack.privilege-escalation", "attack.stealth",
        "attack.t1053.005", "attack.t1218.011", "cve.2024-21412", "detection.emerging-threats",
    ]
    assert len(notes) == 3 and any("t9999" in n for n in notes)


def test_sigmahq_conventions_are_reported_as_style_issues():
    bad = rule(
        title="detects a thing with bad title.",
        description="Too short",
        logsource={"category": "registry_set", "product": "windows"},
        detection={
            "selection": {
                "TargetObject|contains": "HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\Run\\X",
                "Imagee|endswith": "\\a.exe",
                "Details|contains|all": "one",
            },
            "filter": {"Image|endswith": "\\b.exe"},
            "condition": "selection and not filter",
        },
        falsepositives=["none", "Pentest activity"],
        author="x", date="2026-12-21", tags=["attack.persistence", "attack.t1547.001"],
    )
    v = validate_rule(bad)
    assert v.ok  # convention issues never make a rule invalid Sigma
    text = " | ".join(v.style)
    for expected in ("invalid casing", "ends with a dot", "overly brief description",
                     "banned words", "field name do not exist (field: Imagee)",
                     "All modifier without a list", "starts with a hive name", "filter_main_"):
        assert expected in text, expected

    good = rule(description="Detects the dropper starting its payload with an encoded command.",
                author="x", date="2026-12-21", tags=["attack.execution", "attack.t1059.003"])
    assert not validate_rule(good).style
