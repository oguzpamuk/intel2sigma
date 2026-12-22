"""Shared fixtures: a scripted LLM provider so tests never call a real API."""

from __future__ import annotations

from pathlib import Path
from typing import Any

import pytest

from intel2sigma.llm import LLMProvider, LLMResponse, LLMUsage

SAMPLE = Path(__file__).parent.parent / "examples" / "sample_report.md"

EXTRACTION = {
    "candidates": [
        {
            "title": "Rundll32 loading lantern.dll with StartW export",
            "description": "The shortcut launches the LANTERNDROP loader through rundll32.",
            "logsource": {"category": "process_creation", "product": "windows"},
            "attack_techniques": ["T1218.011"],
            "evidence": "C:\\Windows\\System32\\rundll32.exe lantern.dll,StartW",
            "observables": ["rundll32.exe", "lantern.dll,StartW"],
            "sigma_worthy": True,
            "reason": "Specific DLL and export name.",
        },
        {
            "title": "Scheduled task LanternUpdate created via schtasks",
            "description": "Persistence through a scheduled task running the loader DLL.",
            "logsource": {"category": "process_creation", "product": "windows"},
            "attack_techniques": ["T1053.005"],
            "evidence": 'schtasks.exe /create /tn "LanternUpdate" /tr "rundll32.exe ..."',
            "observables": ["schtasks.exe /create", "LanternUpdate"],
            "sigma_worthy": True,
            "reason": "Unique task name.",
        },
        {
            "title": "Defender exclusion for LanternSvc directory",
            "description": "The loader excludes its working directory from Defender scanning.",
            "logsource": {"category": "process_creation", "product": "windows"},
            "attack_techniques": ["T1562.001"],
            "evidence": "Add-MpPreference -ExclusionPath 'C:\\ProgramData\\LanternSvc'",
            "observables": ["Add-MpPreference -ExclusionPath", "C:\\ProgramData\\LanternSvc"],
            "sigma_worthy": True,
            "reason": "Concrete command line.",
        },
        {
            "title": "Named pipe lantern_ipc created",
            "description": "Inter-module communication over a named pipe.",
            "logsource": {"category": "pipe_created", "product": "windows"},
            "attack_techniques": ["T1559"],
            "evidence": "The implant creates a named pipe \\\\.\\pipe\\lantern_ipc_7f3",
            "observables": ["lantern_ipc_7f3"],
            "sigma_worthy": True,
            "reason": "Unique pipe name.",
        },
        {
            "title": "Run key value LanternSvc",
            "description": "Persistence through a Run key value.",
            "logsource": {"category": "registry_set", "product": "windows"},
            "attack_techniques": ["T1547.001"],
            "evidence": "It also writes a Run key value named LanternSvc",
            "observables": ["LanternSvc", "HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\Run"],
            "sigma_worthy": True,
            "reason": "Specific value name.",
        },
        {
            "title": "ISO attachment delivering a shortcut",
            "description": "The phishing ISO contains a shortcut that starts the loader.",
            "logsource": {"category": "process_creation", "product": "windows"},
            "attack_techniques": ["T1553.005"],
            "evidence": "The attachment is an ISO image that contains a shortcut file",
            "observables": [],
            "basis": "knowledge",
            "sigma_worthy": True,
            "reason": "Named technique with a well-known detection.",
        },
        {
            "title": "Heavy use of PowerShell",
            "description": "Operators use PowerShell throughout the intrusion.",
            "logsource": {"category": "process_creation", "product": "windows"},
            "attack_techniques": ["T1059.001"],
            "evidence": "The operators also make heavy use of PowerShell throughout the intrusion",
            "observables": ["PowerShell"],
            "sigma_worthy": False,
            "reason": "Too generic; a rule would fire constantly.",
        },
        {
            "title": "Lateral movement",
            "description": "Possible lateral movement.",
            "logsource": {"category": "process_creation", "product": "windows"},
            "attack_techniques": [],
            "evidence": "they appeared to move laterally",
            "observables": ["psexec.exe -accepteula"],
            "sigma_worthy": True,
            "reason": "Hallucinated observable; must be dropped by the grounding check.",
        },
    ],
    "ioc_verdicts": [
        {"value": "cdn-lantern-update.com", "verdict": "malicious", "reason": "C2 domain"},
        {"value": "lantern-telemetry.net", "verdict": "malicious", "reason": "Listed as IOC"},
        {"value": "203.0.113.45", "verdict": "malicious", "reason": "Fallback C2"},
        {"value": "198.51.100.23", "verdict": "malicious", "reason": "Listed as IOC"},
        {"value": "https://cdn-lantern-update.com/assets/font.woff2", "verdict": "malicious",
         "reason": "Second stage URL"},
        {"value": "3f1a9c0d5e7b2a4486d0c1e9f7a3b5d2c4e6f8a0b1c3d5e7f9a1b3c5d7e9f0a2",
         "verdict": "malicious", "reason": "Loader DLL"},
        {"value": "a7c4e1f8b2d5093c6e8f1a4b7d0c3e6f9a2b5d8c1e4f7a0b3c6d9e2f5a8b1c4d",
         "verdict": "malicious", "reason": "ISO attachment"},
        {"value": "9e107d9d372bb6826bd81d3542a419d6", "verdict": "malicious", "reason": "Loader DLL"},
        {"value": "learn.microsoft.com", "verdict": "benign", "reason": "Reference"},
        {"value": "not-in-the-report.example", "verdict": "malicious", "reason": "Invented"},
    ],
}

def _rule(title, detection, level="high", logsource=None, **extra):
    return {
        "title": title,
        "description": f"Detects {title.lower()}.",
        "logsource": logsource or {"category": "process_creation", "product": "windows"},
        "detection": detection,
        "falsepositives": ["Unlikely"],
        "level": level,
        **extra,
    }


_TASK_BROKEN = {"selection_img": {"Image|endswith": "\\schtasks.exe"},
                "condition": "selection_img and selection_cli"}
_TASK_FIXED = {"selection_img": {"Image|endswith": "\\schtasks.exe"},
               "selection_cli": {"CommandLine|contains|all": ["/create", "LanternUpdate"]},
               "condition": "all of selection_*"}
_DEFENDER_WIDE = {"selection": {"Image|endswith": ["\\powershell.exe", "\\pwsh.exe"],
                                "CommandLine|contains|all": ["Add-MpPreference", "ExclusionPath"],
                                "CommandLine|contains": ["\\ProgramData\\LanternSvc", "Set-MpPreference"]},
                  "condition": "selection"}
_DEFENDER_NARROW = {"selection": {"Image|endswith": ["\\powershell.exe", "\\pwsh.exe"],
                                  "CommandLine|contains|all": ["Add-MpPreference", "ExclusionPath",
                                                               "\\ProgramData\\LanternSvc"]},
                    "condition": "selection"}
_PWSH = {"values": ["\\pwsh.exe"], "kind": "variant", "of": "powershell.exe",
         "reason": "PowerShell 7 binary of the same interpreter."}

# Keyed by the start of the candidate title. Each list is the sequence of answers.
RULES = {
    # Everything comes from the report -> valid.
    "Rundll32": [
        _rule("Rundll32 Execution Of Lantern DLL StartW Export",
              {"selection": {"Image|endswith": "\\rundll32.exe",
                             "CommandLine|contains": "lantern.dll,StartW"},
               "condition": "selection"},
              tags=["attack.defense-evasion", "attack.t1218.011", "not a tag!"]),
    ],
    # First answer is broken (condition references a missing selection); second is fixed.
    "Scheduled task": [
        _rule("Scheduled Task LanternUpdate Created", _TASK_BROKEN),
        _rule("Scheduled Task LanternUpdate Created", _TASK_FIXED),
    ],
    # Report-based candidate. Attempt 1 widens the rule with an extension (one declared
    # honestly, one disguised as a variant of text that is not in the report) -> sent back.
    # Attempt 2 keeps only a true variant -> valid.
    "Defender": [
        _rule("Defender Exclusion Added For LanternSvc Directory", _DEFENDER_WIDE,
              added_values=[_PWSH,
                            {"values": ["Set-MpPreference"], "kind": "variant",
                             "of": "Set-MpPreference cmdlet",
                             "reason": "Accepts the same ExclusionPath parameter."}]),
        _rule("Defender Exclusion Added For LanternSvc Directory", _DEFENDER_NARROW,
              added_values=[_PWSH]),
    ],
    # Knowledge-based candidate: nothing from the report, everything declared -> enriched.
    "ISO attachment": [
        _rule("Process Started From Mounted ISO Image",
              {"selection": {"ParentImage|endswith": "\\explorer.exe",
                             "Image|endswith": ["\\regsvr32.exe", "\\REGSVR32.EXE", "\\mshta.exe"]},
               "condition": "selection"},
              level="medium",
              added_values=[{"values": ["\\explorer.exe", "\\regsvr32.exe", "\\mshta.exe",
                                        "\\never-used.exe"],
                             "kind": "extension",
                             "reason": "Shortcuts opened from a mounted image are started by Explorer.",
                             "source": "MITRE ATT&CK T1553.005"}]),
    ],
    # One value is never explained, on any attempt -> review.
    "Run key": [
        _rule("Run Key Persistence Via LanternSvc Value",
              {"selection": {"TargetObject|endswith": "\\CurrentVersion\\Run\\LanternSvc",
                             "Details|contains": "\\Temp\\EvilCorp"},
               "condition": "selection"},
              logsource={"category": "registry_set", "product": "windows"}),
    ],
    # Nothing from the report and nothing explained -> rejected.
    "Named pipe": [
        _rule("Suspicious Named Pipe",
              {"selection": {"PipeName|contains": "cobaltstrike_beacon_pipe"},
               "condition": "selection"},
              level="critical", logsource={"category": "pipe_created", "product": "windows"}),
    ],
}


class MockProvider(LLMProvider):
    name = "mock"

    def __init__(self, model: str = "mock-model", **kwargs: Any) -> None:
        super().__init__(model)
        self.calls: list[dict[str, Any]] = []
        self._served: dict[str, int] = {}

    def structured(self, *, system, user, tool_name, tool_description, schema,
                   max_tokens=4096, model=None) -> LLMResponse:  # noqa: ANN001
        self.calls.append({"tool": tool_name, "user": user})
        usage = LLMUsage(input_tokens=1000, output_tokens=200, cache_read_tokens=3000)
        if tool_name == "report_findings":
            return LLMResponse(data=EXTRACTION, usage=usage, model="claude-opus-5-5")
        for key, answers in RULES.items():
            if f'"title": "{key}' in user:
                n = self._served.get(key, 0)
                self._served[key] = n + 1
                return LLMResponse(data=answers[min(n, len(answers) - 1)], usage=usage,
                                   model="claude-opus-5-5")
        raise AssertionError(f"MockProvider has no answer for: {user[:200]}")


@pytest.fixture
def provider() -> MockProvider:
    return MockProvider()


@pytest.fixture
def sample_path() -> Path:
    return SAMPLE
