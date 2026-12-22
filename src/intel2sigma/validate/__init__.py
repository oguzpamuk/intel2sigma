"""Stage 4: deterministic validation of generated rules."""

from __future__ import annotations

import json
import re
import uuid
from dataclasses import dataclass, field
from functools import lru_cache
from typing import Any

from ..rulefmt import LEVELS, to_yaml

REQUIRED = ["title", "id", "logsource", "detection", "level"]
KNOWN_CATEGORIES = {
    "process_creation", "file_event", "file_access", "file_change", "file_delete",
    "file_rename", "registry_add", "registry_delete", "registry_event", "registry_set",
    "image_load", "driver_load", "network_connection", "dns_query", "dns", "pipe_created",
    "ps_script", "ps_module", "ps_classic_start", "ps_classic_provider_start",
    "create_remote_thread", "process_access", "process_tampering", "raw_access_thread",
    "wmi_event", "create_stream_hash", "clipboard_capture", "firewall", "proxy",
    "webserver", "antivirus", "application", "database", "process_termination",
    "appliance", "file_executable_detected", "sysmon_error", "sysmon_status", "registry_rename",
}  # fmt: skip
_SELECTION_REF = re.compile(r"[A-Za-z_][A-Za-z0-9_]*\*?")
_CONDITION_WORDS = {"and", "or", "not", "of", "all", "them", "1", "any"}
_BINARY_EXT = (".exe", ".dll", ".sys", ".ps1", ".bat", ".vbs", ".js")


@dataclass
class Validation:
    errors: list[str] = field(default_factory=list)
    warnings: list[str] = field(default_factory=list)
    # SigmaHQ convention issues: worth a repair attempt, but not a reason to reject a rule.
    style: list[str] = field(default_factory=list)
    grounded: int = 0  # detection values found in the report
    ungrounded: list[str] = field(default_factory=list)  # detection values not found there

    @property
    def ok(self) -> bool:
        return not self.errors


def validate_rule(rule: dict[str, Any], source_text: str | None = None) -> Validation:
    """Check a rule dict. ``source_text`` enables the evidence (grounding) check."""
    v = Validation()
    _check_structure(rule, v)
    if v.errors:
        return v
    _check_pysigma(rule, v)
    if v.ok:
        _check_conventions(rule, v)
    if source_text is not None:
        _check_grounding(rule["detection"], source_text, v)
    return v


def _check_structure(rule: dict[str, Any], v: Validation) -> None:
    for key in REQUIRED:
        if not rule.get(key):
            v.errors.append(f"Missing required field '{key}'.")
    if v.errors:
        return

    title = str(rule["title"])
    if len(title) > 110:
        v.errors.append(f"Title is {len(title)} characters long; keep it under 110.")
    if title.lower().startswith("detects"):
        v.warnings.append("Title should describe the behavior, not start with 'Detects'.")
    try:
        uuid.UUID(str(rule["id"]))
    except ValueError:
        v.errors.append("Field 'id' is not a valid UUID.")
    if rule["level"] not in LEVELS:
        v.errors.append(f"Invalid level '{rule['level']}'. Use one of: {', '.join(sorted(LEVELS))}.")
    if not str(rule.get("description", "")).strip():
        v.warnings.append("Rule has no description.")

    ls = rule["logsource"]
    if not isinstance(ls, dict) or not any(ls.get(k) for k in ("category", "product", "service")):
        v.errors.append("logsource needs at least one of category, product or service.")
    else:
        extra = set(ls) - {"category", "product", "service", "definition"}
        if extra:
            v.errors.append(f"Unknown logsource keys: {', '.join(sorted(extra))}.")
        cat = ls.get("category")
        if cat and cat not in KNOWN_CATEGORIES and not _convention_validators():
            # With the SigmaHQ validators installed, their taxonomy check covers this.
            v.warnings.append(f"Log source category '{cat}' is not in the standard Sigma taxonomy.")

    det = rule["detection"]
    if not isinstance(det, dict):
        v.errors.append("detection must be a mapping of selections plus a condition.")
        return
    condition = det.get("condition")
    if not isinstance(condition, str) or not condition.strip():
        v.errors.append("detection.condition must be a non-empty string.")
        return
    selections = [k for k in det if k not in ("condition", "timeframe")]
    if not selections:
        v.errors.append("detection has no selections.")
        return
    for name in selections:
        if not isinstance(det[name], (dict, list)) or not det[name]:
            v.errors.append(f"Selection '{name}' must be a non-empty mapping or list.")

    refs = [t for t in _SELECTION_REF.findall(condition) if t.lower() not in _CONDITION_WORDS]
    used: set[str] = set()
    for ref in refs:
        if ref.endswith("*"):
            matched = {s for s in selections if s.startswith(ref[:-1])}
            if not matched:
                v.errors.append(f"Condition pattern '{ref}' matches no selection.")
            used |= matched
        elif ref in selections:
            used.add(ref)
        else:
            v.errors.append(f"Condition references unknown selection '{ref}'.")
    if "them" in condition.lower().split():
        used = set(selections)
    unused = set(selections) - used
    if unused:
        v.errors.append(f"Selections never used in the condition: {', '.join(sorted(unused))}.")


def _check_pysigma(rule: dict[str, Any], v: Validation) -> None:
    """Round-trip through pySigma, the reference Sigma parser."""
    try:
        from sigma.exceptions import SigmaError
        from sigma.rule import SigmaRule
    except ImportError:  # pragma: no cover
        v.warnings.append("pySigma is not installed; skipped reference-parser validation.")
        return
    try:
        parsed = SigmaRule.from_yaml(to_yaml(rule), collect_errors=True)
    except SigmaError as exc:
        v.errors.append(f"pySigma: {exc}")
        return
    except Exception as exc:  # pySigma occasionally raises non-Sigma errors on odd input
        v.errors.append(f"pySigma could not parse the rule: {exc}")
        return
    for err in parsed.errors:
        v.errors.append(f"pySigma: {err}")
    if parsed.errors:
        return
    try:  # conditions are parsed lazily; force it so syntax errors surface here
        for cond in parsed.detection.parsed_condition:
            cond.parsed  # noqa: B018
    except SigmaError as exc:
        v.errors.append(f"pySigma: {exc}")
    except Exception as exc:
        v.errors.append(f"pySigma could not parse the condition: {exc}")


# Validators that are not applicable here: file names are checked when rules are written,
# ATT&CK tags are handled with the bundled ATT&CK data (the pySigma validators download it),
# and metadata such as id, date, author and status is set by the tool itself.
_SKIP_VALIDATORS = {
    "ATTACKTagValidator", "SigmahqTagsTechniquesWithoutTacticsValidator",
    "SigmahqFilenameConventionValidator", "SigmahqFilenamePrefixValidator",
    "SigmahqCorrelationFilenamePrefixValidator", "DuplicateFilenameValidator",
    "DuplicateTitleValidator", "IdentifierUniquenessValidator",
}  # fmt: skip
# Reported, but never sent back to the model: the rule can be right as it is.
_NOTE_ONLY = {
    "SigmahqLogsourceUnknownIssue": "Log source is not in the SigmaHQ taxonomy; "
    "a field mapping for it has to be provided by whoever deploys the rule.",
    "EscapedWildcardIssue": None,
    "NumberAsStringIssue": None,
}


@lru_cache(maxsize=1)
def _convention_validators() -> list[type]:
    """All offline pySigma core and SigmaHQ validators, if the packages are installed."""
    import importlib
    import inspect
    import pkgutil

    try:
        from sigma.validators.base import SigmaRuleValidator
    except ImportError:  # pragma: no cover
        return []
    found: list[type] = []
    for package in ("sigma.validators.core", "sigma.validators.sigmahq"):
        try:
            pkg = importlib.import_module(package)
        except ImportError:
            continue  # pysigma-validators-sigmahq is optional
        for info in pkgutil.iter_modules(pkg.__path__):
            module = importlib.import_module(f"{package}.{info.name}")
            for name, cls in inspect.getmembers(module, inspect.isclass):
                if (
                    cls.__module__ == module.__name__
                    and name.endswith("Validator")
                    and name not in _SKIP_VALIDATORS
                    and issubclass(cls, SigmaRuleValidator)
                    and not inspect.isabstract(cls)
                ):
                    found.append(cls)
    return found


def _issue_text(issue: Any) -> str:
    details = []
    for key, value in vars(issue).items():
        if key in ("rules", "description", "severity"):
            continue
        text = str(getattr(value, "original", value))
        if "SigmaLogSource" in text or "SigmaRuleLocation" in text:
            continue
        details.append(f"{key}: {text[:80]}")
    base = str(getattr(issue, "description", type(issue).__name__)).rstrip(".")
    return f"{base} ({'; '.join(details)})" if details else base


def _check_conventions(rule: dict[str, Any], v: Validation) -> None:
    """Run the official pySigma and SigmaHQ rule validators (the checks SigmaHQ applies
    to its own repository) and collect what they report."""
    validators = _convention_validators()
    if not validators:
        return
    try:
        from sigma.collection import SigmaCollection
        from sigma.validation import SigmaValidator

        collection = SigmaCollection.from_yaml(to_yaml(rule), collect_errors=True)
    except Exception:
        return
    seen: set[str] = set()
    for cls in validators:
        try:
            issues = list(SigmaValidator([cls]).validate_rules(collection))
        except Exception:
            continue  # a validator that needs network access or fails must not block a rule
        for issue in issues:
            name = type(issue).__name__
            text = _NOTE_ONLY.get(name) or _issue_text(issue)
            if text in seen:
                continue
            seen.add(text)
            (v.warnings if name in _NOTE_ONLY else v.style).append(text)

    # Checks the validators above do not cover, taken from the SigmaHQ conventions.
    for value in _registry_values(rule):
        if re.match(r"(?i)^(HKCU|HKLM|HKU|HKCR|HKEY_)", value.lstrip("*")):
            v.style.append(
                f"Registry path {value!r} starts with a hive name. SigmaHQ rules match "
                "TargetObject with |contains or |endswith on the path after the hive, "
                "for example '\\Software\\Microsoft\\Windows\\CurrentVersion\\Run'."
            )
    names = [n for n in rule.get("detection", {}) if n.startswith("filter")]
    for name in names:
        if not name.startswith(("filter_main_", "filter_optional_")):
            v.style.append(
                f"Filter '{name}' should be named filter_main_* (default system behavior) "
                "or filter_optional_* (third-party software), per the SigmaHQ convention."
            )


def _registry_values(rule: dict[str, Any]) -> list[str]:
    if not str((rule.get("logsource") or {}).get("category", "")).startswith("registry"):
        return []
    out: list[str] = []

    def walk(node: Any) -> None:
        if isinstance(node, dict):
            for key, value in node.items():
                if str(key).split("|")[0] == "TargetObject":
                    out.extend(str(x) for x in (value if isinstance(value, list) else [value]))
                else:
                    walk(value)
        elif isinstance(node, list):
            for item in node:
                walk(item)

    walk(rule.get("detection"))
    return out


def detection_values(detection: Any) -> list[str]:
    """All literal string values inside a detection block (conditions excluded)."""
    out: list[str] = []

    def walk(node: Any) -> None:
        if isinstance(node, dict):
            for key, value in node.items():
                if key not in ("condition", "timeframe"):
                    walk(value)
        elif isinstance(node, list):
            for item in node:
                walk(item)
        elif isinstance(node, str):
            out.append(node)

    walk(detection)
    return out


def normalize_value(value: str) -> str:
    return " ".join(str(value).lower().split()).strip("*").strip("\\/ ")


def _check_grounding(detection: dict[str, Any], source_text: str, v: Validation) -> None:
    """Sort detection values into those traceable to the report and those that are not.

    The caller decides what an untraceable value means (declared model knowledge,
    something to review, or a reason to reject).
    """
    haystack = " ".join(source_text.lower().split())
    haystack_fwd = haystack.replace("\\\\", "\\")
    compact = "".join(haystack.split())
    for value in dict.fromkeys(detection_values(detection)):
        needle = normalize_value(value)
        if len(needle) < 3:
            continue
        stem = needle
        for ext in _BINARY_EXT:
            if needle.endswith(ext):
                stem = needle[: -len(ext)]
        if (
            needle in haystack
            or needle in haystack_fwd
            or (len(stem) >= 3 and stem in haystack)
            or _segments_grounded(needle, haystack)
            or (len(needle) >= 6 and "".join(needle.split()) in compact)
        ):
            v.grounded += 1
        else:
            v.ungrounded.append(value)


def _segments_grounded(needle: str, haystack: str) -> bool:
    """A path the model composed from parts of the report (for example a registry key
    plus a value name) counts as traceable when every part occurs in the report."""
    parts = [seg for seg in re.split(r"[\\/]+", needle) if seg]
    if len(parts) < 2 or max(len(seg) for seg in parts) < 5:
        return False
    return all(seg in haystack for seg in parts)


def fingerprint(rule: dict[str, Any]) -> str:
    """Stable identity of a rule's logic, used to spot duplicates."""
    return json.dumps(
        {"logsource": rule.get("logsource"), "detection": rule.get("detection")},
        sort_keys=True,
        default=str,
    ).lower()
