"""Data models shared by every pipeline stage."""

from __future__ import annotations

from enum import Enum
from typing import Any

from pydantic import BaseModel, Field


class Document(BaseModel):
    """A parsed threat intelligence report."""

    source: str
    title: str
    text: str
    kind: str = "web"  # web | pdf | file
    # Where the report was published, when the source itself is a local file
    # (for example a web page saved as PDF, whose page headers carry the URL).
    origin: str | None = None
    # How the text was extracted; used for diagnostics.
    meta: dict[str, Any] = Field(default_factory=dict)

    @property
    def reference(self) -> str | None:
        """The URL to cite in rules, if one is known."""
        for candidate in (self.source, self.origin):
            if candidate and candidate.lower().startswith(("http://", "https://")):
                return candidate
        return None

    @property
    def word_count(self) -> int:
        return len(self.text.split())


class IOCType(str, Enum):
    SHA256 = "sha256"
    SHA1 = "sha1"
    MD5 = "md5"
    IPV4 = "ipv4"
    DOMAIN = "domain"
    URL = "url"


class Verdict(str, Enum):
    MALICIOUS = "malicious"
    BENIGN = "benign"
    UNKNOWN = "unknown"


class VTResult(BaseModel):
    """What VirusTotal knows about an indicator."""

    link: str = ""
    queried: bool = False
    found: bool = False
    malicious: int = 0
    suspicious: int = 0
    total: int = 0
    label: str = ""
    error: str = ""

    @property
    def summary(self) -> str:
        if self.error:
            return f"error: {self.error}"
        if not self.queried:
            return ""
        if not self.found:
            return "not found"
        text = f"{self.malicious}/{self.total} detections"
        return f"{text} ({self.label})" if self.label else text


class IOC(BaseModel):
    """An atomic indicator found by the deterministic extractor."""

    type: IOCType
    value: str
    defanged: bool = False
    context: str = ""
    verdict: Verdict = Verdict.UNKNOWN
    verdict_reason: str = ""
    vt: VTResult | None = None


class LogSource(BaseModel):
    category: str | None = None
    product: str | None = None
    service: str | None = None


class Candidate(BaseModel):
    """A behavior described in the report that might deserve a Sigma rule."""

    id: str = ""
    title: str
    description: str
    logsource: LogSource = Field(default_factory=LogSource)
    attack_techniques: list[str] = Field(default_factory=list)
    evidence: str = ""
    observables: list[str] = Field(default_factory=list)
    sigma_worthy: bool = True
    reason: str = ""
    # "report": built on literal observables from the report.
    # "knowledge": the report names a technique; the detection comes from model knowledge.
    basis: str = "report"


class RuleStatus(str, Enum):
    VALID = "valid"  # built on the report; at most other spellings of report values added
    ENRICHED = "enriched"  # adds detection content the report does not mention
    REVIEW = "review"  # contains values that are neither in the report nor explained
    REJECTED = "rejected"


class Addition(BaseModel):
    """Detection values that are not literally in the report, with the model's justification.

    ``variant``: another spelling or encoding of something the report names (``of``).
    ``extension``: detection content the report does not mention.
    """

    values: list[str]
    kind: str = "extension"
    of: str = ""  # for variants: the report text they derive from (checked against the report)
    reason: str = ""
    source: str = ""  # as stated by the model; not verified

    @property
    def is_variant(self) -> bool:
        return self.kind == "variant"


class RuleResult(BaseModel):
    """A generated rule together with its validation outcome."""

    kind: str  # behavior | ioc
    title: str
    rule: dict[str, Any]
    yaml: str = ""
    status: RuleStatus = RuleStatus.VALID
    errors: list[str] = Field(default_factory=list)
    warnings: list[str] = Field(default_factory=list)
    attempts: int = 1
    additions: list[Addition] = Field(default_factory=list)
    report_values: int = 0  # detection values found in the report
    total_values: int = 0
    candidate_id: str | None = None
    evidence: str = ""
    path: str | None = None


class StageUsage(BaseModel):
    calls: int = 0
    input_tokens: int = 0
    output_tokens: int = 0
    cache_write_tokens: int = 0
    cache_read_tokens: int = 0
    cost_usd: float | None = 0.0


class RunResult(BaseModel):
    """Everything a run produced; serialised to run.json and fed to the reports."""

    document: Document
    model: str
    provider: str
    iocs: list[IOC] = Field(default_factory=list)
    candidates: list[Candidate] = Field(default_factory=list)
    rules: list[RuleResult] = Field(default_factory=list)
    usage: dict[str, StageUsage] = Field(default_factory=dict)
    duration_s: float = 0.0
    generated_at: str = ""

    def rules_with(self, status: RuleStatus) -> list[RuleResult]:
        return [r for r in self.rules if r.status == status]

    @property
    def indicators(self) -> list[IOC]:
        """Values that are (or may be) real indicators: everything not judged benign."""
        order = {Verdict.MALICIOUS: 0, Verdict.UNKNOWN: 1}
        kept = [i for i in self.iocs if i.verdict != Verdict.BENIGN]
        return sorted(kept, key=lambda i: (order[i.verdict], i.type.value, i.value))

    @property
    def excluded_values(self) -> list[IOC]:
        """Regex matches judged to be references or legitimate services, not indicators."""
        return sorted(
            (i for i in self.iocs if i.verdict == Verdict.BENIGN),
            key=lambda i: (i.type.value, i.value),
        )

    @property
    def skipped(self) -> list[Candidate]:
        return [c for c in self.candidates if not c.sigma_worthy]

    @property
    def suggestions(self) -> list[Candidate]:
        """Knowledge-based candidates that were found but not turned into rules."""
        generated = {r.candidate_id for r in self.rules}
        return [
            c for c in self.candidates
            if c.sigma_worthy and c.basis == "knowledge" and c.id not in generated
        ]

    @property
    def total_usage(self) -> StageUsage:
        total = StageUsage()
        unknown_cost = False
        for u in self.usage.values():
            total.calls += u.calls
            total.input_tokens += u.input_tokens
            total.output_tokens += u.output_tokens
            total.cache_write_tokens += u.cache_write_tokens
            total.cache_read_tokens += u.cache_read_tokens
            if u.cost_usd is None:
                unknown_cost = True
            else:
                total.cost_usd = (total.cost_usd or 0.0) + u.cost_usd
        if unknown_cost:
            total.cost_usd = None
        return total
