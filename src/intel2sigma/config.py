"""Run configuration."""

from __future__ import annotations

from pathlib import Path

from pydantic import BaseModel

DEFAULT_PROVIDER = "claude"
DEFAULT_MODEL = "claude-opus-5-5"


class Config(BaseModel):
    provider: str = DEFAULT_PROVIDER
    model: str = DEFAULT_MODEL
    # Optional per-stage overrides, e.g. a cheaper model for rule generation.
    extract_model: str | None = None
    generate_model: str | None = None

    output_dir: Path = Path("intel2sigma-output")
    author: str = "intel2sigma"
    max_retries: int = 2
    ioc_rules: bool = True
    include_unknown_iocs: bool = False
    # Also write rules for behaviors the report only names, from model knowledge.
    knowledge_rules: bool = False

    # Optional VirusTotal look-ups for indicators.
    virustotal: bool = False
    vt_max: int = 50
    vt_per_minute: int = 4  # the free public API allows 4 requests per minute

    # Documents longer than this are split and extracted chunk by chunk.
    chunk_chars: int = 40_000
    extract_max_tokens: int = 16_000
    generate_max_tokens: int = 4_000

    def model_for(self, stage: str) -> str:
        override = {"extract": self.extract_model, "generate": self.generate_model}.get(stage)
        return override or self.model
