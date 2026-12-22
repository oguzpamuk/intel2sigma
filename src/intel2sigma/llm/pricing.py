"""Token pricing and usage accounting.

Prices are USD per million tokens and change over time; check your provider's
pricing page and update this table (or pass your own) when they do.
"""

from __future__ import annotations

from ..models import StageUsage
from .base import LLMUsage

# model prefix -> (input, output, cache write (5 min), cache read)
PRICES: dict[str, tuple[float, float, float, float]] = {
    "claude-opus-5-5": (4.00, 20.00, 5.00, 0.20),
    "claude-sonnet-5-5": (2.00, 10.00, 2.50, 0.10),
    "claude-haiku-5-5": (0.10, 0.50, 0.125, 0.01),
}


def cost_usd(model: str, usage: LLMUsage) -> float | None:
    """Cost of one call, or None when the model has no known price."""
    for prefix, (p_in, p_out, p_write, p_read) in PRICES.items():
        if model.startswith(prefix):
            return (
                usage.input_tokens * p_in
                + usage.output_tokens * p_out
                + usage.cache_write_tokens * p_write
                + usage.cache_read_tokens * p_read
            ) / 1_000_000
    return None


class UsageTracker:
    """Accumulates token usage per pipeline stage."""

    def __init__(self) -> None:
        self.stages: dict[str, StageUsage] = {}

    def add(self, stage: str, model: str, usage: LLMUsage) -> None:
        s = self.stages.setdefault(stage, StageUsage())
        s.calls += 1
        s.input_tokens += usage.input_tokens
        s.output_tokens += usage.output_tokens
        s.cache_write_tokens += usage.cache_write_tokens
        s.cache_read_tokens += usage.cache_read_tokens
        c = cost_usd(model, usage)
        if c is None or s.cost_usd is None:
            s.cost_usd = None
        else:
            s.cost_usd += c
