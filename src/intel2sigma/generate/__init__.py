"""Stage 3: turn candidates and IOCs into Sigma rules."""

from .behavior_rules import generate_behavior_rule
from .ioc_rules import build_ioc_rules

__all__ = ["build_ioc_rules", "generate_behavior_rule"]
