"""Stage 2: find everything in the report that could become a detection."""

from .behaviors import extract_behaviors
from .iocs import extract_iocs

__all__ = ["extract_behaviors", "extract_iocs"]
