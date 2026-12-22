"""Provider-agnostic LLM interface.

To add a provider, subclass :class:`LLMProvider`, implement ``structured`` and
register the class with :func:`intel2sigma.llm.register_provider`.
"""

from __future__ import annotations

from abc import ABC, abstractmethod
from dataclasses import dataclass, field
from typing import Any


class LLMError(RuntimeError):
    """Raised when a provider cannot return a usable structured answer."""


@dataclass
class LLMUsage:
    input_tokens: int = 0
    output_tokens: int = 0
    cache_write_tokens: int = 0
    cache_read_tokens: int = 0


@dataclass
class LLMResponse:
    data: dict[str, Any]
    usage: LLMUsage = field(default_factory=LLMUsage)
    model: str = ""


class LLMProvider(ABC):
    """One call in, one JSON object (matching ``schema``) out."""

    name: str = "base"

    def __init__(self, model: str, **kwargs: Any) -> None:
        self.model = model

    @abstractmethod
    def structured(
        self,
        *,
        system: str,
        user: str,
        tool_name: str,
        tool_description: str,
        schema: dict[str, Any],
        max_tokens: int = 4096,
        model: str | None = None,
    ) -> LLMResponse:
        """Return an object that conforms to ``schema``.

        ``system`` is identical across calls of the same stage, so providers
        that support prompt caching should cache it.
        """
