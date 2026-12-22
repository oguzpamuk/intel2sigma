"""LLM provider registry."""

from __future__ import annotations

from typing import Any

from .base import LLMError, LLMProvider, LLMResponse, LLMUsage
from .claude import ClaudeProvider

_PROVIDERS: dict[str, type[LLMProvider]] = {"claude": ClaudeProvider}


def register_provider(name: str, cls: type[LLMProvider]) -> None:
    _PROVIDERS[name] = cls


def available_providers() -> list[str]:
    return sorted(_PROVIDERS)


def get_provider(name: str, model: str, **kwargs: Any) -> LLMProvider:
    try:
        cls = _PROVIDERS[name]
    except KeyError:
        raise LLMError(
            f"Unknown provider '{name}'. Available: {', '.join(available_providers())}"
        ) from None
    return cls(model, **kwargs)


__all__ = [
    "LLMError",
    "LLMProvider",
    "LLMResponse",
    "LLMUsage",
    "available_providers",
    "get_provider",
    "register_provider",
]
