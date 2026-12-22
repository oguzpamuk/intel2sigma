"""Anthropic Claude provider."""

from __future__ import annotations

from typing import Any

from .. import credentials
from .base import LLMError, LLMProvider, LLMResponse, LLMUsage


class ClaudeProvider(LLMProvider):
    name = "claude"
    MAX_TOOL_ATTEMPTS = 3

    def __init__(self, model: str, api_key: str | None = None, **kwargs: Any) -> None:
        super().__init__(model)
        try:
            import anthropic
        except ImportError as exc:  # pragma: no cover
            raise LLMError("The 'anthropic' package is required for the Claude provider.") from exc
        self._anthropic = anthropic
        if not api_key:
            api_key, _ = credentials.lookup(self.name)
        if not api_key:
            raise LLMError(
                "No Anthropic API key found. Run `intel2sigma auth login` to store one "
                f"securely, or set {credentials.env_var(self.name)}."
            )
        self.client = anthropic.Anthropic(api_key=api_key, max_retries=3)

    @staticmethod
    def verify_key(api_key: str) -> tuple[bool | None, str]:
        """Check a key with a free metadata request.

        Returns (True, "") when accepted, (False, reason) when rejected, and
        (None, reason) when it could not be checked (for example no network).
        """
        try:
            import anthropic

            anthropic.Anthropic(api_key=api_key, max_retries=1).models.list(limit=1)
        except Exception as exc:
            name = type(exc).__name__
            if name in ("AuthenticationError", "PermissionDeniedError"):
                return False, "The API rejected this key."
            return None, f"Could not verify the key ({name})."
        return True, ""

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
        model = model or self.model
        # Current Claude models reject forced tool use (tool_choice "tool"/"any"),
        # so the tool is requested in the prompt and the answer is checked.
        prompt = (
            f"{user}\n\nRespond only by calling the `{tool_name}` tool. "
            "Do not write any other text."
        )
        usage = LLMUsage()
        for _ in range(self.MAX_TOOL_ATTEMPTS):
            try:
                # Streaming keeps long extractions from hitting request timeouts.
                with self.client.messages.stream(
                    model=model,
                    max_tokens=max_tokens,
                    system=[
                        {
                            "type": "text",
                            "text": system,
                            "cache_control": {"type": "ephemeral"},
                        }
                    ],
                    tools=[
                        {
                            "name": tool_name,
                            "description": tool_description,
                            "input_schema": schema,
                        }
                    ],
                    tool_choice={"type": "auto"},
                    messages=[{"role": "user", "content": prompt}],
                ) as stream:
                    message = stream.get_final_message()
            except self._anthropic.APIError as exc:
                raise LLMError(f"Claude API error: {exc}") from exc

            u = message.usage
            usage.input_tokens += u.input_tokens or 0
            usage.output_tokens += u.output_tokens or 0
            usage.cache_write_tokens += getattr(u, "cache_creation_input_tokens", 0) or 0
            usage.cache_read_tokens += getattr(u, "cache_read_input_tokens", 0) or 0

            if message.stop_reason == "max_tokens":
                raise LLMError(
                    "Claude ran out of output tokens; raise max_tokens or shorten the input."
                )
            data = next(
                (
                    b.input
                    for b in message.content
                    if b.type == "tool_use" and b.name == tool_name
                ),
                None,
            )
            if isinstance(data, dict):
                return LLMResponse(data=data, usage=usage, model=model)

        raise LLMError(
            f"Claude did not call the `{tool_name}` tool after {self.MAX_TOOL_ATTEMPTS} attempts."
        )
