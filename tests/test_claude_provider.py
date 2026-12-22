from types import SimpleNamespace

import pytest

from intel2sigma.llm import LLMError
from intel2sigma.llm.claude import ClaudeProvider


class FakeStream:
    def __init__(self, message):
        self.message = message

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        return False

    def get_final_message(self):
        return self.message


def message(*blocks, stop="tool_use"):
    usage = SimpleNamespace(input_tokens=10, output_tokens=5,
                            cache_creation_input_tokens=0, cache_read_input_tokens=7)
    return SimpleNamespace(content=list(blocks), stop_reason=stop, usage=usage)


TEXT = SimpleNamespace(type="text", text="Here you go")
TOOL = SimpleNamespace(type="tool_use", name="emit", input={"ok": True})


def make(monkeypatch, replies):
    monkeypatch.setenv("ANTHROPIC_API_KEY", "test-key")
    p = ClaudeProvider("claude-opus-5-5")
    sent = []

    def stream(**kwargs):
        sent.append(kwargs)
        return FakeStream(replies[min(len(sent) - 1, len(replies) - 1)])

    p.client = SimpleNamespace(messages=SimpleNamespace(stream=stream))
    return p, sent


def call(p):
    return p.structured(system="s", user="u", tool_name="emit", tool_description="d",
                        schema={"type": "object"})


def test_never_forces_tool_choice(monkeypatch):
    p, sent = make(monkeypatch, [message(TEXT, TOOL)])
    resp = call(p)
    assert resp.data == {"ok": True}
    assert sent[0]["tool_choice"] == {"type": "auto"}
    assert "`emit` tool" in sent[0]["messages"][0]["content"]


def test_asks_again_when_tool_is_skipped(monkeypatch):
    p, sent = make(monkeypatch, [message(TEXT, stop="end_turn"), message(TOOL)])
    resp = call(p)
    assert resp.data == {"ok": True} and len(sent) == 2
    assert resp.usage.input_tokens == 20 and resp.usage.cache_read_tokens == 14


def test_gives_up_after_max_attempts(monkeypatch):
    p, sent = make(monkeypatch, [message(TEXT, stop="end_turn")])
    with pytest.raises(LLMError, match="did not call"):
        call(p)
    assert len(sent) == ClaudeProvider.MAX_TOOL_ATTEMPTS


def test_missing_key(monkeypatch, tmp_path):
    from intel2sigma import credentials

    monkeypatch.delenv("ANTHROPIC_API_KEY", raising=False)
    monkeypatch.setenv("XDG_CONFIG_HOME", str(tmp_path))
    monkeypatch.setenv("APPDATA", str(tmp_path))
    monkeypatch.setattr(credentials, "_keyring", lambda: None)
    with pytest.raises(LLMError, match="API key"):
        ClaudeProvider("claude-opus-5-5")
