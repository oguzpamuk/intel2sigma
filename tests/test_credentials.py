import os
import stat
import sys

import pytest

from intel2sigma import credentials
from intel2sigma.llm import LLMError
from intel2sigma.llm.claude import ClaudeProvider


class MemoryKeyring:
    def __init__(self):
        self.data = {}

    def get_password(self, service, user):
        return self.data.get((service, user))

    def set_password(self, service, user, value):
        self.data[(service, user)] = value

    def delete_password(self, service, user):
        del self.data[(service, user)]


@pytest.fixture(autouse=True)
def isolated(monkeypatch, tmp_path):
    monkeypatch.delenv("ANTHROPIC_API_KEY", raising=False)
    monkeypatch.delenv("ANTHROPIC_AUTH_TOKEN", raising=False)
    monkeypatch.setenv("XDG_CONFIG_HOME", str(tmp_path))
    monkeypatch.setenv("APPDATA", str(tmp_path))
    monkeypatch.setattr(credentials, "_keyring", lambda: None)


def test_file_fallback_is_private_and_round_trips(tmp_path):
    assert credentials.lookup("claude") == (None, "none")
    where = credentials.store("claude", "test-key-file-1234567890")
    assert where == str(tmp_path / "intel2sigma" / "credentials.json")
    if sys.platform != "win32":
        assert stat.S_IMODE(os.stat(where).st_mode) == 0o600
        assert stat.S_IMODE(os.stat(os.path.dirname(where)).st_mode) == 0o700
    assert credentials.lookup("claude") == ("test-key-file-1234567890", "file")
    assert credentials.delete("claude") == [where]
    assert not os.path.exists(where) and credentials.lookup("claude") == (None, "none")


def test_keychain_is_preferred_and_cleans_old_file(monkeypatch):
    path = credentials.store("claude", "old-key-in-file-000")
    kr = MemoryKeyring()
    monkeypatch.setattr(credentials, "_keyring", lambda: kr)
    assert credentials.store("claude", "test-key-new-9999") == "keychain"
    assert not os.path.exists(path)  # no stale copy left on disk
    assert credentials.lookup("claude") == ("test-key-new-9999", "keychain")
    assert credentials.delete("claude") == ["keychain"]
    assert credentials.lookup("claude") == (None, "none")


def test_environment_variable_wins(monkeypatch):
    credentials.store("claude", "stored-key-aaaa-bbbb")
    monkeypatch.setenv("ANTHROPIC_API_KEY", "env-key-cccc-dddd")
    assert credentials.lookup("claude") == ("env-key-cccc-dddd", "env")


def test_mask_never_shows_the_key():
    assert credentials.mask("test-key-0000-abcdefghijklmnop") == "…mnop"
    assert credentials.mask("short") == "…"


def test_provider_uses_stored_key_and_explains_when_missing():
    with pytest.raises(LLMError, match="intel2sigma auth login"):
        ClaudeProvider("claude-opus-5-5")
    credentials.store("claude", "test-key-stored-1234")
    provider = ClaudeProvider("claude-opus-5-5")
    assert provider.client.api_key == "test-key-stored-1234"


def test_cli_status_and_logout_do_not_print_the_key():
    from typer.testing import CliRunner

    from intel2sigma.cli import app

    runner = CliRunner()
    assert runner.invoke(app, ["auth", "status"]).exit_code == 1
    credentials.store("claude", "test-key-secret-value-wxyz")
    out = runner.invoke(app, ["auth", "status"])
    assert out.exit_code == 0 and "…wxyz" in out.output and "secret-value" not in out.output
    # Non-interactive login is refused instead of echoing or reading a piped key.
    piped = runner.invoke(app, ["auth", "login"], input="test-key-piped\n")
    assert piped.exit_code == 1 and "interactive terminal" in piped.output
    assert runner.invoke(app, ["auth", "logout"]).exit_code == 0
    assert credentials.lookup("claude") == (None, "none")
