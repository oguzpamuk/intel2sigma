"""API key storage.

Lookup order:

1. The provider's environment variable (for CI and containers).
2. The operating system's credential store, through the ``keyring`` library:
   macOS Keychain, Windows Credential Manager, or the Secret Service / KWallet on Linux.
3. A private fallback file (owner-only permissions) for machines without a
   credential store, such as headless servers.

Keys are never accepted as command-line arguments, never printed, and never logged.
"""

from __future__ import annotations

import json
import os
import stat
import sys
from pathlib import Path

SERVICE = "intel2sigma"
ENV_VARS = {"claude": "ANTHROPIC_API_KEY", "virustotal": "VIRUSTOTAL_API_KEY"}
# Services that are not LLM providers but also need a key.
SERVICES = ("virustotal",)


def env_var(provider: str) -> str:
    return ENV_VARS.get(provider, f"{provider.upper()}_API_KEY")


def credentials_file() -> Path:
    if sys.platform == "win32":
        base = Path(os.environ.get("APPDATA") or Path.home() / "AppData" / "Roaming")
    else:
        base = Path(os.environ.get("XDG_CONFIG_HOME") or Path.home() / ".config")
    return base / "intel2sigma" / "credentials.json"


def _keyring():  # noqa: ANN202
    try:
        import keyring
        from keyring.backends import fail
    except ImportError:
        return None
    try:
        if isinstance(keyring.get_keyring(), fail.Keyring):
            return None  # no usable credential store on this machine
    except Exception:
        return None
    return keyring


def _read_file() -> dict[str, str]:
    path = credentials_file()
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return {}
    return {str(k): str(v) for k, v in data.items()} if isinstance(data, dict) else {}


def _write_file(data: dict[str, str]) -> Path:
    path = credentials_file()
    path.parent.mkdir(parents=True, exist_ok=True)
    if sys.platform != "win32":
        os.chmod(path.parent, stat.S_IRWXU)  # 700
    # Create with owner-only permissions from the start; never world-readable, even briefly.
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, stat.S_IRUSR | stat.S_IWUSR)
    with os.fdopen(fd, "w", encoding="utf-8") as fh:
        json.dump(data, fh)
    if sys.platform != "win32":
        os.chmod(path, stat.S_IRUSR | stat.S_IWUSR)  # 600, also if the file already existed
    return path


def lookup(provider: str) -> tuple[str | None, str]:
    """Return ``(key, source)``; source is ``env``, ``keychain``, ``file`` or ``none``."""
    value = os.environ.get(env_var(provider), "").strip()
    if value:
        return value, "env"
    kr = _keyring()
    if kr is not None:
        try:
            value = kr.get_password(SERVICE, provider)
        except Exception:
            value = None
        if value:
            return value, "keychain"
    value = _read_file().get(provider)
    if value:
        return value, "file"
    return None, "none"


def store(provider: str, key: str) -> str:
    """Save a key. Returns ``keychain`` or the path of the fallback file."""
    kr = _keyring()
    if kr is not None:
        try:
            kr.set_password(SERVICE, provider, key)
        except Exception:
            pass
        else:
            # Do not leave an older copy behind in the fallback file.
            data = _read_file()
            if data.pop(provider, None) is not None:
                _write_file(data) if data else credentials_file().unlink(missing_ok=True)
            return "keychain"
    data = _read_file()
    data[provider] = key
    return str(_write_file(data))


def delete(provider: str) -> list[str]:
    """Remove a stored key everywhere. Returns the places it was removed from."""
    removed: list[str] = []
    kr = _keyring()
    if kr is not None:
        try:
            if kr.get_password(SERVICE, provider):
                kr.delete_password(SERVICE, provider)
                removed.append("keychain")
        except Exception:
            pass
    data = _read_file()
    if data.pop(provider, None) is not None:
        path = credentials_file()
        _write_file(data) if data else path.unlink(missing_ok=True)
        removed.append(str(path))
    return removed


def mask(key: str) -> str:
    """A form of the key that is safe to display."""
    return f"…{key[-4:]}" if len(key) >= 12 else "…"
