"""Text clean-up helpers."""

from __future__ import annotations

import re

_REFANG = [
    (re.compile(r"hxxp(s?)", re.I), r"http\1"),
    (re.compile(r"\[://\]|\[:/\/\]"), "://"),
    (re.compile(r"\[\.\]|\(\.\)|\{\.\}|\[dot\]|\(dot\)", re.I), "."),
    (re.compile(r"\[:\]"), ":"),
    (re.compile(r"\[at\]|\[@\]", re.I), "@"),
]


def refang(text: str) -> str:
    """Turn defanged indicators (hxxp://evil[.]com) back into their real form."""
    for pattern, repl in _REFANG:
        text = pattern.sub(repl, text)
    return text


def clean(text: str) -> str:
    """Normalise whitespace without destroying paragraph structure."""
    text = text.replace("\r\n", "\n").replace("\r", "\n").replace("\u00a0", " ")
    text = re.sub(r"[ \t]+", " ", text)
    text = re.sub(r" ?\n ?", "\n", text)
    text = re.sub(r"\n{3,}", "\n\n", text)
    return text.strip()


def chunk(text: str, max_chars: int) -> list[str]:
    """Split on paragraph boundaries so that each piece is at most ``max_chars`` long."""
    if len(text) <= max_chars:
        return [text]
    chunks: list[str] = []
    current: list[str] = []
    size = 0
    for para in text.split("\n\n"):
        while len(para) > max_chars:  # a single enormous paragraph
            if current:
                chunks.append("\n\n".join(current))
                current, size = [], 0
            chunks.append(para[:max_chars])
            para = para[max_chars:]
        if size + len(para) + 2 > max_chars and current:
            chunks.append("\n\n".join(current))
            current, size = [], 0
        current.append(para)
        size += len(para) + 2
    if current:
        chunks.append("\n\n".join(current))
    return chunks
