"""Stage 1: turn a URL or file into clean text."""

from __future__ import annotations

import re
from collections import Counter
from pathlib import Path

import httpx

from ..models import Document
from .normalize import clean

USER_AGENT = "intel2sigma/0.2"


class IngestError(RuntimeError):
    pass


def load(source: str) -> Document:
    """Load a threat intel report from a URL, a PDF or a local text/HTML file."""
    if source.lower().startswith(("http://", "https://")):
        doc = _load_url(source)
    else:
        doc = _load_file(Path(source))
    doc.text = clean(doc.text)
    if len(doc.text) < 200:
        raise IngestError(
            f"Only {len(doc.text)} characters of text could be extracted from {source}. "
            "The page may need JavaScript or the PDF may be a scan."
        )
    return doc


def _load_url(url: str) -> Document:
    try:
        resp = httpx.get(
            url, follow_redirects=True, timeout=45, headers={"User-Agent": USER_AGENT}
        )
        resp.raise_for_status()
    except httpx.HTTPError as exc:
        raise IngestError(f"Could not fetch {url}: {exc}") from exc
    content_type = resp.headers.get("content-type", "").lower()
    if "pdf" in content_type or resp.content[:5] == b"%PDF-":
        title, text, _, info = _pdf_text(resp.content)
        return Document(source=url, title=title or url, text=text, kind="pdf", meta=info)
    title, text, info = _html_text(resp.text)
    return Document(source=url, title=title or url, text=text, kind="web", meta=info)


def _load_file(path: Path) -> Document:
    if not path.is_file():
        raise IngestError(f"File not found: {path}")
    suffix = path.suffix.lower()
    if suffix == ".pdf":
        title, text, origin, info = _pdf_text(path.read_bytes())
        return Document(
            source=str(path), title=title or path.stem, text=text, kind="pdf",
            origin=origin, meta=info,
        )
    raw = path.read_text(encoding="utf-8", errors="replace")
    if suffix in {".html", ".htm"}:
        title, text, info = _html_text(raw)
        return Document(source=str(path), title=title or path.stem, text=text, kind="web", meta=info)
    first = next((ln.strip("# ").strip() for ln in raw.splitlines() if ln.strip()), path.stem)
    return Document(source=str(path), title=first[:150], text=raw, kind="file")


_DROP_TAGS = (
    "script", "style", "noscript", "template", "svg", "nav", "header", "footer",
    "aside", "form", "button", "iframe", "select",
)  # fmt: skip
# Elements whose whole text is one line of output (inline children such as <code> included).
_TEXT_TAGS = {
    "p", "li", "h1", "h2", "h3", "h4", "h5", "h6", "pre", "td", "th", "blockquote",
    "figcaption", "dt", "dd",
}  # fmt: skip
_LONG_PARAGRAPH = 120


def _html_text(html: str) -> tuple[str, str, dict]:
    """Extract the article text.

    trafilatura gives the cleanest result but sometimes stops early, for example
    when a figure or a new container splits the article. So its output is compared
    with a structural extraction of the element that holds the article's paragraphs,
    and the structural text wins when trafilatura returned clearly less.
    """
    import trafilatura

    primary = trafilatura.extract(
        html, include_tables=True, include_comments=False, favor_recall=True
    ) or ""
    structural = _structural_text(html)
    use_structural = len(primary) < 0.75 * len(structural)
    text = structural if use_structural else primary
    if not text.strip():
        raise IngestError("No article text found in the HTML.")
    meta = trafilatura.extract_metadata(html)
    title = (meta.title if meta and meta.title else "") or ""
    info = {
        "extractor": "structural" if use_structural else "trafilatura",
        "trafilatura_chars": len(primary),
        "structural_chars": len(structural),
        "html_chars": len(html),
    }
    return title.strip(), text, info


def _structural_text(html: str) -> str:
    """Text of the smallest element that contains (nearly) all long paragraphs.

    Navigation menus, related-post cards and footers consist of short link texts,
    so the long paragraphs locate the article body without relying on <article> tags.
    """
    from lxml import etree
    from lxml import html as lxml_html

    try:
        root = lxml_html.fromstring(html)
    except (etree.ParserError, ValueError):
        return ""
    etree.strip_elements(root, *_DROP_TAGS, etree.Comment, with_tail=False)

    weight: dict = {}
    depth: dict = {}
    total = 0
    for para in root.iter("p"):
        size = len(" ".join(para.text_content().split()))
        if size < _LONG_PARAGRAPH:
            continue
        total += size
        chain = [para, *para.iterancestors()]
        for level, node in enumerate(reversed(chain)):
            weight[node] = weight.get(node, 0) + size
            depth[node] = level
    if not total:
        containers = root.xpath("//article | //main | //*[@role='main']")
        return max((_text_of(c) for c in containers), key=len, default="")
    holders = [n for n, w in weight.items() if w >= 0.85 * total and n.tag != "p"]
    container = max(holders, key=lambda n: depth[n], default=root)
    return _text_of(container)


# Elements that start a block of their own; their text is never folded into a parent's line.
_BLOCKISH = _TEXT_TAGS | {
    "div", "section", "article", "main", "ul", "ol", "dl", "table", "thead", "tbody",
    "tr", "figure",
}  # fmt: skip


def _own_text(el) -> str:  # noqa: ANN001
    """Text of an element including inline children (<code>, <a>, <sup>, <strong>),
    but without the text of nested blocks, which are emitted as lines of their own.

    A list item that has a nested list therefore keeps its own sentence.
    """
    parts: list[str] = [el.text or ""]
    for child in el:
        if isinstance(child.tag, str) and child.tag not in _BLOCKISH:
            parts.append(_own_text(child))
        parts.append(child.tail or "")
    return " ".join("".join(parts).split())


def _text_of(node) -> str:  # noqa: ANN001
    lines: list[str] = []
    for el in node.iter():
        if not isinstance(el.tag, str):
            continue
        if el.tag in _TEXT_TAGS:
            line = _own_text(el)
        elif el.tag in ("div", "section"):
            # Loose text sitting directly in a wrapper, outside any paragraph.
            line = _own_text(el)
            if len(line) < 40:
                continue
        else:
            continue
        if line:
            lines.append(line)
    return "\n".join(dict.fromkeys(lines))


_PRINT_TIMESTAMP = re.compile(r"^\d{1,2}/\d{1,2}/\d{2,4},? \d{1,2}:\d{2}(?: ?[AP]M)?$", re.I)
# "3/21", "Page 3", "Page 3 of 21". A bare number is only dropped when it recurs across pages.
_PAGE_COUNTER = re.compile(r"^(?:page \d{1,4}(?: ?(?:/|of) ?\d{1,4})?|\d{1,4} ?(?:/|of) ?\d{1,4})$", re.I)
_URL_LINE = re.compile(r"^https?://\S+$", re.I)
_EDGE = 4  # how many lines at the top and bottom of a page may be header or footer


def _pdf_text(data: bytes) -> tuple[str, str, str | None, dict]:
    """Return (title, text, origin URL if the page headers reveal one, diagnostics)."""
    import pymupdf

    try:
        pdf = pymupdf.open(stream=data, filetype="pdf")
    except Exception as exc:
        raise IngestError(f"Could not open PDF: {exc}") from exc
    pages = [[ln.strip() for ln in page.get_text("text").splitlines()] for page in pdf]
    raw_lines = sum(len(lines) for lines in pages)
    pages, origin = _strip_page_furniture(pages)
    info = {
        "extractor": "pymupdf",
        "pages": len(pages),
        "header_footer_lines_removed": raw_lines - sum(len(lines) for lines in pages),
    }
    text = "\n\n".join("\n".join(lines) for lines in pages)
    # An indicator wrapped at a hyphen ("webb-\ninstitute[.]com") must stay one token.
    text = re.sub(r"(?<=[A-Za-z0-9\]])-\n(?=[a-z0-9\[])", "-", text)

    title = " ".join(((pdf.metadata or {}).get("title") or "").split())
    if not _looks_like_title(title):
        title = next((ln for ln in text.splitlines() if _looks_like_title(ln)), "")
    return title[:150], text, origin, info


def _looks_like_title(line: str) -> bool:
    line = line.strip()
    if len(line) < 12 or _URL_LINE.match(line) or _PRINT_TIMESTAMP.match(line):
        return False
    words = [w for w in line.split() if any(ch.isalpha() for ch in w)]
    return len(words) >= 3


def _strip_page_furniture(pages: list[list[str]]) -> tuple[list[list[str]], str | None]:
    """Remove running headers and footers.

    A web page printed to PDF repeats a timestamp, the page title, the URL and a
    page counter on every page. Left in, they pollute the text and the URL shows up
    as an indicator. Lines that recur at the top or bottom of most pages are dropped;
    a recurring URL is returned as the report's origin.
    """

    def key(line: str) -> str:
        return re.sub(r"\d+", "#", line)

    def edges(lines: list[str]) -> set[int]:
        filled = [i for i, ln in enumerate(lines) if ln]
        return set(filled[:_EDGE]) | set(filled[-_EDGE:])

    counts: Counter[str] = Counter()
    for lines in pages:
        counts.update({key(lines[i]) for i in edges(lines)})
    threshold = max(3, round(len(pages) * 0.6))
    recurring = {k for k, n in counts.items() if n >= threshold} if len(pages) >= 3 else set()

    origin: str | None = None
    cleaned: list[list[str]] = []
    for lines in pages:
        drop = set()
        for i in edges(lines):
            line = lines[i]
            furniture = (
                key(line) in recurring or _PRINT_TIMESTAMP.match(line) or _PAGE_COUNTER.match(line)
            )
            if furniture:
                drop.add(i)
                if origin is None and _URL_LINE.match(line) and key(line) in recurring:
                    origin = line
        cleaned.append([ln for i, ln in enumerate(lines) if i not in drop])
    # The printed title of the first page is content, not furniture: keep one copy.
    if recurring and pages and cleaned:
        first = next((ln for ln in pages[0] if ln and key(ln) in recurring
                      and _looks_like_title(ln)), None)
        if first:
            cleaned[0].insert(0, first)
    return cleaned, origin
