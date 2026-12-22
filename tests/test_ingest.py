from intel2sigma import ingest

PARA = "Paragraph {n}: the operators ran several discovery commands on the IIS server. " * 3


def menu() -> str:
    """A mega menu built from plain divs, like many vendor blogs."""
    items = "".join(f'<div class="card"><a href="/p{n}">Unrelated Post Title Number {n}</a>'
                    f"<span>12/0{n % 9 + 1}/26</span></div>" for n in range(40))
    return f'<div class="megamenu">{items}</div>'


def page(split: bool, semantic: bool) -> str:
    first = "".join(f"<p>{PARA.format(n=n)}</p>" for n in range(4))
    second = "".join(f"<p>{PARA.format(n=n)}</p>" for n in range(4, 9))
    inline = ("<p>Threat actors executed the observed exploitation via HTTP requests targeting "
              "the default WebAdmin page (<code>default.aspx</code>) with path-traversal "
              "sequences in the URL path.</p>")
    hunt = ("<h2>Recommendations</h2><ul>"
            "<li>Hunt for instances of the <code>w3wp.exe</code> process unexpectedly spawning "
            "<code>cmd.exe</code> and for command lines targeting machine keys "
            "(<code>machineKey</code> or <code>AutoGenKeys</code>)</li>"
            "<li>Rotate keys<ul><li>Nested item one</li></ul></li>"
            "<li>Hunt for <code>powershell.exe</code> started by <code>sqlservr.exe</code>"
            "<ul><li>Then rotate the service account password</li></ul></li></ul>"
            '<div class="caption">Figure 2. Exploitation by country and sector, all regions'
            "<a href='#fn4'><sup>4</sup></a></div>")
    if split:
        body = (f'<div class="rte">{first}</div><figure><img src="map.png">'
                f"<figcaption>Figure 1. Map</figcaption></figure>"
                f'<div class="cmp"><div class="rte">{inline}{second}{hunt}</div></div>')
    else:
        body = first + inline + second + hunt
    open_, close = ("<main><article>", "</article></main>") if semantic else ('<div id="c">', "</div>")
    return (f"<html><head><title>Test Post</title></head><body>{menu()}"
            f"{open_}<h1>Test Post</h1>{body}{close}"
            f'<div class="related"><p>Sign up now to receive the latest updates.</p></div>'
            f'<div class="foot">Copyright vendor</div>'
            f"<script>var x = 'machineKey-in-script';</script></body></html>")


def check(text: str, structural: bool = False) -> None:
    assert "Paragraph 0" in text and "Paragraph 8" in text
    # Inline code stays inside its sentence.
    assert "WebAdmin page (default.aspx) with" in text
    assert "the w3wp.exe process unexpectedly spawning cmd.exe" in text
    assert "(machineKey or AutoGenKeys)" in text
    assert "Nested item one" in text
    # A list item with a nested list keeps its own sentence, and the nested item too.
    assert "Hunt for powershell.exe started by sqlservr.exe" in text
    assert "Then rotate the service account password" in text
    assert "Rotate keys" in text
    # Boilerplate stays out.
    assert "Unrelated Post Title" not in text
    assert "machineKey-in-script" not in text
    if structural:
        assert "allregions4" in text.replace(" ", "")  # inline link stays in its line
    if structural:  # the primary extractor may keep a short footer line; ours must not
        assert "Copyright vendor" not in text and "Sign up now" not in text


def test_full_article_in_every_layout(tmp_path):
    for split in (False, True):
        for semantic in (False, True):
            f = tmp_path / f"p{split}{semantic}.html"
            f.write_text(page(split, semantic))
            check(ingest.load(str(f)).text)


def test_structural_text_wins_when_primary_is_cut_short(tmp_path, monkeypatch):
    import trafilatura

    real = trafilatura.extract
    monkeypatch.setattr(trafilatura, "extract", lambda html, **kw: (real(html, **kw) or "")[:300])
    for semantic in (False, True):
        f = tmp_path / f"p{semantic}.html"
        f.write_text(page(True, semantic))
        check(ingest.load(str(f)).text, structural=True)


def test_structural_text_alone():
    for split in (False, True):
        for semantic in (False, True):
            check(ingest._structural_text(page(split, semantic)), structural=True)


def _printed_pdf(tmp_path, pages=4):
    """A web page 'printed to PDF' by a browser: timestamp, title, URL and counter on every page."""
    import pymupdf

    title = "Operation Example: A Loader Campaign Against Logistics Firms | Vendor"
    url = "https://research.vendor.example/blog/operation-example/"
    doc = pymupdf.open()
    for n in range(1, pages + 1):
        page = doc.new_page()
        page.insert_text((40, 30), "1/12/24, 6:06 PM", fontsize=8)
        page.insert_text((200, 30), title, fontsize=8)
        topic = ["delivery", "execution", "persistence", "exfiltration", "cleanup"][n % 5]
        body = [f"Body paragraph {i} covering the {topic} stage of the intrusion."
                for i in ("one", "two", "three")]
        if n == 2:
            body += ["The implant talks to the C2 domain account[.]drive-google-",
                     "com[.]tk and extracts My22[.]zip with 7z."]
        for i, line in enumerate(body):
            page.insert_text((40, 80 + 16 * i), line, fontsize=10)
        page.insert_text((40, 800), url, fontsize=8)
        page.insert_text((500, 800), f"{n}/{pages}", fontsize=8)
    path = tmp_path / "printed.pdf"
    doc.save(path)
    return path, title, url


def test_printed_pdf_headers_and_wrapped_indicators(tmp_path):
    from intel2sigma.extract.iocs import extract_iocs
    from intel2sigma.models import IOCType

    path, title, url = _printed_pdf(tmp_path)
    doc = ingest.load(str(path))
    assert doc.title == title
    assert doc.origin == url and doc.reference == url
    assert "6:06 PM" not in doc.text and url not in doc.text and "2/4" not in doc.text
    assert doc.text.count(title) == 1
    assert doc.text.count("Body paragraph") == 12
    assert doc.meta["header_footer_lines_removed"] >= 12

    iocs = extract_iocs(doc.text, doc.reference)
    domains = {i.value for i in iocs if i.type == IOCType.DOMAIN}
    assert domains == {"account.drive-google-com.tk"}  # not "com.tk", not "my22.zip"
    assert not [i for i in iocs if i.type == IOCType.URL]
