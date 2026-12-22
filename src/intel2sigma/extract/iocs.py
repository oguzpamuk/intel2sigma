"""Stage 2a: deterministic extraction of atomic IOCs (no AI involved)."""

from __future__ import annotations

import ipaddress
import re
from urllib.parse import urlparse

import tldextract

from ..ingest.normalize import refang
from ..models import IOC, IOCType, Verdict

# Use the bundled public-suffix snapshot; never reach out to the network.
_tld = tldextract.TLDExtract(suffix_list_urls=())

_HASHES = [
    (IOCType.SHA256, re.compile(r"(?<![A-Fa-f0-9])[A-Fa-f0-9]{64}(?![A-Fa-f0-9])")),
    (IOCType.SHA1, re.compile(r"(?<![A-Fa-f0-9])[A-Fa-f0-9]{40}(?![A-Fa-f0-9])")),
    (IOCType.MD5, re.compile(r"(?<![A-Fa-f0-9])[A-Fa-f0-9]{32}(?![A-Fa-f0-9])")),
]
_OCTET = r"(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)"
_IPV4 = re.compile(rf"(?<![\d.]){_OCTET}(?:\.{_OCTET}){{3}}(?![\d.])")
_URL = re.compile(r"https?://[^\s<>\"'`\)\]\}|]+", re.I)
_DOMAIN = re.compile(
    r"(?<![\w.@/\\-])(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,24}(?![\w-])", re.I
)

# Real TLDs that are far more often file extensions in a malware report.
_AMBIGUOUS_TLDS = {
    "zip", "mov", "sh", "py", "md", "pl", "rs", "so", "cab", "app", "ps", "cc", "pub",
}  # fmt: skip
_FILE_EXTS = {
    "exe", "dll", "sys", "ps1", "vbs", "js", "jse", "hta", "lnk", "bat", "cmd", "scr",
    "dat", "tmp", "log", "txt", "doc", "docx", "docm", "xls", "xlsx", "xlsm", "pdf",
    "iso", "img", "msi", "jar", "php", "aspx", "asp", "jsp", "bin", "cfg", "ini", "db",
    "json", "xml", "yml", "yaml", "png", "jpg", "gif", "rar", "7z", "gz", "tar",
}  # fmt: skip

# Technology and product names that only look like domains.
_NOT_DOMAINS = {
    "asp.net", "vb.net", "ado.net", "ml.net", "ef.net", "socket.io", "draw.io",
    "node.js", "next.js", "vue.js", "d3.js", "express.js", "react.js", "three.js",
}  # fmt: skip

# Hosts that show up in almost every report as references, not as indicators.
BENIGN_DOMAINS = {
    "microsoft.com", "windows.com", "google.com", "github.com", "githubusercontent.com",
    "virustotal.com", "mitre.org", "twitter.com", "x.com", "linkedin.com", "youtube.com",
    "wikipedia.org", "apple.com", "amazon.com", "cloudflare.com", "mozilla.org",
    "w3.org", "sigmahq.io", "any.run", "abuse.ch", "shodan.io", "cisa.gov", "nist.gov",
}  # fmt: skip


def extract_iocs(text: str, source: str = "") -> list[IOC]:
    """Find hashes, IPs, domains and URLs. ``text`` may contain defanged values."""
    original = text.lower()
    fanged = refang(text)
    found: dict[tuple[IOCType, str], IOC] = {}

    def add(kind: IOCType, value: str, start: int) -> None:
        key = (kind, value)
        if key in found:
            return
        lo, hi = max(0, start - 90), min(len(fanged), start + len(value) + 90)
        context = " ".join(fanged[lo:hi].split())
        found[key] = IOC(
            type=kind,
            value=value,
            defanged=value.lower() not in original,
            context=context,
        )

    for kind, pattern in _HASHES:
        for m in pattern.finditer(fanged):
            value = m.group().lower()
            if len(set(value)) > 4:  # skip 0000…/ffff… filler
                add(kind, value, m.start())

    for m in _IPV4.finditer(fanged):
        try:
            ip = ipaddress.ip_address(m.group())
        except ValueError:
            continue
        if _routable(ip):
            add(IOCType.IPV4, str(ip), m.start())

    url_spans: list[tuple[int, int]] = []
    for m in _URL.finditer(fanged):
        value = m.group().rstrip(".,;:!?")
        host = urlparse(value).hostname or ""
        if not host:
            continue
        url_spans.append((m.start(), m.start() + len(value)))
        add(IOCType.URL, value, m.start())
        if not _is_ip(host) and _tld(host).suffix:
            add(IOCType.DOMAIN, host.lower(), m.start())

    for m in _DOMAIN.finditer(fanged):
        if any(a <= m.start() < b for a, b in url_spans):
            continue
        value = m.group().lower()
        parts = _tld(value)
        if not parts.suffix or not parts.domain:
            continue
        tld = value.rsplit(".", 1)[-1]
        if tld in _FILE_EXTS:
            continue
        defanged = value not in original
        if not defanged:
            # "ASP.NET", "VB.NET": real hostnames are practically never written in capitals.
            letters = [ch for ch in m.group() if ch.isalpha()]
            if value in _NOT_DOMAINS or all(ch.isupper() for ch in letters):
                continue
        if tld in _AMBIGUOUS_TLDS and value.count(".") == 1:
            # "payload.zip", "install.sh": far more often a file than a domain, and authors
            # defang file names too ("My22[.]zip"). Such a domain is still found when the
            # report gives it as a URL.
            continue
        add(IOCType.DOMAIN, value, m.start())

    source_host = _registered(urlparse(source).hostname or "") if source else ""
    for ioc in found.values():
        _prelabel(ioc, source_host)
    return list(found.values())


_INTERNAL_NETS = [
    ipaddress.ip_network(n)
    for n in ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "100.64.0.0/10", "0.0.0.0/8")
]


def _routable(ip: ipaddress.IPv4Address | ipaddress.IPv6Address) -> bool:
    """Drop addresses that can never be a remote indicator."""
    if ip.is_loopback or ip.is_link_local or ip.is_multicast or ip.is_unspecified:
        return False
    if str(ip) in {"255.255.255.255", "8.8.8.8", "8.8.4.4", "1.1.1.1"}:
        return False
    return not any(ip in net for net in _INTERNAL_NETS)


def _is_ip(host: str) -> bool:
    try:
        ipaddress.ip_address(host)
        return True
    except ValueError:
        return False


def _registered(host: str) -> str:
    parts = _tld(host)
    return f"{parts.domain}.{parts.suffix}".lower() if parts.suffix else host.lower()


def _prelabel(ioc: IOC, source_host: str) -> None:
    """Cheap priors; the AI stage refines these with the report's context."""
    host = ""
    if ioc.type == IOCType.DOMAIN:
        host = ioc.value
    elif ioc.type == IOCType.URL:
        host = urlparse(ioc.value).hostname or ""
    if not host:
        return
    reg = _registered(host)
    if reg in BENIGN_DOMAINS:
        ioc.verdict, ioc.verdict_reason = Verdict.BENIGN, "Well-known legitimate service"
    elif source_host and reg == source_host:
        ioc.verdict, ioc.verdict_reason = Verdict.BENIGN, "Publisher of the report"
