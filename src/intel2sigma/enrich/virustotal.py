"""VirusTotal lookups for indicators (optional, off by default).

Only look-ups are made: hashes, domains, IP addresses and URLs are queried by
value. Nothing is uploaded or submitted for scanning. Note that a look-up tells
VirusTotal which indicators you are interested in.
"""

from __future__ import annotations

import base64
import time
from typing import Callable
from urllib.parse import quote

import httpx

from ..models import IOC, IOCType, Verdict, VTResult

API = "https://www.virustotal.com/api/v3"
GUI = "https://www.virustotal.com/gui"
_HASHES = (IOCType.SHA256, IOCType.SHA1, IOCType.MD5)


class VTError(RuntimeError):
    """A problem that stops all further look-ups (bad key, quota used up)."""


def gui_link(ioc: IOC) -> str:
    """The VirusTotal page for an indicator. Needs no API key."""
    if ioc.type in _HASHES:
        return f"{GUI}/file/{ioc.value}"
    if ioc.type == IOCType.DOMAIN:
        return f"{GUI}/domain/{ioc.value}"
    if ioc.type == IOCType.IPV4:
        return f"{GUI}/ip-address/{ioc.value}"
    return f"{GUI}/search/{quote(quote(ioc.value, safe=''), safe='')}"


def _endpoint(ioc: IOC) -> str:
    if ioc.type in _HASHES:
        return f"/files/{ioc.value}"
    if ioc.type == IOCType.DOMAIN:
        return f"/domains/{ioc.value}"
    if ioc.type == IOCType.IPV4:
        return f"/ip_addresses/{ioc.value}"
    url_id = base64.urlsafe_b64encode(ioc.value.encode()).decode().rstrip("=")
    return f"/urls/{url_id}"


class VirusTotal:
    def __init__(
        self,
        api_key: str,
        per_minute: int = 4,
        client: httpx.Client | None = None,
        sleep: Callable[[float], None] = time.sleep,
        clock: Callable[[], float] = time.monotonic,
    ) -> None:
        self._client = client or httpx.Client(timeout=30)
        self._headers = {"x-apikey": api_key, "accept": "application/json"}
        self._interval = 60.0 / max(1, per_minute)
        self._sleep, self._clock = sleep, clock
        self._last: float | None = None

    def _get(self, path: str) -> httpx.Response:
        if self._last is not None:
            wait = self._interval - (self._clock() - self._last)
            if wait > 0:
                self._sleep(wait)
        self._last = self._clock()
        return self._client.get(API + path, headers=self._headers)

    def lookup(self, ioc: IOC) -> VTResult:
        link = gui_link(ioc)
        try:
            resp = self._get(_endpoint(ioc))
            if resp.status_code == 429:  # per-minute limit: wait once, then give up
                self._sleep(60)
                resp = self._get(_endpoint(ioc))
        except httpx.HTTPError as exc:
            return VTResult(link=link, error=f"request failed: {type(exc).__name__}")

        if resp.status_code in (401, 403):
            raise VTError("VirusTotal rejected the API key.")
        if resp.status_code == 429:
            raise VTError("VirusTotal quota exceeded.")
        if resp.status_code == 404:
            return VTResult(link=link, queried=True, found=False)
        if resp.status_code != 200:
            return VTResult(link=link, error=f"HTTP {resp.status_code}")

        try:
            data = resp.json()["data"]
            attrs = data.get("attributes", {})
            stats = attrs.get("last_analysis_stats") or {}
        except (ValueError, KeyError, AttributeError):
            return VTResult(link=link, error="unexpected response")

        if ioc.type == IOCType.URL and data.get("id"):
            link = f"{GUI}/url/{data['id']}"
        label = ""
        if ioc.type in _HASHES:
            label = (attrs.get("popular_threat_classification") or {}).get(
                "suggested_threat_label", ""
            ) or attrs.get("meaningful_name", "")
        counted = ("malicious", "suspicious", "harmless", "undetected")
        return VTResult(
            link=link,
            queried=True,
            found=True,
            malicious=int(stats.get("malicious", 0)),
            suspicious=int(stats.get("suspicious", 0)),
            total=sum(int(stats.get(k, 0)) for k in counted),
            label=str(label)[:80],
        )


def enrich(
    iocs: list[IOC],
    vt: VirusTotal,
    limit: int = 50,
    on_progress: Callable[[IOC], None] | None = None,
) -> str:
    """Look up indicators in place (malicious ones first, benign ones never).

    Returns a short note when the run had to stop early, otherwise "".
    """
    order = {Verdict.MALICIOUS: 0, Verdict.UNKNOWN: 1}
    wanted = sorted(
        (i for i in iocs if i.verdict in order), key=lambda i: order[i.verdict]
    )
    note = ""
    if len(wanted) > limit:
        note = f"{len(wanted) - limit} indicators not looked up (limit {limit})"
        wanted = wanted[:limit]
    for ioc in wanted:
        if on_progress:
            on_progress(ioc)
        try:
            ioc.vt = vt.lookup(ioc)
        except VTError as exc:
            return f"stopped early: {exc}"
    return note
