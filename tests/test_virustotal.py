import base64
import csv

import httpx
import pytest
from typer.testing import CliRunner

from intel2sigma import credentials, pipeline
from intel2sigma.cli import app
from intel2sigma.config import Config
from intel2sigma.enrich.virustotal import VirusTotal, VTError, enrich, gui_link
from intel2sigma.models import IOC, IOCType, Verdict
from intel2sigma.report import write_outputs

SHA = "bf9c3218f5929dfeccbbdc0ef421282921d6cbc06f270209b9868fc73a080b8c"
URL = "https://evil.example/a/b?x=1"


def stats(mal, total=70, **attrs):
    body = {"data": {"id": "obj-id", "attributes": dict(
        last_analysis_stats={"malicious": mal, "suspicious": 1, "harmless": 3,
                             "undetected": total - mal - 4, "timeout": 2}, **attrs)}}
    return httpx.Response(200, json=body)


def client(handler, per_minute=4):
    sleeps, now = [], [0.0]

    def sleep(seconds):
        sleeps.append(seconds)
        now[0] += seconds

    vt = VirusTotal("test-key", per_minute=per_minute,
                    client=httpx.Client(transport=httpx.MockTransport(handler)),
                    sleep=sleep, clock=lambda: now[0])
    return vt, sleeps


def test_links_need_no_key():
    assert gui_link(IOC(type=IOCType.SHA256, value=SHA)).endswith(f"/gui/file/{SHA}")
    assert gui_link(IOC(type=IOCType.DOMAIN, value="evil.example")).endswith("/gui/domain/evil.example")
    assert gui_link(IOC(type=IOCType.IPV4, value="203.0.113.5")).endswith("/gui/ip-address/203.0.113.5")
    assert "/gui/search/" in gui_link(IOC(type=IOCType.URL, value=URL))


def test_lookup_endpoints_results_and_rate_limit():
    seen = []

    def handler(request):
        seen.append(request)
        path = request.url.path
        if path.endswith(SHA):
            return stats(52, popular_threat_classification={"suggested_threat_label": "trojan.darkme"})
        if "/domains/" in path:
            return httpx.Response(404, json={"error": {"code": "NotFoundError"}})
        if "/ip_addresses/" in path:
            return stats(0)
        return stats(7)

    vt, sleeps = client(handler)
    f = vt.lookup(IOC(type=IOCType.SHA256, value=SHA))
    assert (f.found, f.malicious, f.total, f.label) == (True, 52, 70, "trojan.darkme")
    assert f.summary == "52/70 detections (trojan.darkme)"
    d = vt.lookup(IOC(type=IOCType.DOMAIN, value="evil.example"))
    assert d.queried and not d.found and d.summary == "not found"
    ip = vt.lookup(IOC(type=IOCType.IPV4, value="203.0.113.5"))
    assert ip.summary == "0/70 detections"
    u = vt.lookup(IOC(type=IOCType.URL, value=URL))
    assert u.link.endswith("/gui/url/obj-id") and u.malicious == 7

    assert all(r.headers["x-apikey"] == "test-key" for r in seen)
    url_id = base64.urlsafe_b64encode(URL.encode()).decode().rstrip("=")
    assert seen[-1].url.path == f"/api/v3/urls/{url_id}"
    assert sleeps == [15.0, 15.0, 15.0]  # 4 requests per minute


def test_minute_limit_waits_once_then_gives_up():
    calls = []

    def handler(request):
        calls.append(1)
        return httpx.Response(429) if len(calls) == 1 else stats(3)

    vt, sleeps = client(handler)
    assert vt.lookup(IOC(type=IOCType.DOMAIN, value="evil.example")).malicious == 3
    assert 60 in sleeps

    vt, _ = client(lambda request: httpx.Response(429))
    with pytest.raises(VTError, match="quota"):
        vt.lookup(IOC(type=IOCType.DOMAIN, value="evil.example"))
    vt, _ = client(lambda request: httpx.Response(401))
    with pytest.raises(VTError, match="rejected"):
        vt.lookup(IOC(type=IOCType.DOMAIN, value="evil.example"))


def test_enrich_order_limit_and_early_stop():
    iocs = [
        IOC(type=IOCType.DOMAIN, value="unknown.example"),
        IOC(type=IOCType.DOMAIN, value="benign.example", verdict=Verdict.BENIGN),
        IOC(type=IOCType.DOMAIN, value="bad1.example", verdict=Verdict.MALICIOUS),
        IOC(type=IOCType.DOMAIN, value="bad2.example", verdict=Verdict.MALICIOUS),
    ]
    order = []
    vt, _ = client(lambda request: stats(1))
    note = enrich(iocs, vt, limit=2, on_progress=lambda i: order.append(i.value))
    assert order == ["bad1.example", "bad2.example"]
    assert "1 indicators not looked up" in note
    assert iocs[1].vt is None and iocs[0].vt is None  # benign never, unknown past the limit

    vt, _ = client(lambda request: httpx.Response(403))
    for i in iocs:
        i.vt = None
    assert "stopped early" in enrich(iocs, vt)
    assert all(i.vt is None for i in iocs)


def test_pipeline_adds_virustotal_to_reports(provider, sample_path, tmp_path):
    vt, _ = client(lambda request: stats(9) if "/files/" in request.url.path
                   else httpx.Response(404))
    cfg = Config(output_dir=tmp_path, virustotal=True, vt_max=5)
    res = pipeline.run(str(sample_path), cfg, provider, vt_client=vt)
    looked_up = [i for i in res.iocs if i.vt and i.vt.queried]
    assert len(looked_up) == 5 and all(i.verdict == Verdict.MALICIOUS for i in looked_up)

    paths = write_outputs(res, tmp_path)
    html = paths["report_html"].read_text()
    assert "9/70 detections" in html and "virustotal.com/gui/" in html
    assert "--virustotal" not in html  # the hint is only shown when no look-up was made
    rows = list(csv.DictReader(paths["iocs"].open()))
    assert all(r["virustotal_link"].startswith("https://www.virustotal.com/gui/") for r in rows)
    assert any(r["vt_malicious"] == "9" for r in rows)
    assert "| VirusTotal |" in paths["report_md"].read_text()


def test_links_are_in_the_ioc_list_even_without_lookups(provider, sample_path, tmp_path):
    res = pipeline.run(str(sample_path), Config(output_dir=tmp_path), provider)
    paths = write_outputs(res, tmp_path)
    assert "virustotal.com/gui/domain/cdn-lantern-update.com" in paths["report_html"].read_text()
    assert "--virustotal" in paths["report_html"].read_text()


def test_cli_requires_a_key_and_can_store_one(monkeypatch, tmp_path, sample_path):
    monkeypatch.delenv("VIRUSTOTAL_API_KEY", raising=False)
    monkeypatch.setenv("ANTHROPIC_API_KEY", "test-key-anthropic")
    monkeypatch.setenv("XDG_CONFIG_HOME", str(tmp_path))
    monkeypatch.setenv("APPDATA", str(tmp_path))
    monkeypatch.setattr(credentials, "_keyring", lambda: None)
    runner = CliRunner()
    out = runner.invoke(app, ["generate", str(sample_path), "-o", str(tmp_path / "o"), "--virustotal"])
    assert out.exit_code == 1 and "auth login --provider virustotal" in out.output
    credentials.store("virustotal", "test-key-vt-abcd")
    status = runner.invoke(app, ["auth", "status", "--provider", "virustotal"])
    assert status.exit_code == 0 and "…abcd" in status.output
