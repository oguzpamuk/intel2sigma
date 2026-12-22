import json
import zipfile

from typer.testing import CliRunner

from intel2sigma import batch
from intel2sigma.cli import app
from intel2sigma.config import Config


def test_read_sources(tmp_path):
    f = tmp_path / "urls.txt"
    f.write_text("# comment\n\nhttps://a.example/x\n  report.pdf  \nhttps://a.example/x\n")
    assert batch.read_sources(f) == ["https://a.example/x", "report.pdf"]


def test_ingest_only_batch_needs_no_key_and_survives_errors(sample_path, tmp_path, monkeypatch):
    monkeypatch.delenv("ANTHROPIC_API_KEY", raising=False)
    listing = tmp_path / "list.txt"
    listing.write_text(f"{sample_path}\n{tmp_path / 'missing.pdf'}\n")
    out = tmp_path / "out"
    result = CliRunner().invoke(app, ["batch", str(listing), "-o", str(out), "--ingest-only"])
    assert result.exit_code == 0, result.output
    assert "1 of 2 sources processed" in result.output

    items = json.loads((out / "summary.json").read_text())
    assert items[0]["words"] > 300 and items[0]["iocs"] > 5 and not items[0]["error"]
    assert "File not found" in items[1]["error"]
    names = zipfile.ZipFile(out / "diagnostics.zip").namelist()
    assert "summary.md" in names
    assert any(n.endswith("/source.txt") for n in names)
    assert any(n.endswith("/ingest.json") for n in names)


def test_full_batch_with_scripted_provider(provider, sample_path, tmp_path):
    item = batch.run_one(str(sample_path), tmp_path / "01-sample", Config(), provider)
    assert not item.error and item.valid == 7 and item.review == 1 and item.rejected == 1
    assert item.suggestions == 1 and item.cost_usd and item.cost_usd > 0
    paths = batch.write_summary([item], tmp_path, ingest_only=False)
    names = zipfile.ZipFile(paths["bundle"]).namelist()
    assert "01-sample/run.json" in names and "01-sample/source.txt" in names
    assert not any("credentials" in n for n in names)
