# 🎯 intel2sigma — Threat Intel to Sigma Rules with AI

**Point it at a threat intelligence report (web page or PDF). Get back a validated Sigma rule pack, with every decision explained.**

![Python](https://img.shields.io/badge/python-3.11%2B-blue)
![Sigma](https://img.shields.io/badge/Sigma-pySigma%20validated-orange)
![LLM](https://img.shields.io/badge/LLM-Claude%20%7C%20pluggable-8A2BE2)
![Platform](https://img.shields.io/badge/platform-CLI-lightgrey)
![License](https://img.shields.io/badge/license-MIT-green)
![Status](https://img.shields.io/badge/status-alpha-yellow)

`intel2sigma` reads a report, finds every behavior and indicator a detection could be built on, asks an AI model to write Sigma rules for the ones worth detecting, validates each rule, and writes a rule pack plus an HTML report that shows where every value in every rule came from.

![Terminal output](docs/screenshots/cli.png)

> The screenshots show the bundled fictional sample (`examples/sample_report.md`) rendered from the test fixtures, not live model output.

---

## 🏗 Architecture

```
            URL / PDF / HTML / text
                      │
        ┌─────────────▼─────────────┐
        │ 1. Ingest and parse       │  article text, tables, code
        └─────────────┬─────────────┘
        ┌─────────────▼─────────────┐
        │ 2. Scan for atomic IOCs   │  regex: hashes, IPs, domains, URLs
        └─────────────┬─────────────┘
        ┌─────────────▼─────────────┐
        │ 3. Extract and triage  AI │  behaviors + IOC verdicts, 1 call per chunk
        └──────┬─────────────┬──────┘
   sigma-worthy│             │malicious IOCs
        ┌──────▼──────┐  ┌───▼──────────────┐
        │ 4. Generate │  │ 5. IOC rules     │  templates, one rule per IOC type
        │    rule  AI │  └───┬──────────────┘
        └──────┬──────┘      │
        ┌──────▼──────┐      │
        │ 6. Validate │◄─┐   │
        └──────┬──────┘  │ repair, AI (max 2)
               ├─────────┘   │
        ┌──────▼─────────────▼──────┐
        │ 7. Rule pack and reports  │
        └───────────────────────────┘
```

| Stage | AI | What happens |
|---|---|---|
| Ingest and parse | – | HTML is reduced to the article text; PDFs are read page by page. |
| Scan for atomic IOCs | – | Hashes, IPs, domains and URLs are found with regexes. Defanged values (`hxxp://evil[.]com`) are handled. |
| Extract and triage | 🤖 1 call per chunk | The model lists attacker behaviors with log source, ATT&CK technique, quoted evidence and literal observables, and decides which deserve a rule. In the same call it labels each regex-found IOC as malicious, benign or unknown. |
| Generate | 🤖 1 call per behavior | One Sigma rule per selected behavior, returned as structured data and serialised to YAML by the tool. |
| IOC rules | – | One rule per IOC type, built from templates. Only IOCs labelled malicious are used. |
| Validate | – | Structure, condition/selection consistency, pySigma parse, taxonomy, evidence check, duplicate detection. |
| Repair | 🤖 only on failure | The validator's errors go back to the model, up to `--max-retries` times. |

---

## 🚀 Quick start

Requires Python 3.11+ and an Anthropic API key.

```console
$ git clone https://github.com/YOUR_USERNAME/intel2sigma && cd intel2sigma
$ ./install.sh                     # Windows (PowerShell): .\install.ps1
$ source .venv/bin/activate        # Windows: .venv\Scripts\Activate.ps1
$ intel2sigma auth login           # stores your key securely, see below
$ intel2sigma generate examples/sample_report.md -o out/ --show-rules
```

The install script checks for Python 3.11+, creates a virtual environment in `.venv` and installs intel2sigma into it. It is safe to run again after pulling updates.

<details>
<summary>Manual installation</summary>

```console
$ python3 -m venv .venv && source .venv/bin/activate      # Windows: .venv\Scripts\activate
$ pip install -e .
```

</details>

Then open `out/report.html`.

```console
$ intel2sigma generate https://example.com/blog/new-loader-campaign -o out/
$ intel2sigma generate ~/Downloads/report.pdf --author "Jane Doe"
$ intel2sigma generate report.pdf --model claude-sonnet-5-5
```

| Option | Default | Meaning |
|---|---|---|
| `-o, --output` | `intel2sigma-output` | Output directory |
| `-m, --model` | `claude-opus-5-5` | Model for all AI stages |
| `--extract-model`, `--generate-model` | | Per-stage model override |
| `-p, --provider` | `claude` | LLM provider |
| `--author` | `intel2sigma` | `author` field of the rules |
| `--max-retries` | `2` | Repair attempts per rule |
| `--no-ioc-rules` | | Skip the per-type IOC rules |
| `--include-unknown-iocs` | | Also use IOCs with an `unknown` verdict |
| `--knowledge-rules` | | Also write rules for behaviors the report only names (marked `enriched`) |
| `--virustotal`, `--vt` | | Look up indicators on VirusTotal (needs a VirusTotal key) |
| `--vt-max` | `50` | Most indicators to look up per report |
| `--vt-rate` | `4` | VirusTotal requests per minute |
| `-s, --show-rules` | | Print rules in the terminal |

---

## 🔎 VirusTotal enrichment (optional)

The verdict on an indicator (`malicious`, `benign`, `unknown`) reflects how the report presents it. To see what the rest of the world knows, add `--virustotal`:

```console
$ intel2sigma auth login --provider virustotal     # once; hidden input, stored in the OS credential store
$ intel2sigma generate report.pdf -o out/ --virustotal
```

- Hashes, domains, IP addresses and URLs marked `malicious` or `unknown` are looked up; `benign` values are not.
- The IOC list in `report.html`, `report.md` and `iocs.csv` gets a VirusTotal column with the detection count (for example `48/70 detections`), the threat label for files, and a link to the VirusTotal page.
- The link is in the IOC list even without `--virustotal`; only the counts need the API.
- VirusTotal results are shown next to the verdict. They do not change it and do not change which indicators go into rules.
- Only look-ups are made. Nothing is uploaded. A look-up does tell VirusTotal which indicators you are interested in.

The free VirusTotal API allows 4 requests per minute, so 20 indicators take about 5 minutes. `--vt-max` (default 50) limits the look-ups per report and `--vt-rate` sets the requests per minute if you have a higher quota.

---

## 🧪 Testing across several reports

`batch` runs a list of reports, keeps going when one fails, and bundles what is needed to debug a result.

```console
$ intel2sigma batch examples/test_urls.txt -o batch-out --ingest-only   # free: fetch, parse, scan for IOCs
$ intel2sigma batch examples/test_urls.txt -o batch-out                 # full run, uses the API
```

- `--ingest-only` needs no API key. Use it to check that a publisher's page layout is read completely: the summary shows the word count and which extractor was used, and flags pages that look cut off.
- Each report gets its own folder. `summary.md` has one line per report.
- `diagnostics.zip` holds the extracted text and the run record of every report (never your API key). Attach it to an issue when a result looks wrong.

The list file has one URL or file path per line; lines starting with `#` are comments.

---

## 🔑 API key

Your key never goes on the command line, into the repository, or into a dotfile you might commit.

```console
$ intel2sigma auth login      # hidden prompt; the key is checked, then stored
$ intel2sigma auth status     # shows where the key comes from, masked: …a1b2
$ intel2sigma auth logout     # deletes it
```

`auth login` reads the key with hidden input (nothing is echoed and nothing lands in your shell history) and stores it in your operating system's credential store:

| OS | Where the key is kept |
|---|---|
| macOS | Keychain |
| Windows | Credential Manager |
| Linux (desktop) | Secret Service (GNOME Keyring) or KWallet |
| Linux (headless) | `~/.config/intel2sigma/credentials.json`, created with owner-only permissions (`600`) |

The key is looked up in this order:

1. `ANTHROPIC_API_KEY` environment variable. Meant for CI and containers, where it is injected from a secret store. If set, it wins.
2. The OS credential store.
3. The private fallback file.

Why not just `export ANTHROPIC_API_KEY=...`? Typed that way, the key is saved in your shell history in plain text, and it often ends up in `.bashrc`/`.zshrc` or a `.env` file that gets committed by accident.

`intel2sigma` never prints or logs the key, and it is not written to `run.json` or any report.

### Keeping keys out of git

The repository ships a secret check that runs on every `git commit` and `git push` and blocks:

- Anthropic keys and `key = <long value>` style assignments (API keys, tokens, passwords, private keys),
- files that usually hold credentials (`.env`, `credentials.json`, `*.pem`, `*.key`).

`./install.sh` turns it on. To turn it on by hand, or to scan the whole repository:

```console
$ git config core.hooksPath .githooks
$ scripts/check-secrets.sh --all
```

The check never prints the value it found. It is a safety net, not a guarantee: a key in an unusual format can slip through, so keep keys in the credential store and out of project files.

---

## 📊 Example output

```
out/
├── rules/
│   ├── behavior/      one .yml per behavior rule
│   └── ioc/           one .yml per IOC type
├── rejected/          rules that failed validation, with the errors as comments
├── report.html        self-contained report (light and dark mode)
├── report.md          the same report in Markdown
├── iocs.csv           indicators (malicious and unknown) with verdict, VirusTotal link and context
├── source.txt         the exact text the model saw
└── run.json           machine-readable record of the whole run
```

![HTML report](docs/screenshots/report.png)

A generated rule file:

```yaml
# intel2sigma: some values below are not in the source report.
#  - Added from model knowledge: Set-MpPreference
#    Reason: Set-MpPreference accepts the same ExclusionPath parameter.
title: Defender Exclusion Added For LanternSvc Directory
id: 7c1d2a0e-5b0f-4d57-9a54-0d3d0c6f6b11
status: experimental
description: Detects a Microsoft Defender exclusion being added for the loader's working directory.
author: intel2sigma
date: 2026-12-20
tags:
    - attack.t1562.001
logsource:
    category: process_creation
    product: windows
detection:
    selection:
        CommandLine|contains|all:
            - Add-MpPreference
            - ExclusionPath
        CommandLine|contains:
            - \ProgramData\LanternSvc
            - Set-MpPreference
    condition: selection
falsepositives:
    - Unlikely
level: high
```

---

## 🚦 Rule states

Every rule ends up in one of four states:

| State | Meaning |
|---|---|
| ✅ `valid` | Passed every check and is built on values from the report. It may add **variants**: other spellings or encodings of a report value, such as the `OriginalFileName` of a binary the report names. Each variant is listed with the report text it derives from. |
| 💡 `enriched` | Adds detection content the report does not mention, from the model's own knowledge. Only produced with `--knowledge-rules`, or when the model keeps such content after being asked to remove it. Each added value is listed with the model's reason and, where given, its source. |
| ⚠️ `review` | Valid Sigma, but contains values that are neither in the report nor explained by the model. |
| ❌ `rejected` | Failed validation after all retries, or has no value that is in the report or explained. Saved to `rejected/`. |

By default every rule stays as narrow as the report. If the report says `w3wp.exe` spawning `cmd.exe`, the rule matches that, not every process a web shell might start. The report and the terminal show, per rule, how many matched values come from the report (for example `4/5`).

### Knowledge-based rules

Some reports name a technique without giving anything to match on ("deployed web shells"). These are listed as **knowledge-based suggestions** and are not turned into rules by default. Run with `--knowledge-rules` to have the model write its standard detection for each; those rules are marked `enriched`.

Sources named for `enriched` values are stated by the model and are **not verified**. Treat them as a pointer for your own check.

---

## 🛡 Guardrails against hallucination

| Guardrail | How it works |
|---|---|
| Observable grounding | Observables the model reports are dropped unless they appear verbatim in the report. |
| Evidence check | Every value in a rule's `detection` block is checked against the report text. A value that is not there must be declared by the model as a variant of a report value or as an extension; otherwise the rule is sent back for repair. |
| Variant check | A declared variant must name the report text it derives from, and that text must really be in the report. If it is not, the value counts as an extension. |
| Narrow by default | Report-based rules may not contain extensions. A rule that widens itself is sent back with the instruction to stay within the report. |
| Knowledge rules are opt-in | Behaviors without literal observables are only suggested unless `--knowledge-rules` is given; such rules are always `enriched`, never `valid`. |
| IOC allow-list | The model can only label IOCs the regex extractor found. It cannot add indicators. |
| SigmaHQ conventions | Every rule is run through the official pySigma and SigmaHQ validators (the checks SigmaHQ applies to its own repository): title case and length, description, false-positive wording, field names that exist for the log source, modifier use, condition form. Issues are sent back to the model for repair; what remains is listed as a warning. |
| ATT&CK tags | Technique IDs are checked against bundled MITRE ATT&CK data (v20.1). Retired IDs and tactic names are dropped, and every tactic of each technique is added, as SigmaHQ requires. No download at run time; `scripts/update_attack_data.py` refreshes the bundle. |
| Tool-owned metadata | `id`, `status`, `author`, `date` and `references` are set by the tool, never by the model. |
| Prompt-injection hygiene | The report is passed as data; the prompts tell the model not to follow instructions found inside it. |
| Benign values | References and legitimate services are kept out of `iocs.csv` and out of every rule, and listed separately as excluded values. |

---

## 💰 Cost

The terminal summary and the report show real token usage and cost for every run.

| Report | Typical cost with `claude-opus-5-5` |
|---|---|
| Blog post (~3,000 words, ~8 behaviors) | about $0.20 |
| 20-page PDF (~15 behaviors) | about $0.40 |

These are estimates. System prompts are cached between calls. Prices live in `src/intel2sigma/llm/pricing.py`; update them when your provider changes theirs.

---

## 🔌 Adding an LLM provider

Providers implement one method:

```python
from intel2sigma.llm import LLMProvider, LLMResponse, LLMUsage, register_provider

class MyProvider(LLMProvider):
    name = "myprovider"

    def structured(self, *, system, user, tool_name, tool_description, schema,
                   max_tokens=4096, model=None) -> LLMResponse:
        data = ...  # call your model and return a dict that matches `schema`
        return LLMResponse(data=data, usage=LLMUsage(input_tokens=..., output_tokens=...),
                           model=model or self.model)

register_provider("myprovider", MyProvider)
```

Run with `--provider myprovider --model <model-name>`. `intel2sigma auth login --provider myprovider` stores its key; the environment variable is `MYPROVIDER_API_KEY`.

---

## 📁 Repository layout

```
intel2sigma/
├── src/intel2sigma/
│   ├── cli.py            typer CLI (generate, batch, auth, providers)
│   ├── batch.py          multi-report runs and diagnostics bundle
│   ├── pipeline.py       orchestration
│   ├── credentials.py    API key storage
│   ├── ingest/           URL, PDF and file loading
│   ├── extract/          regex IOC extraction, AI behavior extraction
│   ├── generate/         IOC rule templates, AI rule generation with repair loop
│   ├── enrich/           optional VirusTotal look-ups
│   ├── validate/         deterministic rule validation
│   ├── llm/              provider interface, Claude provider, pricing
│   ├── prompts/          system prompts (plain Markdown, easy to edit)
│   ├── data/             bundled ATT&CK technique-to-tactic mapping
│   └── report/           terminal output, HTML and Markdown reports
├── tests/                pytest suite with a scripted provider (no API calls)
├── examples/             a fictional sample report
└── docs/screenshots/
```

---

## 🗺 Roadmap

- Evaluation set: public reports that already have SigmaHQ rules, to measure quality
- Testing rules against sample logs
- Query conversion (Splunk, KQL, Elastic) through pySigma backends
- Configurable log sources for IOC rules (Linux, firewall, EDR)
- More providers, including local models
- PyPI package and Docker image

---

## 🛡 Disclaimer

Rules are written by an AI model and marked `experimental`. They are a starting point for a detection engineer, not a finished product. Review every rule and test it against your own telemetry before deploying it. `enriched` and `review` rules need particular attention.

---

## 🤝 Contributing

Issues and pull requests are welcome. See [CONTRIBUTING.md](CONTRIBUTING.md). To report a security problem, see [SECURITY.md](SECURITY.md).

```console
$ pip install -e ".[dev]"
$ pytest
```

The tests use a scripted provider and never call a real API.

---

## 📄 License

[MIT](LICENSE)
