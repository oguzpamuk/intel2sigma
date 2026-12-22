# Changelog

## 0.5.1

- Secret check for `git commit` and `git push` (`.githooks`, `scripts/check-secrets.sh`), enabled by the install scripts.

## 0.5.0

Validated against SigmaHQ: the convention documents, 3,779 rules of the SigmaHQ repository, the official pySigma/SigmaHQ validators and the current MITRE ATT&CK data.

- Rules are checked with the official pySigma and SigmaHQ validators; convention issues go back to the model for repair.
- Tags follow the current ATT&CK version (v20.1): `attack.defense-evasion` no longer exists and is replaced through the technique's real tactics (`attack.stealth`, `attack.defense-impairment`); every tactic of a technique is added; retired technique IDs are dropped.
- Prompts corrected: log source and field lists (several combinations the prompt offered are not in the taxonomy), registry paths without hive names, `filter_main_*`/`filter_optional_*`, `|windash` and `|cidr`, title and level wording, false-positive wording, `cve.*` and `detection.emerging-threats` tags.
- Rule file names follow the SigmaHQ filename convention.
- Tests keep the prompts' claims and example rules checked against SigmaHQ's data.

## 0.4.0

- `--virustotal`: optional look-ups of hashes, domains, IP addresses and URLs, with detection counts and threat labels in the IOC list. The key is stored with `intel2sigma auth login --provider virustotal`.
- Every indicator in the IOC list links to its VirusTotal page, with or without look-ups.
- Removed the GitHub Actions workflow.

## 0.3.2

- Evidence matching ignores spacing differences (`a.dll, Export` in the report vs `a.dll,Export` in a rule), which wrongly dropped observables from wrapped command lines.
- Re-running into the same output folder no longer leaves rule files of the previous run behind.
- When a rule uses the same value in two spellings (`\\7z.exe` and `7z.exe`), both are listed in its provenance.
- Tags are ordered tactics first, then techniques.
- Found by replaying hand-written model answers for two published reports through the full pipeline.

## 0.3.1

- `intel2sigma batch`: run a list of reports, with an `--ingest-only` mode that needs no API key, a summary table and a `diagnostics.zip`.
- PDFs: running headers and footers are removed (a web page printed to PDF repeats a timestamp, title, URL and page counter on every page). The URL found there is used as the rule reference and to recognise the publisher's own domain.
- PDFs: an indicator wrapped at a hyphen across two lines is kept whole (`webb-institute[.]com` was read as `institute.com`).
- PDFs: the title is no longer taken from a print timestamp line.
- Defanged archive and script names such as `My22[.]zip` are no longer treated as domains.
- Found by running the non-AI stages on six published reports (Volexity, Trend Micro, Sygnia, Cisco Talos, Recorded Future, Check Point).

## 0.3.0

- Rules stay as narrow as the report by default. Values that are not in the report must be declared as a variant of a report value (allowed) or an extension (sent back for repair).
- Knowledge-based rules are opt-in with `--knowledge-rules`; without it such behaviors are listed as suggestions.
- `valid` again means "built on the report"; `enriched` is reserved for rules that add content the report does not mention.
- Reports and terminal show how many matched values of each rule come from the report.
- Fixed: list items that contain a nested list were dropped from the extracted text, and inline links were cut out of captions.

## 0.2.1

- `install.sh` (macOS, Linux) and `install.ps1` (Windows) set up a virtual environment and install the tool.

## 0.2.0

- `intel2sigma auth login/status/logout`: API keys are entered through a hidden prompt and stored in the OS credential store, with a private file as fallback.
- New `enriched` rule state: the model may add values from its own detection knowledge when it declares each one with a reason and, where known, a source.
- Behaviors a report only names (no literal observables) can now produce rules, always marked `enriched`.
- More robust article extraction for pages that split the article across containers; inline code stays inside its sentence.
- Technology names such as ASP.NET are no longer picked up as domains; benign values are listed separately and kept out of `iocs.csv`.
- `source.txt` is written with every run.
- Case variants of the same value are merged (Sigma matches case-insensitively).

## 0.1.0

- First version: ingest (URL, PDF, HTML, text), regex IOC extraction, AI behavior extraction and triage, AI rule generation with a validation and repair loop, template IOC rules, HTML and Markdown reports.
