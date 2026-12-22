# Security policy

## Reporting a vulnerability

Please do not open a public issue for a security problem. Use GitHub's private vulnerability reporting for this repository (Security tab, "Report a vulnerability"). Include what you found, how to reproduce it, and the version you used.

## How intel2sigma handles your API key

- The key is entered through a hidden prompt (`intel2sigma auth login`) and stored in the operating system's credential store. On machines without one, it is stored in a file that only your user account can read.
- The key is never accepted as a command-line argument, never printed, never logged, and never written to `run.json` or any report.
- The `ANTHROPIC_API_KEY` environment variable is supported for CI and containers.

## Untrusted input

Threat intelligence reports are untrusted input. The tool treats them as data:

- Report text is passed to the model inside delimiters, with instructions not to follow anything written in it.
- The model's output is validated before it is written to disk, and rule metadata (`id`, `author`, `date`, `references`, `status`) is set by the tool.
- The HTML report escapes all report and model text.

A report can still influence which rules are written. Review generated rules before deploying them.

## What is sent to VirusTotal

Nothing, unless you pass `--virustotal`. Then the indicators found in the report (hashes, domains, IP addresses, URLs) are looked up by value. No files are uploaded.

## What is sent to the LLM provider

The extracted text of the report, the indicators found in it, and the prompts in `src/intel2sigma/prompts/`. Do not run the tool on confidential reports unless your agreement with the provider allows it.
