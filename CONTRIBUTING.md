# Contributing to intel2sigma

Thanks for your interest. Bug reports, reports that produce bad rules, and pull requests are all welcome.

## Development setup

```console
$ git clone https://github.com/YOUR_USERNAME/intel2sigma && cd intel2sigma
$ python3 -m venv .venv && source .venv/bin/activate
$ pip install -e ".[dev]"
$ pytest
```

The test suite uses a scripted LLM provider (`tests/conftest.py`). It never calls a real API and needs no key.

## Reporting a bad result

The most useful issue is a report the tool handled badly. Please include:

- the URL of the report (or the PDF, if it is public),
- `run.json` and `source.txt` from the output directory,
- what you expected instead.

`run.json` and `source.txt` contain the report text and the generated rules. They never contain your API key.

## Pull requests

- Keep changes focused; one topic per pull request.
- Add or update tests. New behavior in the pipeline should be covered by a scenario in `tests/conftest.py`.
- Run `pytest` before you push.
- Prompts live in `src/intel2sigma/prompts/` as Markdown. If you change one, describe in the pull request which reports you tried it on and what changed in the output.

## Adding an LLM provider

Subclass `LLMProvider`, implement `structured`, and register the class. See "Adding an LLM provider" in the README. Add the provider's environment variable name to `ENV_VARS` in `credentials.py`.

## Never commit secrets

Do not paste API keys into issues, pull requests, test files or commit messages. Use `intel2sigma auth login` locally.
