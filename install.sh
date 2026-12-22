#!/usr/bin/env bash
# intel2sigma installer for macOS and Linux.
# Creates a virtual environment in .venv and installs intel2sigma into it.
# Usage: ./install.sh        (run from the repository folder)

set -euo pipefail

cd "$(dirname "$0")"

if [ ! -f pyproject.toml ]; then
    echo "Error: run this script from the intel2sigma repository folder." >&2
    exit 1
fi

# Find a Python that is 3.11 or newer.
PYTHON=""
for candidate in python3.13 python3.12 python3.11 python3 python; do
    if command -v "$candidate" >/dev/null 2>&1 &&
        "$candidate" -c 'import sys; sys.exit(0 if sys.version_info >= (3, 11) else 1)' 2>/dev/null; then
        PYTHON="$candidate"
        break
    fi
done

if [ -z "$PYTHON" ]; then
    echo "Error: Python 3.11 or newer is required but was not found." >&2
    echo "Install it from https://www.python.org/downloads/ and run this script again." >&2
    exit 1
fi

echo "==> Using $("$PYTHON" --version) ($(command -v "$PYTHON"))"

if [ ! -d .venv ]; then
    echo "==> Creating virtual environment in .venv"
    if ! "$PYTHON" -m venv .venv; then
        echo "Error: could not create a virtual environment." >&2
        echo "On Debian/Ubuntu, install it with: sudo apt install python3-venv" >&2
        exit 1
    fi
else
    echo "==> Reusing existing virtual environment in .venv"
fi

echo "==> Installing intel2sigma and its dependencies (this can take a minute)"
.venv/bin/python -m pip install --quiet --upgrade pip
.venv/bin/python -m pip install --quiet -e .

# Turn on the secret check for commits and pushes when this is a git repository.
if git rev-parse --is-inside-work-tree >/dev/null 2>&1; then
    chmod +x .githooks/pre-commit .githooks/pre-push scripts/check-secrets.sh 2>/dev/null || true
    git config core.hooksPath .githooks
    echo "==> Secret check enabled for git commit and git push (.githooks)"
fi

echo "==> Installed: $(.venv/bin/intel2sigma --version)"
echo
echo "Next steps:"
echo "  1. Activate the environment:   source .venv/bin/activate"
echo "  2. Store your API key:         intel2sigma auth login"
echo "  3. Try the sample report:      intel2sigma generate examples/sample_report.md -o out/"
echo
echo "The API key is asked for with hidden input and kept in your system's credential store."
