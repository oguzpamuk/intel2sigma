#!/bin/sh
# Refuses to let API keys or credential files into the repository.
#
#   scripts/check-secrets.sh --staged   what is about to be committed (pre-commit hook)
#   scripts/check-secrets.sh --all      every tracked file (pre-push hook, or run by hand)
#
# It looks for Anthropic keys, for "key = <long value>" style assignments, and for
# files that usually hold credentials. Nothing is sent anywhere.

mode="${1:---staged}"
cd "$(git rev-parse --show-toplevel)" || exit 1

# 1) Things that look like a secret value.
patterns='sk-ant-[A-Za-z0-9_-]{20,}'
patterns="$patterns|(ANTHROPIC|VIRUSTOTAL|VT|OPENAI)_API_KEY[\"' ]*[:=][\"' ]*[A-Za-z0-9_-]{20,}"
patterns="$patterns|(api[_-]?key|apikey|x-apikey|secret|token|passw(or)?d)[\"' ]*[:=][\"' ]*[A-Za-z0-9_/+=-]{24,}"
patterns="$patterns|-----BEGIN [A-Z ]*PRIVATE KEY-----"

# 2) Files that should never be committed.
bad_names='(^|/)(\.env(\..*)?|credentials\.json|.*\.pem|.*\.key|id_rsa|id_ed25519)$'

if [ "$mode" = "--all" ]; then
    files=$(git ls-files)
    hits=$(git grep -nIiE -e "$patterns" -- . ':!scripts/check-secrets.sh' 2>/dev/null)
else
    files=$(git diff --cached --name-only --diff-filter=ACMR)
    hits=$(git diff --cached -U0 --diff-filter=ACMR -- . ':!scripts/check-secrets.sh' |
        grep -E '^(\+\+\+ |\+)' | grep -v '^+++ /dev/null' |
        awk '/^\+\+\+ /{file=substr($0,7); next} {print file": "substr($0,2)}' |
        grep -iE -e "$patterns")
fi

names=$(printf '%s\n' "$files" | grep -E "$bad_names")

if [ -z "$hits" ] && [ -z "$names" ]; then
    exit 0
fi

echo ""
echo "BLOCKED: this looks like a secret. Nothing was committed or pushed."
echo ""
if [ -n "$names" ]; then
    echo "Files that usually hold credentials:"
    printf '%s\n' "$names" | sed 's/^/  /'
    echo ""
fi
if [ -n "$hits" ]; then
    echo "Lines that look like a key (value hidden):"
    # Show where, never the value itself.
    printf '%s\n' "$hits" | sed -E 's/^([^:]+:[0-9]*:?).*/  \1 <hidden>/' | sort -u
    echo ""
fi
echo "What to do:"
echo "  - Remove the key from the file, or take the file out:  git restore --staged <file>"
echo "  - Store keys with:  intel2sigma auth login"
echo "  - If a real key was ever committed or pushed, revoke it and create a new one."
echo "  - False alarm? Commit with --no-verify to skip this check once."
exit 1
