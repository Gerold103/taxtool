#!/bin/bash
# Everything a commit must pass: formatting, lint, types, tests.
set -euo pipefail
. "$(dirname "$(readlink -f "$0")")/tools/venv.sh"
cd "$TAXTOOL_ROOT"
ruff format --check src test
ruff check src test
mypy
pytest
# ruff bans shutil.rmtree and os.remove outside vault.removal, but cannot
# ban the Path methods; this does.
if grep -rn -E '\.(unlink|rmdir)\(' --include='*.py' src \
        | grep -v '^src/vault/removal.py:'; then
    echo "deletion outside vault.removal" >&2
    exit 1
fi
# Every tracked text file keeps to 80 columns; -I skips binary files.
if git grep -I -n -E '^.{81,}' -- .; then
    echo "lines over 80 columns" >&2
    exit 1
fi
