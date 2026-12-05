#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."
if [[ " $* " == *" --self-test "* ]]; then
    exec python3 scripts/audit_taxonomy.py "$@"
fi
VENV=".venv-audit"
if [[ ! -x "$VENV/bin/python" ]]; then
    python3 -m venv "$VENV"
fi
PY="$VENV/bin/python"
if ! "$PY" -c 'import rdflib, playwright, openpyxl' >/dev/null 2>&1; then
    "$PY" -m pip install -r scripts/requirements-audit.txt
fi
"$PY" -m playwright install chromium
"$PY" scripts/audit_taxonomy.py --self-test
exec "$PY" scripts/audit_taxonomy.py "$@"
