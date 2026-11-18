#!/usr/bin/env bash
set -u

PROJECT_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
cd "$PROJECT_ROOT"
mkdir -p reports/status
rm -f reports/sca.json

set +e
python -m pip_audit \
  --requirement requirements.txt \
  --format json \
  --output reports/sca.json
tool_exit_code=$?
set -e

python security/write_status.py sca "$tool_exit_code" \
  "pip-audit concluiu com código $tool_exit_code"
exit 0
