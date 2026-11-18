#!/usr/bin/env bash
set -u

PROJECT_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
cd "$PROJECT_ROOT"
mkdir -p reports/status

set +e
python -m pytest --junitxml=reports/tests.xml
tool_exit_code=$?
set -e

python security/write_status.py tests "$tool_exit_code" \
  "pytest concluiu com código $tool_exit_code"
exit 0
