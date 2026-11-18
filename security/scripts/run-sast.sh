#!/usr/bin/env bash
set -u

PROJECT_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
cd "$PROJECT_ROOT"
mkdir -p reports/status
rm -f reports/semgrep.json
semgrep_image="${SEMGREP_IMAGE:-semgrep/semgrep:1.185.0}"

set +e
docker run --rm \
  -v "$PROJECT_ROOT:/src" \
  -w /src \
  "$semgrep_image" \
  semgrep scan \
  --config p/python \
  --config p/security-audit \
  --metrics off \
  --json \
  --output /src/reports/semgrep.json \
  app
tool_exit_code=$?
set -e

python security/write_status.py sast "$tool_exit_code" \
  "Semgrep concluiu com código $tool_exit_code"
exit 0
