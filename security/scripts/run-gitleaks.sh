#!/usr/bin/env bash
set -u

PROJECT_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
cd "$PROJECT_ROOT"
mkdir -p reports/status
rm -f reports/gitleaks.json
gitleaks_image="${GITLEAKS_IMAGE:-ghcr.io/gitleaks/gitleaks:v8.30.1}"

set +e
docker run --rm \
  -e GIT_CONFIG_COUNT=1 \
  -e GIT_CONFIG_KEY_0=safe.directory \
  -e GIT_CONFIG_VALUE_0=/repo \
  -v "$PROJECT_ROOT:/repo" \
  -w /repo \
  "$gitleaks_image" \
  git --redact --report-format json \
  --report-path /repo/reports/gitleaks.json \
  --exit-code 1 /repo
tool_exit_code=$?
set -e

python security/write_status.py secret_detection "$tool_exit_code" \
  "Gitleaks concluiu com código $tool_exit_code"
exit 0
