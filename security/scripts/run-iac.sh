#!/usr/bin/env bash
set -u

PROJECT_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
cd "$PROJECT_ROOT"
mkdir -p reports/status
rm -f reports/trivy-iac.json
trivy_image="${TRIVY_IMAGE:-aquasec/trivy:0.76.2}"

set +e
docker run --rm \
  -v "$PROJECT_ROOT:/workspace" \
  -w /workspace \
  "$trivy_image" \
  config --exit-code 0 --format json \
  --output /workspace/reports/trivy-iac.json \
  /workspace
tool_exit_code=$?
set -e

python security/write_status.py iac "$tool_exit_code" \
  "Trivy concluiu com código $tool_exit_code"
exit 0
