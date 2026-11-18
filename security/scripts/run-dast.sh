#!/usr/bin/env bash
set -u

PROJECT_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
cd "$PROJECT_ROOT"
mkdir -p reports/status
chmod 0777 reports
rm -f \
  reports/zap.json \
  reports/zap.html \
  reports/zap.md \
  reports/zap-console.log \
  reports/dast-app.log \
  reports/dast-openapi.json

zap_image="${ZAP_IMAGE:-zaproxy/zap-stable:2.17.0}"
application_image="secure-notes-dast:${GITHUB_SHA:-local}"
container_name="secure-notes-dast"

cleanup() {
  if docker inspect "$container_name" >/dev/null 2>&1; then
    docker logs "$container_name" >reports/dast-app.log 2>&1 || true
  fi
  docker rm -f "$container_name" >/dev/null 2>&1 || true
}
trap cleanup EXIT
cleanup

set +e
docker build -t "$application_image" .
build_exit_code=$?
set -e
if [[ "$build_exit_code" -ne 0 ]]; then
  python security/write_status.py dast 3 \
    "Falha operacional ao construir a imagem da aplicação"
  exit 0
fi

set +e
docker run -d --name "$container_name" -p 8000:8000 \
  "$application_image" >/dev/null
start_exit_code=$?
set -e
if [[ "$start_exit_code" -ne 0 ]]; then
  python security/write_status.py dast 3 \
    "Falha operacional ao iniciar a aplicação"
  exit 0
fi

target="http://127.0.0.1:8000"
if [[ "${SIMULATE_DAST_FAILURE:-false}" == "true" ]]; then
  target="http://127.0.0.1:9999"
fi

set +e
curl --fail --silent --show-error \
  --retry 10 --retry-delay 1 --retry-connrefused --max-time 2 \
  "$target/health" >reports/dast-health.json
readiness_exit_code=$?
set -e
if [[ "$readiness_exit_code" -ne 0 ]]; then
  python security/write_status.py dast 3 \
    "Alvo DAST inacessível em $target; análise não foi considerada limpa"
  exit 0
fi

set +e
curl --fail --silent --show-error \
  "$target/openapi.json" >reports/dast-openapi.json
openapi_exit_code=$?
set -e
if [[ "$openapi_exit_code" -ne 0 ]]; then
  python security/write_status.py dast 3 \
    "A API respondeu ao health check, mas o OpenAPI não estava acessível em $target/openapi.json"
  exit 0
fi

set +e
docker run --rm \
  --network host \
  -v "$PROJECT_ROOT/reports:/zap/wrk:rw" \
  -v "$PROJECT_ROOT/security/zap-rules.conf:/zap/wrk/zap-rules.conf:ro" \
  "$zap_image" \
  zap-api-scan.py \
  -t "$target/openapi.json" \
  -f openapi \
  -c /zap/wrk/zap-rules.conf \
  -J zap.json -r zap.html -w zap.md -T 10 \
  2>&1 | tee reports/zap-console.log
tool_exit_code=${PIPESTATUS[0]}
set -e

python security/write_status.py dast "$tool_exit_code" \
  "OWASP ZAP alcançou $target/openapi.json e concluiu com código $tool_exit_code; consulte zap-console.log"
exit 0
