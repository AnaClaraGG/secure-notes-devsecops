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
network_name="secure-notes-dast-network"

cleanup() {
  if docker inspect "$container_name" >/dev/null 2>&1; then
    docker logs "$container_name" >reports/dast-app.log 2>&1 || true
  fi
  docker rm -f "$container_name" >/dev/null 2>&1 || true
  docker network rm "$network_name" >/dev/null 2>&1 || true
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
docker network create "$network_name" >/dev/null
network_exit_code=$?
set -e
if [[ "$network_exit_code" -ne 0 ]]; then
  python security/write_status.py dast 3 \
    "Falha operacional ao criar a rede Docker do DAST"
  exit 0
fi

set +e
docker run -d --name "$container_name" --network "$network_name" \
  "$application_image" >/dev/null
start_exit_code=$?
set -e
if [[ "$start_exit_code" -ne 0 ]]; then
  python security/write_status.py dast 3 \
    "Falha operacional ao iniciar a aplicação"
  exit 0
fi

if [[ "${SIMULATE_DAST_FAILURE:-false}" == "true" ]]; then
  set +e
  curl --fail --silent --show-error --max-time 2 \
    "http://127.0.0.1:9999/health" >reports/dast-health.json
  readiness_exit_code=$?
  set -e
  python security/write_status.py dast 3 \
    "Simulação controlada: alvo DAST inacessível em http://127.0.0.1:9999; análise não foi considerada limpa"
  exit 0
fi

readiness_exit_code=1
for _attempt in $(seq 1 30); do
  if [[ "$(docker inspect --format '{{.State.Running}}' "$container_name" 2>/dev/null || true)" != "true" ]]; then
    docker logs "$container_name" >reports/dast-app.log 2>&1 || true
    python security/write_status.py dast 3 \
      "O container da aplicação encerrou antes do DAST; consulte dast-app.log"
    exit 0
  fi

  set +e
  docker exec "$container_name" python -c \
    "import urllib.request; print(urllib.request.urlopen('http://127.0.0.1:8000/health', timeout=2).read().decode())" \
    >reports/dast-health.json 2>/dev/null
  readiness_exit_code=$?
  set -e

  if [[ "$readiness_exit_code" -eq 0 ]]; then
    break
  fi
  sleep 1
done

if [[ "$readiness_exit_code" -ne 0 ]]; then
  docker logs "$container_name" >reports/dast-app.log 2>&1 || true
  python security/write_status.py dast 3 \
    "A aplicação não ficou pronta em 30 segundos; consulte dast-app.log"
  exit 0
fi

set +e
docker exec "$container_name" python -c \
  "import urllib.request; print(urllib.request.urlopen('http://127.0.0.1:8000/openapi.json', timeout=5).read().decode())" \
  >reports/dast-openapi.json 2>/dev/null
openapi_exit_code=$?
set -e
if [[ "$openapi_exit_code" -ne 0 ]]; then
  python security/write_status.py dast 3 \
    "A API respondeu ao health check, mas o OpenAPI não estava acessível"
  exit 0
fi

target="http://$container_name:8000"

set +e
docker run --rm \
  --network "$network_name" \
  -v "$PROJECT_ROOT/reports:/zap/wrk:rw" \
  -v "$PROJECT_ROOT/security/zap-rules.conf:/zap/wrk/zap-rules.conf:ro" \
  "$zap_image" \
  zap-api-scan.py \
  -t "$target/openapi.json" \
  -S -f openapi \
  -c /zap/wrk/zap-rules.conf \
  -J zap.json -r zap.html -w zap.md -T 10 \
  2>&1 | tee reports/zap-console.log
tool_exit_code=${PIPESTATUS[0]}
set -e

python security/write_status.py dast "$tool_exit_code" \
  "OWASP ZAP alcançou $target/openapi.json e concluiu com código $tool_exit_code; consulte zap-console.log"
exit 0
