#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/../.." && pwd)"
OUT_DIR="${1:-${REPO_ROOT}/dist/offline-bundle}"

mkdir -p "${OUT_DIR}/deploy/nginx" "${OUT_DIR}/deploy/scripts"

cd "${REPO_ROOT}"
export DOCKER_DEFAULT_PLATFORM=linux/amd64

# Docker Compose v2/v5 的 build 子命令不支持 --platform；跨架构强制由 DOCKER_DEFAULT_PLATFORM 承担
docker compose -f docker-compose.prod.yml build
docker pull --platform linux/amd64 postgres:16.8-alpine
docker pull --platform linux/amd64 redis:7.4.3-alpine

docker save -o "${OUT_DIR}/weboperon-app.tar" weboperon-app:1.0.0
docker save -o "${OUT_DIR}/weboperon-browser-farm.tar" weboperon-browser-farm:1.0.0
docker save -o "${OUT_DIR}/weboperon-infra.tar" weboperon-nginx:1.0.0 postgres:16.8-alpine redis:7.4.3-alpine

cp docker-compose.prod.yml "${OUT_DIR}/docker-compose.prod.yml"
cp deploy/nginx/nginx.conf "${OUT_DIR}/deploy/nginx/nginx.conf"
cp deploy/.env.docker.example "${OUT_DIR}/deploy/.env.docker.example"
cp deploy/scripts/install_offline.sh "${OUT_DIR}/deploy/scripts/install_offline.sh"
chmod +x "${OUT_DIR}/deploy/scripts/install_offline.sh"

cd "${OUT_DIR}"
sha256sum \
  weboperon-app.tar \
  weboperon-browser-farm.tar \
  weboperon-infra.tar \
  docker-compose.prod.yml \
  deploy/nginx/nginx.conf \
  deploy/.env.docker.example \
  deploy/scripts/install_offline.sh > SHA256SUMS

echo "Offline bundle created at: ${OUT_DIR}"
