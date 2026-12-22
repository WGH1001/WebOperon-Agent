#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/../.." && pwd)"

CREATE_ARCHIVE=0
OUT_DIR=""
while [ $# -gt 0 ]; do
  case "$1" in
    --archive|-a) CREATE_ARCHIVE=1; shift ;;
    -h|--help)
      echo "用法: $0 [输出目录] [--archive]"
      exit 0
      ;;
    *)
      if [ -z "${OUT_DIR}" ]; then
        OUT_DIR="$1"
      else
        echo "[X] 未知参数: $1（用法: $0 [输出目录] [--archive]）" >&2
        exit 1
      fi
      shift
      ;;
  esac
done

APP_VERSION="$(sed -n 's/^[[:space:]]*APP_VERSION[[:space:]]*=[[:space:]]*["'\'']\([^"'\'']*\)["'\''].*/\1/p' "${REPO_ROOT}/backend/version.py" | head -n1)"
[ -n "${APP_VERSION}" ] || { echo "[X] 无法从 backend/version.py 解析 APP_VERSION" >&2; exit 1; }

OUT_DIR="${OUT_DIR:-${REPO_ROOT}/dist/weboperon-deploy-${APP_VERSION}}"
echo "Building offline bundle for WebOperon APP_VERSION=${APP_VERSION} -> ${OUT_DIR}"

mkdir -p "${OUT_DIR}/deploy/nginx" "${OUT_DIR}/config"

cd "${REPO_ROOT}"
export DOCKER_DEFAULT_PLATFORM=linux/amd64

# Docker Compose v2/v5 的 build 子命令不支持 --platform；跨架构强制由 DOCKER_DEFAULT_PLATFORM 承担
docker compose -f docker-compose.prod.yml build
docker pull --platform linux/amd64 postgres:16.8-alpine
docker pull --platform linux/amd64 redis:7.4.3-alpine

docker save -o "${OUT_DIR}/weboperon-app.tar" "weboperon-app:${APP_VERSION}"
docker save -o "${OUT_DIR}/weboperon-browser-farm.tar" "weboperon-browser-farm:${APP_VERSION}"
docker save -o "${OUT_DIR}/weboperon-infra.tar" "weboperon-nginx:${APP_VERSION}" postgres:16.8-alpine redis:7.4.3-alpine

cp docker-compose.prod.yml "${OUT_DIR}/docker-compose.prod.yml"
cp deploy/nginx/nginx.conf "${OUT_DIR}/deploy/nginx/nginx.conf"
cp deploy/.env.docker.example "${OUT_DIR}/deploy/.env.docker.example"
cp install.sh "${OUT_DIR}/install.sh"
cp deploy/ctl.sh "${OUT_DIR}/ctl.sh"
chmod +x "${OUT_DIR}/install.sh" "${OUT_DIR}/ctl.sh"

for cfg in domain_allowlist.yaml models.yaml safety_policy.yaml tier_budgets.yaml; do
  cp "config/${cfg}" "${OUT_DIR}/config/${cfg}"
done

cd "${OUT_DIR}"
sha256sum \
  weboperon-app.tar \
  weboperon-browser-farm.tar \
  weboperon-infra.tar \
  docker-compose.prod.yml \
  deploy/nginx/nginx.conf \
  deploy/.env.docker.example \
  install.sh \
  ctl.sh \
  config/domain_allowlist.yaml \
  config/models.yaml \
  config/safety_policy.yaml \
  config/tier_budgets.yaml > SHA256SUMS

echo "Offline bundle created at: ${OUT_DIR}"

if [ "${CREATE_ARCHIVE}" -eq 1 ]; then
  ARCHIVE_PARENT="$(cd "$(dirname "${OUT_DIR}")" && pwd)"
  ARCHIVE_BASE="$(basename "${OUT_DIR}")"
  ARCHIVE_NAME="weboperon-deploy-${APP_VERSION}"
  ARCHIVE_PATH="${ARCHIVE_PARENT}/${ARCHIVE_NAME}.tar.gz"
  if [ "${ARCHIVE_BASE}" = "${ARCHIVE_NAME}" ]; then
    tar -czf "${ARCHIVE_PATH}" -C "${ARCHIVE_PARENT}" "${ARCHIVE_NAME}"
  else
    STAGE_DIR="$(mktemp -d)"
    trap 'rm -rf "${STAGE_DIR}"' EXIT
    cp -a "${OUT_DIR}" "${STAGE_DIR}/${ARCHIVE_NAME}"
    tar -czf "${ARCHIVE_PATH}" -C "${STAGE_DIR}" "${ARCHIVE_NAME}"
  fi
  echo "Offline archive created at: ${ARCHIVE_PATH}"
fi
