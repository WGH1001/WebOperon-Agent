#!/usr/bin/env bash
set -euo pipefail

if [[ "$(id -u)" -ne 0 ]]; then
  echo "ERROR: 请以 root 执行（sudo bash deploy/scripts/install_offline.sh），以便将 ./data 归属到容器 uid 10001。" >&2
  exit 1
fi

BUNDLE_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
cd "${BUNDLE_DIR}"

echo "[1/5] Verifying SHA256SUMS..."
sha256sum -c SHA256SUMS

echo "[2/5] Loading offline Docker image archives..."
for tar_file in weboperon-app.tar weboperon-browser-farm.tar weboperon-infra.tar; do
  echo "Loading ${tar_file}..."
  docker load -i "${tar_file}"
done

echo "[3/5] Validating runtime .env secrets..."
if [[ ! -f .env ]]; then
  echo "ERROR: .env missing. Copy deploy/.env.docker.example to .env and fill required secrets." >&2
  exit 1
fi

set -a
# shellcheck disable=SC1091
source .env
set +a

for key in POSTGRES_PASSWORD VAULT_MASTER_KEY JWT_SECRET_KEY APPROVAL_HMAC_SECRET; do
  val="${!key:-}"
  if [[ -z "${val}" ]]; then
    echo "ERROR: Required secret ${key} is empty in .env" >&2
    exit 1
  fi
done

if [[ "$POSTGRES_PASSWORD" == *"@"* || "$POSTGRES_PASSWORD" == *"#"* || "$POSTGRES_PASSWORD" == *"/"* || "$POSTGRES_PASSWORD" == *"?"* || "$POSTGRES_PASSWORD" == *":"* || "$POSTGRES_PASSWORD" =~ [[:space:]] ]]; then
  echo "ERROR: POSTGRES_PASSWORD 不得包含 @、#、/、?、: 或空白；请使用 hex 或 URL-safe Base64。" >&2
  exit 1
fi

case "${#VAULT_MASTER_KEY}" in
  43|44|64) ;;
  *)
    echo "ERROR: VAULT_MASTER_KEY 必须为 43/44 字符 URL-safe Base64 或 64 位 hex（32 字节）。" >&2
    exit 1
    ;;
esac

MAX_UPLOAD_FILE_MB="${MAX_UPLOAD_FILE_MB:-200}"
NGINX_CLIENT_MAX_BODY_MB="${NGINX_CLIENT_MAX_BODY_MB:-410}"
if ! [[ "$MAX_UPLOAD_FILE_MB" =~ ^[0-9]+$ && "$NGINX_CLIENT_MAX_BODY_MB" =~ ^[0-9]+$ ]]; then
  echo "ERROR: MAX_UPLOAD_FILE_MB / NGINX_CLIENT_MAX_BODY_MB 必须为整数。" >&2
  exit 1
fi
if (( NGINX_CLIENT_MAX_BODY_MB < MAX_UPLOAD_FILE_MB + 5 )); then
  echo "ERROR: NGINX_CLIENT_MAX_BODY_MB 必须 >= MAX_UPLOAD_FILE_MB + 5。" >&2
  exit 1
fi

mkdir -p data/audit_frames data/uploads data/distilled_scripts
chown -R 10001:10001 data

echo "[4/5] Starting five-container production stack..."
docker compose -f docker-compose.prod.yml up -d --no-build

echo "[5/5] Waiting for 5 containers healthy and /health 200 OK..."
NGINX_PORT="${NGINX_HTTP_PORT:-80}"
for i in $(seq 1 60); do
  unhealthy_count="$(docker compose -f docker-compose.prod.yml ps --format json | grep -c '"Health":"starting"\|"Health":"unhealthy"' || true)"
  if [[ "${unhealthy_count}" -eq 0 ]]; then
    if command -v curl >/dev/null 2>&1; then
      if curl -fsS "http://127.0.0.1:${NGINX_PORT}/health" >/dev/null; then
        echo "All 5 containers healthy and /health returned 200 OK."
        exit 0
      fi
    else
      echo "All 5 containers healthy."
      exit 0
    fi
  fi
  sleep 3
done

echo "ERROR: Timeout waiting for containers to become healthy." >&2
docker compose -f docker-compose.prod.yml ps >&2
exit 1
