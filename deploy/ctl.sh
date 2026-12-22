#!/usr/bin/env bash
# ==============================================================================
# 行者 · WebOperon 日常运维控制脚本（对齐 BidGuard-Agent/deploy/ctl.sh）
# 支持在源码仓库（./deploy/ctl.sh）与离线部署包根目录（./ctl.sh）直接调用。
# 用法：./ctl.sh {status|logs [服务名]|restart [服务名]|recreate [服务名]|up|down|backup|health}
# ==============================================================================
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
if [ -f "${SCRIPT_DIR}/docker-compose.prod.yml" ] || [ -f "${SCRIPT_DIR}/docker-compose.yml" ]; then
  REPO_ROOT="${SCRIPT_DIR}"
else
  REPO_ROOT="$(cd "${SCRIPT_DIR}/.." && pwd)"
fi
cd "${REPO_ROOT}"

if [ -f .env ]; then
  set -a
  # shellcheck disable=SC1091
  . ./.env
  set +a
fi

if [ -z "${COMPOSE_FILE:-}" ]; then
  if [ -f docker-compose.prod.yml ]; then
    COMPOSE_FILE="docker-compose.prod.yml"
  else
    COMPOSE_FILE="docker-compose.yml"
  fi
fi

compose() {
  docker compose -f "${COMPOSE_FILE}" "$@"
}

CMD="${1:-status}"
case "$CMD" in
  status)
    compose ps
    ;;
  logs)
    compose logs -f --tail=100 "${2:-app}"
    ;;
  restart)
    compose restart "${2:-app}"
    ;;
  recreate)
    compose up -d --force-recreate --no-build "${2:-app}"
    ;;
  up)
    compose up -d --no-build
    ;;
  down)
    compose down
    ;;
  backup)
    PG_USER="${POSTGRES_USER:-weboperon}"
    PG_DB="${POSTGRES_DB:-weboperon}"
    BK="backup_weboperon_$(date +%Y%m%d_%H%M%S).sql"
    compose exec -T postgres pg_dump -U "$PG_USER" "$PG_DB" > "$BK"
    echo "备份完成: $BK"
    echo "恢复命令: docker compose -f ${COMPOSE_FILE} exec -T postgres psql -U $PG_USER $PG_DB < $BK"
    ;;
  health)
    NGINX_PORT="${NGINX_HTTP_PORT:-8080}"
    compose ps
    if command -v curl >/dev/null 2>&1; then
      curl -fsS "http://127.0.0.1:${NGINX_PORT}/health"
      echo ""
    fi
    ;;
  *)
    echo "用法: ./ctl.sh {status|logs [postgres|redis|browser-farm|app|nginx]|restart [服务名]|recreate [服务名]|up|down|backup|health}"
    exit 1
    ;;
esac
