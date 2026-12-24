#!/usr/bin/env bash
# ==============================================================================
# 行者 · WebOperon 一键安装脚本（对齐 BidGuard-Agent ./install.sh 风格）
#
# 支持两种目录：
#   1) 离线部署包（根目录有 images/*.tar.gz 或 *.tar）：加载离线镜像后启动；
#   2) 源码仓库（根目录有 Dockerfile、没有 images/）：docker compose --build 启动。
#
# 首次运行会自动：
#   - 生成 .env（数据库口令、VAULT_MASTER_KEY、JWT_SECRET_KEY、APPROVAL_HMAC_SECRET、CORS）；
#   - 初始账号密码优先使用 .env 的 ADMIN_INITIAL_PASSWORD（兼容旧键 DEMO_LOGIN_PASSWORD）；
#     缺失或少于 8 位时自动生成 16 位随机密码并写回 .env；
#   - 默认 SHOW_DEMO_LOGIN=1（内网开箱即用快捷登录卡片，与 MODEL_ENV=prod 解耦）；
#     正式生产请传 --prod（置 SHOW_DEMO_LOGIN=0，仅保留账号密码登录）；
#   - 创建/核对初始账号 admin1（ADMIN）与 op1（USER）。
#
# 用法（Debian 12 root 下直接执行，无需 sudo）：
#   ./install.sh                    # 默认 Web 端口 80，显示快捷登录卡片
#   ./install.sh --port 8090        # 80 被占用时
#   ./install.sh --prod             # 生产安全态：关闭快捷登录卡片（SHOW_DEMO_LOGIN=0）
#   ./install.sh --reset-password   # 按 .env 的 ADMIN_INITIAL_PASSWORD 重置 admin1/op1 密码
#   ./install.sh --prepare-only     # 只生成/检查 .env，不加载镜像、不启动
#   ./install.sh --skip-checksum    # 离线包只替换了 install.sh 时跳过 SHA256SUMS
#   ./install.sh --skip-load        # 已加载过镜像时跳过 docker load
# ==============================================================================
set -euo pipefail
cd "$(dirname "$0")"

APP_VERSION="1.1.0"

PORT="80"
PORT_SET=0
PROD_MODE=0
RESET_PW=0
PREPARE_ONLY=0
SKIP_CHECKSUM=0
SKIP_LOAD=0
while [ $# -gt 0 ]; do
  case "$1" in
    --port) PORT="${2:?--port 需要端口号}"; PORT_SET=1; shift 2 ;;
    --port=*) PORT="${1#--port=}"; PORT_SET=1; shift ;;
    --prod) PROD_MODE=1; shift ;;
    --reset-password) RESET_PW=1; shift ;;
    --prepare-only) PREPARE_ONLY=1; shift ;;
    --skip-checksum) SKIP_CHECKSUM=1; shift ;;
    --skip-load) SKIP_LOAD=1; shift ;;
    -h|--help)
      echo "用法: ./install.sh [--port <端口>] [--prod] [--reset-password] [--prepare-only] [--skip-checksum] [--skip-load]"
      exit 0
      ;;
    *) echo "[X] 未知参数: $1（支持 --port / --prod / --reset-password / --prepare-only / --skip-checksum / --skip-load）"; exit 1 ;;
  esac
done

if [ "$(id -u)" -ne 0 ]; then
  echo "[X] 请切换到 root 执行（su - 或在拥有权限的终端直接运行 ./install.sh），以便设置 data/app-data/ 目录权限（uid 10001）。"
  exit 1
fi
command -v docker >/dev/null 2>&1 || { echo "[X] 未检测到 docker，请先安装 Docker Engine >= 24"; exit 1; }
docker compose version >/dev/null 2>&1 || { echo "[X] 未检测到 docker compose 插件"; exit 1; }
command -v openssl >/dev/null 2>&1 || { echo "[X] 未检测到 openssl，无法生成随机密钥"; exit 1; }
command -v curl >/dev/null 2>&1 || { echo "[X] 未检测到 curl，无法做健康探针"; exit 1; }

OFFLINE=0
FLAT_IMAGES=0
if [ -d images ] && compgen -G "images/*.tar.gz" >/dev/null 2>&1; then
  OFFLINE=1
elif compgen -G "*.tar" >/dev/null 2>&1; then
  OFFLINE=1
  FLAT_IMAGES=1
fi

get_env() {
  awk -F= -v key="$1" '
    $1 == key {
      sub(/^[^=]*=/, "", $0)
      if (length($0) > 0) v = $0
    }
    END { print v }
  ' .env 2>/dev/null || true
}

set_env() {
  local key="$1"
  local val="$2"
  if grep -q "^${key}=" .env; then
    sed -i "s|^${key}=.*|${key}=${val}|" .env
  else
    echo "${key}=${val}" >> .env
  fi
}

strip_quotes() {
  local v="$1"
  v="${v%\"}"; v="${v#\"}"
  v="${v%\'}"; v="${v#\'}"
  printf '%s' "$v"
}

SERVER_IP="$(hostname -I 2>/dev/null | awk '{print $1}' || true)"

echo "[1/6] 准备 .env..."
if [ ! -f .env ]; then
  cp deploy/.env.docker.example .env

  DB_PW="$(openssl rand -hex 24)"
  VAULT_KEY="$(openssl rand -hex 32)"
  JWT_KEY="$(openssl rand -hex 32)"
  APPROVAL_KEY="$(openssl rand -hex 32)"

  set_env POSTGRES_PASSWORD "$DB_PW"
  set_env VAULT_MASTER_KEY "$VAULT_KEY"
  set_env JWT_SECRET_KEY "$JWT_KEY"
  set_env APPROVAL_HMAC_SECRET "$APPROVAL_KEY"
  set_env NGINX_HTTP_PORT "$PORT"
  grep -q '^COMPOSE_PROJECT_NAME=' .env || echo 'COMPOSE_PROJECT_NAME=weboperon' >> .env

  if [ -n "${SERVER_IP}" ]; then
    if [ "$PORT" = "80" ]; then
      ORIGIN="http://${SERVER_IP}"
    else
      ORIGIN="http://${SERVER_IP}:${PORT}"
    fi
    set_env CORS_ALLOWED_ORIGINS "$ORIGIN"
  fi
  chmod 600 .env
  echo "      已生成 .env（数据库口令与三大密钥均为随机值）。"
else
  echo "      检测到已有 .env，沿用现有配置。"
  if [ "$PORT_SET" -eq 1 ]; then
    set_env NGINX_HTTP_PORT "$PORT"
    if [ -n "${SERVER_IP}" ]; then
      if [ "$PORT" = "80" ]; then
        set_env CORS_ALLOWED_ORIGINS "http://${SERVER_IP}"
      else
        set_env CORS_ALLOWED_ORIGINS "http://${SERVER_IP}:${PORT}"
      fi
    fi
    echo "      已按 --port 更新 NGINX_HTTP_PORT=${PORT} 与 CORS_ALLOWED_ORIGINS。"
  fi
fi

# 快捷登录卡片开关：--prod 强制置 0；否则保持 .env 既有值（缺省 1，与 BidGuard 一致）
if [ "$PROD_MODE" -eq 1 ]; then
  set_env SHOW_DEMO_LOGIN "0"
  if grep -q '^DEMO_LOGIN_ENABLED=' .env; then
    set_env DEMO_LOGIN_ENABLED "0"
  fi
  echo "      已按 --prod 关闭登录页快捷卡片（SHOW_DEMO_LOGIN=0）。"
else
  CUR_SHOW="$(strip_quotes "$(get_env SHOW_DEMO_LOGIN)")"
  CUR_LEGACY_SHOW="$(strip_quotes "$(get_env DEMO_LOGIN_ENABLED)")"
  if [ -z "$CUR_SHOW" ] && [ -z "$CUR_LEGACY_SHOW" ]; then
    set_env SHOW_DEMO_LOGIN "1"
  fi
fi

# 初始账号密码：优先 ADMIN_INITIAL_PASSWORD（兼容旧键 DEMO_LOGIN_PASSWORD）；不足 8 位则生成并写回
INIT_PW="$(strip_quotes "$(get_env ADMIN_INITIAL_PASSWORD)")"
LEGACY_PW="$(strip_quotes "$(get_env DEMO_LOGIN_PASSWORD)")"
if [ "${#INIT_PW}" -lt 8 ] && [ "${#LEGACY_PW}" -ge 8 ]; then
  INIT_PW="$LEGACY_PW"
  set_env ADMIN_INITIAL_PASSWORD "$INIT_PW"
elif [ "${#INIT_PW}" -lt 8 ]; then
  INIT_PW="$(openssl rand -hex 8)"
  set_env ADMIN_INITIAL_PASSWORD "$INIT_PW"
  echo "      原 ADMIN_INITIAL_PASSWORD 缺失或少于 8 位，已生成新的 16 位初始密码并写入 .env。"
fi

echo "[2/6] 检查必填密钥与上传上限..."
for key in POSTGRES_PASSWORD VAULT_MASTER_KEY JWT_SECRET_KEY APPROVAL_HMAC_SECRET; do
  val="$(strip_quotes "$(get_env "$key")")"
  [ -n "$val" ] || { echo "[X] .env 缺少必填项 ${key}"; exit 1; }
done

POSTGRES_PASSWORD_VAL="$(strip_quotes "$(get_env POSTGRES_PASSWORD)")"
case "$POSTGRES_PASSWORD_VAL" in
  *@*|*#*|*/*|*\?*|*:*|*" "*|*"	"*)
    echo "[X] POSTGRES_PASSWORD 不得包含 @、#、/、?、: 或空白；请使用 hex/URL-safe Base64"; exit 1 ;;
esac

VAULT_KEY_VAL="$(strip_quotes "$(get_env VAULT_MASTER_KEY)")"
case "${#VAULT_KEY_VAL}" in
  43|44|64) ;;
  *) echo "[X] VAULT_MASTER_KEY 必须为 43/44 字符 URL-safe Base64 或 64 位 hex（32 字节）"; exit 1 ;;
esac

MAX_UPLOAD_FILE_MB="$(get_env MAX_UPLOAD_FILE_MB)"
MAX_UPLOAD_FILE_MB="${MAX_UPLOAD_FILE_MB:-200}"
NGINX_CLIENT_MAX_BODY_MB="$(get_env NGINX_CLIENT_MAX_BODY_MB)"
NGINX_CLIENT_MAX_BODY_MB="${NGINX_CLIENT_MAX_BODY_MB:-410}"
case "$MAX_UPLOAD_FILE_MB$NGINX_CLIENT_MAX_BODY_MB" in
  *[!0-9]*) echo "[X] MAX_UPLOAD_FILE_MB / NGINX_CLIENT_MAX_BODY_MB 必须为整数"; exit 1 ;;
esac
if [ "$NGINX_CLIENT_MAX_BODY_MB" -lt $((MAX_UPLOAD_FILE_MB + 5)) ]; then
  echo "[X] NGINX_CLIENT_MAX_BODY_MB 必须 >= MAX_UPLOAD_FILE_MB + 5"; exit 1
fi

if [ "$PREPARE_ONLY" -eq 1 ]; then
  echo "[2/6] --prepare-only：已生成/检查 .env，未加载镜像、未启动容器。"
  exit 0
fi

echo "[3/6] 准备数据目录..."
mkdir -p data/pgdata data/redis-data data/app-data/audit_frames data/app-data/uploads data/app-data/distilled_scripts
# 仅对 data/app-data 设置 uid 10001；严禁对 data/pgdata 执行 chown 10001（避免破坏 postgres uid 70 权限）
chown -R 10001:10001 data/app-data 2>/dev/null || true

echo "[4/6] 启动镜像..."
if [ "$OFFLINE" -eq 1 ]; then
  if [ "$SKIP_CHECKSUM" -eq 0 ]; then
    [ -f SHA256SUMS ] || { echo "[X] 缺少 SHA256SUMS（如只替换了 install.sh，可加 --skip-checksum）"; exit 1; }
    sha256sum -c SHA256SUMS
  else
    echo "      已跳过 SHA256SUMS 校验（--skip-checksum）。"
  fi
  if [ "$SKIP_LOAD" -eq 0 ]; then
    if [ "$FLAT_IMAGES" -eq 1 ]; then
      for img in *.tar; do
        [ -e "$img" ] || continue
        echo "      -> $img"
        docker load -i "$img"
      done
    else
      for img in images/*.tar.gz; do
        echo "      -> $img"
        gzip -dc "$img" | docker load
      done
    fi
  else
    echo "      已跳过镜像加载（--skip-load）。"
  fi
  docker compose -f docker-compose.prod.yml up -d --no-build
else
  echo "      源码模式：docker compose --build（首次会构建镜像，耗时较长）。"
  docker compose -f docker-compose.prod.yml up -d --build
fi

echo "[5/6] 等待 /health 返回 200（最多 180 秒）..."
EFF_PORT="$(get_env NGINX_HTTP_PORT)"
EFF_PORT="${EFF_PORT:-80}"
READY=0
HEALTH_BODY=""
for _ in $(seq 1 60); do
  if HEALTH_BODY="$(curl -fsS "http://127.0.0.1:${EFF_PORT}/health" 2>/dev/null)"; then
    READY=1
    break
  fi
  sleep 3
done
if [ "$READY" -ne 1 ]; then
  echo "[X] 健康探针超时，请排查：docker compose -f docker-compose.prod.yml ps / logs app nginx postgres browser-farm"
  exit 1
fi
HEALTH_VER="$(printf '%s' "$HEALTH_BODY" | sed -n 's/.*"version"[[:space:]]*:[[:space:]]*"\([^"]*\)".*/\1/p' | head -n1)"
echo "      /health 探针通过：version=${HEALTH_VER:-unknown}（期望 ${APP_VERSION}）"
if [ -n "$HEALTH_VER" ] && [ "$HEALTH_VER" != "$APP_VERSION" ]; then
  echo "      [!] 警告：运行中版本（${HEALTH_VER}）与安装脚本版本（${APP_VERSION}）不一致，请检查已加载镜像与 docker-compose.prod.yml。"
fi

echo "[6/6] 初始化账号 admin1 / op1..."
SEED_ARGS=()
if [ "$RESET_PW" -eq 1 ]; then
  SEED_ARGS+=(--reset)
fi
SEED_TENANT="$(strip_quotes "$(get_env DEMO_LOGIN_TENANT_ID)")"
SEED_TENANT="${SEED_TENANT:-tenant_a}"
SEED_OUT="$(docker compose -f docker-compose.prod.yml exec -T \
  -e DEMO_LOGIN_TENANT_ID="$SEED_TENANT" \
  -e ADMIN_INITIAL_PASSWORD="$INIT_PW" \
  app python scripts/seed_dev_accounts.py "${SEED_ARGS[@]}" 2>&1)" || {
    echo "$SEED_OUT"
    echo "[X] 初始账号初始化失败，请检查上面的输出。"
    exit 1
  }
echo "$SEED_OUT"

SHOW_HOST="${SERVER_IP:-<服务器IP>}"
if [ "$EFF_PORT" = "80" ]; then
  URL="http://${SHOW_HOST}"
else
  URL="http://${SHOW_HOST}:${EFF_PORT}"
fi
EFF_SHOW_CARDS="$(strip_quotes "$(get_env DEMO_LOGIN_ENABLED)")"
if [ -z "$EFF_SHOW_CARDS" ]; then
  EFF_SHOW_CARDS="$(strip_quotes "$(get_env SHOW_DEMO_LOGIN)")"
fi
echo ""
echo "======================================================"
echo "  行者 · WebOperon V${APP_VERSION} 部署完成"
echo "  运行版本: ${HEALTH_VER:-unknown}（期望 ${APP_VERSION}）"
echo "  浏览器访问: ${URL}"
echo "  初始账号: admin1（管理员） / op1（普通用户），租户: ${SEED_TENANT}"
echo "  快捷登录卡片: SHOW_DEMO_LOGIN=${EFF_SHOW_CARDS:-0}（改 .env 后执行 ./ctl.sh recreate app 即切换）"
if echo "$SEED_OUT" | grep -qE '^(created|reset) '; then
  echo "  初始密码: ${INIT_PW}"
else
  echo "  账号已存在，密码保持原值；如需按 .env 重置密码，先编辑 .env 中的 ADMIN_INITIAL_PASSWORD 后执行："
  echo "    ./install.sh --reset-password --skip-checksum --skip-load"
fi
echo "  常用运维: ./ctl.sh status | logs | restart | recreate | backup"
echo "======================================================"
