#!/usr/bin/env bash
# ==============================================================================
# 行者 · WebOperon V1.0.0（W30）一键安装脚本
#
# 支持两种目录：
#   1) 离线部署包（根目录有 images/*.tar.gz）：加载离线镜像后启动；
#   2) 源码仓库（根目录有 Dockerfile、没有 images/）：docker compose --build 启动。
#
# 首次运行会自动：
#   - 生成 .env（数据库口令、VAULT_MASTER_KEY、JWT_SECRET_KEY、APPROVAL_HMAC_SECRET、CORS）；
#   - 创建初始账号 admin1（ADMIN）与 op1（USER）；
#   - 初始密码优先使用 .env 的 DEMO_LOGIN_PASSWORD；缺失或少于 8 位时自动生成 16 位随机密码并写回 .env。
# 不会弹出改密提示，也不会强制改密。
#
# 用法：
#   sudo bash install.sh                  # 默认 Web 端口 80
#   sudo bash install.sh --port 8090      # 80 被占用时
#   sudo bash install.sh --prepare-only   # 只生成/检查 .env，不加载镜像、不启动
#   sudo bash install.sh --skip-checksum  # 离线包只替换了 install.sh 时跳过 SHA256SUMS
# ==============================================================================
set -euo pipefail
cd "$(dirname "$0")"

PORT="80"
PREPARE_ONLY=0
SKIP_CHECKSUM=0
SKIP_LOAD=0
while [ $# -gt 0 ]; do
  case "$1" in
    --port) PORT="${2:?--port 需要端口号}"; shift 2 ;;
    --port=*) PORT="${1#--port=}"; shift ;;
    --prepare-only) PREPARE_ONLY=1; shift ;;
    --skip-checksum) SKIP_CHECKSUM=1; shift ;;
    --skip-load) SKIP_LOAD=1; shift ;;
    -h|--help)
      echo "用法: sudo bash install.sh [--port <端口>] [--prepare-only] [--skip-checksum] [--skip-load]"
      exit 0
      ;;
    *) echo "[X] 未知参数: $1（支持 --port / --prepare-only / --skip-checksum / --skip-load）"; exit 1 ;;
  esac
done

[ "$(id -u)" -eq 0 ] || { echo "[X] 请用 root 执行：sudo bash install.sh"; exit 1; }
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

strip_quotes() {
  local v="$1"
  v="${v%\"}"; v="${v#\"}"
  v="${v%\'}"; v="${v#\'}"
  printf '%s' "$v"
}

echo "[1/6] 准备 .env..."
if [ ! -f .env ]; then
  cp deploy/.env.docker.example .env

  DB_PW="$(openssl rand -hex 24)"
  VAULT_KEY="$(openssl rand -hex 32)"
  JWT_KEY="$(openssl rand -hex 32)"
  APPROVAL_KEY="$(openssl rand -hex 32)"

  sed -i "s|^POSTGRES_PASSWORD=.*|POSTGRES_PASSWORD=${DB_PW}|" .env
  sed -i "s|^VAULT_MASTER_KEY=.*|VAULT_MASTER_KEY=${VAULT_KEY}|" .env
  sed -i "s|^JWT_SECRET_KEY=.*|JWT_SECRET_KEY=${JWT_KEY}|" .env
  sed -i "s|^APPROVAL_HMAC_SECRET=.*|APPROVAL_HMAC_SECRET=${APPROVAL_KEY}|" .env
  sed -i "s|^NGINX_HTTP_PORT=.*|NGINX_HTTP_PORT=${PORT}|" .env
  grep -q '^COMPOSE_PROJECT_NAME=' .env || echo 'COMPOSE_PROJECT_NAME=weboperon' >> .env

  SERVER_IP="$(hostname -I 2>/dev/null | awk '{print $1}' || true)"
  if [ -n "${SERVER_IP}" ]; then
    if [ "$PORT" = "80" ]; then
      ORIGIN="http://${SERVER_IP}"
    else
      ORIGIN="http://${SERVER_IP}:${PORT}"
    fi
    sed -i "s|^CORS_ALLOWED_ORIGINS=.*|CORS_ALLOWED_ORIGINS=${ORIGIN}|" .env
  fi
  chmod 600 .env
  echo "      已生成 .env（数据库口令与三大密钥均为随机值）。"
else
  echo "      检测到已有 .env，沿用现有配置。"
fi

# 初始账号密码：优先 .env 的 DEMO_LOGIN_PASSWORD；不足 8 位则生成并写回
DEMO_PW="$(strip_quotes "$(get_env DEMO_LOGIN_PASSWORD)")"
if [ "${#DEMO_PW}" -lt 8 ]; then
  DEMO_PW="$(openssl rand -hex 8)"
  if grep -q '^DEMO_LOGIN_PASSWORD=' .env; then
    sed -i "s|^DEMO_LOGIN_PASSWORD=.*|DEMO_LOGIN_PASSWORD=${DEMO_PW}|" .env
  else
    echo "DEMO_LOGIN_PASSWORD=${DEMO_PW}" >> .env
  fi
  echo "      原 DEMO_LOGIN_PASSWORD 缺失或少于 8 位，已生成新的 16 位初始密码并写入 .env。"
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
mkdir -p data/audit_frames data/uploads data/distilled_scripts
chown -R 10001:10001 data 2>/dev/null || true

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
for _ in $(seq 1 60); do
  if curl -fsS "http://127.0.0.1:${EFF_PORT}/health" >/dev/null 2>&1; then
    READY=1
    break
  fi
  sleep 3
done
if [ "$READY" -ne 1 ]; then
  echo "[X] 健康探针超时，请排查：docker compose -f docker-compose.prod.yml ps / logs app nginx postgres browser-farm"
  exit 1
fi

echo "[6/6] 创建初始账号 admin1 / op1..."
SEED_OUT="$(docker compose -f docker-compose.prod.yml exec -T \
  -e MODEL_ENV=demo \
  -e DEMO_LOGIN_ENABLED=1 \
  -e DEMO_LOGIN_TENANT_ID=tenant_a \
  -e DEMO_LOGIN_PASSWORD="$DEMO_PW" \
  app python scripts/seed_dev_accounts.py 2>&1)" || {
    echo "$SEED_OUT"
    echo "[X] 初始账号创建失败，请检查上面的输出。"
    exit 1
  }
echo "$SEED_OUT"

if [ "$EFF_PORT" = "80" ]; then
  URL="http://<服务器IP>"
else
  URL="http://<服务器IP>:${EFF_PORT}"
fi
echo ""
echo "======================================================"
echo "  行者 · WebOperon V1.0.0（W30）部署完成"
echo "  浏览器访问: ${URL}"
echo "  初始账号: admin1（管理员） / op1（普通用户）"
if echo "$SEED_OUT" | grep -qE '^(created|reset) '; then
  echo "  初始密码: ${DEMO_PW}"
else
  echo "  账号已存在，密码保持原值；如需重置："
  echo "    DEMO_LOGIN_PASSWORD='<新密码>' bash install.sh --prepare-only"
  echo "  然后执行 seed --reset（见手册 2.4）。"
fi
echo "  常用运维: bash ctl.sh status | logs | restart | backup"
echo "======================================================"
