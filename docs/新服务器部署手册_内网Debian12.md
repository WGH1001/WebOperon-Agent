# 行者 · WebOperon 新服务器部署手册（内网 Debian 12）

> 适用范围：行者 · WebOperon 离线部署包（`weboperon-deploy-<版本>.tar.gz`）在 **内网 Debian 12（x86_64）** 服务器的全新安装、常规换目录带数据升级、旧版命名卷一次性迁移与快速回退。
> 说明：Debian 12 默认在 `root` 会话下直接执行 `./install.sh` / `./ctl.sh`，**无需加 `sudo`**。

---

## 一、环境要求与部署包结构

### 1.1 宿主机前置要求

| 项目 | 最低建议 | 检查命令 |
| --- | --- | --- |
| 操作系统 | Debian 12（amd64） | `cat /etc/os-release` |
| CPU / 内存 | 4C8G 起步（`BROWSER_POOL_MAX_SESSIONS=1~2`） | `nproc; free -h` |
| 磁盘空间 | 至少 30GB 可用空间（镜像 + 审计帧 + PG 数据） | `df -h` |
| 容器运行时 | Docker Engine ≥ 24 + `docker compose` 插件 | `docker --version; docker compose version` |
| 基础工具 | `openssl`、`curl`、`tar`、`sha256sum` | `command -v openssl curl tar sha256sum` |

> **端口规范**：独立生产交付默认使用 `80` 端口（可经 `--port <端口>` 调整）；严禁分配禁用端口 `8081`（VMware NAT）。

### 1.2 离线部署包目录结构

解压 `weboperon-deploy-<版本>.tar.gz` 后，顶层目录名为 `weboperon-deploy-<版本>/`：

```text
weboperon-deploy-<版本>/
├── weboperon-app.tar              # 后端服务镜像（weboperon-app:<版本>）
├── weboperon-browser-farm.tar     # Chromium 浏览器农场镜像（weboperon-browser-farm:<版本>）
├── weboperon-infra.tar            # 基础设施镜像（nginx:<版本> + postgres:16.8 + redis:7.4.3）
├── docker-compose.prod.yml        # 五容器生产编排（固定 name: weboperon，全绑定目录挂载）
├── install.sh                     # 一键安装脚本
├── ctl.sh                         # 日常运维控制脚本（自动探测 prod compose）
├── config/                        # 只读挂载至 app:/app/config:ro
│   ├── domain_allowlist.yaml
│   ├── models.yaml
│   ├── safety_policy.yaml
│   └── tier_budgets.yaml
├── deploy/
│   ├── nginx/nginx.conf
│   └── .env.docker.example
└── SHA256SUMS                     # 全部 12 项产物的 SHA-256 校验清单
```

### 1.3 数据持久化目录（彻底取消命名卷）

自绑定目录规范起，**所有持久数据均位于当前部署目录下的 `./data/`**，不再依赖 Docker 命名卷：

| 宿主机目录 | 容器内路径 | 属主/权限要求 | 说明 |
| --- | --- | --- | --- |
| `./data/pgdata` | `postgres:/var/lib/postgresql/data` | **保持 `postgres` 默认 uid 70**（严禁 `chown 10001`） | PostgreSQL 16 四 Schema（24 表） |
| `./data/redis-data` | `redis:/data` | 默认 | Redis 7 数据目录（当前容器保留未接入） |
| `./data/app-data` | `app:/app/data` | `10001:10001` | `audit_frames` / `uploads` / `distilled_scripts` |
| `./config` | `app:/app/config:ro` | 只读挂载 | 4 份策略/模型/白名单 YAML 配置 |

---

## 二、全新部署（首次安装）

```bash
# 1. 上传离线包至服务器（例如 /opt/weboperon/）并解压
mkdir -p /opt/weboperon
cd /opt/weboperon
tar -xzf weboperon-deploy-1.0.0.tar.gz
cd weboperon-deploy-1.0.0

# 2. （推荐）确认脚本可执行后一键安装
chmod +x install.sh ctl.sh
./install.sh

# 常用可选参数：
#   ./install.sh --port 8090        # 80 端口被占用时改用自定义端口
#   ./install.sh --prod             # 正式生产安全态：关闭登录页快捷卡片（SHOW_DEMO_LOGIN=0）
#   ./install.sh --prepare-only     # 仅生成与校验 .env，不加载镜像、不启动
```

`install.sh` 会依次完成 6 步：
1. 生成 `.env`（随机 `POSTGRES_PASSWORD`、`VAULT_MASTER_KEY`、`JWT_SECRET_KEY`、`APPROVAL_HMAC_SECRET`、`ADMIN_INITIAL_PASSWORD` 及 `CORS_ALLOWED_ORIGINS`）；
2. 校验密钥格式与 `NGINX_CLIENT_MAX_BODY_MB >= MAX_UPLOAD_FILE_MB + 5`（默认 `410 >= 200 + 5`）；
3. 初始化 `data/pgdata`、`data/redis-data`、`data/app-data/{audit_frames,uploads,distilled_scripts}`，且**仅**对 `data/app-data` 执行 `chown -R 10001:10001`；
4. 校验 `SHA256SUMS`、加载全部离线镜像并执行 `docker compose -f docker-compose.prod.yml up -d --no-build`；
5. 轮询 `GET /health` 返回 200 并打印响应中的 `version` 校验信息；
6. 幂等创建/核对初始账号 `admin1`（管理员）与 `op1`（普通用户）并输出访问地址。

> **安全提醒**：`VAULT_MASTER_KEY` 是目标系统凭证加密主密钥，一旦丢失将无法解密历史托管凭证，请单独离线备份 `.env`。

---

## 三、常规换目录带数据升级（新旧均已使用 `./data/` 绑定目录）

适用场景：从已采用 `./data/pgdata` + `./data/app-data` 绑定目录挂载的旧部署目录升级至新版本目录。

```bash
OLD_DIR="/opt/weboperon/weboperon-deploy-1.0.0"
NEW_TAR="/opt/weboperon/weboperon-deploy-1.0.1.tar.gz"
NEW_DIR="/opt/weboperon/weboperon-deploy-1.0.1"

# 1. 在旧目录做一次逻辑备份并优雅停机
cd "${OLD_DIR}"
./ctl.sh backup
./ctl.sh down

# 2. 解压新版部署包（与旧目录平级，切勿覆盖旧目录以便随时回退）
cd /opt/weboperon
tar -xzf "${NEW_TAR}"

# 3. 带权限完整复制 .env 与 ./data/（保留 postgres uid 70 与 app uid 10001）
cp -a "${OLD_DIR}/.env" "${NEW_DIR}/.env"
mkdir -p "${NEW_DIR}/data"
cp -a "${OLD_DIR}/data/." "${NEW_DIR}/data/"

# 4. 如旧 .env 曾配置过需要保留的自定义 config/*.yaml，请按需 diff 合并至 ${NEW_DIR}/config/

# 5. 在新目录启动（自动校验 SHA256SUMS、加载新镜像、启动并核对 /health version）
cd "${NEW_DIR}"
chmod +x install.sh ctl.sh
./install.sh

# 6. 验证服务状态与版本
./ctl.sh health
```

> **提示**：新版启动后，确认业务、历史任务、托管凭证与审计链核验均正常，再决定是否归档或清理旧目录与旧镜像。

---

## 四、一次性迁移：旧版 v1.0.0 命名卷迁入绑定目录

适用场景：服务器仍在运行旧版 `docker-compose.prod.yml`（数据库位于命名卷 `weboperon_pgdata`，应用文件位于 `./data/{audit_frames,uploads,distilled_scripts}`）。

> **严禁**跳过停机步骤直接复制运行中的 PG 数据目录，否则可能导致数据页不一致。

```bash
OLD_DIR="/opt/weboperon/weboperon-deploy-old"
NEW_DIR="/opt/weboperon/weboperon-deploy-1.0.0"

# 1. 确认旧命名卷名称（通常为 weboperon_pgdata 或 <项目名>_weboperon_pgdata）
docker volume ls | grep pgdata
PG_VOL="weboperon_pgdata"   # 如实际名称不同，请按上一行输出替换

# 2. 停机前做一份 SQL 逻辑备份（双保险）
cd "${OLD_DIR}"
./ctl.sh backup
docker compose -f docker-compose.prod.yml down

# 3. 解压新版部署包并复制 .env
cd /opt/weboperon
tar -xzf weboperon-deploy-1.0.0.tar.gz
cp -a "${OLD_DIR}/.env" "${NEW_DIR}/.env"

# 4. 初始化新数据目录结构
mkdir -p "${NEW_DIR}/data/pgdata" "${NEW_DIR}/data/redis-data" \
         "${NEW_DIR}/data/app-data/audit_frames" \
         "${NEW_DIR}/data/app-data/uploads" \
         "${NEW_DIR}/data/app-data/distilled_scripts"

# 5. 将旧命名卷中的 PostgreSQL 数据完整拷入 ./data/pgdata（-a 保留 uid 70 权限）
docker run --rm \
  -v "${PG_VOL}:/src:ro" \
  -v "${NEW_DIR}/data/pgdata:/dst" \
  postgres:16.8-alpine sh -c "cp -a /src/. /dst/"

# 6. 将旧应用文件迁入 ./data/app-data（不要碰 ./data/pgdata！）
for sub in audit_frames uploads distilled_scripts; do
  if [ -d "${OLD_DIR}/data/${sub}" ]; then
    cp -a "${OLD_DIR}/data/${sub}/." "${NEW_DIR}/data/app-data/${sub}/"
  fi
done
chown -R 10001:10001 "${NEW_DIR}/data/app-data"

# 7. 启动新版并核验 /health（含 version）、表数量与历史业务
cd "${NEW_DIR}"
chmod +x install.sh ctl.sh
./install.sh
./ctl.sh health
docker compose -f docker-compose.prod.yml exec -T postgres \
  psql -U "$(grep '^POSTGRES_USER=' .env | cut -d= -f2- | sed 's/^$/weboperon/')" \
       -d "$(grep '^POSTGRES_DB=' .env | cut -d= -f2- | sed 's/^$/weboperon/')" \
       -c "SELECT table_schema, count(*) FROM information_schema.tables WHERE table_schema IN ('backend','audit','vault','scripts') GROUP BY 1 ORDER BY 1;"

# 8. 确认所有历史数据、凭证与审计链核验无误后（建议观察数日），再按需清理旧命名卷
# docker volume rm "${PG_VOL}"
```

> **提示**：步骤 7 如果未在 `.env` 显式写 `POSTGRES_USER` / `POSTGRES_DB`，也可直接运行 `./ctl.sh health` 与登录前端抽检历史任务、模型配置与合规审计时间轴。

---

## 五、3 分钟快速回退 SOP

升级后若发现异常（如健康检查失败、接口报错或版本不符），立即按以下步骤回退到升级前保留的旧目录：

```bash
NEW_DIR="/opt/weboperon/weboperon-deploy-1.0.1"
OLD_DIR="/opt/weboperon/weboperon-deploy-1.0.0"

# 1. 停止新版容器（不删除任何数据）
cd "${NEW_DIR}"
./ctl.sh down

# 2. 切回旧目录直接拉起（旧镜像仍在宿主机 Docker 缓存中，旧数据目录未被破坏）
cd "${OLD_DIR}"
./ctl.sh up

# 3. 验证健康状态与回退版本
./ctl.sh health
./ctl.sh logs app
```

- **若新版曾执行不可逆数据库迁移且旧版无法启动**：在旧目录先清空新版数据后，使用升级前 `./ctl.sh backup` 生成的 `backup_weboperon_*.sql` 恢复：
  ```bash
  cd "${OLD_DIR}"
  ./ctl.sh up
  # 参考 ./ctl.sh backup 结束时打印的恢复命令导入 SQL 备份
  ```
- **若是从命名卷一次性迁移失败需要回退**：停掉 `${NEW_DIR}` 后直接回 `${OLD_DIR}` 启动即可，原命名卷 `weboperon_pgdata` 全程未被修改或删除。

---

## 六、日常运维与常见排查

### 6.1 `./ctl.sh` 常用子命令

`./ctl.sh` 在未显式设置 `COMPOSE_FILE` 时，会优先探测当前目录的 `docker-compose.prod.yml`，否则回落 `docker-compose.yml`：

| 命令 | 说明 |
| --- | --- |
| `./ctl.sh status` | 查看五容器运行与健康状态 |
| `./ctl.sh health` | 打印容器状态并请求 `/health`（含 `version`） |
| `./ctl.sh logs [服务名]` | 跟踪容器日志（默认 `app`，可选 `postgres`/`redis`/`browser-farm`/`nginx`） |
| `./ctl.sh restart [服务名]` | 重启单个容器（不重读 `.env` 变更） |
| `./ctl.sh recreate [服务名]` | 修改 `.env` 后重建并应用新环境变量（默认 `app`） |
| `./ctl.sh up` | 离线启动全部服务（`up -d --no-build`） |
| `./ctl.sh down` | 停止并移除容器（保留 `./data/` 绑定目录数据） |
| `./ctl.sh backup` | 导出 PostgreSQL 全量 SQL 备份文件 |

### 6.2 高频排障速查

1. **`postgres` 启动报错 `initdb: directory ... exists but is not empty` 或权限拒绝**：
   - 检查是否误对 `./data/pgdata` 执行过 `chown -R 10001:10001`；`./data/pgdata` 必须归属 Postgres 进程（Alpine 镜像默认 uid `70` / gid `70`），只有 `./data/app-data` 属于 `10001:10001`。
2. **修改 `.env`（如 `SHOW_DEMO_LOGIN=0`、`MODEL_ENV`、`PRIVATE_API_KEY`）后不生效**：
   - `restart` 不会重读 `.env`，必须执行 `./ctl.sh recreate app`。
3. **重置 `admin1` / `op1` 密码**：
   - 编辑 `.env` 中的 `ADMIN_INITIAL_PASSWORD`（≥8 位），然后执行：
     `./install.sh --reset-password --skip-checksum --skip-load`
4. **校验运行版本与安装包一致**：
   - `curl -fsS http://127.0.0.1:${NGINX_HTTP_PORT:-80}/health` 返回 JSON 中 `version` 应与部署包版本号及 `docker compose -f docker-compose.prod.yml ps` 镜像 tag 一致。
5. **切换内网模型配置**：
   - 修改 `./config/models.yaml` 后执行 `./ctl.sh restart app` 即可生效（`./config` 为只读挂载，无需重打镜像）。
