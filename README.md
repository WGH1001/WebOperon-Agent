# 行者 · WebOperon（Web 自主执行 Agent）

面向无开放 API 的企业外部与内部 Web 系统，提供「**任务下发 + 操作直播 + 人工放行**」三画面人机协同执行平台：

- **LLM-First 感知 + 确定性沙盒验证**：AXTree 无障碍树主通道（默认 `DeepSeek-V4.1-Flash`）+ 按需 ROI 局部裁剪 SoM 视觉辅通道 + 轨迹蒸馏 0-Token 回放 + 夜间低谷 `DeepSeek` 半价批量路由 + 校验错误自动回灌自愈。
- **不可绕过安全底座**：Credential Vault 凭证内存盲填、域名白名单门禁、L3 不可逆提交/支付/删除物理拦截与 `Decimal` 反读对账、严禁破解验证码。
- **全量规划与里程碑**：详见 [docs/cards/00-全量串行任务卡总览与里程碑依赖.md](docs/cards/00-全量串行任务卡总览与里程碑依赖.md)。

## V1.0.0 封板（W14）

- **版本 `1.0.0`**：M3 全量企业级安全封板完成；R1–R10 红队矩阵（间接提示词注入、L3 绕过、自批策略、Vault 六通道零泄漏、凭据原子组、域名白名单、验证码转人工、归属越权、审计回收、个人 BYOK 回落）全部通过。
- **验收数据**：SQLite `182 passed` / PG16 `31 passed`（四 Schema 20 表）/ 前端 `vue-tsc` 0 错误 + `15 files / 62 passed` + `vite build` 通过；离线包 `linux/amd64` 三卷 + `SHA256SUMS` 7/7 校验通过。
- **发布说明**：[docs/RELEASE_NOTES_v1.0.md](docs/RELEASE_NOTES_v1.0.md)；**红队与封板验收报告**：[docs/W14-红队与封板验收报告.md](docs/W14-红队与封板验收报告.md)。
- **待复验登记**：BidGuard-Agent 人工实弹轨与干净 Debian 12 安装演练按卡如实登记「待复验/环境阻塞」，未伪造通过记录。

## 快速测试

```powershell
.venv\Scripts\python.exe -m pytest tests/ -q --tb=short
```

## 三项目全局端口规划与硬禁区（W12.6）

同机并行开发与联调 `WebOperon-Agent`、`BidGuard-Agent`、`Contract-Review-Agent` 时，严守以下端口契约：

| 项目 / 服务 | 运行形态 | 服务端口 | 宿主机 PG 映射端口 | CORS / 代理指向 | 说明与禁区 |
|---|---|---|---|---|---|
| **WebOperon-Agent** | Docker 五容器 Nginx 入口（dev/smoke） | **`8080`** | **`15433`**（映射 `5432`） | `http://127.0.0.1:8080,http://localhost:8080` | `docker-compose.yml` + `deploy/.env.docker.dev.example` |
| **WebOperon-Agent** | 本地裸跑 FastAPI 后端（dev） | **`8010`** | 本地 SQLite 或 `15433` PG | 允许 `http://127.0.0.1:5173,http://localhost:5173` | 避开 `BidGuard` `8000` |
| **WebOperon-Agent** | 本地 Vite 前端开发服务器 | **`5173`** | — | `VITE_BACKEND_ORIGIN=http://127.0.0.1:8010` | `frontend/vite.config.ts` 默认直指 `8010` |
| **WebOperon-Agent** | 独立离线生产交付包（prod） | **`80`**（保持） | 容器内网不暴露宿主机 | `http://127.0.0.1,http://localhost` | `docker-compose.prod.yml` + `deploy/.env.docker.example` |
| **BidGuard-Agent** | 容器 / Nginx 入口 | **`8000`** | **`15432`**（映射 `5432`） | `http://localhost:8000,http://127.0.0.1:8000` | 保持 `8000` / `15432` 不动 |
| **Contract-Review-Agent** | 容器 / Nginx 入口 | **`8082`**（运行覆盖） | `5432`（单跑）或独立避让端口 | 随 `APP_PORT=8082` 覆盖 | 不改对方仓库源码，同机启动传 `APP_PORT=8082` |
| **系统保留禁用端口** | 宿主机系统 / 虚拟化占用 | **`80`**、**`8081`** | — | — | Windows 本机 `80` 被 `HTTP.sys` 占用；`8081` 被 VMware NAT 占用，全局禁止分配 |

## Dev / Prod Docker 模板切换指南

1. **Windows / WSL2 本地五容器（`postgres` + `redis`[保留未接入] + `browser-farm` + `app` + `nginx`）开发与冒烟（`8080`）**：
   - 复制 [deploy/.env.docker.dev.example](file:///e:/agent/WebOperon-Agent/deploy/.env.docker.dev.example) 为 `.env` 并填入高熵密钥（`POSTGRES_PASSWORD`、`VAULT_MASTER_KEY`、`JWT_SECRET_KEY`、`APPROVAL_HMAC_SECRET`），配套 [docker-compose.yml](file:///e:/agent/WebOperon-Agent/docker-compose.yml) 启动（对外 `8080`，PG 映射 `15433`）。
2. **独立 Linux 离线生产交付（`80`）**：
   - 复制 [deploy/.env.docker.example](file:///e:/agent/WebOperon-Agent/deploy/.env.docker.example) 为 `.env` 并填入生产密钥，配套 [docker-compose.prod.yml](file:///e:/agent/WebOperon-Agent/docker-compose.prod.yml) 启动（保留 `NGINX_HTTP_PORT=80`，PG 仅容器内网可见）。

## WSL2 内存基准与 `.wslconfig` 示例

- **单栈冒烟最低建议 `6GB`**：仅运行 `WebOperon` 五容器（`postgres` + `redis`[保留未接入] + `browser-farm` + `app` + `nginx`）与前端联调。
- **三项目并行开发/联调推荐 `12GB`**：同时运行 `WebOperon` + `BidGuard` + `Contract-Review` 三套栈，建议在 `%USERPROFILE%\.wslconfig` 配置：

```ini
[wsl2]
memory=12GB
swap=4GB
```

## 一键本地开发脚本（`scripts/dev_env.ps1`）

脚本全英文纯 ASCII 编写，支持 PowerShell 5.1 无 BOM UTF-8 安全执行，且缺少 `VAULT_MASTER_KEY`/`JWT_SECRET_KEY`/`APPROVAL_HMAC_SECRET` 时严格 fail-closed 拒启（绝不注入默认密钥）：

```powershell
# 1. 静态校验 vite.config.ts / compose / env 模板与本机端口占用
powershell -NoProfile -ExecutionPolicy Bypass -File scripts/dev_env.ps1 -Action check

# 2. 启动本地 FastAPI (8010) + Vite (5173)（需先配置 .env 或进程环境变量中的三大密钥）
powershell -NoProfile -ExecutionPolicy Bypass -File scripts/dev_env.ps1 -Action start

# 3. 查询受管进程状态与健康探针 / 4. 仅停止本脚本启动的子进程
powershell -NoProfile -ExecutionPolicy Bypass -File scripts/dev_env.ps1 -Action status
powershell -NoProfile -ExecutionPolicy Bypass -File scripts/dev_env.ps1 -Action stop
```
