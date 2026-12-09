# 行者 · WebOperon（Web 自主执行 Agent）

<p align="center">
  <img src="https://img.shields.io/badge/Version-v1.0.0-blue?style=flat-square" alt="Version" />
  <img src="https://img.shields.io/badge/Tests-SQLite%20199%20%2F%20PG16%2033-success?style=flat-square&logo=pytest" alt="Tests" />
  <img src="https://img.shields.io/badge/Frontend-20%20Files%20%2F%2082%20Cases-4FC08D?style=flat-square&logo=vuedotjs" alt="Frontend" />
  <img src="https://img.shields.io/badge/Python-3.12-3776AB?style=flat-square&logo=python&logoColor=white" alt="Python" />
  <img src="https://img.shields.io/badge/FastAPI-0.165-009688?style=flat-square&logo=fastapi" alt="FastAPI" />
  <img src="https://img.shields.io/badge/Vue-3.5-4FC08D?style=flat-square&logo=vuedotjs" alt="Vue" />
  <img src="https://img.shields.io/badge/Docker-5%20Containers-2496ED?style=flat-square&logo=docker" alt="Docker" />
  <img src="https://img.shields.io/badge/Security-L3%20Gate%20%2B%20Vault%20%2B%20Allowlist-orange?style=flat-square" alt="Security" />
</p>

> **面向无开放 API 的企业外部/内部 Web 系统，提供「任务下发 + 操作直播 + 人工放行」三画面人机协同执行平台。**

**V1.0.0 · SQLite 199 / PG16 33 自动化测试全绿 · Vue 3.5 + FastAPI + PostgreSQL 16 · Docker 五容器部署（`weboperon-nginx` / `weboperon-app` / `weboperon-browser-farm` / `weboperon-postgres` / `weboperon-redis`，统一 `TZ=Asia/Shanghai`）· LLM-First 感知 + 确定性沙盒 + 报错回灌自愈**

---

## 🎯 业务定位与实战痛点

企业大量核心业务系统（招投标后台、供应商门户、政务申报、财务共享、OA 审批）没有开放 API，人工重复填报耗时且易错。WebOperon 以浏览器为执行面，在**不破解验证码、不泄露凭证、不可逆动作必须人工签章**的前提下完成跨系统 UI 操作：

1. **自然语言下发**：上传 Excel/CSV/PDF/Word 附件并描述目标，Agent 自主规划步骤、定位页面控件、填写与核对。
2. **全程可看可接管**：SSE 步流 + WebSocket 实时画布，遇到验证码/滑块立即转人工接管，绝不自动绕过。
3. **不可逆动作人工放行**：提交、支付、转账、删除、发布等 L3 动作物理挂起，展示 ROI 截图与 `Decimal` 逐字段对账，人工签章后仅执行单次点击。
4. **越跑越快、越跑越稳**：成功轨迹蒸馏为语义剧本，常规步骤 0-Token 回放；网站改版自动唤醒大模型自愈并产出 `vNext` 提案。

---

## ✨ 核心特性与功能矩阵

| 能力模块 | 名称 | 核心能力与技术实现 |
| :--- | :--- | :--- |
| 🧠 **感知与规划** | LLM-First 任务规划 | AXTree 无障碍树主通道 + 按需 ROI 局部裁剪 SoM 视觉辅通道；自然语言/附件拆解、缺参主动澄清、结构化输出失败自动回灌修复 |
| 🖱️ **安全执行** | 9 类原子动作 + L3 物理闸门 | 提交/支付/转账/删除等不可逆动作强制 `PENDING_HUMAN_APPROVAL`；DOM `Decimal`（0.01 元）反读对账；一次性 HMAC 签章、DOM/URL/对账摘要/动作指纹防篡改 |
| 🔐 **凭证与白名单** | Credential Vault + Domain Allowlist | `AES-256-GCM` 字段级加密、登录页内存盲填，明文永不进入 LLM/前端/日志/截图；域名白名单在任务、回放、批次、点击、Playwright 路由全入口硬阻断 |
| 🤖 **反机器人合规** | 验证码零绕过 | CAPTCHA/滑块/扫码/短信/人脸核验一律 `WAITING_HUMAN_TAKEOVER`，实时画面推送给授权人工，零破解脚本 |
| 🎥 **审计与留痕** | 脱敏录像 + Append-Only 哈希链 | 敏感区自动遮罩压缩；TTL/磁盘配额回收写 `FRAME_RECLAIMED`；SQLite 触发器 / PG16 `plpgsql` 触发器物理拒绝改写 |
| 🖥️ **人机协同驾驶舱** | 任务下发 / 操作直播 / 人工放行 | 六业务页签、两角色 `USER`/`ADMIN`、归属隔离、`SELF_APPROVAL` 自批审计、严格审批与双人复核 |
| 📦 **批量与导出** | Excel/CSV 队列 + 合规审计包 | 多行并发、断点续跑、夜间低谷半价路由、预算熔断；HTML/ZIP/PDF 审计报告与回执导出 |
| 🔁 **轨迹蒸馏** | 0-Token 混合回放 | 语义剧本（Role + AccessibleName + 状态断言）零 XPath；改版失配原地自愈并聚合 `vNext` 提案 |
| ⚙️ **模型配置** | 平台目录 + 个人 BYOK | 每个账号可配置自己的 OpenAI 兼容端点与 Key，**仅本账号生效**；快捷填充模板一键回填；`/probe` 限流/SSRF/零回显 |
| 🐳 **私有化交付** | PG16 + 五容器 + 离线包 | 单库四 Schema 21 表；`linux/amd64` 三卷离线安装包 + `SHA256SUMS`；4C8G 起步 1~2 并发 |

---

## 🛡️ 安全铁律（不可绕过）

1. **L3 不可逆动作物理拦截**：代码层强制执行，大模型零裁决权；伪造/重放/篡改签章一律拒绝。
2. **`Decimal` 全程精确**：金额 `ROUND_HALF_UP` 量化 `0.01` 元、费用账本 `0.0001` 元，严禁 `float`。
3. **Vault 明文零暴露**：凭证明文永不进入 LLM Prompt、前端、截图、日志、审计 payload、SSE 或导出包；误拼接触发 `SecretLeakBlockedError` fail-closed。
4. **Domain Allowlist 硬门禁**：超域导航、`javascript:`/`data:` 伪协议、userinfo 欺骗全部物理阻断。
5. **验证码零绕过**：只转人工，不破解。
6. **归属与租户隔离**：任务/审批/剧本/批次/审计/导出/WS 全矩阵 `403`/`4403` + `OWNER_ISOLATION_VIOLATION`。

> 红队 R1–R10 对抗验收与全量证据见 [docs/W14-红队与封板验收报告.md](docs/W14-红队与封板验收报告.md)。

---

## 🏗️ 架构与目录

```text
⑤ 应用展现层   Vue 3.5 + TypeScript + Vite + Pinia + Vue Router（三画面驾驶舱 + 六业务页签）
④ 异步服务层   FastAPI + SSE 实时步流 + WebSocket 直播/接管 + 多租户 RBAC + 归属隔离
③ 智能编排层   LLM-First 规划/自愈 + 安全闸门 + Decimal 对账 + 轨迹蒸馏/混合回放 + 批量调度
② 执行与感知   Playwright Chromium 池 + CDP AXTree 全框架抽取 + ROI SoM + 脱敏审计帧
① 数据存储层   PostgreSQL 16 单库四 Schema（backend/audit/vault/scripts，21 表）；SQLite 仅测试回退
```

```text
WebOperon-Agent/
├── core/            # 感知、规划、执行、安全闸门、审计、蒸馏回放等核心引擎
├── backend/         # FastAPI 多租户服务、任务/批次管理、SSE/WS、模型配置
├── frontend/        # Vue 3 驾驶舱（任务、直播、审批、蒸馏、成本、合规、批量、模型配置）
├── range/           # 内置高仿真离线靶场（登录滑块、非标下拉、Excel 上传、L3 提交与回执）
├── tests/           # SQLite 离线全量回归（199 项）
├── tests_pg/        # PostgreSQL 16 实库回归（33 项）
├── deploy/          # Nginx、运维控制 ctl.sh、离线安装与打包脚本
├── docs/cards/      # W01~W20 串行任务卡与验收记录
├── Dockerfile       # 统一多阶段构建（frontend-builder / browser-farm / app / nginx，TZ=Asia/Shanghai）
├── docker-compose.yml / docker-compose.prod.yml
└── README.md / AGENTS.md / HANDOVER.md / INTERFACE.md
```

---

## 🚀 快速开始

### 方式 A · Docker 五容器（推荐，本地/冒烟）

```bash
# 1. 复制开发环境模板并填入高熵密钥
cp deploy/.env.docker.dev.example .env
#    必填：POSTGRES_PASSWORD / VAULT_MASTER_KEY / JWT_SECRET_KEY / APPROVAL_HMAC_SECRET
# 2. 启动（Nginx 8080，PG 15433）
docker compose up --build -d
# 3. 打开 http://127.0.0.1:8080
```

### 方式 B · 本地开发

```powershell
# 后端（8010，避开 BidGuard 8000）
.venv/Scripts/python.exe -m uvicorn backend.app:create_backend_app --factory --host 127.0.0.1 --port 8010
# 前端（5173，Vite 代理指向 8010）
cd frontend
npm ci
npm run dev
```

**演示账号（默认 2 个，管理员可在 `/admin/users` 按需添加）**：

| 账号 | 角色 | 用途 |
|---|---|---|
| `op1` | `USER` | 任务下发、执行、本人审批与接管 |
| `admin1` | `ADMIN` | 全局管控、用户管理、全租户审计 |

> 演示口令由 `DEMO_LOGIN_PASSWORD` 环境变量提供（长度 ≥ 8），`MODEL_ENV=prod` 时演示登录强制关闭；本地可执行 `python scripts/seed_dev_accounts.py` 幂等建号。
> 每个账号在「模型配置」页填写的 BYOK 端点与 Key **仅在本账号生效**，不会同步给其他账号。

### 关键环境变量

| 变量 | 说明 |
|---|---|
| `DATABASE_URL` | PG16 连接串；留空回退 SQLite（仅测试） |
| `VAULT_MASTER_KEY` | 32 字节 Vault 主密钥（43/44 字符 URL-safe Base64 或 64 位 hex） |
| `JWT_SECRET_KEY` / `APPROVAL_HMAC_SECRET` | ≥32 字节鉴权与 L3 签章密钥 |
| `MODEL_ENV` | `demo`（硅基流动）/ `prod`（企业内网网关） |
| `SILICONFLOW_API_KEY` / `PRIVATE_API_KEY` | 平台模型通道密钥 |
| `BROWSER_POOL_MAX_SESSIONS` | 浏览器并发席位（4C8G 起步建议 1~2；启用多标签页并行执行时推荐调高至 `4`，配合 `MAX_PARALLEL_SUBTASKS` 默认 `3`） |
| `AUDIT_FRAME_RETENTION_DAYS` / `AUDIT_MAX_DISK_GB` | 审计帧保留期与磁盘配额 |
| `BATCH_MAX_*` / `MAX_UPLOAD_FILE_MB` / `NGINX_CLIENT_MAX_BODY_MB` | 批量预算与上传上限（默认单文件 `200MB`，Nginx 请求体 `410MB`） |

完整清单见 [.env.example](.env.example) 与 [deploy/.env.docker.example](deploy/.env.docker.example)。

---

## 🧪 测试与验收

```powershell
# SQLite 全量离线回归（含内置靶场，Windows 需 NO_PROXY 回环）
$env:NO_PROXY="127.0.0.1,localhost"
.venv\Scripts\python.exe -m pytest tests/ -q --tb=short      # 199 passed

# PostgreSQL 16 实库回归
$env:WEBOPERON_TEST_DATABASE_URL="postgresql+psycopg://<user>:<password>@127.0.0.1:15433/weboperon_test"
.venv\Scripts\python.exe -m pytest tests_pg/ -q --tb=short   # 33 passed

# 前端
cd frontend
npx vue-tsc --noEmit                                          # 0 错误
npx vitest run                                                # 20 files / 82 passed
npx vite build                                                # 生产构建
```

日常运维控制：`bash deploy/ctl.sh {status|logs|restart|up|down|backup|health}`；离线包：`bash deploy/scripts/build_offline_bundle.sh` 产出 `linux/amd64` 三卷 + `SHA256SUMS`（`dist/` 不入库）。

---

## 📂 文档索引

| 文档 | 内容 |
|---|---|
| [AGENTS.md](AGENTS.md) | 工程红线、安全闸门唯一例外条款、验收与 commit 纪律 |
| [HANDOVER.md](HANDOVER.md) | 跨会话交接主文档（模块状态、实测基线、环境例外） |
| [INTERFACE.md](INTERFACE.md) | 核心模块接口契约与封板口径 |
| [docs/RELEASE_NOTES_v1.0.md](docs/RELEASE_NOTES_v1.0.md) | V1.0.0 发布说明、部署升级、已知限制 |
| [docs/W14-红队与封板验收报告.md](docs/W14-红队与封板验收报告.md) | R1–R10 红队矩阵与封板验收证据 |
| [docs/cards/00-全量串行任务卡总览与里程碑依赖.md](docs/cards/00-全量串行任务卡总览与里程碑依赖.md) | W01~W16 全量任务卡与里程碑 |

---

## 🤝 协作模式

- **架构/验收侧**：制定工程红线、冻结接口契约、编写红队与端到端验收、逐卡核对白名单与实测数据；
- **实现侧**：严格按单卡白名单实现，不越界改动未授权模块，遵守 LLM-First、`Decimal` 与安全闸门铁律；
- **人类工程师**：把控产品方向、真实演示目标与最终方案拍板，所有 commit 经确认后入库。

---

## 🗺️ 版本与已知限制

- **V1.0.0（W14 封板）**：M3 全量卡收口，R1–R10 全过；SQLite `182` / PG16 `31` / 前端 `15 files 62` / 离线包 SHA256 `7/7`。
- **W15 体验收敛**：默认演示账号收敛为 2 个；模型配置页改为「快捷填充模板」；个人 BYOK 仅本账号生效。
- **W16 租户白名单管理**：ADMIN 可在合规审计台维护本租户域名白名单模板（内置 YAML 只读）；写操作需当前口令再验证 + Append-Only 审计；任务/批次下拉过滤停用模板；PG 表数 `20 -> 21`。**v1.4 已入库 `14c3f83`**：停用/启用闭环、审计失败回滚（503 `AUDIT_PERSISTENCE_FAILED`）、跨租户 409 通用文案与 ADMIN 端 Vault 白名单重复请求消除。
- **待复验**：BidGuard-Agent 人工实弹（登录 → 填写 → L3 → 人工签章 → 回执）与干净 Debian 12 目标机安装演练；两项已在发布说明与验收报告如实登记为「待复验/环境阻塞」，非失败。
- **单进程单 app**：`backend/rbac.py` 的模块级归属审计回调为单进程设计，生产固定 `--workers 1`。
- **Redis 容器保留未接入**；浏览器并发按 `BROWSER_POOL_MAX_SESSIONS=1~2`。

---

## 🔌 同机端口约定（W12.6）

| 服务 | 端口 |
|---|---|
| WebOperon Docker dev/smoke（Nginx / PG） | `8080` / `15433` |
| WebOperon 本地后端 / Vite | `8010` / `5173` |
| WebOperon 独立离线生产包 | `80` |
| BidGuard-Agent（保持不动） | `8000` / `15432` |
| Contract-Review-Agent（同机覆盖） | `8082` |
| 全局禁用 | `80`（Windows HTTP.sys）、`8081`（VMware NAT） |
