# 行者 · WebOperon V1.0.0 发布说明

> 发布日期：2026-12-01
> 版本：**`1.0.0`**（`backend/app.py` FastAPI `version`、`frontend/package.json`、`frontend/package-lock.json` 顶层两处统一）
> 基线：W14 `f3c7332`（V1.0.0 封板；上一入库 W13.5 `f85ba4f`）
> 里程碑：**M3 · 全量企业级安全封板**
> 配套验收报告：[W14-红队与封板验收报告.md](W14-红队与封板验收报告.md)

---

## 一、版本与交付形态

- **产品定位**：面向无开放 API 的企业外部/内部 Web 系统，提供「任务下发 + 操作直播 + 人工放行」三画面人机协同执行平台；LLM-First 感知规划 + 确定性沙盒验证 + 报错回灌自愈。
- **交付形态**：
  - 五容器 Docker 编排：`postgres:16.8-alpine`、`redis:7.4.3-alpine`（容器保留、业务未接入）、`browser-farm`（Chromium + Noto CJK + 非 root + `shm_size: 1gb`）、`app`（FastAPI，单进程 `--workers 1`）、`nginx`（Node `24.15.0` 构建前端，`nginx:1.27.5-alpine` 承载）；
  - PostgreSQL 16 单库四 Schema（`backend` / `audit` / `vault` / `scripts`）共 **20 张表**；SQLite 仅作测试回退；
  - `linux/amd64` 三卷离线安装包（`weboperon-app.tar` / `weboperon-browser-farm.tar` / `weboperon-infra.tar`）+ `SHA256SUMS` + `install_offline.sh`。
- **资源基准**：`BROWSER_POOL_MAX_SESSIONS=1~2`（4C8G 起步）、WSL2 单栈 6GB / 三项目并行 12GB。

## 二、功能清单（W01–W14）

| 模块 | 能力 |
|---|---|
| 感知与规划（W04/W06） | CDP AXTree 全框架抽取 + 按需 ROI SoM 视觉辅通道 + 4 类唤醒门控；LLM-First 任务规划、报错回灌自愈、三档降级与熔断 |
| 执行与安全（W05） | 9 类原子动作执行器；L3 不可逆动作物理挂起 `PENDING_HUMAN_APPROVAL`；DOM `Decimal`（0.01 元）反读对账；一次性 HMAC 签章；CAPTCHA 零绕过转 `WAITING_HUMAN_TAKEOVER` |
| 凭证与白名单（W02/W03） | `AES-256-GCM` Credential Vault 内存盲填；Domain Allowlist 双轨白名单硬门禁 |
| 审计（W07） | 敏感区遮罩 + WebP/JPEG 压缩；TTL 与磁盘配额回收；append-only 哈希链（SQLite 触发器 / PG16 `plpgsql` 触发器） |
| 服务与前端（W08/W09/W12） | 多租户 RBAC、SSE/WS 直播与人工接管；三画面驾驶舱 + 蒸馏/成本/合规视图（标书式浅色企业风） |
| 轨迹回放（W10） | 语义剧本蒸馏、0-Token 混合回放、改版自愈与 `vNext` 提案 |
| 生产持久化（W11） | PG16 四 Schema、迁移脚本、五容器编排、离线安装包 |
| 模型配置（W12.5/W13/W13.5） | 平台目录 + 租户 BYOK + 个人 BYOK；`/probe` 限流/SSRF/零回显；个人配置与管理员全局默认；凭据原子组与 `require_byok_vision` 下限 |
| 批量与导出（W13/W13.1） | Excel/CSV 多行队列、断点续跑、夜间低谷半价路由、预算熔断、取消批次级联作废鲜活 L3；HTML/ZIP/PDF 合规审计导出 |
| 工作台（W13.3/W13.4/W13.4.1） | 两角色 `USER`/`ADMIN`、个人数据归属隔离、`SELF_APPROVAL` 审计、严格审批与双人复核 |
| 安全验收（W14） | R1–R10 红队矩阵、双轨实弹、V1.0 封板 |

## 三、验收数据（2026-12-01 当场实跑）

| 项目 | 结果 |
|---|---|
| SQLite 全量 `pytest tests/ -q --tb=short` | **182 passed, 0 failed, 0 skipped**（W13.5 基线 172 + W14 红队 10） |
| PG16 全量 `pytest tests_pg/ -q` | **31 passed, 0 failed, 0 skipped**（基线 29 + W14 PG 2；实测四 Schema 20 表） |
| 前端 `vue-tsc --noEmit` | 0 错误 |
| 前端 `vitest run` | **15 files / 62 passed** |
| 前端 `vite build` | 构建成功 |
| R1–R10 | **10/10 通过**（详见验收报告） |
| Vault 六通道零泄漏 | 0 命中（日志 / 审计 payload / SSE / 导出 HTML+ZIP / LLM messages / API 与探活响应） |
| 审计治理 | TTL、配额、回收后链校验、append-only 改写拒绝四项通过 |
| 离线包 | `linux/amd64` 三卷构建成功，`sha256sum -c SHA256SUMS` **7/7 OK** |

## 四、安全声明

V1.0 封板不改变以下五项安全语义，且已由 R1–R10 离线对抗用例复核：

1. **L3 不可逆高危动作物理拦截**：提交、确认下单、支付、转账、删除、注销、发布、盖章等一律由执行器代码层挂起 `PENDING_HUMAN_APPROVAL`，大模型零裁决权；篡改 DOM/URL/对账摘要/动作指纹或伪造/重放签章一律拒绝。
2. **`Domain Allowlist` 硬门禁**：任务、剧本回放、批量、外链点击、Playwright 路由与人工接管恢复入口全部物理阻断超域与 `javascript:`/`data:`/userinfo 欺骗。
3. **`Credential Vault` 盲填**：`AES-256-GCM` 静态加密，明文永不进入 LLM Prompt、前端、截图帧、日志、审计 payload、SSE 或导出包；误拼接触发 `SecretLeakBlockedError` fail-closed。
4. **验证码零绕过**：检测到 CAPTCHA/滑块/扫码/短信/人脸核验即转 `WAITING_HUMAN_TAKEOVER`，无任何自动破解路径。
5. **归属与租户隔离**：任务/审批/剧本/批次/成本/审计/导出/WS 全矩阵 `403`/`4403` + `OWNER_ISOLATION_VIOLATION`；审计写链失败 fail-closed `503`。

**仓库密钥扫描**：真实密钥赋值（`VAULT_MASTER_KEY` / `JWT_SECRET_KEY` / `APPROVAL_HMAC_SECRET` / `POSTGRES_PASSWORD`）0 命中，`.env` 未跟踪；W14 新增红队测试零口令/密钥字面量（运行期生成）。历史卡测试夹具中的固定桩值已在验收报告登记（本地桩服务使用，非真实凭据）。

## 五、已知限制

1. **单进程单 app 测试装配限制**：`backend/rbac.py` 的模块级 `_OWNER_VIOLATION_AUDITOR` 在同进程创建多个 app 时会指向最后一个装配的审计回调；生产以 `uvicorn backend.app:create_backend_app --factory --workers 1` 单进程单 app 运行，不受影响。本版未改 `assert_owner_or_admin` 多文件签名，已由 R8 用例确定性证明并登记。
2. **L3 策略透传**：`resume_l3_approved` 不新增策略透传，终检一律以 `_signed_policies` 签发记录为准；记录缺失时 fail-closed 按严格策略（`self_approval=False`、`allow_same_role=False`）处理。
3. **`redis` 容器保留未接入业务**，预留后续多副本/队列任务卡。
4. **浏览器并发**：`BROWSER_POOL_MAX_SESSIONS` 默认 2，4C8G 起步建议 1~2，按硬件调整。
5. **模型通道**：`demo` 走硅基流动、`prod` 走企业内网网关；部署需配置对应平台 Key（`SILICONFLOW_API_KEY` / `PRIVATE_API_KEY`），红队验收全部使用离线确定性传输桩，不依赖外网。

## 六、环境例外与待复验登记（卡 §四.4）

| 项目 | 状态 | 说明与替代验证 |
|---|---|---|
| BidGuard-Agent 人工实弹轨 | **待复验（环境阻塞）** | 本机 `127.0.0.1:8000` 有 BidGuard 容器、`bidguard_demo` 白名单已含 `127.0.0.1:8000`，但本会话未获用户提供的授权演示账号与人工签章演练窗口，严禁猜测口令。替代验证：内置靶场全自动机检轨全绿 + R1–R10 对抗用例 + W13.3 历史实机联调记录。 |
| 干净 Debian 12 目标机 `sha256sum -c` + 安装演练 | **待复验（环境阻塞）** | 本地为 Windows 11 + Docker Desktop，无干净 Debian 12 目标机；`install_offline.sh` 需 root 并会启动生产五容器栈。替代验证：`linux/amd64` 构建三卷并本地 `sha256sum -c SHA256SUMS` 7/7 OK；安装脚本密钥/端口/上传约束静态核对。 |

**未伪造任何通过记录**；上述两项不影响 V1.0 封板门禁（卡 §四.4 允许如实登记）。

## 七、部署与升级

### 7.1 离线安装（Linux 目标机）

```bash
# 1. 解压/拷贝离线包到目标机，进入包目录
cp deploy/.env.docker.example .env   # 填入 POSTGRES_PASSWORD / VAULT_MASTER_KEY / JWT_SECRET_KEY / APPROVAL_HMAC_SECRET
sudo bash deploy/scripts/install_offline.sh
```

脚本依次执行 `sha256sum -c SHA256SUMS`、`docker load` 三卷、密钥与端口约束校验、`docker compose -f docker-compose.prod.yml up -d --no-build`，并等待五容器 healthy + `/health` 200。

### 7.2 升级

- **PG16 存量库**：应用启动时自动幂等补列/建表（`backend.user_model_configs`、`tenants.allow_user_byok` 等）；审计链 append-only 历史不回写。
- **SQLite 过渡库**：使用 `scripts/migrate_sqlite_to_pg.py` 迁移后切换 `DATABASE_URL`。
- **版本核对**：`GET /openapi.json` 的 `info.version == "1.0.0"`；前端 `package.json` 版本 `1.0.0`。

### 7.3 关键环境变量

`DATABASE_URL`、`VAULT_MASTER_KEY`、`JWT_SECRET_KEY`、`APPROVAL_HMAC_SECRET`、`MODEL_ENV`、`SILICONFLOW_API_KEY` / `PRIVATE_API_KEY`、`BROWSER_POOL_MAX_SESSIONS`、`AUDIT_FRAME_RETENTION_DAYS`、`AUDIT_MAX_DISK_GB`、`BATCH_MAX_*`、`MAX_UPLOAD_FILE_MB` / `NGINX_CLIENT_MAX_BODY_MB`。完整清单见 `.env.example` 与 `deploy/.env.docker.example`。

## 八、验收命令清单（可复跑）

```powershell
.venv\Scripts\python.exe -m pytest tests/ -q --tb=short
$env:WEBOPERON_TEST_DATABASE_URL="postgresql+psycopg://<user>:<password>@127.0.0.1:15433/weboperon_test"
.venv\Scripts\python.exe -m pytest tests_pg/ -q --tb=short
cd frontend; npx vue-tsc --noEmit; npx vitest run; npx vite build
bash deploy/scripts/build_offline_bundle.sh
cd dist/offline-bundle; sha256sum -c SHA256SUMS
```

> 靶场/HTTP 相关用例在 Windows 上需先设 `NO_PROXY=127.0.0.1,localhost`，避免系统代理把回环流量转 502。

---

**V1.0.0 封板结论**：全量功能零裁剪收口，R1–R10 红队矩阵与全量回归全绿，Vault 零泄漏、审计治理与离线包校验通过；BidGuard 人工实弹与 Debian 12 安装演练按卡如实登记「待复验」。自本版起进入 V1.0 维护态，后续安全修复另开补丁卡，不直接修改冻结的 W14 封板卡。
