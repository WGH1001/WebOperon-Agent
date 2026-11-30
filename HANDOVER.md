# HANDOVER · 行者（WebOperon）项目交接主文档

> 定位：跨会话接续与工程状态权威账本；每次完成一张任务卡后立即同步。

## 1. 项目定位与架构总览

- **项目名称**：行者 · WebOperon —— Web 自主执行 Agent
- **目录结构**：
  - `core/`：配置中心、脱敏护栏、双通道 LLM 网关与后续感知/执行/自愈/蒸馏内核
  - `backend/`：FastAPI 多租户服务、SSE 进度、WebSocket 操作直播与人工接管（W08 起建设）
  - `range/`：内置高仿真自动化测试靶场（W02 起建设）
  - `frontend/`：Vue 3「任务下发 + 操作直播 + 人工放行」三画面驾驶舱（W09 深色工业；W12 起全站升级为标书式浅色企业风）
  - `config/`：`models.yaml` 等模型与白名单配置
  - `docs/cards/`：`00-全量串行任务卡总览与里程碑依赖.md` 与 `W01~W14` 任务卡
  - `tests/`：纯离线自动化回归测试套件

## 2. 当前基线（截至 W13.3 `d99679f` 已入库；含 W13.1 `a108050`）

- **开发阶段**：已完成 `W01`（`d6cdb56`）、`W02`（`ac6170e`）、`W03`（`2cd2624`）、`W04`（`f71bc47`）、命名规范同步（`4e1b989`）、`W05`（`f551982`）、`W06`（`9188cf5`）、`W07`（`a520779` + 微修 `c3014e4`，M1 收官）、`W08`（`47055c2`）、`W09`（`0f6fd98`）、`W10`（`01989b9`）、`W11`（`9294edc`）、`W12`（`1d44a90` + 文档回填 `479bfb2`）、`W12.5`（`aa58f55`）、`W12.6`（`99fd78a`）；**`W13`（模型配置屏、Excel/CSV 批量队列、夜间 DeepSeek 半价低谷调度与合规审计导出）已按冻结 v3 卡完成全量实现及 SQLite / PG16 / 前端全绿验收，已入库 `ebfa2a2`**。
- **已实现模块**：
  - `W01`：工程骨架、新项目 `AGENTS.md`、`INTERFACE.md`、`HANDOVER.md`、`README.md`、`config/models.yaml`、`core/settings.py`、`core/privacy_sanitizer.py`、`core/llm_gateway.py`；
  - `W02`：双轨域名白名单硬门禁（`config/domain_allowlist.yaml` + `core/domain_allowlist.py`）、全离线高仿真测试靶场与本地可编程服务（`range/mock_portal.py` + `range/server.py`）；
  - `W03`：异步隔离 Playwright 浏览器池（`core/browser_pool.py`）、按字段分行加密凭证保险柜（`core/credential_vault.py`）与内存盲填注入器（`core/blind_injector.py`）；
  - `W04`：CDP 无障碍树全框架抽取与 4 类唤醒门控（`core/perception_models.py` + `core/axtree_extractor.py`，显式声明仅支持 Chromium）、离线 Pillow SoM 与 `+120px` ROI 局部裁剪（`core/som_vision.py`）、24 图真 Chromium VLM 选型套件与 CLI（`core/vlm_benchmark.py` + `scripts/run_vlm_benchmark.py`，统一 `temperature=0.0`）；
  - `W05`：运营侧确定性安全策略（`config/safety_policy.yaml`）、不可变执行契约（`core/executor_models.py`）、目标网页 DOM `Decimal`（`0.01` 元）反读对账引擎（`core/decimal_reconciler.py`）、代码层不可绕过安全闸门与一次性 HMAC-SHA256 审批签章（`core/safety_gate.py`，含 `AUTH/BUSINESS` 阶段锚定、单向只升不降、CAPTCHA 三态与点击后 `HIGH_RISK_VIOLATION` 补偿控制）及全量 9 动作底层执行器（`core/action_executor.py`）；
  - `W06`：LLM-First 规划/自愈契约（`core/planner_models.py`）、多格式确定性附件解析与显式点名列 `Decimal` 汇总（`core/attachment_parser.py`，`pypdf==7.1.1` + OOXML 防静默错算）、三档降级预算配置与单任务独立熔断器（`config/tier_budgets.yaml` + `core/tier_controller.py`）及报错回灌自愈编排闭环（`core/task_planner.py`，含 `resume_after_clarification`、执行前纵深复核与 `<untrusted_page_observation>` 防注入定界）。
  - `W07`：审计数据契约（`core/audit_models.py`）、字段身份优先跨 iframe 敏感框探测（含 `snapshot=` 传入真实 `AXNode.bbox.area`/`testid`/`value` 字段对齐微修）与最低模糊半径/大框像素化实色遮罩 WebP/JPEG 压缩存储 + fail-closed TTL/FIFO 磁盘回收（`core/audit_frame_store.py`）及 SQLite WAL + `busy_timeout=5000` + `BEGIN IMMEDIATE` 串行只追加哈希链存储与盘上帧字节篡改 `TAMPERED` 核验（`core/audit_chain_store.py`）。
  - `W08`：企业级多租户 FastAPI 后端服务（`backend/models.py`, `backend/auth_store.py`, `backend/rbac.py`, `backend/state_store.py`, `backend/sse_bus.py`, `backend/live_stream.py`, `backend/task_manager.py`, `backend/app.py`，`websockets==17.4`）、四角色 RBAC 与 `60s` 同作用域可续连流票据（按通道细粒度校验 + 过期自动清理）、租户双人复核会签开关与任务级 `asyncio.Lock` 串行互斥、三库以 `audit.db` 为唯一事实源（先写链后写投影 + 启动自动回填）、`resolve_frame_tenant` 严格三分支 `FRAME_RECLAIMED` 豁免反查、L3 挑战过期/DOM 漂移纯只读重定位重签（真实 `executor.get_session_phase(session_id)` + `Decimal` 预核 + 违规锁死拦截）、全异常路径浏览器池零泄漏与挂起超保活强释、SSE 实时步流与 WS 三视图脱敏/有界队列背压/先审后执「只透传、不计算」纯原生滑块拖曳接管；`core/task_planner.py` 向后兼容新增 `on_event` SSE 隔离回调与 `on_audit` 严格 fail-closed 审计回调。
  - `W09`：`frontend/` Vue 3.5 + TypeScript + Vite + Pinia + Vue Router + Vitest 工业深色三栏（`350px 1fr 370px`）主驾驶舱（`vue@3.5.46` / `pinia@4.1.0` / `vue-router@5.5.2` / `typescript@5.9.3` / `vite@7.3.8` / `vitest@4.1.12`）：覆盖画面一（`fast`/`balanced`/`precision` 档位、`credential-options` 联动、`.xlsx/.pdf/.docx` 校验、`NEEDS_CLARIFICATION` 原地续跑、`NEEDS_RERUN` 强制附件重确认）、画面二（`Clean`/`SoM`/`AXTree` 仅驻内存三视图、SSE 15 事件与 `EventSource.CLOSED` 重签+单调去重+快照校准、「只透传、不计算」纯原生拖曳接管）、画面三（ROI 截图、`Decimal` 精确字符串逐字段对账、双人复核与 `409` 重拍照自动切单）；后端新增最小只读接口 `GET /api/v1/tasks/credential-options`（`PERM_TASK_CREATE`、租户/授权窗/角色三滤、零密文占位符）。
  - `W10`：轨迹蒸馏编译器与 0-Token 混合回放自愈闭环（`core/script_models.py`, `core/trajectory_distiller.py`, `core/script_store.py`, `core/hybrid_replay.py`）：终局清理前经 `privacy_sanitizer` 全量脱敏 best-effort 持久化 `task_source_traces`（默认 TTL 30 且可配，秘钥命中替换 `"[REDACTED]"`，未匹配附件置空不写宿主路径），支持三槽位归一化（`{{vault_field.*}}`/`{{attachment.*}}`/`{{param.*}}`）、禁止二次蒸馏与单任务多凭证塌缩、独立 `scripts.db` WAL + 不可变 `v{n}.json` 双 SHA-256 防篡改（含 `expected_field_templates`）、回放运行器全入口强制 `PUBLISHED`（含 `SCRIPT_NOT_PUBLISHED` 硬阻断）与双对象防漂移、0 LLM 常规步执行直通 `ActionExecutor`/`SafetyGate` L3 审批与真实 WS 滑块拖曳、`PLACEHOLDER_UNRESOLVED` 出口阻断、确定性失配回落 `AgentOrchestrator.continue_from_state` 原地自愈并聚合 `PROPOSAL_PENDING`；后端 `backend/` 落地 `PERM_SCRIPT_READ`/`PERM_SCRIPT_MANAGE`、7 个 `/api/v1/scripts*` 治理端点与 `POST /api/v1/tasks` 的 `script_id`/`script_params` 调度，前端画面一同步接入按 `profile_id` 过滤的已发布剧本选择器与 JSON 参数输入。
  - `W11`（`9294edc`）：PG16 生产持久化、Browser Farm 与五容器可配并发交付（`core/db_engine.py`, `core/settings.py`, `backend/auth_store.py`, `backend/state_store.py`, `backend/app.py`, `core/credential_vault.py`, `core/audit_chain_store.py`, `core/script_store.py`, `scripts/migrate_sqlite_to_pg.py`, `tests_pg/`）：统一 `weboperon` 单库四 Schema（`backend`/`audit`/`vault`/`scripts`，`psycopg[binary]==3.3.9`、`CREATE SCHEMA IF NOT EXISTS` 先建再建表），`PgNumericDecimalStr`（`NUMERIC(18,4)`）与 `PgTimestamptzIsoStr`（`TIMESTAMPTZ`）方言透明适配，`audit.audit_chain_entries` 保持 `created_at: String(64)` 与 `payload_json: TEXT` 并增 `created_at_ts TIMESTAMPTZ`，PG 分支以 `pg_advisory_xact_lock` + `plpgsql` `append-only` 触发器防篡改，`DistilledScriptStore` 抽象 `ScriptStoreBackend`（SQLite 保留 `_conn`/`_lock`，PG 使用 `IDENTITY` + `ON CONFLICT` + 双部分唯一索引），`backend/app.py` 保持单进程 `--workers 1`（`GET /health` 增加 `SELECT 1` 探针），五容器精确版本钉死编排（`postgres:16.8-alpine`、`redis:7.4.3-alpine` 容器保留未接入、`browser-farm` 非 root/`fonts-noto-cjk`/`shm_size: 1gb`、`app`、`nginx` 由 `node:24.15.0-alpine` 构建前端打入 `nginx:1.27.5-alpine` 并锁定 `upstream app:8000` 与 `NGINX_CLIENT_MAX_BODY_MB=25`），配四库 15 表幂等迁移脚本与 `linux/amd64` 三卷离线安装包。
  - `W12`（`1d44a90`）：前端全量四视图补齐、标书式浅色企业风升级与只读成本/审计/Vault 聚合（`backend/analytics.py`, `backend/models.py`, `backend/state_store.py`, `backend/app.py`, `core/audit_models.py`, `core/audit_chain_store.py`, `core/script_store.py`, `frontend/`）：新增 5 个受 `PERM_AUDIT_READ` 保护的只读 `GET` 端点（`/analytics/summary`、`/analytics/cost-series`、`/analytics/tier-policy`、`/audit/timeline`、`/vault/summary`），金额全程 `Decimal(0.0001)` 字符串累加、时间过滤按 UTC `created_at_ts`（历史 `NULL` 无时间过滤时保留且前端回退显示 `created_at`）、`chain_verification` 仅回 `{valid: bool}`、时间轴扫描复用 `_resolve_frame_binding()` 不写 `SECURITY_ALERT` 而单帧探测返回 404 + `SECURITY_ALERT`、`/vault/summary` default-deny 零明文并收口到 `BackendStateStore`；全站视觉切换为标书式浅色企业风（`tokens.css`，仅 `LiveCanvasPanel.vue` 直播画布保留中性暗框，W09 组件仅改 `<style scoped>` 颜色变量），补齐 `/distill`、`/cost`、`/compliance` 视图及 `TopNavShell` 四页签。
  - `W12.5`（`aa58f55`）：租户级模型自定义配置与网关目录治理（`core/credential_vault.py`, `core/settings.py`, `core/llm_gateway.py`, `core/planner_models.py`, `core/task_planner.py`, `backend/auth_store.py`, `backend/state_store.py`, `backend/models.py`, `backend/analytics.py`, `backend/task_manager.py`, `backend/app.py`, `scripts/migrate_sqlite_to_pg.py`, `frontend/src/types/api.ts`, `frontend/src/api/analytics.ts`, `frontend/src/views/CostView.vue`）：双 `Base` 独立建表（`backend.tenant_model_configs` 归 `_AuthBase`、`backend.task_cost_ledgers` 归 `_StateBase`，PG 共 17 表且初始化顺序无关）、可追加 `models.yaml` 目录 + BYOK 自由模型名、`/probe`（`follow_redirects=False`/SSRF 422 拦截/`429` 限流/零 Key 回显）、`GLOBAL_LOCK > TASK_OVERRIDE > TENANT_CUSTOM > DEFAULT_FALLBACK` 优先链、`require_byok_vision` (`422 VISION_BYOK_REQUIRED`) 与 `vision_route_source` 追踪、双源 `forbidden_secrets`（Vault + 租户 BYOK Key）防泄、`CostView` 平台成本 vs 租户估算成本（`MEASURED`/`UNMETERED`/`UNKNOWN` + `SELF_REPORTED` 免责）两列改造；W12 的 3 处 `cost-series` 断言随响应扩展同步为全键精确等值（并覆盖有/无 ledger 的 `MEASURED` / `UNMETERED` / `UNKNOWN` 三态，通过 `assert_cost_point_shape` 辅助函数收口）。
  - `W12.6`（`99fd78a`）：跨项目端口分配与本地开发环境统一（零业务代码改动，`frontend/vite.config.ts`, `deploy/.env.docker.dev.example`, `deploy/.env.docker.example`, `.env.example`, `docker-compose.yml`, `docker-compose.prod.yml`, `scripts/dev_env.ps1`, `README.md`）：本地 Vite 代理改指 `127.0.0.1:8010`（避开 `BidGuard` `8000`）、Docker dev（`8080`/`15433`）与 prod（`80`）模板严格拆分、五容器（`postgres` + `redis`[保留未接入] + `browser-farm` + `app` + `nginx`）WSL2 内存基准（单栈 `6GB` / 三项目并行 `12GB`）、禁用端口 `80`/`8081` 防护及纯英文 ASCII `scripts/dev_env.ps1`（`check`/`start`/`status`/`stop`，缺密钥 fail-closed 拒启）。
  - `W13`（`ebfa2a2`）：模型配置屏、Excel/CSV 批量队列、夜间 DeepSeek 低谷调度与合规审计导出（`core/settings.py`, `core/attachment_parser.py`, `core/llm_gateway.py`, `core/task_planner.py`, `backend/state_store.py`, `backend/models.py`, `backend/task_manager.py`, `backend/batch_manager.py`, `backend/report_exporter.py`, `backend/app.py`, `scripts/migrate_sqlite_to_pg.py`, `frontend/`, `tests/`, `tests_pg/`）：交付 `SCRIPT_ADMIN` `/model-config` 屏（含 W12.5 `§2.9` 视觉数据流向三态常驻提醒、`require_byok_vision`、`DELETE` 清空与 `/probe` 5 字段回执）；`_StateBase` 新增 `backend.batch_jobs` & `backend.batch_items`（PG 总表 `17→19`，`(batch_id, row_index)` 唯一约束、进程内 `min(BROWSER_POOL_MAX_SESSIONS, BATCH_MAX_CONCURRENCY)` 并发与重启 `RUNNING→PENDING` 恢复且按 `attempts > max_retries + 1` 判超限）；两段式 `/batches/preview`（首次省略映射固定 `200`，显式复验/结构/行值失败 `422 BATCH_PREVIEW_INVALID` 返回完整预览对象）；`script` 钉死 `expected_script_version`（`SCRIPT_NOT_PUBLISHED`）+ `instruction` 次路径；`L3_PARKED` 立即归还池席位 + 方案 A `/parked-snapshot` 只读脱敏投影（零改动 `rbac.py`）+ `/replay` 鲜活重开（待签 `PENDING_FRESH_L3_APPROVAL` 二次重放 `409 ITEM_AWAITING_LIVE_APPROVAL`、已取消批次重放与续跑均 `409 BATCH_CANCELLED`）+ `TAKEOVER_HOLD` 独立隔离；`PENDING_BUDGET`（`BATCH_MAX_COST_RMB` Decimal 熔断）；`WAITING_OFFPEAK`（`02:00-08:00` 按行路由，显式 GLM 等保留原模型回落 `text` 不换模且不吞配置损坏）；纯标准库 HTML/确定性 ZIP + 独立 `ChromiumPdfRenderer`（禁外网/不占业务池）合规导出与 6 页签前端；同步更新 `.env*` 与 `docker-compose*.yml` 的 `BATCH_*`/`EXPORT_PDF_*` 变量。
  - `W13.1`（已入库 `a108050`）：取消批次连带作废鲜活 L3 审批与会话释放（`backend/batch_manager.py`, `backend/app.py`, `frontend/src/views/BatchView.vue`, `frontend/tests/w13_model_config_and_batch.spec.ts`, `tests/test_w13_1_batch_cancel_live_l3.py`）：`cancel_batch()` 异步化并通过 `list_all_batch_items` 全量扫描 `PENDING_FRESH_L3_APPROVAL` 行级联 `task_manager.cancel_task()`（复用 `_assert_can_manage_batch` 放行 `SCRIPT_ADMIN`、单审/二审审批置 `EXPIRED_OR_STALE`、归还席位、任务锁竞态安全、兜底绝不覆盖已完成行事实；`RUNNING` 跑完当行即停、`TAKEOVER_HOLD` 残留留档至 W14 红队明示）。
  - `W13.3`（已入库 `d99679f`）：本地演示快捷登录与开发种子账号（`core/settings.py`, `backend/models.py`, `backend/auth_store.py`, `backend/app.py`, `scripts/seed_dev_accounts.py`, `frontend/src/types/api.ts`, `frontend/src/api/client.ts`, `frontend/src/stores/auth.ts`, `frontend/src/views/LoginView.vue`, `.env.example`, `deploy/.env.docker.dev.example`, `deploy/.env.docker.example`, `docker-compose.yml`, `tests/test_w13_3_demo_login.py`, `frontend/tests/login_demo.spec.ts`）：`AppSettings` `SecretStr` 持有演示口令 + `MODEL_ENV=prod` fail-closed 拒启；公开 `/api/v1/auth/login-options` 与 `/api/v1/auth/demo-login`（body 仅 `{"username"}`、严格走 `authenticate_user` + scrypt、未知用户 `403`、关闭态 `404`）；`AuthStore.reset_user_password()` 与幂等 `scripts/seed_dev_accounts.py`（支持 `--reset`，输出无明文）；前端 4 张快捷角色登录卡 + `401` 豁免；`docker-compose.prod.yml` 零改动。
  - `W13.2`（已入库 `882f8e0`）：Git 跨平台 `.gitattributes` 与全仓 LF 行尾锁定（根目录 `.gitattributes` 显式锁定全文本与 `*.ps1` `text eol=lf`、常见二进制格式 `binary`）：`git add --renormalize .` 零意外重写、`git check-attr -a` 全部命中预期、`git ls-files --eol` 全仓 `161` 份已跟踪文本 `i/lf w/lf` 且无 BOM / `crlf=0`、`git check-ignore -v .env` 命中 `.gitignore`、Windows `core.autocrlf=true` 下 `git checkout-index --all` 签出全部保持 `crlf=0`；严格零业务代码、配置及依赖改动。
- **最新验收基线（W13.2 `882f8e0` 已入库；下一步 W13.4 两角色统一工作台）**：
  - Python 默认 SQLite 离线全量回归：`134 passed, 0 failed, 0 skipped`（`tests/test_w01...` ~ `tests/test_w13_3_demo_login.py`）；
  - PG16 实库全量回归（`127.0.0.1:15433/weboperon_test`）：`21 passed, 0 failed, 0 skipped`（`tests_pg/`）；
  - 前端工程验收：`vue-tsc --noEmit` 0 错误、`vitest run` `12 files / 34 passed`、`vite build` 通过；
  - 独立 `ChromiumPdfRenderer` 本机真 Chromium PDF 冒烟通过（中文 HTML + 外部图片外链拦截，`PDF_LEN=30354`、`HEADER=b'%PDF-1.4'`）；
  - W13.3 实机联调：本地/容器 `scripts/seed_dev_accounts.py` 创建/幂等/`--reset`/禁用拒启均实测通过；Docker 栈（`127.0.0.1:8080`）+ 真 Chromium 验证开启态 4 角色卡片点击登录（请求体仅 `{"username":"op1"}`、`/auth/me` `200`、未知用户 `403`、日志有 `DEMO_LOGIN` 且无口令明文）与关闭态（`/login-options` 空列表、`/demo-login` `404`、DOM 0 张卡片）均通过。
- **三项目端口基准与 WSL2 内存口径（W12.6）**：
  - `WebOperon-Agent`：五容器（`postgres` + `redis`[保留未接入] + `browser-farm` + `app` + `nginx`）dev/smoke 为 **`8080`** / PG **`15433`**（`deploy/.env.docker.dev.example`）；本地裸跑后端 **`8010`** / Vite **`5173`**（`.env.example` + `scripts/dev_env.ps1`）；独立生产交付保持 **`80`**（`docker-compose.prod.yml` + `deploy/.env.docker.example`）；
  - `BidGuard-Agent`：保持 **`8000`** / PG **`15432`** 不动；`Contract-Review-Agent`：不改外部仓库，同机运行使用 `APP_PORT=8082` 覆盖；宿主机 **`80`**（Windows `HTTP.sys`）与 **`8081`**（VMware NAT）全局禁止分配；
  - WSL2 `.wslconfig` 内存：单栈五容器冒烟最低建议 **`6GB`**，三项目并行开发/联调推荐 **`12GB`**。

```text
# W12 五容器两段式冒烟（postgres/redis/app/nginx + browser-farm，均 healthy）实测输出：
[SMOKE] GET /health -> 200 {'status': 'ok', 'database': 'ok', 'db_dialect': 'postgresql'}
[SMOKE] SPA routes (/, /cockpit, /distill, /cost, /compliance) -> all 200 HTML
[SMOKE] SCRIPT_ADMIN GET /scripts -> 200; GET /analytics/summary -> 403
[SMOKE] /analytics/summary tenant_a=0.1000 (tasks=5) vs tenant_b=0.5000 (tasks=1)
[SMOKE] /audit/timeline tenant_a count=3, chain_verification={'valid': True}
[SMOKE] /vault/summary tenant_a total_count=2, zero plaintext verified
[SMOKE] POST to all 5 W12 read-only routes -> 405 Method Not Allowed
[STAGE2] browser-farm CDP OK: farm-ok
[VISUAL_QA] Cockpit computed styles: {'bodyBg': 'rgb(245, 247, 250)', 'bodyColor': 'rgb(15, 23, 42)', 'cardBg': 'rgb(255, 255, 255)', 'canvasBg': 'rgb(15, 23, 42)'}
[VISUAL_QA] 4 screenshots captured at 1440x900; W12 views have 0 console/page errors
```

## 3. 里程碑依赖路线（不定工期、不砍功能）

- **M1（`W01 ~ W07`）**：核心内核闭环 + 内置高仿真靶场全自动机检全绿
- **M2（`W01 ~ W12`）**：**可对外实机演示、可报价销售**（含自家标书后台实弹演示与 4C8G 起步 1～2 并发可配容器化交付）
- **M3（`W01 ~ W14`）**：全量企业级安全封板（红队对抗、夜间批量调度与审计导出）

## 4. 冷启动口令

> 「先读取 AGENTS.md 和 HANDOVER.md，然后读 docs/cards/ 里最新一张卡，汇报理解后等我派活。」
