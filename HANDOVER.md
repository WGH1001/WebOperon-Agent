# HANDOVER · 行者（WebOperon）项目交接主文档

> 定位：跨会话接续与工程状态权威账本；每次完成一张任务卡后立即同步。

## 1. 项目定位与架构总览

- **项目名称**：行者 · WebOperon —— Web 自主执行 Agent
- **目录结构**：
  - `core/`：配置中心、脱敏护栏、双通道 LLM 网关与后续感知/执行/自愈/蒸馏内核
  - `backend/`：FastAPI 多租户服务、SSE 进度、WebSocket 操作直播与人工接管（W08 起建设）
  - `range/`：内置高仿真自动化测试靶场（W02 起建设）
  - `frontend/`：Vue 3 深色工业「任务下发 + 操作直播 + 人工放行」三画面驾驶舱（W09 起建设）
  - `config/`：`models.yaml` 等模型与白名单配置
  - `docs/cards/`：`00-全量串行任务卡总览与里程碑依赖.md` 与 `W01~W14` 任务卡
  - `tests/`：纯离线自动化回归测试套件

## 2. 当前基线（截至 W11 机检验收）

- **开发阶段**：已完成 `W01`（`d6cdb56`）、`W02`（`ac6170e`）、`W03`（`2cd2624`）、`W04`（`f71bc47`）、命名规范同步（`4e1b989`）、`W05`（`f551982`）、`W06`（`9188cf5`）、`W07`（`a520779` + 微修 `c3014e4`，M1 收官）、`W08`（`47055c2`）、`W09`（`0f6fd98`）、`W10`（`01989b9`）与 **`W11`（PostgreSQL 16 四 Schema 生产持久化、Browser Farm 与五容器可配并发交付，已通过复审，待提交）**，下一步待立卡起草 **`W12`**。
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
  - `W11`：PG16 生产持久化、Browser Farm 与五容器可配并发交付（`core/db_engine.py`, `core/settings.py`, `backend/auth_store.py`, `backend/state_store.py`, `backend/app.py`, `core/credential_vault.py`, `core/audit_chain_store.py`, `core/script_store.py`, `scripts/migrate_sqlite_to_pg.py`, `tests_pg/`）：统一 `weboperon` 单库四 Schema（`backend`/`audit`/`vault`/`scripts`，`psycopg[binary]==3.3.9`、`CREATE SCHEMA IF NOT EXISTS` 先建再建表），`PgNumericDecimalStr`（`NUMERIC(18,4)`）与 `PgTimestamptzIsoStr`（`TIMESTAMPTZ`）方言透明适配，`audit.audit_chain_entries` 保持 `created_at: String(64)` 与 `payload_json: TEXT` 并增 `created_at_ts TIMESTAMPTZ`，PG 分支以 `pg_advisory_xact_lock` + `plpgsql` `append-only` 触发器防篡改，`DistilledScriptStore` 抽象 `ScriptStoreBackend`（SQLite 保留 `_conn`/`_lock`，PG 使用 `IDENTITY` + `ON CONFLICT` + 双部分唯一索引），`backend/app.py` 保持单进程 `--workers 1`（`GET /health` 增加 `SELECT 1` 探针），五容器精确版本钉死编排（`postgres:16.8-alpine`、`redis:7.4.3-alpine` 容器保留未接入、`browser-farm` 非 root/`fonts-noto-cjk`/`shm_size: 1gb`、`app`、`nginx` 由 `node:24.15.0-alpine` 构建前端打入 `nginx:1.27.5-alpine` 并锁定 `upstream app:8000` 与 `NGINX_CLIENT_MAX_BODY_MB=25`），配四库 15 表幂等迁移脚本与 `linux/amd64` 三卷离线安装包。
- **最新验收基线**：**SQLite 111 + PG 13**（Python 默认 SQLite 全量回归 `111 passed, 0 skipped, 0 failed`；PG16 专项轨 `tests_pg/` 针对 `127.0.0.1:15433/weboperon_test` 实跑 `13 passed, 0 skipped, 0 failed`；前端 `vue-tsc --noEmit` 0 错误、`vite build` 产出 `frontend/dist/` 通过、`vitest run` `5 files / 15 passed, 0 skipped, 0 failed`；全量白名单文件通过 UTF-8 无 BOM + LF 与 `AGENTS.md` 红线机检）。

```text
$env:WEBOPERON_TEST_DATABASE_URL="postgresql+psycopg://weboperon:<pwd>@127.0.0.1:15433/weboperon_test"
.venv\Scripts\python.exe -m pytest tests_pg/ -q --tb=short
============================= test session starts =============================
platform win32 -- Python 3.12.0, pytest-9.2.0, pluggy-1.7.0
rootdir: E:\agent\WebOperon-Agent
configfile: pytest.ini
plugins: anyio-4.16.0
collected 13 items

tests_pg\test_pg_persistence_and_migration.py .............              [100%]

============================= 13 passed in 6.16s ==============================
```

## 3. 里程碑依赖路线（不定工期、不砍功能）

- **M1（`W01 ~ W07`）**：核心内核闭环 + 内置高仿真靶场全自动机检全绿
- **M2（`W01 ~ W12`）**：**可对外实机演示、可报价销售**（含自家标书后台实弹演示与 4C8G 起步 1～2 并发可配容器化交付）
- **M3（`W01 ~ W14`）**：全量企业级安全封板（红队对抗、夜间批量调度与审计导出）

## 4. 冷启动口令

> 「先读取 AGENTS.md 和 HANDOVER.md，然后读 docs/cards/ 里最新一张卡，汇报理解后等我派活。」
