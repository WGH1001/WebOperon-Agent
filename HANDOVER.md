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

## 2. 当前基线（截至 W08 提交 & W07 snapshot 微修验收）

- **开发阶段**：已完成 `W01`（`d6cdb56`）、`W02`（`ac6170e`）、`W03`（`2cd2624`）、`W04`（`f71bc47`）、命名规范同步（`4e1b989`）、`W05`（`f551982`）、`W06`（`9188cf5`）、`W07`（`a520779`，M1 收官）与 `W08`（`47055c2`），并完成 `W07` `detect_sensitive_boxes(..., snapshot=...)` 属性对齐微修（待用户确认 commit），已起草 **`W09`（前端核心三画面主驾驶舱卡）**。
- **已实现模块**：
  - `W01`：工程骨架、新项目 `AGENTS.md`、`INTERFACE.md`、`HANDOVER.md`、`README.md`、`config/models.yaml`、`core/settings.py`、`core/privacy_sanitizer.py`、`core/llm_gateway.py`；
  - `W02`：双轨域名白名单硬门禁（`config/domain_allowlist.yaml` + `core/domain_allowlist.py`）、全离线高仿真测试靶场与本地可编程服务（`range/mock_portal.py` + `range/server.py`）；
  - `W03`：异步隔离 Playwright 浏览器池（`core/browser_pool.py`）、按字段分行加密凭证保险柜（`core/credential_vault.py`）与内存盲填注入器（`core/blind_injector.py`）；
  - `W04`：CDP 无障碍树全框架抽取与 4 类唤醒门控（`core/perception_models.py` + `core/axtree_extractor.py`，显式声明仅支持 Chromium）、离线 Pillow SoM 与 `+120px` ROI 局部裁剪（`core/som_vision.py`）、24 图真 Chromium VLM 选型套件与 CLI（`core/vlm_benchmark.py` + `scripts/run_vlm_benchmark.py`，统一 `temperature=0.0`）；
  - `W05`：运营侧确定性安全策略（`config/safety_policy.yaml`）、不可变执行契约（`core/executor_models.py`）、目标网页 DOM `Decimal`（`0.01` 元）反读对账引擎（`core/decimal_reconciler.py`）、代码层不可绕过安全闸门与一次性 HMAC-SHA256 审批签章（`core/safety_gate.py`，含 `AUTH/BUSINESS` 阶段锚定、单向只升不降、CAPTCHA 三态与点击后 `HIGH_RISK_VIOLATION` 补偿控制）及全量 9 动作底层执行器（`core/action_executor.py`）；
  - `W06`：LLM-First 规划/自愈契约（`core/planner_models.py`）、多格式确定性附件解析与显式点名列 `Decimal` 汇总（`core/attachment_parser.py`，`pypdf==7.1.1` + OOXML 防静默错算）、三档降级预算配置与单任务独立熔断器（`config/tier_budgets.yaml` + `core/tier_controller.py`）及报错回灌自愈编排闭环（`core/task_planner.py`，含 `resume_after_clarification`、执行前纵深复核与 `<untrusted_page_observation>` 防注入定界）。
  - `W07`：审计数据契约（`core/audit_models.py`）、字段身份优先跨 iframe 敏感框探测（含 `snapshot=` 传入真实 `AXNode.bbox.area`/`testid`/`value` 字段对齐微修）与最低模糊半径/大框像素化实色遮罩 WebP/JPEG 压缩存储 + fail-closed TTL/FIFO 磁盘回收（`core/audit_frame_store.py`）及 SQLite WAL + `busy_timeout=5000` + `BEGIN IMMEDIATE` 串行只追加哈希链存储与盘上帧字节篡改 `TAMPERED` 核验（`core/audit_chain_store.py`）。
  - `W08`：企业级多租户 FastAPI 后端服务（`backend/models.py`, `backend/auth_store.py`, `backend/rbac.py`, `backend/state_store.py`, `backend/sse_bus.py`, `backend/live_stream.py`, `backend/task_manager.py`, `backend/app.py`，`websockets==17.4`）、四角色 RBAC 与 `60s` 同作用域可续连流票据（按通道细粒度校验 + 过期自动清理）、租户双人复核会签开关与任务级 `asyncio.Lock` 串行互斥、三库以 `audit.db` 为唯一事实源（先写链后写投影 + 启动自动回填）、`resolve_frame_tenant` 严格三分支 `FRAME_RECLAIMED` 豁免反查、L3 挑战过期/DOM 漂移纯只读重定位重签（真实 `executor.get_session_phase(session_id)` + `Decimal` 预核 + 违规锁死拦截）、全异常路径浏览器池零泄漏与挂起超保活强释、SSE 实时步流与 WS 三视图脱敏/有界队列背压/先审后执「只透传、不计算」纯原生滑块拖曳接管；`core/task_planner.py` 向后兼容新增 `on_event` SSE 隔离回调与 `on_audit` 严格 fail-closed 审计回调。
- **最新验收基线**：`test_w01_settings_and_gateway.py`（11 项）+ `test_w02_range_and_allowlist.py`（17 项）+ `test_w03_browser_pool_and_vault.py`（8 项）+ `test_w04_perception_and_vlm_benchmark.py`（8 项）+ `test_w05_executor_and_safety_gate.py`（12 项）+ `test_w06_planner_heal_and_circuit_breaker.py`（13 项）+ `test_w07_audit_frames_and_hash_chain.py`（13 项，含 `snapshot=` 真实 `AXNode` 脱敏遮罩与 Chromium `AXTreeExtractor` 联动回归）+ `test_w08_backend_rbac_sse_ws.py`（14 项，含 AuthN/RBAC/跨租户隔离、双人复核、L3 挑战过期与 DOM 漂移三分支重定位重签、挂起超时释池、SSE 同票据续传与 WS 三视图/纯透传靶场 Chromium 全链路闭环）全量实跑 **96 passed, 0 skipped, 0 failed**，相关改动通过 UTF-8 无 BOM + LF 与 `AGENTS.md` 红线机检。

## 3. 里程碑依赖路线（不定工期、不砍功能）

- **M1（`W01 ~ W07`）**：核心内核闭环 + 内置高仿真靶场全自动机检全绿
- **M2（`W01 ~ W12`）**：**可对外实机演示、可报价销售**（含自家标书后台实弹演示与 4C8G 起步 1～2 并发可配容器化交付）
- **M3（`W01 ~ W14`）**：全量企业级安全封板（红队对抗、夜间批量调度与审计导出）

## 4. 冷启动口令

> 「先读取 AGENTS.md 和 HANDOVER.md，然后读 docs/cards/ 里最新一张卡，汇报理解后等我派活。」
