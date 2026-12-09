# W30 · 多标签页并行子代理编排、DAG 拆分并发执行与多页签画布卡

> **状态**：已完成（代码与测试已入库 `5403422`）
> **前置**：`W29.9`（代码 `5e69dec` / 文档回填 `71c21f2`；SQLite `292 passed` / PG16 `39 passed` [24 表] / 前端 `36 files / 145 passed` / `vue-tsc` 0 / `vite build` 通过 / 禁用词 `W18_FILES_TOTAL=39 W18_HITS=0`）
> **性质**：V1.x 架构进阶特性卡（类 Antigravity 多标签页并行子代理）；**通过幂等补列复用 `backend.backend_tasks` 维持 PG 24 表不变**；**不新增第三方依赖**；六项冻结安全语义、租户强隔离、L3 物理硬拦截与 W14 红队门禁（R1–R10）**零降级、零回归**。

---

## 一、架构目标与核心原则

1. **隔离优先，并行无冲突**：绝不在单个 `BrowserSession` 内多路抢占同一页面；每个并发子任务从 `AsyncBrowserPool` 独立借用隔离 `BrowserContext` 会话（独立 Cookie、独立 DOM 快照、独立 `dom_hash` 审批锁与独立防篡改审计条目）。子任务继承父任务 `credential_id` 后在各自上下文独立盲填登录，**严禁跨 Context 导出或复制 Cookie**。
2. **显式可控，默认零侵入**：`POST /api/v1/tasks`（当前仅 Multipart Form 入口，非 JSON）新增可选表单参数 `execution_strategy: str = Form(default="single")`，仅允许 `"single"` 或 `"parallel_auto"`（大小写规范化后非法值统一 `HTTP 422`）；若同时传入 `script_id` 触发模板回放，强制走 `"single"`。`wait_for_initial_pause=False` 时先落库 `QUEUED` 并立即返回 `201`（防 504），由后台异步协程执行 `decompose_parallel_dag`：可拆且无环（`>= 2` 子任务）则原位升级为 `PARENT_DAG`，否则原位保持 `SINGLE` 正常执行。
3. **席位配额与数据依赖容错清晰**：
   - 并发上限公式：`eff_parallel_cap = min(settings.max_parallel_subtasks, max(1, browser_pool.max_sessions))`（**严禁修改** `.env*` 与 `docker-compose*.yml` 既有 `BROWSER_POOL_MAX_SESSIONS=2` 默认行以保 W28/W29 环境断言；仅文档说明并行推荐配 `4`）；
   - `Semaphore(eff_parallel_cap)` 许可须绑定子任务**完整生命周期直至终局释放**（含子任务处于 `PENDING_HUMAN_APPROVAL` / `WAITING_HUMAN_TAKEOVER` / `NEEDS_CLARIFICATION` 仍占池席位期间），避免过量派发导致后续兄弟任务撞 `BrowserPoolExhaustedError`；
   - 有依赖子任务（`depends_on`）等待所有前置子任务到达终局 `COMPLETED` 后，提取其 `receipt_summary` 经 `sanitize_text(..., forbidden_secrets=forbidden)` 清洗，作为只读前置上下文注入下游指令；并从父任务继承内存 `task_inputs`（`{{task_input.*}}` 映射），不在库表或日志落盘明文；
   - **既有状态枚举复用（不新增 `PARTIAL_FAILED`）**：保持 `BackendTaskStatus` 12 态不变；单子任务挂起仅暂停该子任务，兄弟任务继续并行；任一子任务 `TERMINATED_SECURITY` 时立即 fail-closed 级联中止其余非终局子任务并将父任务置 `TERMINATED_SECURITY`；若子任务出现 `FAILED` / `CIRCUIT_BROKEN` / `NEEDS_RERUN`，仅将其下游依赖子任务置 `CANCELLED`（兄弟无依赖任务继续完结），部分或全部失败时父任务最终落 `FAILED` 并在 `receipt_summary` 保留完整 `completed_subtasks` 与 `failed_subtasks` 明细。
4. **严格锁序防死锁与成本零双算**：
   - **严禁在持有父任务 `get_task_lock(parent_id)` 时嵌套获取任何子任务 `get_task_lock(child_id)`**，亦严禁在持子锁期间获取父锁；父取消时先写取消标志并在无父锁态级联取消子任务后再拿父锁收口；子任务终局经 lock-free 事件通知 `ParallelDagScheduler` 聚合推进；
   - `PARENT_DAG` 外壳不单独写 `task_cost_ledgers`，`backend/analytics.py` 在窗口筛选 `_filter_tenant_tasks_in_window` 显式跳过 `orchestration_mode == "PARENT_DAG"`；仅当 `parallel_auto` 降级为 `SINGLE` 时，可将 `decompose_parallel_dag` 消耗归入该 `SINGLE` 任务台账。

---

## 二、改造清单（含源码复核修订）

### 1. 数据模型、幂等补列与查询口径（`backend/state_store.py`, `backend/models.py`, `scripts/migrate_sqlite_to_pg.py`）

- `BackendTaskModel`（`backend.backend_tasks`）新增 4 个向后兼容字段，并在 `BackendStateStore._ensure_w19_columns()` 与 `scripts/migrate_sqlite_to_pg.py`（`ALTER TABLE` 幂等补列 + `backend_tasks` `_copy_table_rows` 列名单与默认值映射）同步补齐（PG 严格保持 **`24` 表**）：
  - `orchestration_mode: Mapped[str] = mapped_column(String(24), nullable=False, default="SINGLE")`（`"SINGLE" | "PARENT_DAG" | "CHILD_SUBTASK"`）；
  - `parent_task_id: Mapped[str | None] = mapped_column(String(64), index=True, nullable=True, default=None)`；
  - `subtask_key: Mapped[str | None] = mapped_column(String(64), nullable=True, default=None)`；
  - `depends_on_json: Mapped[str] = mapped_column(Text, nullable=False, default="[]")`；
- `BackendStateStore`：
  - `list_tasks(..., include_children: bool = True)` **默认必须保持 `include_children=True`**（保护 `analytics.py` 成本/窗口统计与回放/审计时间轴个人任务归属集合、`backend/app.py` `/api/v1/audit/chain/verify`）；新增 `include_children=False` 筛选分支供 `GET /api/v1/tasks` 默认列表去刷屏；
  - 新增 `list_subtasks_for_parent(parent_task_id: str, *, tenant_id: str) -> list[BackendTaskModel]`，并允许 `create_task` / `update_task` 可选传入上述 4 字段及 `receipt_summary: Mapping[str, Any] | None`；
  - `reconcile_task_projection_from_chain`：保持对 `PARENT_DAG` 终态与既有 `orchestration_mode` 不误覆盖。
- `backend/models.py`：
  - `TaskSummaryResponse` 新增向后兼容可选字段：`orchestration_mode: Literal["SINGLE", "PARENT_DAG", "CHILD_SUBTASK"] = "SINGLE"`、`parent_task_id: str | None = None`、`subtask_key: str | None = None`、`depends_on: list[str] = Field(default_factory=list)`；将 `receipt_summary` 由 `dict[str, str]` 放宽为 `dict[str, Any] = Field(default_factory=dict)`（保持 `completed_subtasks` / `failed_subtasks` 完整结构化明细回传不触发 Pydantic `500`）；
  - 新增 `ParentOrchestrationDetailResponse`（`parent: TaskSummaryResponse`、`subtasks: list[TaskSummaryResponse]`、`running_count` / `waiting_approval_count` / `waiting_takeover_count` / `completed_count` / `failed_count`）。

### 2. DAG 任务分解器与拓扑校验（`core/planner_models.py`, `core/task_planner.py`, `core/settings.py`）

- `core/settings.py`：`AppSettings` 新增 `max_parallel_subtasks: int = Field(default=3, ge=1, le=6)`（`MAX_PARALLEL_SUBTASKS`，仅增 Python 配置字段，**不改动**既有 `.env*`/`docker-compose*.yml` 模板行）。
- `core/planner_models.py`：新增 `SubtaskSpecSchema`（`subtask_key`、`title` ≤24 字、`instruction`、`start_url` 可选、`attachment_indices: list[int]`、`depends_on: list[str]`）与 `ParallelTaskGraphSchema`（`should_parallelize: bool`、`reason: str`、`subtasks: list[SubtaskSpecSchema]`），均设 `extra="forbid"`。
- `core/task_planner.py`：
  - 新增 `TaskPlanner.decompose_parallel_dag(...)` 与确定性 `validate_subtask_dag(graph, *, max_subtasks, attachment_count)`（Kahn 拓扑排环、禁自环/未知依赖键/重复 `subtask_key`、`attachment_indices` 越界校验与上限截取校验）；
  - `AgentOrchestrator` 新增轻量 `copy_task_inputs(src_task_id, dst_task_id)` 供子任务继承父任务 `{{task_input.*}}` 内存占位映射（子任务结束时独立清理 `dst_task_id`）。

### 3. DAG 并发调度器、路由与隔离边界（`backend/dag_scheduler.py`, `backend/task_manager.py`, `backend/app.py`, `backend/analytics.py`）

- 新建 `backend/dag_scheduler.py`（`ParallelDagScheduler`），由 `BackendTaskManager` 持有并在 `stop()` 时先于会话清理取消调度循环：
  - **并发与终局回调**：以 `eff_parallel_cap = min(settings.max_parallel_subtasks, max(1, browser_pool.max_sessions))` 控制 `asyncio.Semaphore`；向 `BackendTaskManager` 注册与 `_notify_batch_terminal` 对齐的 `_notify_dag_subtask_terminal` 终局唤醒钩子（覆盖 `_finalize_orchestrator_state`、`decide_approval` 拒绝/失败、`cancel_task`、`reap_expired_suspended_tasks` 及启动异常分支），**不误把 L3/接管挂起当作子任务终局**；
  - **异步原位升级防 504**：`start_task` 对 `"parallel_auto"`（且 `script_id` 为空）仍同步写 `TASK_STARTED` 审计与 `QUEUED` 任务行并立即返回 `201`；进入 `_runner()` 后绑定 `orchestrator.bind_task_runtime`（确保 `BYOK`/`forbidden_secrets`/`llm_plan_thinking_budget` 生效）并以 `_run_abortable_llm_call` 调用 `decompose_parallel_dag`（支持思考期间取消秒级打断）。若可拆且通过校验且期间未被取消，持父锁将父行原位升级为 `orchestration_mode="PARENT_DAG"`、`status="RUNNING"` 后**立即释放父锁**，推送 SSE 后拉起调度循环；否则原位保持 `SINGLE` 并入常规执行与汇总流程；
  - **级联控制与防孤儿派发**：`ParallelDagScheduler` 每次准备拉起子任务前复核父任务未被取消或安全终止；`cancel_task(parent_id)` 先登记父取消集合、停调度器并在无父锁下读子任务列表逐个调用 `cancel_task(child_id)`，全部收口后再拿父锁写入 `CANCELLED` 与 `TASK_FAILED(reason="CANCELLED")`；
  - **共享附件生命周期保护**：`POST /api/v1/tasks` 保存的 `upload_root` 仅在单子任务创建失败且尚未派生时保留、子任务仅只读切片访问父附件路径且**禁止单个子任务删除父 `upload_root`**；统一在 `PARENT_DAG` 全部终局后按附件策略管理。
- `backend/app.py`：
  - `POST /api/v1/tasks` Multipart Form 参数新增 `execution_strategy: str = Form(default="single")`，严格校验仅接受 `"single" | "parallel_auto"`（否则 `HTTP 422`）；若 `eff_script_id` 非空则强制 `"single"`；
  - `GET /api/v1/tasks` 新增 `include_children: bool = Query(default=False)` 传给 `state_store.list_tasks(..., include_children=include_children)`；
  - 新增 `GET /api/v1/tasks/{task_id}/subtasks`（租户隔离 + `assert_owner_or_admin`，返回 `ParentOrchestrationDetailResponse`）。
- `backend/analytics.py`：
  - `_filter_tenant_tasks_in_window` 显式跳过 `getattr(row, "orchestration_mode", "SINGLE") == "PARENT_DAG"` 行，确保 `/analytics/summary` 与 `/analytics/cost-series` 绝不重复计算父壳。

### 4. 前端轻侵入多页签画布与契约兼容（`frontend/src/types/api.ts`, `frontend/src/api/client.ts`, `frontend/src/api/sse.ts`, `frontend/src/utils/formatters.ts`, `frontend/src/stores/cockpit.ts`, `frontend/src/components/TaskSubmitPanel.vue`, `frontend/src/components/LiveCanvasPanel.vue`, `frontend/src/components/ExecutionTimeline.vue`）

- **类型与 SSE/文案映射**：
  - `types/api.ts`：`TaskSummary` 增加可选 `orchestration_mode`、`parent_task_id`、`subtask_key`、`depends_on`，`receipt_summary` 兼容 `Record<string, unknown>`；新增 `ParentOrchestrationDetail` 接口；`SSEEventName` 与 `api/sse.ts` 注册 `'subtask_updated'`；
  - `utils/formatters.ts` 与 `ExecutionTimeline.vue`：补齐 `subtask_updated: '子任务进度更新'` 与简洁摘要格式化；`api/client.ts` `CreateTaskFormPayload` 新增可选 `execution_strategy?: 'single' | 'parallel_auto'` 与 `getTaskSubtasks(parentId)`；
  - 全站 `frontend/src/**/*.{vue,ts}` 严格保持 `w18` 禁用词零命中。
- **轻侵入多页签状态机（`stores/cockpit.ts`）**：
  - 保留单 `activeTaskId` + `activeTask` 驱动画面/时间线/审批/接管不变，新增 `activeDagParentId: ref<string | null>(null)` 与 `dagSubtasks: ref<TaskSummary[]>([])`；
  - 选中 `PARENT_DAG` 时连接父任务 **SSE**（监听 `subtask_updated` 刷新子列表）但**不调用 `ensureLiveWS`**，避免无浏览器的父任务 WS 报错；选中 `CHILD_SUBTASK`（含从审批/通知直接跳转）时同步载入并保持所属 `activeDagParentId` 与 `dagSubtasks`；选中无关 `SINGLE` 任务或登出重置时清空两者；
  - 修复 `loadInitialWorkspace()`：若当前 `activeTaskId` 为不在顶层 `tasks` 列表中的子任务且所属父任务仍活跃，继续保留或重连该子任务视图而非强切回列表首条；
  - 切换子任务页签直接调用 `selectTask(subtaskId)`；若子任务处于待审批且有 `pending_approval_id`，同步选中右侧对应审批单。
- **组件展示（`TaskSubmitPanel.vue`, `LiveCanvasPanel.vue`）**：
  - `TaskSubmitPanel.vue` 高级选项区新增勾选「自动拆解并行执行」（选定操作模板或自由访问约束不受影响，未勾选默认 `'single'`）；
  - `LiveCanvasPanel.vue`：当 `activeDagParentId` 与 `dagSubtasks.length > 0` 时渲染顶部标签栏 `data-testid="subtask-tab-bar"`（「总览聚合」+ 各子任务页签）；当 `activeTask.orchestration_mode === 'PARENT_DAG'` 时在画布区展示 **总览聚合卡** `data-testid="dag-overview-card"`（含依赖关系、状态汇总、各子任务「查看直播」与 `PENDING_HUMAN_APPROVAL`/`WAITING_HUMAN_TAKEOVER` 快捷跳转按钮 `data-testid="subtask-jump-btn-{task_id}"`），且安全格式化结构化 `completed_subtasks`/`failed_subtasks` 摘要。

---

## 三、允许修改白名单

- 核心：`core/settings.py`、`core/planner_models.py`、`core/task_planner.py`；
- 后端：新建 `backend/dag_scheduler.py`；修改 `backend/state_store.py`、`backend/models.py`、`backend/task_manager.py`、`backend/app.py`、`backend/analytics.py`、`scripts/migrate_sqlite_to_pg.py`；
- 前端：`frontend/src/types/api.ts`、`frontend/src/api/client.ts`、`frontend/src/api/sse.ts`、`frontend/src/utils/formatters.ts`、`frontend/src/stores/cockpit.ts`、`frontend/src/components/TaskSubmitPanel.vue`、`frontend/src/components/LiveCanvasPanel.vue`、`frontend/src/components/ExecutionTimeline.vue`；
- 测试：
  - 新建 `tests/test_w30_parallel_dag_orchestration.py`；
  - 新建 `tests_pg/test_w30_pg_parallel_dag_and_migration.py`；
  - 新建 `frontend/tests/w30_parallel_subtask_tabs.spec.ts`；
- 文档：`HANDOVER.md`、`INTERFACE.md`、`docs/cards/00-全量串行任务卡总览与里程碑依赖.md`、本卡（及说明并行部署可调高 `BROWSER_POOL_MAX_SESSIONS=4` 的运维文档如 `README.md`，严禁修改 `.env*` 与 `docker-compose*.yml` 既有行）。

**禁止修改**：W14 六项冻结安全语义与核心模块（`core/safety_gate.py`、`core/credential_vault.py`、`core/domain_allowlist.py`）；`.env*` 与 `docker-compose*.yml` 既有配置行；PG 保持 **24 表**（仅幂等补列）；不新增第三方依赖。

---

## 四、验收标准

1. **后端与内核（`tests/test_w30_parallel_dag_orchestration.py`）**：
   - **参数校核与模板互斥**：`POST /api/v1/tasks` Multipart `execution_strategy=invalid` 返回 `422`；传入 `script_id` + `execution_strategy=parallel_auto` 时强制 `SINGLE` 不触发 `decompose_parallel_dag`；`wait_for_initial_pause=False` 秒回 `201 QUEUED`，后台异步升级 `PARENT_DAG` 或降级 `SINGLE`；
   - **席位公式与独立上下文**：`BROWSER_POOL_MAX_SESSIONS=2` 下 `eff_parallel_cap = 2`（不减 1），`sub_a`/`sub_b` 并发各自获取独立 `BrowserSession`、继承凭证独立登录无跨上下文共享，且 `task_inputs` 内存占位符正常继承；`validate_subtask_dag` 拦截环路/越界/未知依赖；
   - **挂起不阻塞兄弟 + 终局信号 + 部分失败复用枚举**：`sub_a` 命中 `PENDING_HUMAN_APPROVAL` 时下游等待、`sub_b` 继续跑完，且不提前释放 `sub_a` 信号量许可；`sub_a` 失败时下游置 `CANCELLED`、兄弟完成后父落 `FAILED` 且 `receipt_summary` 含完整 `completed_subtasks`/`failed_subtasks`；
   - **安全 fail-closed 与并发零死锁**：`sub_a` 命中 `TERMINATED_SECURITY` 立即级联中止兄弟与父任务；并发触发 `cancel_task(parent_id)` 与子任务终局回调零死锁，审批作废、全部席位归还、子任务不得删除父 `upload_root`；
   - **列表口径与成本零双算**：`GET /api/v1/tasks` 默认隐藏子任务而 `state_store.list_tasks` 默认保留；跨租户查 `/subtasks` 严格 `403`；`/analytics/summary`、`cost-series`、`audit/timeline`、`audit/chain/verify` 完整覆盖子任务且不双算 `PARENT_DAG`；
   - **重演回归**：带 `L3`/`DECIMAL` 业务字段与 W14 R1–R10 门禁全绿。
2. **PG16 实库迁移验收（`tests_pg/test_w30_pg_parallel_dag_and_migration.py`）**：
   - 幂等补列后 PG 仍严格保持 **`24` 表**；父子任务 CRUD、`list_subtasks_for_parent`、`list_tasks(include_children=...)` 与 `scripts/migrate_sqlite_to_pg.py` 全列迁移验证通过（含旧 SQLite 缺列回填默认值）。
3. **前端多页签验收（`frontend/tests/w30_parallel_subtask_tabs.spec.ts`）**：
   - `TaskSubmitPanel` 勾选「自动拆解并行执行」后 `FormData` 携带 `execution_strategy='parallel_auto'`（既有 `w21` / `task_submit_and_clarify` 零回归）；
   - 打开 `PARENT_DAG` 时渲染 `subtask-tab-bar` 与 `dag-overview-card` 且**不发起 WS 连接**；收到 `subtask_updated` SSE 实时更新页签状态；点击子任务页签/待处理跳转按钮调用 `selectTask(subtaskId)` 正常切入直播与确认单，切回工作台不误丢当前子任务视图；全站 `w18` 禁用词 `TOTAL_HITS=0`。
4. **全量回归与卫生校验**：
   - SQLite（`NO_PROXY=127.0.0.1,localhost`）、PG16（24 表）、前端 `vue-tsc`/`vitest`/`vite build`、`w18` 0 命中、双 Compose 校验、`CORE_PRINTS=0 BOM=0 CRLF=0 NO_NL=0` 与 `git diff --check=0` 全部通过。

---

## 五、实测验收记录

- **入库记录**：代码+测试+卡正文已入库 commit `5403422`（`feat(w30): 实现多标签页并行子代理编排、DAG 拆分并发执行与多页签画布及 W29.9 金额提示边界修复`）。
- **SQLite 全量回归（`NO_PROXY=127.0.0.1,localhost`）**：`301 passed, 0 failed, 0 skipped`（42 个测试文件，335.94s，含 `tests/test_w30_parallel_dag_orchestration.py` 9 项与 `W14 R1–R10`、`W01`–`W29.9` 零回归）。
- **PostgreSQL 16 全量回归**：`41 passed, 0 failed, 0 skipped`（14 个测试文件，64.59s，含 `tests_pg/test_w30_pg_parallel_dag_and_migration.py` 2 项与 `W14` 封板用例，实建四 Schema 严格保持 `24` 表）。
- **前端门禁**：`npx vue-tsc --noEmit` `0` 错误；`npx vitest run` `37 files / 147 passed, 0 failed, 0 skipped`（含 `frontend/tests/w30_parallel_subtask_tabs.spec.ts` 2 项）；`npm run build`（`vite build`）成功；全站 `w18` 禁用词扫描 `W18_FILES_TOTAL=39 W18_HITS=0`。
- **Compose 与工程卫生**：`docker compose -f docker-compose.yml config --quiet` = `0`、`docker compose -f docker-compose.prod.yml config --quiet` = `0`、`CORE_PRINTS=0 BOM=0 CRLF=0 NO_NL=0`、`git diff --check` = `0`。
