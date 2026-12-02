# W21 · 异步下发消 504、Token 预算与消耗落盘及模型配置修复卡

> **状态**：已验收（v2.0 · 待用户确认 `git commit`）
> **前置**：`W20`（已入库 `d014467`）
> **性质**：V1.0 维护态实机体验、执行稳定性与用量可追溯修复；**不改变**六项冻结安全语义（L3 物理闸门、`Decimal` 反读、Domain Allowlist、Vault 盲填、验证码零绕过、归属/租户隔离）与 PG 表数（严格保持 **21 表**）。

---

## 一、背景与目标

实机联调与代码逐行复核暴露以下高频体验与观测阻断问题：
1. 前端任务下发强制同步等待 `wait_for_initial_pause='true'` 导致长任务超过 Nginx 300s 触发 `504 Gateway Time-out`；且后端 `start_task` 仍将 `browser_pool.acquire` 与首跳 `session.goto` 留在创建后台协程之前同步执行，`_runner()` 也缺少 `get_task_lock` 锁协同与暂停句柄清理；
2. `precision` 档每步主动看图但默认 `max_total_tokens` 仍为 `60000`（第 9 步即误熔断），界面缺少调节 Token/费用上限与「不设上限」开关；`USER` vs `ADMIN` 预算权限与暂停恢复 `AgentRunState` 透传需补齐；且目前 `backend_tasks` 与 `step_trace`/终态审计链**均未持久化 `total_tokens`**，正常结束任务事后查不到实际 Token 消耗；
3. 模型配置页探活在输入框留空时误回落旧库 `existing.text_model`/`vision_model`/`preferred_channel_env`，`TenantModelProbeResponse` 实际字段为 `model_present: bool | None`，且报错 `catch` 时未清空旧 `probeResult`；代理 TUN Fake-IP（`198.18.0.0/15` 及 `::ffff:198.18.x.x`）被 SSRF 拦截；参考单价缺少显式「填入/清空」按钮；
4. 模型配置页在 100% 缩放下操作按钮落出首屏，右侧「生效来源 / 通道」把 BYOK 与平台默认 `demo` 混拼并残留 `TENANT_CUSTOM`/`DEFAULT_FALLBACK` 等英文标签。

---

## 二、详细改造清单（v2 核定口径）

### 2.1 任务下发异步秒回与后台竞态收口（消除 504）

1. **前端默认异步提交**：
   - `frontend/src/api/client.ts::createTask` 将 `wait_for_initial_pause` 由 `'true'` 改为 `'false'`（保留可选参数显式传值，默认 `'false'`）；
   - `POST /api/v1/tasks` 秒级返回 `201` 与初始任务摘要（`QUEUED`/`RUNNING`），`frontend/src/stores/cockpit.ts::createTaskAndFocus` 立即刷新列表并调用 `selectTask(task.task_id)` 拉起 SSE（`since_seq=0` 补发不丢首条）与 WebSocket 实时画布。
   - **作用域说明**：W21 先解决「创建下发阶段 504」；`clarifyTask`、`completeTakeover`、`decideApproval` 等后续人工交互恢复端点暂保持同步等待，待后续按需独立演进。
2. **后端启动迁移入 `_runner()` + 锁协同 + 零泄漏**：
   - `backend/task_manager.py::start_task` 保留**同步前置安全与参数校验**（凭证归属、授权效力、白名单模板可用性、目标 `start_url` 的 `DomainNotAllowedError` 预校验、附件持久化、初始 `TASK_STARTED` 审计与 `backend_tasks` 建行），确保非法请求仍在 HTTP 返回前同步拒收 `403/409/422` 并由 `backend/app.py` 清理 `upload_root`；
   - 将可能耗时/挂起的 **`browser_pool.acquire(task_id, profile_id)` 与首跳 `await session.goto(start_url)` 整体移入后台 `_runner()`**（保留后端 `wait_for_initial_pause: bool = Form(default=True)` 默认值不变，确保既有同步单测与批量调度零回归）；
   - `_runner()` 执行与状态写回接入 `self.get_task_lock(task_id)`（或与 `cancel_task` / `submit_clarification` / `complete_takeover` / `decide_approval` / `reap_expired_suspended_tasks` 分段协同，避免取消与运行状态覆盖竞态）；
   - `_runner()` `finally` 确保将自身句柄从 `self._bg_tasks` 安全清理（包含进入 `NEEDS_CLARIFICATION` / `PENDING_HUMAN_APPROVAL` / `WAITING_HUMAN_TAKEOVER` 挂起态而退出 `_runner()` 时），异常/超域/审计失败路径保证释放浏览器池槽位且推送终态 SSE。

### 2.2 Token / 费用预算可配、方案 A 权限规则与暂停恢复全链透传

1. **调高默认档位基线（`config/tier_budgets.yaml`）**：
   - `fast.max_total_tokens`: `30000 -> 150000`
   - `balanced.max_total_tokens`: `60000 -> 300000`
   - `precision.max_total_tokens`: `60000 -> 600000`
2. **熔断器支持 `0 = 不设上限`（`core/tier_controller.py`）**：
   - `TierPolicyStore` 校验 `max_total_tokens >= 0`、`max_cost_rmb >= Decimal("0.0000")`；
   - `TierCircuitBreaker.check_before_step()`：
     - Token 检查改为 `if self.spec.max_total_tokens > 0 and self.total_tokens >= self.spec.max_total_tokens:`；
     - 平台费用检查改为 `if self.spec.max_cost_rmb > Decimal("0.0000") and self.total_cost_rmb >= self.spec.max_cost_rmb:`；
     - 置 `0` 表示该维度不熔断，其余维度（步数、看图次数、连续自愈）仍照常保护。
   - **核实标注**：`core/llm_gateway.py` 对 `BYOK` 请求强制记 `platform_cost = Decimal("0.0000")`（租户自报单价只记入 `tenant_cost_rmb`），因此 **BYOK 不会触发 `COST_BUDGET`**；放开 `default_max_cost_rmb`（支持 `0 = 不限` 与上调超过 YAML 基线）主要解决使用**平台内置目录（`CATALOG`）或 BYOK 文本回落 `CATALOG` 视觉**时被 `¥0.20 / ¥0.50 / ¥1.00` 提前拦截的问题。
3. **租户与个人配置持久化（不增表，PG 保持 21 表）**：
   - `backend/auth_store.py`：`TenantModelConfigORM` 与 `UserModelConfigORM` 各新增 `default_max_total_tokens: Mapped[int | None]`（`Integer, nullable=True`），SQLite（`PRAGMA table_info`）与 PG16（`ADD COLUMN IF NOT EXISTS`）启动幂等补列；`scripts/migrate_sqlite_to_pg.py` 同步 `tenant_model_configs` 与 `user_model_configs` 列清单；
   - `backend/models.py`：
     - `default_max_total_tokens: int | None` 接入 `_reject_bool_int`（拒收 `bool`/`float`），合法值为 `None`（继承）、`0`（不限）或 `10000 <= v <= 10000000`；
     - `default_max_cost_rmb: Decimal | None` 同步支持 `None`（继承）、`Decimal("0.0000")`（不限）或 `Decimal("0.0100") <= v <= Decimal("1000.0000")`（不再用 YAML 基线截断）；
     - 响应模型 `TenantModelConfigStoredResponse` / `TenantModelConfigEffectiveResponse` 补充 `default_max_total_tokens`。
4. **USER vs ADMIN 预算权限（方案 A）**：
   - 规则语义：**当租户全局默认未设置上限（`enabled=False` 或该字段为 `None`/留空）或已显式设为 `0`（不限）时，`USER` 个人配置可自由调高 Token/费用上限或勾选「不设上限」；一旦 `ADMIN` 在租户全局默认（`enabled=True`）设置了正数上限（`> 0`），`USER` 个人配置不得突破该租户正数天花板（仅可等于或低于）。**
   - 双层防线：
     - 写入层：`PUT /api/v1/user/model-config` 检查若租户已启用且设正数上限，而用户提交 `0` 或大于租户上限的值，直接返回 `422` 中文提示；
     - 解析/运行层：`backend/task_manager.py::resolve_effective_model_snapshot`、`core/llm_gateway.py::describe_effective_tenant_config` 与 `core/task_planner.py::_resolve_effective_tier_spec` 对个人生效值应用租户正数天花板约束（避免 `ADMIN` 事后收紧租户上限时已有个人配置 `0` 或过高值继续生效）；当租户侧未设或设为 `0` 时，个人与租户的定制值与 `0` 均按覆盖语义直接生效，不再被 YAML 基线向下 `min()` 截断。
   - **暂停/恢复状态不丢覆盖**：`core/planner_models.py::AgentRunState` 补齐 `budget_override_max_total_tokens: int | None = None`，`core/task_planner.py::run_task` 与 `_get_runtime_budget_overrides` 全链路读写透传，确保任务经澄清、接管或 L3 审批恢复后仍按原定 Token/费用覆盖上限执行。
5. **前端三处表单与看板对齐（`ModelConfigView.vue` / `CostView.vue`）**：
   - `ModelConfigView.vue` 的「全局默认」「个人配置」「管理员按用户管理（`adminUserForm`）」三处表单均增「单任务 Token 上限（输入数值 / 留空继承）」+「不设 Token 上限」开关 +「不设单任务费用上限」开关；
   - `CostView.vue` 档位策略表遇 `max_total_tokens === 0` 或 `max_cost_rmb === '0.0000'` 时显示「不限」，并在表旁加说明「以下为平台默认档位基线；自定义上限以模型配置页生效值为准」（保持 `/api/v1/analytics/tier-policy` 对 YAML 默认基线与既有测试零破坏）。

### 2.3 Token 真实消耗落盘、审计留痕与全端可查（新增 · 不增表）

1. **`backend_tasks` 幂等补列与数据迁移**：
   - `backend/state_store.py::BackendTaskModel` 新增 `total_tokens: Mapped[int] = mapped_column(Integer, nullable=False, default=0)`；
   - `BackendStateStore` 启动幂等补列（SQLite `PRAGMA table_info(backend_tasks)` + PG16 `ALTER TABLE backend.backend_tasks ADD COLUMN IF NOT EXISTS total_tokens INTEGER NOT NULL DEFAULT 0`）；`scripts/migrate_sqlite_to_pg.py` 同步 `backend_tasks` 列；PG 保持 **21 表**不变。
2. **内核 `_emit_step_trace` 与终态审计/投影同步**：
   - `core/task_planner.py::_emit_step_trace` 写入 `step_trace` 审计链与 SSE 事件 payload 时，补充 `"prompt_tokens"`, `"vision_tokens"`, `"completion_tokens"`, `"total_tokens"`；
   - `backend/task_manager.py::_finalize_orchestrator_state` 在所有 `update_task(...)` 写入点（挂起 `PENDING_HUMAN_APPROVAL` / `WAITING_HUMAN_TAKEOVER` / `NEEDS_CLARIFICATION`、停车 `NEEDS_RERUN` 及终局态 `COMPLETED` / `CIRCUIT_BROKEN` / `TERMINATED_SECURITY` / `ESCALATED_TO_HUMAN` / `FAILED`）一并写入 `total_tokens = state.total_prompt_tokens + state.total_vision_tokens + state.total_completion_tokens`；
   - 终态审计写入 `TASK_COMPLETED`、`TASK_FAILED`（含 `CIRCUIT_BROKEN` / `EXECUTION_FAILED`）、`SECURITY_ALERT` 及 `circuit_broken` SSE 补充 `prompt_tokens`、`vision_tokens`、`completion_tokens`、`total_tokens`；`reconcile_task_projection_from_chain` 与 `to_task_summary` 同步读取/回填 `total_tokens`。
3. **API 与前端展示**：
   - `backend/models.py`：`TaskSummaryResponse` 新增 `total_tokens: int = 0`；`AnalyticsSummaryResponse` 新增 `total_tokens: int = 0`；
   - `backend/analytics.py::get_analytics_summary` 按匹配任务累加 `total_tokens`（受 `scope=own/all` 与租户隔离约束）；
   - 前端 `frontend/src/types/api.ts` 在 `TaskSummary`、`AnalyticsSummary` 中补充 `total_tokens?: number`（向后兼容已有测试 mock）；
   - `TaskSubmitPanel.vue`（任务列表）、`LiveCanvasPanel.vue`（任务状态汇总栏）、`CostView.vue`（成本看板汇总区）展示单任务与窗口汇总 `total_tokens`（千分位/清晰中文标识，零禁用词）。

### 2.4 模型探活留空修复、TUN Fake-IP 开关与参考单价手动辅助按钮

1. **修复探活误回落旧库与契约一致性（`backend/models.py`, `backend/app.py`, `ModelConfigView.vue`）**：
   - 在 `TenantModelProbeRequest` 中利用 Pydantic `model_fields_set` 区分「调用方显式传空/表单留空（`text_model: null` 或 `""`）」与「历史精简请求未携带该键（如 `{"channel_kind": "text"}`）」；前端 `handleProbe` 始终显式发送 `text_model`、`vision_model` 与 `preferred_channel_env`（留空时传 `null`）；
   - 当请求显式包含字段且留空时，严禁回落读取 `existing.text_model` / `existing.vision_model` / `existing.preferred_channel_env`：
     - **`CATALOG` 模式**：按所选 `prod`/`demo`（留空则按系统当前通道）默认模型探活；
     - **`BYOK` 模式**：模型名留空时仅请求 `GET /models` 验证端点与密钥连通并拉取模型清单——若 `200` 且拉到列表则返回 `ok=True`、`model_present=None`（严格沿用 `TenantModelProbeResponse.model_present`）、`effective_model=""` 与模型清单供点选；若上游返回 `404/405/501` 等不支持 `/models`，**禁止拿空模型名回退调用 `/chat/completions`**，直接返回 `ok=False` 并提示「该接口不支持 `/models` 列表，请先填写模型名称后再测试」；仅当用户填写了模型名时才按原路径命中校验或最小 `chat/completions` 探活。
   - **前端探活 UI 与清脏状态**：`ModelConfigView.vue` 当 `probeResult.model_present === null && probeResult.models.length > 0` 时展示徽标「`已拉取可用列表`」（区别于 `/chat/completions` 回退时 `models.length === 0` 的「`实发探测通过`」）；在 `handleProbe` 发起前与 `catch` 报错分支清空 `probeResult.value = null`，消除顶部报错与右侧旧卡片并存。
2. **TUN Fake-IP 显式开关（`core/settings.py`, `core/llm_gateway.py`）**：
   - 新增配置 `allow_proxy_fake_ip: bool = Field(default=False)`（环境变量 `ALLOW_PROXY_FAKE_IP`，默认 `0`/`False`）；
   - `_is_blocked_ip` 对普通 `IPv4` 与 `ip_obj.ipv4_mapped`（如 `::ffff:198.18.0.191`）统一处理：仅当 `allow_proxy_fake_ip=True` 且 `strict_inner_model_only=False` 时放行 RFC 2544 网段 `198.18.0.0/15`；其余回环 `127.0.0.0/8`、私网 `10/172.16/192.168`、链路本地/元数据 `169.254.0.0/16` 与 IPv6 私网/回环继续严格拦截；
   - 全部 `validate_custom_base_url` 调用点（PUT、/probe、`resolve_route`、`_has_complete_byok_vision`）透传 `settings`；`.env.example`、`deploy/.env.docker*.example`、`docker-compose*.yml` 补充变量说明与使用边界注释（容器环境下通常推荐配代理地址，仅直连 Fake-IP DNS 时开启）。
3. **参考单价显式「填入/清空」按钮（`ModelConfigView.vue`）**：
   - 仅限 ADMIN 可维护单价表单旁新增「填入参考单价」与「清空单价（不计量）」辅助按钮：点击时按当前所选快捷模板或最近点击的探测模型提供参考价预填（仍明确标注「参考单价，可按实际服务商账单手动修改；中转接口可能与官方不同」）；**切换快捷模板或点击模型芯片时不静默自动填充单价**。

### 2.5 模型配置页首屏布局优化与全站中文生效来源标签

1. **100% 缩放首屏可见操作栏（`ModelConfigView.vue`）**：
   - 将第 3 节「自填参考单价与默认执行上限（可选）」收敛至默认折叠的**原生 `<details>` 面板**（严禁使用 `v-if` 销毁内部控件，确保现有测试 selector 与直接交互可用），内含步数、看图次数、费用/不设上限开关、Token/不设上限开关与参考单价按钮；
   - 将「测试文本连通性 / 测试视觉连通性 / 保存配置 / 清空恢复默认」操作栏设为卡片吸底条（`position: sticky; bottom: 0` + 背景遮罩），将 BYOK 模式下不必要的「平台内置通道环境」下拉归位/标注清楚「未配自备视觉时平台回落通道」，确保 1080p 100% 缩放一屏可操作。
2. **消除 `自定义接口 / demo` 混拼与英文枚举标签（`ModelConfigView.vue`, `formatters.ts`）**：
   - 右侧「当前生效配置」拆分：
     - `生效接口`：BYOK 显示 `自定义接口（<host>）`，平台目录显示 `平台内置（企业内网 / 平台外网默认）`；
     - `未配视觉时回落通道`：仅在 `vision_route_source !== 'BYOK'` 且未开启强制自备视觉时展示回落通道与主机；
   - 将 `GLOBAL_LOCK`、`TASK_OVERRIDE`、`USER_CUSTOM`、`TENANT_CUSTOM`、`DEFAULT_FALLBACK`、`BYOK`、`CATALOG` 等界面展示枚举统一经 `frontend/src/utils/formatters.ts` 转为清晰中文；
   - 将 `ModelConfigView` 纳入 `frontend/tests/w18_ux_copy_and_time.spec.ts` `BANNED_TERM_RE` 主文案扫描范围。

---

## 三、允许修改白名单

- 配置与环境：`config/tier_budgets.yaml`、`.env.example`、`deploy/.env.docker.dev.example`、`deploy/.env.docker.example`、`docker-compose.yml`、`docker-compose.prod.yml`；
- 核心内核：`core/settings.py`、`core/tier_controller.py`、`core/llm_gateway.py`、`core/planner_models.py`、`core/task_planner.py`；
- 后端：`backend/auth_store.py`、`backend/state_store.py`、`backend/models.py`、`backend/app.py`、`backend/task_manager.py`、`backend/analytics.py`、`scripts/migrate_sqlite_to_pg.py`；
- 前端：`frontend/src/api/client.ts`、`frontend/src/types/api.ts`、`frontend/src/utils/formatters.ts`、`frontend/src/stores/cockpit.ts`、`frontend/src/components/TaskSubmitPanel.vue`、`frontend/src/components/LiveCanvasPanel.vue`、`frontend/src/views/ModelConfigView.vue`、`frontend/src/views/CostView.vue`；
- 测试：新建 `tests/test_w21_async_launch_token_budget_and_probe.py`、`frontend/tests/w21_model_config_and_async_task.spec.ts`；按需同步 `tests/test_w06_planner_heal_and_circuit_breaker.py`、`tests/test_w12_5_tenant_model_config.py`、`tests/test_w13_5_user_model_config.py`、`tests_pg/test_w12_5_pg_tenant_model_config.py`、`tests_pg/test_w13_5_user_model_config_pg.py`、`frontend/tests/task_submit_and_clarify.spec.ts`、`frontend/tests/w12CostView.spec.ts`、`frontend/tests/w13_model_config_and_batch.spec.ts`、`frontend/tests/w13_5_personal_model_config.spec.ts`、`frontend/tests/w18_ux_copy_and_time.spec.ts`；
- 文档：`HANDOVER.md`、`INTERFACE.md`、`docs/cards/00-全量串行任务卡总览与里程碑依赖.md`、本卡。

**禁止修改**：`core/safety_gate.py`、`core/action_executor.py`、`core/credential_vault.py`、`core/domain_allowlist.py`、`core/audit_chain_store.py`、`core/audit_frame_store.py`、`tests/test_w14_redteam_sealing.py`、`tests_pg/test_w14_pg_sealing.py`；不新增表（PG 严格保持 21 表）；不新增依赖。

---

## 四、验收标准

1. **异步下发**：`ApiClient.createTask`（真实 `fetch` 单测验证）默认发送 `wait_for_initial_pause='false'`；后端 `browser_pool.acquire` 与首跳 `goto` 在 `_runner()` 中异步执行，接口秒级返回 `201`，同步 `DomainNotAllowedError` 预检保持 `403` 与 `upload_root` 清理；`_runner()` 具备锁协同与 `finally` `_bg_tasks` 清理，异常路径零槽位泄漏、SSE/WS 衔接完整；
2. **Token/费用预算与方案 A 权限**：YAML 默认三档为 `150000/300000/600000`；`default_max_total_tokens=0` 与 `default_max_cost_rmb=0.0000` 不触发对应维度熔断；`ADMIN` 未设或设为 `0` 时 `USER` 可自由调高/设 `0`，`ADMIN` 设为正数时 `USER` 突破返回 `422` 且运行态受租户天花板约束；经过澄清/接管/审批恢复后不丢失 `budget_override_max_total_tokens`；SQLite/PG16 幂等补列与迁移脚本通过；
3. **Token 真实消耗落盘与可查**：`backend_tasks.total_tokens` 落库、`step_trace` 与终态审计/SSE 携带 `prompt/vision/completion/total_tokens`、`TaskSummaryResponse`、`AnalyticsSummaryResponse` 及前端任务列表/详情/成本看板正确展示单任务与窗口总 Token 消耗；
4. **探活与 Fake-IP**：`CATALOG` 留空按所选通道默认模型探活；`BYOK` 留空拉回 `/models` 列表返回 `ok=True, model_present=None, effective_model=""`（前端显示「已拉取可用列表」），`/models` 404 时禁止发空模型名到 `/chat/completions`；`{"channel_kind": "text"}` 兼容旧调用；`handleProbe` 报错清空旧 `probeResult`；`ALLOW_PROXY_FAKE_IP=0` 默认拦截 `198.18.0.191`/`::ffff:198.18.0.191`，`=1`（非内网锁定）时放行 `198.18.0.0/15` 且仍严拒 `127.0.0.1`/`10.x`/`169.254.169.254`；
5. **前端体验与全量回归**：三处表单均支持 Token/费用上限与不设上限开关；原生 `<details>` 折叠可选区 + 吸底操作条；参考单价手动按钮填入/清空（不静默填充）；右侧拆分生效接口与视觉回落且无英文来源枚举；SQLite 全量、PG16 全量（含 W14 零改动全绿）、`vue-tsc`、`vitest run`、`vite build`、`w18` 禁用词扫描及 UTF-8 无 BOM + LF 全绿通过。

---

## 五、实测验收记录

- **SQLite 全量回归**：`.\.venv\Scripts\python.exe -m pytest tests/ -q --tb=short` → **`209 passed, 0 failed, 0 skipped`**（25 文件，含 `tests/test_w21_async_launch_token_budget_and_probe.py` 10 项全绿及 `tests/test_w14_redteam_sealing.py` 10 项零改动全绿）。
- **PG16 实库全量回归**：连接 `127.0.0.1:15433/weboperon_test`，`.\.venv\Scripts\python.exe -m pytest tests_pg/ -q --tb=short` → **`33 passed, 0 failed, 0 skipped`**（含 `tests_pg/test_w14_pg_sealing.py` 2 项零改动全绿，`tests_pg/test_w12_5_pg_tenant_model_config.py` 校验 `default_max_total_tokens`/`total_tokens` 迁移与四 Schema 共 **21** 张表）。
- **前端工程验收**：
  - `npx vue-tsc --noEmit` → `0` 错误；
  - `npx vitest run` → **`21 files passed (21), 86 tests passed (86), 0 failed, 0 skipped`**（含 `frontend/tests/w21_model_config_and_async_task.spec.ts` 4 项及 `frontend/tests/w18_ux_copy_and_time.spec.ts` 新增 `ModelConfigView` 主文案扫描）；
  - `npm run build` → `vite build` 通过；
  - `frontend/src` 禁用词扫描 → `FILES_SCANNED=31, HITS=0`。
- **容器编排与工程卫生**：
  - `docker compose config --quiet` 与 `docker compose -f docker-compose.prod.yml config --quiet` → 退出码 `0`；
  - 全量变更核验：UTF-8 无 BOM、LF 换行（`crlf=0`）、Python AST 语法通过、`core/` 零 `print()`、`git status -s` 全部位于 W21 §3 白名单内。
