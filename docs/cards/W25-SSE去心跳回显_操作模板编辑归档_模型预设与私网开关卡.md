# W25 · SSE 去心跳与历史回显、操作模板编辑归档、模型预设单价、自由访问私网开关与非阻塞手动接管卡

> **状态**：定稿 v1.2 · 已入库 `d4ca694`
> **前置**：`W24`（已入库 `c46fa4a`；SQLite 224 / PG16 37 / 前端 24 文件 101 / PG 24 表）
> **性质**：V1.0 维护态实机体验收口卡；**不新增数据表（PG 保持 24 表）**；**不新增任何前后端第三方依赖**；六项冻结安全语义与 W14 红队门禁（R1–R10）**零降级、零回归**。

---

## 一、目标与范围

解决 `W24` 实机使用中暴露的 5 项高频问题：
1. **SSE 去心跳刷屏与终态历史回显**：屏蔽每 10 秒推送的 `#0 连接保活` 原始 JSON 刷屏；选中已结束的历史任务时不再死连实时 SSE，改从防篡改操作记录投影回显真实执行过程（容器重启后仍可见），运行中任务结束后自动断连；
2. **操作模板重命名、步骤查看与归档删除**：支持修改模板显示名称、查看各版本录制步骤明细，以及软删除/归档多余测试模板（从列表与任务/批量下拉框隐藏并禁止继续回放，同时完整保留磁盘不可变快照、双 SHA-256 校验与审计追溯链）；
3. **自定义模型快捷预设与参考单价对齐**：更新 DeepSeek 官方、SiliconFlow、智谱、通义千问、Kimi 五套多模态模板（文本与视觉同填同一模型）及最新实测参考单价（元 / 1K Tokens），保持「不自动填单价、点击按钮才填入」的 W21 交互规范；
4. **自由访问「允许内网 / 局域网地址」前端开关**：在「用户与策略」严格模式开关下方提供租户级子开关，让管理员无需改 `.env` 即可按需在「允许公网与内网/局域网」与「仅允许公网网址」间切换（主流云厂商元数据地址与非规范 IPv4 绕过写法永久拦截）。
5. **非阻塞手动接管**：`request_takeover` 不再等待任务主锁，避免澄清提交/交回续跑等长流程期间接管请求排队；同时保证终态清理与交回续跑状态同步，避免接管标记残留或漏记。

---

## 二、详细改造清单

### 2.1 SSE 去心跳刷屏、终态自动断连与历史执行记录回显

1. **前端进度过滤与终态回显（`frontend/src/api/client.ts`, `frontend/src/stores/cockpit.ts`, `frontend/src/components/ExecutionTimeline.vue`, `frontend/src/types/api.ts`）**：
   - `ApiClient` 新增 `getTaskAuditBundle(taskId)` 调用既有只读接口 `GET /api/v1/audit/tasks/{task_id}`（`USER` 对本人任务、`ADMIN` 对本租户任务均具备 `PERM_AUDIT_READ` 权限）；
   - `cockpit.ts`：
     - `TaskSSEClient.onEvent` 收到 `item.event === 'heartbeat'` 时仅作保活，**直接跳过，不写入 `sseEvents`**；
     - `selectTask(taskId)` 引入递增序号防快速切任务竞态：
       - 若 `TERMINAL_TASK_STATUSES.has(activeTask.value.status)`，**不再建立长连 SSE（也不建 WS）**，改为调用 `getTaskAuditBundle(taskId)`（`try/catch` 优雅降级，确保未 mock 该方法的旧单测零崩溃），将 `entries` 映射为标准 `SSEEventItem[]` 填入 `sseEvents`（覆盖 `TASK_STARTED`、`ACTION_EXECUTED`、`L3_APPROVAL_REQUESTED`、`L3_APPROVAL_DECISION`、`SELF_APPROVAL`、`HUMAN_TAKEOVER`、`SECURITY_ALERT`、`TASK_COMPLETED`、`TASK_FAILED` 等关键记录，保留真实 `created_at` 时间戳与步号）；
       - 若任务仍为活跃态，正常建链 SSE + WS；当运行中任务通过 SSE 收到终态事件（`task_completed`、`task_failed`、`circuit_broken` 或终态 `task_status`）后，刷新 `activeTask` 并**主动断开 `sseClient` 与 `wsClient`（保留当前 `sseEvents` 不清空）**，彻底杜绝结束后继续刷保活或空占连接；
   - `ExecutionTimeline.vue`：
     - 渲染层增加防御性过滤（排除 `evt.event === 'heartbeat'`）；
     - 终态任务查看时右上角提示由「实时推送 · 断线自动续传」切换为「历史执行记录（已结束）」；
     - 补齐对历史审计投影事件的中文友好摘要格式化（不直接裸打原始 JSON），全部文案遵守 W18 禁用词门禁。

### 2.2 操作模板重命名、查看步骤明细与归档删除（不增表，PG 保持 24 表）

1. **存储层幂等补列与零篡改保护（`core/script_store.py`, `scripts/migrate_sqlite_to_pg.py`）**：
   - `scripts.script_versions` 幂等补列 `archived`（SQLite：`INTEGER NOT NULL DEFAULT 0`；PG16：`BOOLEAN NOT NULL DEFAULT FALSE`），`scripts/migrate_sqlite_to_pg.py` 同步该列（旧库缺列默认 `False`）；
   - `_row_to_verified_version` 保持先验磁盘文件 `file_sha256` 与 `content_sha256` 逻辑零改动（因 `compute_script_content_sha256` 本不含 `name`），返回 `DistilledScriptVersion` 时将 `name` 改为 `str(row["name"] or parsed.name)`（与 `status`/`updated_at_iso` 同口径，从 DB 投影读取，**绝不修改磁盘不可变 JSON 文件**）；
   - `SQLiteScriptBackend` 与 `PostgresScriptBackend` 及 `DistilledScriptStore` 新增：
     - `rename_script(tenant_id, script_id, new_name, *, now=None)`：跨租户抛 `ScriptTenantViolationError`，不存在抛 `KeyError`，已归档抛 `ScriptVersionConflictError`；原子更新 `(tenant_id, script_id)` 全部版本行的 `name` 与 `updated_at_iso`；
     - `archive_script(tenant_id, script_id, *, now=None)`：跨租户抛 `ScriptTenantViolationError`，不存在抛 `KeyError`；将 `(tenant_id, script_id)` 全部版本行的 `archived` 置为真并更新 `updated_at_iso`（幂等，不修改 `status` 列，避免破坏部分唯一索引与历史版本状态）；
   - `list_scripts(..., include_archived: bool = False)` 默认过滤已归档模板；
   - `get_published_version_verified` 与 `get_active_published_meta` 排除 `archived=True` 的行，保证已归档模板无法再被任务或批量队列触发执行（调用方按既有 `ScriptNotPublishedError` / `409 SCRIPT_NOT_PUBLISHED` 拦截；`load_version_verified` 与 `list_script_versions` 仍允许按 ID 核验读取以保全审计追溯）；
   - `reconcile_script_states_from_audit` 同步识别 `script_event == "SCRIPT_ARCHIVED"` 与 `"SCRIPT_RENAMED"`，维持 `audit.db > scripts.db` 事实源一致。
2. **后端治理接口与审计（`backend/models.py`, `backend/task_manager.py`, `backend/app.py`）**：
   - 新增 `PATCH /api/v1/scripts/{script_id}`（`ScriptRenameRequest(name: str)`，`min_length=1, max_length=120`，`extra="forbid"`）：
     - 校验 `PERM_SCRIPT_MANAGE` 与 `assert_owner_or_admin`（归属越权写 `SECURITY_ALERT`）；
     - 先写防篡改审计（`task_id=f"script-gov:{script_id}"`，`script_event="SCRIPT_RENAMED"`，记录 `before_name`/`after_name`，失败 fail-closed 返 `503`）再更新 `script_store.rename_script`；
   - 新增 `DELETE /api/v1/scripts/{script_id}`：
     - 校验 `PERM_SCRIPT_MANAGE` 与 `assert_owner_or_admin`；
     - 先写防篡改审计（`task_id=f"script-gov:{script_id}"`，`script_event="SCRIPT_ARCHIVED"`，失败 fail-closed 返 `503`）再执行 `script_store.archive_script`，返回 `{"status": "archived", "script_id": script_id}`。
3. **前端交互升级（`frontend/src/api/analytics.ts`, `frontend/src/types/api.ts`, `frontend/src/views/DistillView.vue`）**：
   - 右侧选中模板面板顶部新增：
     - **编辑名称**：点击「重命名」展开输入框与「保存 / 取消」，调用 `PATCH /api/v1/scripts/{script_id}` 并即时刷新列表与选中项；
     - **删除 / 归档**：点击「删除模板」（带明确二次确认提示“删除后将从列表和下发选项中隐藏且不再参与回放，历史操作记录仍保留”），调用 `DELETE /api/v1/scripts/{script_id}` 后移除列表项并清空选中态；
   - 每个版本卡片内新增原生 `<details>` 折叠区「查看录制步骤（N 步）」，展示步号、阶段、动作中文名（`formatActionName`）、目标元素名称及模板值预览，方便用户直观判断模板内容。

### 2.3 自定义模型快捷预设与参考单价对齐

仅修改 `frontend/src/views/ModelConfigView.vue`（保持 W21「点击预设/芯片不自动填单价，点击『填入参考单价』按钮才填入」交互及既有单测语义不变；不改 `config/models.yaml` 平台目录）：
1. **`ENDPOINT_PRESETS` 同步（5 套原生多模态模板，文本与视觉同填同一模型）**：
   - `deepseek`（`https://api.deepseek.com`）：`text_model = 'deepseek-flash'`，`vision_model = 'deepseek-flash'`；
   - `siliconflow`（`https://api.siliconflow.cn/v1`）：`text_model = 'deepseek-ai/DeepSeek-V4.1-Flash'`，`vision_model = 'deepseek-ai/DeepSeek-V4.1-Flash'`（也可整体替换为 `zai-org/GLM-5.3-Flash`，但文本与视觉必须同时替换，禁止混搭）；
   - `zhipu`（`https://open.bigmodel.cn/api/paas/v4`）：`text_model = 'GLM-5.3-Flash'`，`vision_model = 'GLM-5.3-Flash'`；
   - `qwen`（`https://maas.qianwenaiapi.com/compatible-mode/v1`）：`text_model = 'qwen4-max'`，`vision_model = 'qwen4-max'`；
   - `kimi`（`https://api.moonshot.cn/v1`）：`text_model = 'kimi-k3.1-pro'`，`vision_model = 'kimi-k3.1-pro'`（预设名称或参考价标签可注 `Kimi K3.1 Pro`，输入框保持无空格合法 API ID `kimi-k3.1-pro`）。
2. **`REFERENCE_PRICE_TABLE` 与 `resolveReferencePrice` URL 回落单价同步（单位 `元 / 1K Tokens`）**：
   - DeepSeek 官方 `deepseek-flash` 与 SiliconFlow `deepseek-ai/DeepSeek-V4.1-Flash`：`0.0020` / `0.0080`（高峰档；空闲档 `0.0010` / `0.0040` 仅在提示文案说明，参考价按高峰档填入）；
   - `zai-org/GLM-5.3-Flash` / `GLM-5.3-Flash`：`0.0008` / `0.0028`（`glm-5.3-flashx`：`0.0020` / `0.0070`）；
   - `qwen4-max`（及通义千问 `qianwen` / `dashscope` 回落）：`0.0100` / `0.0300`（保留 `qwen3.8-flash` 匹配 `0.0008` / `0.0027`）；
   - `kimi-k3.1-pro-highspeed`：`0.0260` / `0.1360`；`kimi-k3.1-pro`（及 `moonshot` 回落）：`0.0130` / `0.0680`；
   - 匹配顺序必须“精确名称优先于通用正则”：`kimi-k3.1-pro-highspeed` 先于 `kimi-k3.1-pro`，`glm-5.3-flashx` 先于 `glm-5.3-flash`，`qwen3.8-flash` 先于通用 `qwen`，`deepseek-flash` 与 `deepseek-ai/DeepSeek-V4.1-Flash` 均命中 DeepSeek 行；
   - `resolveReferencePrice` 的 URL 回落同步为：`bigmodel` → `0.0008` / `0.0028`，`moonshot` → `0.0130` / `0.0680`，`qianwen` / `dashscope` → `0.0100` / `0.0300`，默认 / DeepSeek / SiliconFlow → `0.0020` / `0.0080`；价格候选优先当前模板的 `text_model`/`vision_model`，再回退 `lastPickedProbeModel`，避免探活旧模型污染模板价。

### 2.4 自由访问「允许内网 / 局域网地址」前端管理员开关

1. **租户策略三态继承补列（`backend/auth_store.py`, `backend/models.py`, `backend/app.py`, `scripts/migrate_sqlite_to_pg.py`）**：
   - `backend.tenants`（`_AuthBase`）幂等补列：`free_browse_allow_private_ip: Boolean | None`（`nullable=True`，SQLite `PRAGMA table_info` + PG16 `ADD COLUMN IF NOT EXISTS`；`None` 时继承 `AppSettings.free_browse_allow_private_ip`）；迁移脚本同步该列；
   - `TenantPolicyResponse` 新增 `free_browse_allow_private_ip: bool | None = None` 与 `effective_free_browse_allow_private_ip: bool = True`；`TenantPolicyUpdateRequest` 新增 `free_browse_allow_private_ip: bool | None = None`（前端 `TenantPolicy` / `TenantPolicyUpdateRequest` 均标为可选属性 `?`）；
   - `_tenant_policy_snapshot` / `restore_tenant_policy_snapshot` 与 `PATCH /api/v1/tenant/policy` 纳入强审计 `TENANT_POLICY_UPDATED`（失败 `503` 回滚）及同租户活跃用户变更通知。
2. **门禁按租户生效（`backend/task_manager.py`, `backend/app.py`）**：
   - `TaskManager.is_free_browse_allow_private_ip(tenant_id)`：若租户列显式为 `True`/`False` 则取租户值，为 `None` 回落 `bool(self.settings.free_browse_allow_private_ip)`；
   - `TaskManager.build_free_browse_guard(tenant_id: str | None = None)` 按租户解析开关构建 `FreeBrowseGuard(allow_private_ip=...)`；`resolve_allowlist_guard`、`start_task` 两处自由访问分支及 `POST /api/v1/allowlist/check` 均传入 `user.tenant_id`；
   - **安全底线不变**：无论该开关开/关，主流云厂商元数据地址（`169.254.0.0/16`、`100.100.100.200`、`192.0.0.192`、`fd00:ec2::254`、`0.0.0.0/8`、`metadata.*` 等）、非 `http/https` 协议及非规范 IPv4 绕过写法始终永久拦截；`100.96.0.96` / `100.64.0.0/10` 留待后续按需补丁处理；且开关仅影响新任务与预检（沿用会话快照语义）。
3. **管理员界面（`frontend/src/views/AdminUsersView.vue`）**：
   - 在「目标网站访问管控模式」行下方新增子配置行「自由访问允许内网 / 局域网地址」：
     - 两按钮切换：「允许公网与内网/局域网」 vs 「仅允许公网网址」；
     - 当 `strict_allowlist_mode !== false` 时按钮置灰并提示「当前为严格规则模式，关闭严格模式后可切换」；
     - 主文案遵守 W18 禁词规范（不含「白名单」等禁词）。

### 2.5 非阻塞手动接管（解除任务主锁排队）

1. **接管请求短临界区（`backend/task_manager.py::request_takeover`）**：
   - 不再获取长耗时任务主锁 `get_task_lock(task_id)`；改为 `with self._lock:` 内只做最新任务状态复核与 `self.orchestrator.request_manual_takeover(task_id)` 置标记，**不得在锁内调用 SSE 发布、审计、浏览器或任何网络/磁盘 IO**；
   - `QUEUED` / `RUNNING`：置标记并返回 `200`；`WAITING_HUMAN_TAKEOVER`：保持既有幂等早退 `200`，不重复置标记；`COMPLETED` / `FAILED` / `CANCELLED` / `TERMINATED_SECURITY` 等 `TERMINAL_TASK_STATUSES` 终态：返回 `409 INVALID_TASK_STATE`，且绝不置标记；
   - 归属判定仅使用已读取的任务行；`forbidden_secrets` 计算、SSE 发布、帧脏唤醒等副作用全部移到短临界区之外，临界区内不得出现审计、浏览器或网络/磁盘 IO。
2. **终态清理顺序统一**：
   - `cancel_task` 与 `_finalize_orchestrator_state` 的终态路径，必须在 `state_store.update_task(..., status=终态)` 成功写入后，再在 `with self._lock:` 内调用 `self.orchestrator.clear_manual_takeover(task_id)`；
   - `_release_task_session(..., cleanup_state=True)` 现有清理保留，但不得作为唯一清理点；终态路径即使此前已 release，也必须在写终态后再次 clear，避免 `request_takeover` 在“已释放、未写终态”窗口置标记后永久残留；
   - 覆盖 `CANCELLED`、`FAILED`、`COMPLETED`、`TERMINATED_SECURITY` 等全部终态出口，最终以 `_manual_takeover_requested` 无残留为验收。
3. **交回续跑状态同步（`complete_takeover`）**：
   - 在 `takeover_resumed` 审计回调（`resume_after_human_takeover` 核验通过、确认无未解验证码之后）中，待 `_append_audit_strict` 审计成功，再将任务状态更新为 `RUNNING` 并清空 `suspended_since_iso`；
   - 审计失败必须保持 `WAITING_HUMAN_TAKEOVER`，不得提前切 `RUNNING`；状态更新后交回续跑期间再次点击「手动接管」应正常置标记，而不是命中 `WAITING_HUMAN_TAKEOVER` 幂等早退。
4. **回归与新增测试**：
   - 同步修改 `tests/test_w24_free_browse_live_takeover_and_images.py` 的 L918–L942：主锁被长流程持有时 `request_takeover` 立即返回 `200` 并置标记；并发取消/终态切换后断言 `_manual_takeover_requested` 不残留；
   - 在 W25 专项测试中补「澄清处理中」与「交回续跑中」随时接管用例；验证 `WAITING_HUMAN_TAKEOVER` 仍幂等 `200`、终态仍 `409 INVALID_TASK_STATE`，并覆盖审计失败不提前切 `RUNNING`。

---

## 三、允许修改白名单

- 核心与后端：`core/script_store.py`、`backend/auth_store.py`、`backend/models.py`、`backend/task_manager.py`、`backend/app.py`、`scripts/migrate_sqlite_to_pg.py`；
- 前端：`frontend/src/types/api.ts`、`frontend/src/api/client.ts`、`frontend/src/api/analytics.ts`、`frontend/src/stores/cockpit.ts`、`frontend/src/components/ExecutionTimeline.vue`、`frontend/src/views/DistillView.vue`、`frontend/src/views/ModelConfigView.vue`、`frontend/src/views/AdminUsersView.vue`；
- 测试：新建 `tests/test_w25_scripts_manage_and_private_ip_policy.py`、`tests_pg/test_w25_pg_script_archive_and_policy.py`（仅用 `.issubset` 与列存在校验，不硬编码总表数）、`frontend/tests/w25_sse_scripts_presets_and_policy.spec.ts`；同步 `tests/test_w24_free_browse_live_takeover_and_images.py`（L918–L942 接管短锁断言）、`frontend/tests/w18_ux_copy_and_time.spec.ts`、`frontend/tests/w21_model_config_and_async_task.spec.ts`；
- 文档：`HANDOVER.md`（同步回填 W24 入库哈希 `c46fa4a` 与 W25 验收数据）、`INTERFACE.md`、`docs/cards/00-全量串行任务卡总览与里程碑依赖.md`、本卡。

**禁止修改**：`core/safety_gate.py`、`core/credential_vault.py`、`core/privacy_sanitizer.py`、`core/domain_allowlist.py`、`core/audit_chain_store.py`、`core/audit_frame_store.py`、`core/action_executor.py`、`core/task_planner.py`、`tests/test_w14_redteam_sealing.py`、`tests_pg/test_w14_pg_sealing.py`；不新增数据表（PG 保持 24 表）；不新增任何第三方依赖。

---

## 四、验收标准

1. **SSE 去心跳与终态回显**：运行中任务收到 `heartbeat` 不写入 `sseEvents` 且时间轴零「连接保活」刷屏；选中已结束任务不建长连 SSE，改从 `/api/v1/audit/tasks/{task_id}` 回显中文执行步骤与终态结果（容器重启后仍可见）；运行中任务进入终态后自动关闭 SSE 与 WS 并保留已输出进度；
2. **操作模板重命名、步骤查看与归档**：`PATCH /api/v1/scripts/{script_id}` 更新显示名称且磁盘 JSON 字节与双 SHA-256 保持 100% 完好；`DELETE /api/v1/scripts/{script_id}` 归档后模板从列表与下拉框隐藏、禁止再被任务/批量执行（`409 SCRIPT_NOT_PUBLISHED`），历史审计追溯与启动对账正常；越权操作返 `403` + `SECURITY_ALERT`，审计写失败 `503`；前端支持重命名、展开步骤明细与确认归档删除；
3. **模型预设与参考单价**：`ENDPOINT_PRESETS` 五套快速模板（DeepSeek 官方 / SiliconFlow / 智谱 / 通义千问 / Kimi）文本与视觉均填同一模型名；点击「填入参考单价」按最新价格表填入（DeepSeek 官方与 SiliconFlow `0.0020/0.0080`、智谱 `0.0008/0.0028`、千问 `0.0100/0.0300`、Kimi `0.0130/0.0680`；SiliconFlow 若选用 GLM 则整体改为 `0.0008/0.0028`）；点击预设仍不自动填单价（W21 单测零回归）；
4. **自由访问私网前端开关**：`tenants.free_browse_allow_private_ip` SQLite/PG16 幂等补列与迁移通过（保持 24 表）；`None` 继承环境变量，管理员切为 `False` 后自由访问拦截 `192.168.x` / `127.0.0.1`、切为 `True` 放行，主流云厂商元数据地址永久拦截（`100.96.0.96` / `100.64.0.0/10` 已登记为已知限制）；审计失败 `503` 回滚；
5. **非阻塞手动接管**：任务主锁被澄清/交回长流程持有时，`request_takeover` 立即返回 `200` 并置标记；`WAITING_HUMAN_TAKEOVER` 保持幂等 `200`，终态返回 `409 INVALID_TASK_STATE`；取消/完成/失败/安全终止写终态后 `_manual_takeover_requested` 无残留；交回续跑审计成功后才切 `RUNNING` 并清 `suspended_since_iso`；W24 原 L918–L942 断言同步更新且 W25 新增「澄清处理中」「交回续跑中」用例全绿；
6. **全量回归与卫生**：SQLite 全量、PG16 全量（含 W14 零改动全绿）、前端 `vue-tsc` / `vitest run` / `vite build` / 禁用词 `TOTAL_HITS=0`、compose 校验与 UTF-8 无 BOM + LF + 零 `print()` 全绿。

---

## 五、验收实测结果（2026-12-03）

- SQLite 回归：`227 passed, 0 failed, 0 skipped`（29 文件，含 `tests/test_w25_scripts_manage_and_private_ip_policy.py` 3 项、同步 `tests/test_w24_free_browse_live_takeover_and_images.py` 6 项及 W14 零改动 R1–R10 全绿）；
- PG16 实库回归：`39 passed, 0 failed, 0 skipped`（13 文件，含 `tests_pg/test_w25_pg_script_archive_and_policy.py` 2 项及 W14 PG 封板 2 项，保持 24 表）；
- 前端验证：`npx vue-tsc --noEmit` 0 错误，`npx vitest run` `25 files / 105 passed, 0 failed, 0 skipped`（含 `frontend/tests/w25_sse_scripts_presets_and_policy.spec.ts` 4 项），`npm run build` 通过；
- 禁用词与工程卫生：`FILES_SCANNED=39 TOTAL_HITS=0`，`docker compose config --quiet` 与 `docker compose -f docker-compose.prod.yml config --quiet` 均通过，`CORE_PRINTS=0 BOM=0 CRLF=0`。
