# W08 · 后端多租户 RBAC、SSE 进度与 WebSocket 直播接管卡

> 状态：**已完成机检验收（待用户确认 commit）**
> 前置依赖：**`W06`, `W07`**
> 所属里程碑：**M2 首卡（可对外实机演示、可报价销售底座）**
> 下游消费方：**`W09` / `W10` / `W12` / `W13`**
> 纪律声明：**全量功能不裁剪、严守 16 文件白名单、一卡一验全绿后经用户确认方可提交**

---

## 一、核心目标与架构红线

将 M1 全部底层内核（`W01 ~ W07`）封装为企业级多租户 FastAPI 后端服务，打通多租户 RBAC、任务调度与审计入链、L3 语义重定位重签、SSE 实时步流及 WebSocket 直播与人工接管通道。

### 1. 多租户隔离、四角色 RBAC 与双人复核开关（`backend/auth_store.py` + `backend/rbac.py` + `backend/state_store.py`）

1. **认证（AuthN）与零硬编码密钥**：
   - 密码统一采用标准库 `hashlib.scrypt` + 16 字节随机盐存储与恒定时间比对校验；
   - 签发 HMAC-SHA256 Bearer Token（JWT `HS256` 格式，载荷包含 `sub`、`tenant_id`、`role`、`iat`、`exp`、`jti`）；签名密钥通过 `JWT_SECRET_KEY` 注入（须至少 `32` 字节，缺失或过短时应用启动阶段 fail-closed 直接拒绝启动，严禁内置任何默认密钥）；
   - 提供 `POST /api/v1/auth/stream-ticket` 签发**短时作用域 SSE / WS 流票据**（默认 TTL `60s`，绑定 `user_id` + `tenant_id` + `task_id` + `channel("sse"|"ws")`）；首次连入记录 `first_used_at` 与 `use_count`，**`60s` TTL 内允许同作用域携带同一 `?ticket=` 重连（适配浏览器 `EventSource` 带 `Last-Event-ID` 自动断线续传）**；过期、跨用户/跨租户/跨任务或跨通道（如拿 `sse` 票据连 `ws`）一律返回 `401` 拒访，避免浏览器在 URL 中暴露长效 Bearer Token（同时保留 `Authorization: Bearer` 供非浏览器客户端与自动化测试直连）。

2. **四角色 RBAC 权限矩阵**：
   - `OPERATOR`：下发任务、上传本任务附件、提交澄清回答、观看同租户直播画面、仅在 `WAITING_HUMAN_TAKEOVER` 态接管鼠标/键盘并提交交回、查看本租户任务进度与回执；**无权查看 Vault 明文、无权修改域名白名单或租户策略、无权执行 L3 审批签章**；
   - `APPROVER`：查看本租户待审批队列与 L3 证据包（ROI 核验图 + `Decimal` 逐字段对账表）、只读观看直播画面、提交 L3 `APPROVE` / `REJECT` 签章与审批意见；**无权下发任务、无权接管鼠标/键盘、无权修改 Vault 或策略**；
   - `SCRIPT_ADMIN`：管理本租户用户与复核策略、维护本租户电子授权记录与 Vault 凭证录入/轮换（接口响应仅返回占位符摘要，全链路零明文回显）、查询/预检域名白名单、触发联链审计磁盘回收；**无权绕过 L3 物理拦截或替代 `APPROVER` 放行**；
   - `AUDITOR`：**严格只读权限**——只读查看本租户任务轨迹、审计取证包、脱敏帧图片、哈希链校验报告与 Vault 访问审计日志；**严禁任何任务下发、接管、审批或配置修改操作**。

3. **跨租户硬隔离与审计读写规则（含 `FRAME_RECLAIMED` 唯一豁免）**：
   - 所有业务表（租户、用户、任务、附件、审批单、租户-凭证/授权归属映射）与内存运行时句柄（活跃任务、SSE 订阅总线、WS 直播间）强制绑定 `tenant_id`；跨租户访问统一物理拒绝并写入安全告警；
   - **审计入链 fail-closed**：由于 W07 [core/audit_chain_store.py](file:///e:/agent/WebOperon-Agent/core/audit_chain_store.py) 不在白名单且表结构无独立 `tenant_id` 列，后端所有主动写链调用唯一收敛至 `backend/state_store.py` 提供的 `TenantAuditGateway.append_tenant_event(...)`——**强制校验 `tenant_id` 非空并写入 `payload["tenant_id"]`，缺失或空串直接抛出 `AuditTenantMissingError(ValueError)` 物理拒写（fail-closed）**；
   - **审计读链与 `FRAME_RECLAIMED` 唯一豁免条款**：
     - 读链与取证查询双重校验“任务归属 `tenant_id == current_user.tenant_id`”与“逐条 `payload["tenant_id"] == current_user.tenant_id`”；
     - **唯一豁免**：`AuditEventKind.FRAME_RECLAIMED` 由 W07 `core/audit_frame_store.py:reclaim_storage(chain_store=...)` 内核直接写入（该文件不在 W08 白名单、且无法传入租户上下文），因此 **`FRAME_RECLAIMED` 是唯一豁免 `payload.tenant_id` 强校验的事件类型**；其租户归属由 `resolve_frame_tenant` 严格按三分支核验——① 绑定命中且与当前任务及租户一致→返回归属；② 绑定存在但不一致→写 `SECURITY_ALERT(reason="TENANT_ISOLATION_VIOLATION")` 并返回 `None`；③ 绑定不存在→直接返回 `None`（**严禁使用 `task.tenant_id` 兜底**）；除 `FRAME_RECLAIMED` 外的其余 10 种事件仍然严格执行 `payload.tenant_id` fail-closed 校验。

4. **`/api/v1/audit/vault` 租户默认拒绝过滤（default-deny）**：
   - W03 `CredentialVault.list_audit_logs(...)` 底层审计表无 `tenant_id` 列；
   - `/api/v1/audit/vault` 必须经 `state_store` 中 `credential_id -> tenant_id`（及 `authorization_id -> tenant_id`）归属映射表过滤，**仅返回明确归属于当前租户的日志；未归属任何租户的历史凭证记录或通配符 `*` 记录一律默认拒绝不返回（default-deny）**，彻底阻断跨租户凭证操作记录泄露。

5. **双人复核开关（加码不减码）**：
   - **不可关闭底线**：严格继承 W05 `ApprovalAuthority`，L3 永远强制 `approver_role == "APPROVER"` 且 `approver_id != initiator_id`（发起人与放行人不可为同一人）；
   - **租户级加码开关**：`dual_review_enabled: bool` + 可选 `dual_review_amount_threshold_yuan: Decimal | None`；开启或单笔申报金额 `>=` 阈值时升级为**两位不同 `APPROVER` 独立会签**（`approver_1 != approver_2` 且均 `!= initiator_id`）：
     - 一审通过后任务仍停留在 `PENDING_HUMAN_APPROVAL`（`approval_stage = "AWAITING_SECOND_APPROVER"`），并推送 SSE `l3_approval_progressed`；
     - 二审通过后方才调用 W05 `ApprovalAuthority.sign_approval` 与 `resume_after_l3_decision` 执行终局点击；
     - 任一审批官提交 `REJECT` 即刻驳回并回灌大模型修改重填。

6. **W11 PostgreSQL 迁移口径预留**：
   - W08 采用 SQLite WAL 属开发期持久化选择，所有持久化模型与字段格式统一预留 W11 PostgreSQL 16 迁移口径：金额/费用 `Decimal` 对应 `NUMERIC(18,4)`、UTC ISO-8601 时间字符串对应 `timestamptz`。

7. **三库事实源口径（`audit.db` > `backend.db`）**：
   - 系统中 `vault.db`、`audit.db`、`backend.db` 三库独立落盘，不引入跨库分布式事务；**以审计链（`audit.db`）为唯一权威账本，`backend.db` 中的任务状态视为可重建的业务投影**；当发生跨库半成功或启动巡检发现不一致时，按审计链权威事件确定性回填重建 `backend.db` 任务状态投影。

---

### 2. 审计事件枚举映射铁律（零侵入 `core/audit_models.py`，严禁扩枚举）

后端严格复用 [core/audit_models.py](file:///e:/agent/WebOperon-Agent/core/audit_models.py) 既有 **11 种** `AuditEventKind`，严禁新增或修改枚举定义，业务事件落链映射写死如下：

| 后端业务事件 | 落链 `AuditEventKind` | `payload` 必含确定性字段 |
|---|---|---|
| 任务启动 | `TASK_STARTED` | `tenant_id`, `profile_id`, `tier`, `credential_id` |
| 规划完成 / 缺参澄清 | `ACTION_PLANNED` | `tenant_id`, `plan_status`, `step_count` |
| 常规动作执行 / 自愈回灌 | `ACTION_EXECUTED` | `tenant_id`, `action`, `action_level`, `execution_status`, `used_vision`, `cost_rmb` |
| 脱敏审计帧落盘 | `FRAME_CAPTURED` | `tenant_id`, `step_index`, `frame_id` |
| L3 拦截挂起 / 过期或漂移重签 | `L3_APPROVAL_REQUESTED` | `tenant_id`, `approval_id`, `dual_review_required`, `reissued_from`（重签时） |
| 单审 / 一审 / 二审 / 驳回 | `L3_APPROVAL_DECISION` | `tenant_id`, `approval_id`, `approval_stage`（`"SINGLE"` \| `"FIRST"` \| `"SECOND"`）, `decision`（`"APPROVE"` \| `"REJECT"`）, `approver_id` |
| 验证码挂起 / WS 接管输入 / 交回 | `HUMAN_TAKEOVER` | `tenant_id`, `takeover_stage`（`"SUSPENDED"` \| `"INPUT"` \| `"RESUMED"`）, `actor_id`, `actor_role`, `connection_id`, `client_ip`, `input_kind`（文本输入脱敏） |
| 挑战过期 / DOM 漂移 / 跨租户越权 / WS 控制拒收 / 安全终止 | `SECURITY_ALERT` | `tenant_id`, `reason`（`"CHALLENGE_EXPIRED"` \| `"DOM_DRIFT"` \| `"TENANT_ISOLATION_VIOLATION"` \| `"WS_CONTROL_REJECTED"` \| `"TERMINATED_SECURITY"` 等） |
| 联链磁盘配额/TTL 回收 | `FRAME_RECLAIMED` | 由 W07 `reclaim_storage(chain_store=...)` 自动写入（**唯一豁免 `payload.tenant_id`**, 读链经 `frame_id -> task_id -> state_store` 反查） |
| 任务成功完成 | `TASK_COMPLETED` | `tenant_id`, `receipt_summary`, `total_cost_rmb` |
| 熔断 / 挂起超时释放 / 取消 / 异常失败 | `TASK_FAILED` | `tenant_id`, `reason`（`"CIRCUIT_BROKEN"` \| `"SUSPEND_TIMEOUT_REQUIRES_RERUN"` \| `"CANCELLED"` \| `"EXECUTION_FAILED"`）, `circuit_break_reason`（熔断时） |

---

### 3. L3 挑战过期与 DOM 漂移的确定性重签闭环（“重新拍照，绝不重播录像”）

1. **鲜活度检查与错误捕获**：
   - 一审提交前预检当前时间未超过 `expires_at`、当前 `session.current_url == challenge.page_url` 且实时 `AXTreeExtractor.extract(page).dom_hash == challenge.dom_hash`；
   - 终局核销调用 `resume_after_l3_decision` 时若 W05 `verify_and_consume` 抛出 `InvalidApprovalSignatureError`（过期 / URL 变动 / DOM 漂移 / `Decimal` 对账摘要变动），**严禁吞异常或返回 500**。
2. **禁止重放旧 `target_id`**：
   - `BrowserAction.target_id` 仅为历史快照内的顺序编号，DOM 变动后旧编号可能已指向翻页/清空/其他无关控件。**严禁拿旧 `target_id` 直接重放 `ActionExecutor.execute_action`**。
3. **纯只读语义重定位“重新拍照”恢复流**：
   - 先将旧审批单标为 `EXPIRED_OR_STALE`（双审场景连带作废旧一审记录），写入 `SECURITY_ALERT`（`CHALLENGE_EXPIRED` 或 `DOM_DRIFT`）；
   - 若关联 `BrowserSession` 仍存活且未因高危违规锁死，在当前页面执行只读语义重定位：
     1. 重新抽取最新 `AXSnapshot`；
     2. 使用旧审批挂起时记录的目标控件语义指纹（`role` + `accessible_name`，必要时结合所属 `form_id` / `testid`）在最新快照的可用节点中重新匹配：
        - **唯一命中**：基于新命中节点的 `node.element_id` 构造候选动作，实时读取执行器真实阶段 `real_phase = executor.get_session_phase(session.session_id)`（同步接口，严禁推测或硬编码 `"AUTH"`）与会话绑定 `profile_id = session.profile_id`，仅调用只读 `await SafetyGate.classify_action(..., profile_id=session.profile_id, phase=real_phase)` 核验其仍然属于 `L3`（**全程不执行任何点击动作**）→ 重算 `DecimalReconciler.reconcile(...)` 与新 ROI 截图 `SoMVisionRenderer.render_roi(...)` → 若 `Decimal` 对账全一致，则调用 `ApprovalAuthority.issue_challenge(...)` 签发全新挑战单（`new_approval_id`）、重置审批阶段（双审重置为待一审）、写 `L3_APPROVAL_REQUESTED`（附 `reissued_from = old_approval_id`）、重推 SSE `l3_approval_required`，并对本次请求返回 **`409 Conflict`**（`error_code = "L3_CHALLENGE_EXPIRED"` 或 `"L3_DOM_DRIFT_REISSUED"`，附 `new_approval_id`）；
        - **零命中或多命中**：绝不猜测目标控件、不做任何点击，返回 **`409 Conflict`**（`error_code = "L3_REISSUE_FAILED_REQUIRES_REPLAN"`）；
        - **唯一命中但新分类已变成非 `L3`，或 `Decimal` 对账不一致**：绝不做任何点击，返回 **`409 Conflict`**（`error_code = "L3_REISSUE_FAILED_REQUIRES_REPLAN"`）；
     3. 若关联浏览器会话已关闭或失效：任务转后端态 `NEEDS_RERUN`，返回 **`409 Conflict`**（`error_code = "SESSION_EXPIRED_REQUIRES_RERUN"`）。

---

### 4. 任务调度、挂起最长保活超时释放与双回调解耦（`on_event` vs `on_audit`）

1. **`core/task_planner.py` 双回调严格解耦**：
   - `AgentOrchestrator.run_task`、`resume_after_clarification`、`resume_after_takeover`、`resume_after_l3_decision` 新增 keyword-only 可选参数 `on_event: TaskEventCallback | None = None` 与 `on_audit: TaskAuditCallback | None = None`（默认 `None`，保持与 W06 现有 13 项测试 100% 向后兼容）；
   - **SSE 与审计物理分离**：`on_event` 仅用于 SSE 广播，内部 `_emit_event` 捕获异常降级 `logging.getLogger(__name__).warning(...)`（严禁 `print()`）；**审计入链彻底移出 `on_event`，改由 `on_audit` 经 `_emit_audit` 严格执行——写链失败绝不吞异常，立即中止任务、释放浏览器池席位并挂起至 `ESCALATED_TO_HUMAN`，绝不允许零审计继续执行浏览器动作**。
2. **挂起态最长保活时长与防浏览器池锁死**：
   - [core/settings.py](file:///e:/agent/WebOperon-Agent/core/settings.py) 与 [.env.example](file:///e:/agent/WebOperon-Agent/.env.example) 新增可配参数：
     - `suspended_task_max_hold_sec: int = 900`（`SUSPENDED_TASK_MAX_HOLD_SEC`，`>= 10`）；
     - `suspended_reap_interval_sec: int = 10`（`SUSPENDED_REAP_INTERVAL_SEC`，`>= 1`）；
   - 任务挂起在 `WAITING_HUMAN_TAKEOVER` 或 `PENDING_HUMAN_APPROVAL` 期间保留活跃 `BrowserSession` 并周期 `session.touch()` 保活；
   - 一旦挂起持续时长超过 `suspended_task_max_hold_sec`，后台巡检与新任务抢占前置检查立即执行：
     1. 确定性 `await browser_pool.release(session_id)` 归还席位，防止 4C8G 1~2 并发席位被长期挂起任务锁死，并作废未结审批单；
     2. 任务状态迁为后端态 **`NEEDS_RERUN`**（不改动 `core/planner_models.py`）；
     3. 经 `TenantAuditGateway` 落链 `AuditEventKind.TASK_FAILED`（`payload.reason = "SUSPEND_TIMEOUT_REQUIRES_RERUN"`, `held_seconds`, `previous_status`, `released_session_id`）；
     4. 推送 SSE `task_status`（`NEEDS_RERUN`）+ `task_failed` 通知前端，并向活跃 WS 连接下发 `{"type": "session_released", "reason": "SUSPEND_TIMEOUT_REQUIRES_RERUN"}` 后关闭连接。

---

### 5. SSE 步流与 WebSocket 直播接管（「只透传、不计算」硬红线）

1. **SSE 实时步流（`backend/sse_bus.py`，`GET /api/v1/tasks/{task_id}/events`）**：
   - 响应头固定 `text/event-stream; charset=utf-8`、`Cache-Control: no-cache`、`X-Accel-Buffering: no`（适配 W11 Nginx 反代）；
   - 每任务维护有界环形事件缓冲与递增 `id`，支持 `Last-Event-ID` 断线补发与心跳保活；出站载荷全量经 `privacy_sanitizer` 脱敏并拦截 `forbidden_secrets`；
   - 事件集：`task_status`、`plan_ready`、`clarification_required`、`step_trace`、`heal_feedback`、`takeover_required`、`takeover_resumed`、`l3_approval_required`、`l3_approval_progressed`、`l3_approval_resolved`、`security_alert`、`circuit_broken`、`task_completed`、`task_failed`、`heartbeat`。
2. **WebSocket 直播画布与人工接管（`backend/live_stream.py`，`WS /api/v1/ws/tasks/{task_id}/live`）**：
   - **三视图切换与出站脱敏**：支持客户端消息 `{"type": "set_view_mode", "view_mode": "clean" | "som" | "axtree"}`；所有出站图像帧强制先经 W07 `AuditFrameStore` 探测并遮罩敏感区域（密码/身份证/银行卡/手机号/密钥），再按需叠加 `SoMVisionRenderer` 数字角标，确保敏感明文像素永不进入前端画布；帧采样间隔由 `LIVE_STREAM_INTERVAL_MS`（默认 `500ms`，`200..5000ms`）控制并实施单连接背压丢旧帧；
   - **接管控制物理门禁（防 L3 绕过）**：仅当 `task.status == "WAITING_HUMAN_TAKEOVER"` 且连接身份为**同租户 `OPERATOR`** 时，才允许转发鼠标/键盘输入；在 `PENDING_HUMAN_APPROVAL` 或任何非接管态，以及 `APPROVER` / `AUDITOR` / 跨租户连接发送的任何输入消息一律硬拒绝（返回 `{"type": "control_rejected", "reason": ...}` 并记入 `SECURITY_ALERT`），彻底杜绝借接管通道偷点 L3 提交按钮；
   - **只透传、不计算红线（反机器人红线延伸）**：
     - 仅接受人类操作员在前端真实触发的原始输入事件（`mouse_move`、`mouse_down`、`mouse_up`、`click`、`drag` 须显式传入人工采样路径点列表 `points: [{x, y, dt_ms?}, ...]`、`wheel`、`key_down`、`key_up`、`type_text`），经视口边界钳位后 **1:1 原样透传**给 Playwright `page.mouse` / `page.keyboard`；
     - **服务端严禁**读取滑块/拼图状态或缺口坐标、**严禁**计算目标偏移量、**严禁**插值或生成预置拖拽轨迹、**严禁**提供任何“自动滑到终点/半自动辅助”参数或接口；
     - **每条接管输入事件必入审计链**（`AuditEventKind.HUMAN_TAKEOVER`），完整记录 `tenant_id`、`actor_id`、`actor_role`、`connection_id`、`client_ip`、`input_kind`（`type_text` / 键入字符强制脱敏为 `[REDACTED_INPUT]`，绝不落明文）。

---

### 6. 全量 REST / SSE / WS 路由清单（`backend/app.py`）

- **系统与健康**：`GET /health`、`GET /api/v1/system/status`
- **认证与流票据**：`POST /api/v1/auth/login`、`GET /api/v1/auth/me`、`POST /api/v1/auth/stream-ticket`
- **租户治理与白名单**：`GET/PATCH /api/v1/tenant/policy`、`GET/POST /api/v1/tenant/users`、`GET /api/v1/allowlist/profiles`、`POST /api/v1/allowlist/check`
- **授权与 Vault 托管（零明文回显）**：`GET/POST /api/v1/vault/authorizations`、`POST /api/v1/vault/authorizations/{auth_id}/revoke`、`GET/POST /api/v1/vault/credentials`、`POST /api/v1/vault/credentials/{credential_id}/rotate`
- **任务全生命周期**：`POST /api/v1/tasks`（含附件白名单校验与隔离落盘）、`GET /api/v1/tasks`、`GET /api/v1/tasks/{task_id}`、`POST /api/v1/tasks/{task_id}/clarify`、`POST /api/v1/tasks/{task_id}/takeover/complete`、`POST /api/v1/tasks/{task_id}/cancel`
- **L3 不可逆审批闸门**：`GET /api/v1/approvals/pending`、`GET /api/v1/approvals/{approval_id}`、`POST /api/v1/approvals/{approval_id}/decision`
- **实时通道**：`GET /api/v1/tasks/{task_id}/events`（SSE）、`WS /api/v1/ws/tasks/{task_id}/live`（WebSocket）
- **合规审计与取证**：`GET /api/v1/audit/tasks/{task_id}`、`GET /api/v1/audit/tasks/{task_id}/frames/{frame_id}`（出站前核验盘上 SHA-256，篡改返 `409`）、`GET /api/v1/audit/chain/verify`、`GET /api/v1/audit/vault`（default-deny 租户归属过滤）、`POST /api/v1/audit/storage/reclaim`

---

## 二、精确文件白名单（定死 16 个文件，严禁越界）

1. `core/settings.py`（新增后端 DB、上传目录、JWT、流票据 TTL、直播帧间隔、挂起最长保活、CORS 与上传上限配置）
2. `.env.example`（同步后端环境变量模板）
3. `core/task_planner.py`（向后兼容新增 `on_event` SSE 隔离回调与 `on_audit` 严格 fail-closed 审计回调）
4. `requirements.txt`（已实装并精确锁版 `websockets==17.4`）
5. `backend/models.py`
6. `backend/auth_store.py`
7. `backend/rbac.py`
8. `backend/state_store.py`
9. `backend/sse_bus.py`
10. `backend/live_stream.py`
11. `backend/task_manager.py`
12. `backend/app.py`
13. `tests/test_w08_backend_rbac_sse_ws.py`
14. `docs/cards/W08-后端多租户RBAC_SSE进度与WebSocket直播接管卡.md`（本卡）
15. `INTERFACE.md`
16. `HANDOVER.md`（同步补全 W07 `a520779` 哈希与 W08 实测基线）

> **明确不改动**：`core/audit_models.py`、`core/audit_chain_store.py`、`core/safety_gate.py`、`core/action_executor.py`、`core/planner_models.py`、`core/credential_vault.py`。

---

## 三、精确可机检验收标准（定死 14 项新测，全仓 `95 passed, 0 skipped, 0 failed`）

`tests/test_w08_backend_rbac_sse_ws.py` 精确覆盖以下 **14 项** 离线自动化测试（`0 skipped`）：

1. **AuthN 与密钥 fail-closed**：缺失或过短 `JWT_SECRET_KEY` 拒绝启动；`scrypt` 密码鉴权、篡改/过期 Token 拒访；短时作用域流票据 `60s` TTL 内同作用域允许重连，过期及跨用户/跨租户/跨任务/跨通道校验一律 `401` 拦截。
2. **四角色 RBAC 权限矩阵**：`OPERATOR` / `APPROVER` / `SCRIPT_ADMIN` / `AUDITOR` 越权调用全部 `403` 拦死；Vault 录入与查询响应零明文回显。
3. **跨租户硬隔离与 `/api/v1/audit/vault` 默认拒绝过滤**：Tenant A / Tenant B 互访任务、审批单、SSE、WS、取证包与脱敏帧全部拦截；`/api/v1/audit/vault` 仅返回当前租户归属凭证的审计记录，跨租户与无归属历史记录（含通配符 `*`）一律默认拒绝隐藏。
4. **审计入链 fail-closed 与 `FRAME_RECLAIMED` 唯一豁免**：直接调用 `TenantAuditGateway.append_tenant_event` 缺失或空 `tenant_id` 必抛 `AuditTenantMissingError` 拒写；同时验证 W07 `reclaim_storage(chain_store=...)` 写入的无 `tenant_id` `FRAME_RECLAIMED` 记录在 `get_task_audit_bundle` / `/api/v1/audit/tasks/{task_id}` 中按 `frame_id -> task_id -> state_store` 正确归属本租户且 `RECLAIMED_BY_POLICY` 完整可见、跨租户不可见；校验整条链仅用既有 11 种枚举值。
5. **单审防自签 + 双人复核会签闭环**：验证 W05 发起人 ≠ `APPROVER` 不可关闭；开启租户双人复核（或超 `Decimal` 金额阈值）后，一审落链 `L3_APPROVAL_DECISION`（`approval_stage="FIRST"`）并停在 `AWAITING_SECOND_APPROVER`、同人复签被拒、第二位不同 `APPROVER` 落链 `approval_stage="SECOND"` 后解锁终局提交；驳回则回灌大模型自愈修正。
6. **L3 挑战过期自动语义重定位重签闭环**：挑战过期后提交审批，验证返回 `409` + `L3_CHALLENGE_EXPIRED` + `new_approval_id`，旧一审作废、写入 `SECURITY_ALERT` + 新 `L3_APPROVAL_REQUESTED` 并推送新 SSE `l3_approval_required`。
7. **L3 DOM 漂移“重新拍照”重签与零误点保护**：验证三分支——① 目标按钮 `target_id` 编号位移但语义指纹唯一命中时，按新节点重算对账并签发新挑战返 `409`（`L3_DOM_DRIFT_REISSUED`）且绝不重放旧编号误点无关按钮；② 语义零命中/多命中或新节点已变成非 `L3` 时，返 `409`（`L3_REISSUE_FAILED_REQUIRES_REPLAN`）且确认目标页面零误触。
8. **挂起态超时强制释放浏览器席位**：配置短 `SUSPENDED_TASK_MAX_HOLD_SEC`，验证挂起超时后 `AsyncBrowserPool` 活跃席位归 `0`、任务转 `NEEDS_RERUN`、落链 `TASK_FAILED(reason="SUSPEND_TIMEOUT_REQUIRES_RERUN")`、SSE 收到通知且 WS 收到 `session_released`。
9. **双回调隔离与异常零漏槽**：验证 `on_event` 同步/异步异常均被吞掉不拖垮任务；验证 `on_audit` 写链失败立即中止（绝不吞异常继续浏览器动作）、释放池槽位并挂起 `ESCALATED_TO_HUMAN`；验证 `goto` 异常路径浏览器槽位归 `0`。
10. **SSE 实时步流、同票据 `Last-Event-ID` 断线续传与零秘钥泄露**：覆盖 `?once=true` 与真实异步 `subscribe_stream` 流订阅及心跳帧，断线后携带同一 `60s` TTL `?ticket=` 与 `Last-Event-ID` 自动重连精准补发无漏无重（超时票据仍 `401` 拒访），载荷严禁含 Vault 明文。
11. **WebSocket 三视图切换与敏感区实时脱敏**：验证 `clean` / `som` / `axtree` 实时切换，密码框/敏感区像素与 `axtree` 秘钥/手机号出站前必经脱敏。
12. **WS 人工接管物理门禁 + 纯透传禁计算审计**：验证 `PENDING_HUMAN_APPROVAL` 态、非接管态及 `APPROVER` / `AUDITOR` 发出的 WS 鼠键控制全返 `control_rejected` 并入 `SECURITY_ALERT`；验证非法“目标偏移/自动拖曳”参数被协议拒绝，合规逐点 `drag` 与键入透传事件先写链再注入并逐条记入 `HUMAN_TAKEOVER`（`payload` 完整含 `tenant_id`、`actor_id`、`actor_role`、`connection_id`、`client_ip`、`input_kind`，文本脱敏）。
13. **熔断与安全终止落链映射**：验证 `CIRCUIT_BROKEN` 落链 `TASK_FAILED(reason="CIRCUIT_BROKEN", circuit_break_reason=...)`、`TERMINATED_SECURITY` 落链 `SECURITY_ALERT` 且浏览器席位归零。
14. **内置高仿真靶场真 Chromium 端到端全闭环**：通过 `create_backend_app` 跑通 `OPERATOR` 登录 + 上传靶场 `.xlsx` 下发任务 → Vault 盲填登录 → 靶场滑块挂起 `WAITING_HUMAN_TAKEOVER` → **纯 WS `drag` 逐点透传真实拖曳原生 `<input type="range">` 触发 `change` 并完成 `/api/captcha/slider/verify` 校验（零 JS 伪造）** → 交回填表至 L3 提交挂起 → `APPROVER` 核对 `Decimal` 对账表签章放行拿回执 `WO-RCPT-*` → `AUDITOR` 取证包与 `verify_chain` 全绿（篡改盘上帧返 `409`、校验 `TASK_COMPLETED.target_url` 非空）→ 浏览器槽位归零释放。

**总回归与卫生门禁**：
- `.venv\Scripts\python.exe -m pytest tests/ -q --tb=short` 实跑 **`95 passed, 0 skipped, 0 failed`**（`81 + 14`）；
- 全部 16 个白名单文件通过 UTF-8 无 BOM + LF、`core/` 零 `print()`、Python 语法编译及 `git status -s` 严格核对；
- 验收通过并向用户汇报后，待用户明确确认再执行单笔中文 commit。
