# W10 · 轨迹蒸馏编译器与 0-Token 混合回放自愈卡

> 状态：**已通过复审并入库（`01989b9`）**
> 前置依赖：**`W06`**, **`W08`**, **`W09`**（并严格复用 **`W07`** 审计链契约）
> 所属里程碑：**M2（可对外实机演示、可报价销售 — 证明 0-Token 商业 ROI）**
> 下游消费方：**`W11` / `W12` / `W13` / `W14`**
> 纪律声明：**全量功能不裁剪、严禁写入交付排期与时长承诺、未经用户明确指令「开工」绝不进入代码实施**

---

## 一、核心目标与四条不可绕过工程铁律

将 `W06` 跑通的 `COMPLETED` 成功自主执行轨迹蒸馏编译为**可参数化、可版本治理的语义剧本**，并在后续同类新批次业务任务中由 `HybridReplayRunner` 执行 **0-Token 混合回放**：常规确定性步骤零 LLM/VLM 调用（模型费用 `0.0000` 元）；一旦页面改版或控件漂移引发确定性失配，立即零猜测原地唤醒 `W04`（AXTree + ROI SoM）+ `W06` 报错回灌自愈完成当次任务，并生成 **`vNext` 升级提案**经人工审批后方才发布。

> 注记（顺延至 `W11` 交付卡）：本机曾观测多版本 Node 共存差异（`v22.22.2` / `v24.15.0`），`W11` 容器编排构建前端产物的 `Dockerfile` 必须显式钉死具体 Node 基础镜像版本号。

### 铁律 1 · 0-Token 回放 100% 经过 `ActionExecutor` 与 `SafetyGate`（诚实口径 + 零审批后门）

- **「0-Token」真实商业口径声明**：`0-Token` 仅代表确定性步骤**不产生大模型推理与视觉费用**，**绝不代表免除人工协同环节**；每次回放仍开启独立隔离浏览器会话并由后端执行初始页面跳转（`session.goto(start_url)`），若目标系统触发滑块/短信/扫码等验证码，仍必然挂起至 `WAITING_HUMAN_TAKEOVER` 等待授权人工接管解锁，且抵达提交/支付等不可逆动作仍必挂起至 `PENDING_HUMAN_APPROVAL` 等待审批官放行；
- `HybridReplayRunner` **严禁**直接调用 Playwright 裸操作（如 `page.click`、`locator.fill`）；每一步必须基于实时 `AXSnapshot` 解析出当前 `node.element_id`，构造标准 [BrowserAction](file:///e:/agent/WebOperon-Agent/core/executor_models.py#L80-L96) 后 **100% 委托 `ActionExecutor.execute_action(...)` 执行**；
- `DomainAllowlistGuard`、`AUTH/BUSINESS` 阶段锚定、`CredentialVault` 内存盲填、`DecimalReconciler`（`0.01` 元 DOM 回读对账）、L3 物理拦截与 `APPROVER` 一次性 `HMAC-SHA256` 签章（含双人复核会签）、以及验证码 `WAITING_HUMAN_TAKEOVER` 全部对回放任务刚性生效；
- 剧本 JSON 内记录的历史 `action_level` 仅作审计对照元数据，对 `SafetyGate.classify_action(...)` 拥有**零裁决权**——即使将剧本内某步恶意篡改为 `"L1"`，点击目标提交按钮仍必被 `SafetyGate` 物理锁死拦截。

### 铁律 2 · 持久化轨迹源、三类槽位物化、出口残留扫描与确定性回放判定

1. **持久化蒸馏数据源（`task_source_traces`，独立 TTL 与不阻断收尾原则）**：
   - 因 `BackendTaskManager._finalize_orchestrator_state` 终局前会执行 `_release_task_session(..., cleanup_state=True)` 弹出内存 `_run_states_by_task`（[task_manager.py:446-455,894](file:///e:/agent/WebOperon-Agent/backend/task_manager.py#L446-L455)），且 `audit.db` 不存语义定位器，因此直接在 `core/script_store.py`（`scripts.db`）新增 **`task_source_traces`** 持久化表（维持 `backend/state_store.py` 与 `backend.db` 零表结构改动）；
   - `BackendTaskManager._finalize_orchestrator_state` 在调用 `_release_task_session(..., cleanup_state=True)` **之前**，以 **best-effort 不阻断任务收尾**原则（写失败仅记 warning 日志，绝不拖垮已 `COMPLETED` 任务）从只读任务投影 `self.state_store.get_task(state.task_id).profile_id` 读取 `profile_id`（不修改 `backend/state_store.py`），并将源轨迹写入 `script_store.save_task_source_trace(...)`（通过 `privacy_sanitizer` 剥离 Vault 秘钥明文与个人敏感号段，同时保留蒸馏所需非密业务字段与期望对账值），必含：`task_id`、`tenant_id`、`profile_id`、`credential_id`、`origin_script_id`、`origin_script_version`、`has_replay_steps`、`status`、`security_reason`、`amount_columns_json`、`quantity_columns_json`、`expected_fields_json`、`attachments_meta_json` 与完整 `StepTraceRecord` 序列；
   - **独立留存治理**：`scripts.db` 不纳入 `W07` 审计帧配额控制，单独受 `TASK_SOURCE_TRACE_TTL_DAYS`（默认 `30`）约束，并于应用启动与蒸馏后自动触发 `prune_expired_source_traces()` 清理超期源轨迹；
   - `POST /api/v1/scripts/distill` 按 `task_id` 从磁盘读取 `task_source_traces`（归属校验 `tenant_id == user.tenant_id`），彻底解耦任务完结后的内存释放。

2. **编译期（`TrajectoryDistiller`）规则、可回放子集与禁二次蒸馏**：
   - 仅允许从同租户 `status == "COMPLETED"` 且 `security_reason == ""` 的自主规划任务蒸馏；
   - **禁止对回放任务二次蒸馏**：凡 `origin_script_id is not None` 或 `has_replay_steps == True`（含任意 `execution_mode == "REPLAY_0TOKEN"` 步骤）的任务，`TrajectoryDistiller` 与 `POST /api/v1/scripts/distill` 一律确定性拒绝（返 `409 Conflict`, `error_code: "REPLAY_TASK_CANNOT_REDISTILL"`）；回放失配自愈产物一律仅走 `vNext` 去重提案通道；
   - **单任务单一凭证校验（禁有损塌缩）**：蒸馏前扫描轨迹 Vault 占位符中所有不同 `credential_id` 集合，**必须满足 `len(distinct_cred_ids) <= 1`**；若出现 `>= 2` 个不同 `credential_id`，确定性拒绝蒸馏（`409 Conflict`, `error_code: "MULTI_CREDENTIAL_TRAJECTORY_UNSUPPORTED"`）；（注：因 W06 `_validate_placeholder_ownership` 在运行期已拦截越权凭证，验收测需通过直接构造多凭证 `AgentRunState` 验证蒸馏器边界）；
   - **W10 可回放 `ActionKind` 子集与零 XPath 边界**：剧本**不含导航步**（起始导航由 `session.goto(start_url)` 完成）；核心可回放动作定死为 **`click`、`fill`、`select_option`、`upload_file`**（可选扩展 `scroll` / `wait_network_idle`，须在 `StepTraceRecord` 落盘 `scroll_dx`/`scroll_dy` 与 `wait_timeout_ms`——后者在 `NextActionDecisionSchema` 无显式输出时取执行器默认值 `5000`）；**禁止 `pause_for_human` 进入剧本**（[action_executor.py:513](file:///e:/agent/WebOperon-Agent/core/action_executor.py#L513) 尚不支持该原子动作）；`switch_tab` / `extract_table` 缺完整 `tab_index`/选择器参数时拒绝蒸馏或在回放期回退至 LLM 路径；严禁生成硬编码 XPath、`:nth-child` 位置索引或一次性 `target_id`；定位器抽象为 `SemanticLocator(role, accessible_name, testid, expected_phase, url_path_prefix)`（其中 `expected_phase` 直接取 `StepTraceRecord.phase`，`url_path_prefix` 取 `url_after` / `url_before` 路径前缀）；
   - **剧本元数据清单**：`DistilledScriptVersion` 元数据显式持久化 `amount_columns: list[str]`、`quantity_columns: list[str]`（直接取自源轨迹 `AgentRunState`）以及 **`allow_business_vault_fields: bool = False`**，确保新附件可确定性重算金额/条数且权限边界随版本固化可溯；
   - **三类参数化槽位编译归一化**（全量经 [core/privacy_sanitizer.py](file:///e:/agent/WebOperon-Agent/core/privacy_sanitizer.py) 扫描禁止写入秘钥明文及敏感号段）：
     - **`{{vault_field.<field>}}`（默认仅限 `AUTH`，可经 `SCRIPT_ADMIN` 显式授权放行 `BUSINESS`）**：`AUTH` 阶段 `fill` 中的 `{{vault.<cred_id>.<field>}}` 统一重写为逻辑字段槽 `{{vault_field.<field>}}`；默认开关 `allow_business_vault_fields: bool = False`，仅当 `SCRIPT_ADMIN` 在蒸馏/批准请求显式开启并写链留痕后，方允许合规的 `BUSINESS` 侧凭证字段进入剧本，默认状态遇到 `BUSINESS` Vault 占位一律拒绝蒸馏；
     - **`{{attachment.<idx>}}`（严格限 `upload_file`）**：依据源任务 `attachment_paths` 顺序索引归一化为 `file_path_template = "{{attachment.<idx>}}"`（绝不写入宿主机绝对路径）；
     - **`{{param.<key>}}`（`BUSINESS` 阶段 `fill` / `select_option`）**：在 `NextActionDecisionSchema` 增加可选 `target_field_key: str = ""`（`_build_step_messages` 向 LLM 提供 `expected_fields` 的 `field_key`/`label`，不确定留空）；执行循环写 `StepTraceRecord.matched_field_key` 时优先取 `decision.target_field_key`，若为空仅作一次确定性精确匹配兜底（`node.name == exp.label` 或 `node.testid == exp.field_key`，无业务正则、不猜测）；命中有效 `matched_field_key` 的 `BUSINESS` 步模板化为 `action_value_template = "{{param.<key>}}"` 或 `option_label_template = "{{param.<key>}}"` 写入 `required_params`，同时步级断言与期望 `expected_fields` 保留参数绑定键。

3. **回放期（`HybridReplayRunner`，常规步 0 LLM 调用）预检、预扫描与确定性判定**：
   - **安全硬阻断 vs 可恢复业务失配严格分层**（不把大模型在可补救业务缺参场景一刀切死）：
     - **`ReplayBlockReason`**（安全或完整性硬阻断，立即中止并写 `SECURITY_ALERT`，**严禁降级继续**）：`PROFILE_MISMATCH`、`CREDENTIAL_BINDING_MISMATCH`、`UNAUTHORIZED_UPLOAD_PATH`、`PLACEHOLDER_UNRESOLVED`、`SCRIPT_INTEGRITY_TAMPERED`、`SCRIPT_NOT_PUBLISHED`；
     - **`ReplayFallbackReason`**（页面结构/数值失配或可恢复业务缺参，写 `REPLAY_MISMATCH_FALLBACK` 并原地降级 `continue_from_state` / `NEEDS_CLARIFICATION`）：`NODE_NOT_FOUND`、`AMBIGUOUS_MATCH`、`ASSERTION_FAILED`、`DECIMAL_MISMATCH`、`MISSING_REQUIRED_PARAM`、`MISSING_ATTACHMENT`、`UNSUPPORTED_REPLAY_ACTION`。
   - **三源 `profile_id` 强一致与盘上防篡改预检**：加载目标剧本（仅限本租户 `PUBLISHED` 版本）后先核验规范 `content_sha256`（篡改即报 `SCRIPT_INTEGRITY_TAMPERED`），再校验 `script.profile_id == task.profile_id` 且当绑定 `task.credential_id` 时 `vault.get_credential_summary(task.credential_id).allowlist_profile_id == script.profile_id`，任一不等立即拦为 `PROFILE_MISMATCH`。
   - **三类槽位物化与确定性先后优先级（Step A -> Step B -> Step C）**：
     - **Step A（先检具名 Vault 越权与授权校验）**：扫描所有步模板中任何显式具名 `{{vault.<embedded_cred_id>.<field>}}`，若 `embedded_cred_id != task.credential_id`、当前阶段不被允许、或目标凭证缺失 `<field>`，**优先并立即判为 `CREDENTIAL_BINDING_MISMATCH`** 写链 `SECURITY_ALERT` 终止（绝不拖到 Step C 产生歧义原因）；
     - **Step B（三槽位物化）**：
       - **`{{vault_field.<field>}}`**：默认仅允许出现在 `phase == "AUTH"`（或剧本 `allow_business_vault_fields == True` 且经 `SCRIPT_ADMIN` 批准）的 `fill`；校验 `task.credential_id` 非空且 `field in vault.get_credential_summary(task.credential_id).field_names`（缺字段直接判 `CREDENTIAL_BINDING_MISMATCH`），物化为 `{{vault.<task.credential_id>.<field>}}`；
       - **`{{attachment.<idx>}}`**：从当前任务的 `attachment_paths[idx]` 解析路径，缺失索引走 `MISSING_ATTACHMENT` 回落/澄清；**通过与 W06 `_authorize_upload_path`（[task_planner.py:222-238](file:///e:/agent/WebOperon-Agent/core/task_planner.py#L222-L238)）等价的独立白名单校验**，若出现越权宿主机路径立刻触发安全硬阻断 **`UNAUTHORIZED_UPLOAD_PATH`**；
       - **`{{param.<key>}}`**：由当前任务表单新增可选 **`script_params`**（JSON 对象）与当前任务上传附件按剧本持久化列名 `(script.amount_columns, script.quantity_columns)` 经 `AttachmentParser.parse_file` 确定性重算的精确聚合值（`total_amount_yuan`、`item_count` 等，`script_params` 严禁覆盖解析器算出值）共同物化；若 `required_params` 存在缺失键值，归入 **`MISSING_REQUIRED_PARAM`**（触发 `continue_from_state` / `NEEDS_CLARIFICATION` 复用 `resume_after_clarification` 补齐）；同步把步级 `Decimal` 断言与 L3 对账 `expected_fields` 绑定到当次有效参数与新附件重算值；
     - **Step C（全步预扫描 + 真实 `BrowserAction` 出口扫描）**：针对 [core/blind_injector.py:101-105](file:///e:/agent/WebOperon-Agent/core/blind_injector.py#L101-L105) 解析失败静默 `.fill(value)` 特性，① **执行首步前**先对所有已物化步骤模板做全量扫描；② **每步调用 `ActionExecutor.execute_action` 前**再扫描真实 [BrowserAction](file:///e:/agent/WebOperon-Agent/core/executor_models.py#L80-L96) 全部执行字段（`value`、`option_label`、`file_path`、`selector_hint`、`credential_id` 与 `expected_fields[].expected_value`，**移除非执行字段 `reason` 避免误报**）：
       - **唯一合法放行例外**：仅当允许阶段内 `action.action == "fill"` 时，其 `action.value` 匹配合法已物化 Vault 占位 `{{vault.<task.credential_id>.<field>}}`；
       - **其余一切场景**：任一字段一旦仍含 `{{` 或 `}}`，立即硬阻断为 **`PLACEHOLDER_UNRESOLVED`** 并写链 `SECURITY_ALERT`，**绝不允许触达 `ActionExecutor.execute_action`**。
   - **语义定位与步后确定性校验**：
     - 基于实时 `AXSnapshot` 按 `role` + `accessible_name`（必要时结合 `testid`）匹配：**唯一命中（`match_count == 1`）**走 `ActionExecutor` 0-Token 执行；**`0` 命中（`NODE_NOT_FOUND`）**或**`>1` 命中（`AMBIGUOUS_MATCH`）**直接判定失配，**严禁问大模型“页面对不对”**；
     - 步后核对 `url_path_after` 与 DOM `Decimal` 数值断言，不匹配即触发 `ASSERTION_FAILED` / `DECIMAL_MISMATCH` 并原地降级进入 `W04`/`W06` 自愈。

### 铁律 3 · `vNext` 拼接去重、部分唯一索引、回滚状态机与事实源优先一致性

- **版本状态机与 SQLite 部分唯一索引**：
  - 状态集：`DRAFT`、`PROPOSAL_PENDING`、`PUBLISHED`、`SUPERSEDED`、`REJECTED`、`ROLLED_BACK`；
  - `scripts.db` 强制建两条物理部分唯一索引：① `UNIQUE(tenant_id, script_id) WHERE status = 'PUBLISHED'`（单剧本至多 1 个生效版）；② `UNIQUE(tenant_id, script_id, parent_version) WHERE status = 'PROPOSAL_PENDING'`（同源父版本至多 1 个待批提案）；
  - **规范 `content_sha256` 口径**：严格对 `{profile_id, required_params, amount_columns, quantity_columns, allow_business_vault_fields, expected_field_templates, steps}`（key 排序、紧凑 JSON）计算 SHA-256（纳入 `expected_field_templates` 因该字段直接影响 L3 对账语义），排除 `created_at_iso`、`source_task_id`、`occurrence_count` 等运行元数据，保证同结构自愈精确去重；
  - **显式 `ROLLED_BACK` 迁移规则**：执行 `rollback(to_version)` 时，原子将当前 `PUBLISHED` 版本迁为 **`ROLLED_BACK`**、将同剧本其余 `PROPOSAL_PENDING` 清扫为 `REJECTED(reason="SUPERSEDED_BY_PUBLISHED")`，并将核验无篡改的目标版本（允许历史 `SUPERSEDED` 或曾 `ROLLED_BACK` 的不可变版本）重新激活为 **`PUBLISHED`**。
- **`vNext` 确定性生成与拼装算法**：
  - 回放自愈达成 `COMPLETED` 后，从合并后的 `run_state.trace`（回放前半段 + 自愈后半段）提取有效可执行轨迹：**保留 `execution_status == "SUCCESS"` 及终局 `L3_APPROVED` 动作**，丢弃失败重试步、`WAITING_HUMAN_TAKEOVER`、`L3_REJECTED` 与纯控制决定（`COMPLETE`/`ASK_USER`），按 `1..N` 重编 `step_index`，再经 `TrajectoryDistiller` 全量归一化为三类槽位并计算相对 `parent_version` 的结构化 `ScriptDiffSummary`（`ADDED`/`REMOVED`/`MODIFIED`）；
  - 若新生成的 `content_sha256` 与既有同 `parent_version` `PROPOSAL_PENDING` 一致，仅原地递增 `occurrence_count += 1` 并更新 `last_seen_task_id`；若 `content_sha256` 不同，新建提案继承 `occurrence_count = old.occurrence_count + 1` 并原子把旧提案转为 `REJECTED(reason="SUPERSEDED_BY_NEWER_PROPOSAL")`；
  - **任意发布清扫遗留待批提案**：人工批准任意版本（`DRAFT` / `PROPOSAL_PENDING`）成为 `PUBLISHED` 时，事务内将旧 `PUBLISHED` 切为 `SUPERSEDED`，同时将同一 `(tenant_id, script_id)` 下其余处于 `PROPOSAL_PENDING` 的版本一律原子转为 `REJECTED(reason="SUPERSEDED_BY_PUBLISHED")` 并落链，彻底杜绝旧提案后批覆盖线上版本。
- **权能隔离与 `audit.db` 事实源优先写入顺序**：
  - 自愈路径无权限也无 API 可写 `PUBLISHED`；仅 `SCRIPT_ADMIN`（`PERM_SCRIPT_MANAGE`）可执行发布、驳回与回滚；
  - `scripts.db` 独立管理（不参与跨库分布式事务，预留 `W11` PostgreSQL 16 迁移口径），所有状态变更遵循 **「校验与 SHA-256 核验 -> fail-closed 写 `audit.db` -> `scripts.db` 原子落库」**（`audit.db` 写链失败即拒绝落库，且提供启动阶段 `reconcile_script_states_from_audit()` 对 `scripts.db` 投影回填校准）。

### 铁律 4 · 审计事件映射铁律（零侵入 [core/audit_models.py](file:///e:/agent/WebOperon-Agent/core/audit_models.py)，严禁扩枚举）

所有事件经 W08 `TenantAuditGateway.append_tenant_event(...)` 写入 `audit.db`，严格复用既有 **11 种** `AuditEventKind`（治理类使用 `task_id = f"script-gov:{script_id}"`）：

| W10 业务与治理事件 | 映射 `AuditEventKind` | `payload` 必含确定性字段 |
|---|---|---|
| 成功轨迹蒸馏生成草稿 | `ACTION_PLANNED` | `tenant_id`, `script_event: "SCRIPT_DISTILLED"`, `script_id`, `script_version`, `source_task_id`, `content_sha256` |
| 自愈成功生成/累计 `vNext` 提案 | `ACTION_PLANNED` | `tenant_id`, `script_event: "SCRIPT_PROPOSAL_CREATED"`, `script_id`, `script_version`, `parent_version`, `occurrence_count`, `source_task_id`, `diff_count`, `content_sha256` |
| 人工批准发布（含 `vNext` 转正） | `ACTION_EXECUTED` | `tenant_id`, `script_event: "SCRIPT_PUBLISHED"`, `script_id`, `script_version`, `previous_published_version`, `content_sha256`, `approved_by`, `comment` |
| 人工驳回 / 被新提案替换 / 被发布取代 | `ACTION_EXECUTED` | `tenant_id`, `script_event: "SCRIPT_PROPOSAL_REJECTED"`, `script_id`, `script_version`, `reason`（`USER_REJECTED` \| `SUPERSEDED_BY_NEWER_PROPOSAL` \| `SUPERSEDED_BY_PUBLISHED`）, `superseded_by_version`, `rejected_by`, `comment` |
| 人工回滚至历史版本 | `ACTION_EXECUTED` | `tenant_id`, `script_event: "SCRIPT_ROLLED_BACK"`, `script_id`, `from_version`, `to_version`, `content_sha256`, `actor_id`, `reason` |
| 0-Token 语义步骤命中执行 | `ACTION_EXECUTED` | `tenant_id`, `execution_mode: "REPLAY_0TOKEN"`, `script_id`, `script_version`, `step_index`, `action`, `action_level`, `used_vision: false`, `cost_rmb: "0.0000"` |
| 确定性失配触发原地自愈回落 | `ACTION_PLANNED` | `tenant_id`, `script_event: "REPLAY_MISMATCH_FALLBACK"`, `script_id`, `script_version`, `step_index`, `mismatch_reason`（`ReplayFallbackReason`） |
| 阻断类安全拦截（篡改/越权/占位/失配） | `SECURITY_ALERT` | `tenant_id`, `reason`（`ReplayBlockReason` 或 `"TENANT_ISOLATION_VIOLATION"`）, `script_id`, `script_version` |

---

## 二、`HybridReplayRunner` 挂起/续跑/回落生命周期与模块契约

1. **配置与末尾向后兼容轨迹扩展（`core/settings.py` + `core/planner_models.py` + `core/task_planner.py`）**：
   - `core/settings.py` + `.env.example`：新增 `distilled_scripts_dir: str = "data/distilled_scripts"`（`DISTILLED_SCRIPTS_DIR`）与 `task_source_trace_ttl_days: int = 30`（`TASK_SOURCE_TRACE_TTL_DAYS`）；
   - `core/planner_models.py`：
     - `NextActionDecisionSchema` 新增可选 `target_field_key: str = ""`（`W06` 既有用例默认空串）；
     - **严禁调整 `StepTraceRecord` 既有字段顺序**，仅在 dataclass 末尾追加默认字段：`target_role: str = ""`、`target_name: str = ""`、`target_testid: str = ""`、`action_value_template: str = ""`、`option_label_template: str = ""`、`file_path_template: str = ""`、`matched_field_key: str = ""`、`scroll_dx: int = 0`、`scroll_dy: int = 0`、`wait_timeout_ms: int = 5000`、`execution_mode: Literal["LLM", "REPLAY_0TOKEN"] = "LLM"`；开工修改后立即先跑 `W05`/`W06` 回归确认；
   - `core/task_planner.py`：
     - `_build_step_messages` 向 LLM 提供 `expected_fields` 的 `field_key`/`label`，并在执行记录写 `StepTraceRecord.matched_field_key`（优先取 `decision.target_field_key`，为空仅做精确 `label`/`testid` 兜底）与语义/模板字段；
     - 新增公开入口（关键字签名与 `_run_execution_loop` `[task_planner.py:497]` 100% 对齐，**四个身份/授权/时间参数全部必填且禁止默认 `authorization=None` 与默认 `"op-default"`**）：
       `AgentOrchestrator.continue_from_state(self, session: BrowserSession, state: AgentRunState, *, actor_role: str, actor_id: str, authorization: AuthorizationSpec | None, now: datetime | None, initial_heal: HealFeedback | None = None, on_event: TaskEventCallback | None = None, on_audit: TaskAuditCallback | None = None) -> AgentRunState`（复用 `_run_execution_loop` 原地接力自愈，并增加确定性守卫：`if state.credential_id and authorization is None: raise SafetyGateBlockedError(...)`）。
2. **`HybridReplayState`、`HybridReplayResult` 与 `HybridReplayRunner` 公开契约（`core/script_models.py` + `core/hybrid_replay.py`）**：
   - `HybridReplayState` 持有：标准 W08 兼容 `run_state: AgentRunState`（挂载 `pending_takeover_packet` 与 `pending_l3_packet`）、`script_id: str`、`script_version: int`、`next_step_index: int`、`script_params: dict[str, str]`、`mode: Literal["REPLAYING", "FALLBACK_HEALING"]`、`fallback_reason: ReplayFallbackReason | None`、`generated_proposal_version: int | None`；
   - `HybridReplayResult` 持有：`replay_state: HybridReplayState`、`status: RunStatus`、`replay_steps_hit: int`、`fallback_triggered: bool`、`generated_proposal: DistilledScriptVersion | None`、`block_reason: ReplayBlockReason | None`、`total_cost_rmb: Decimal`；
   - `HybridReplayRunner` 对外提供定死完整签名的 4 个挂起/续跑入口（**`actor_role`、`actor_id`、`authorization`、`now` 全部强制必填，且全部入口强制校验 `if effective_credential_id and authorization is None: raise SafetyGateBlockedError(...)` 阻断跳过 `SafetyGate.validate_authorization` 漏洞**）：
     - `start_replay(session: BrowserSession, script: DistilledScriptVersion, *, task_id: str, tenant_id: str, profile_id: str, start_url: str = "", instruction: str, credential_id: str | None = None, tier: TierMode = "balanced", attachment_paths: Sequence[str | Path] = (), script_params: Mapping[str, str] | None = None, extra_expected_fields: Sequence[FieldExpectation] = (), actor_role: str, actor_id: str, authorization: AuthorizationSpec | None, now: datetime | None, on_event: TaskEventCallback | None = None, on_audit: TaskAuditCallback | None = None) -> HybridReplayState`（约定 `BackendTaskManager` 先行 `session.goto(start_url)`；若 `start_url` 非空且当前会话尚未导航 `session.current_url in ("", "about:blank")`，由 `start_replay` 执行起始导航）
     - `resume_after_takeover(session, replay_state, *, actor_role: str, actor_id: str, authorization: AuthorizationSpec | None, now: datetime | None, on_event: TaskEventCallback | None = None, on_audit: TaskAuditCallback | None = None) -> HybridReplayState`
     - `resume_after_l3_decision(session, replay_state, *, signature, actor_role: str, actor_id: str, authorization: AuthorizationSpec | None, now: datetime | None, on_event: TaskEventCallback | None = None, on_audit: TaskAuditCallback | None = None) -> HybridReplayState`
     - `resume_after_clarification(session, replay_state, answers, *, actor_role: str, actor_id: str, authorization: AuthorizationSpec | None, now: datetime | None, on_event: TaskEventCallback | None = None, on_audit: TaskAuditCallback | None = None) -> HybridReplayState`
   - 当触发 `ReplayFallbackReason` 进入 `"FALLBACK_HEALING"` 时，`HybridReplayRunner` 调用 `orchestrator.continue_from_state(session, state, actor_role=actor_role, actor_id=actor_id, authorization=authorization, now=now, initial_heal=..., on_event=on_event, on_audit=on_audit)`，**严禁新建或置空授权对象**，将收到的同一份 `authorization` 完整透传给 `SafetyGate.validate_authorization`；无论回落前还是回落中触发 `WAITING_HUMAN_TAKEOVER` / `PENDING_HUMAN_APPROVAL` / `NEEDS_CLARIFICATION`，均由 `HybridReplayState.run_state` 与 W08 `_finalize_orchestrator_state` 统一接管处理。
3. **`BackendTaskManager` 路由与 REST 契约（`backend/rbac.py` + `backend/models.py` + `backend/task_manager.py` + `backend/app.py`）**：
   - RBAC：`PERM_SCRIPT_READ`（四角色全含）、`PERM_SCRIPT_MANAGE`（**仅 `SCRIPT_ADMIN`**）；
   - `BackendTaskManager` 新增 `_replay_states_by_task: dict[str, HybridReplayState]`：当任务以 `script_id` 启动时，生命周期内 `complete_takeover`、`decide_approval`（含 L3 过期/DOM 漂移重定位重签与双人复核）与 `submit_clarification` 均自动识别并路由至 `HybridReplayRunner`，在 `_finalize_orchestrator_state` 完成前以 best-effort 落盘 `task_source_traces`；
   - REST 端点：
     - `POST /api/v1/scripts/distill`（`PERM_SCRIPT_MANAGE`，支持可选 `allow_business_vault_fields: bool = False`，从磁盘 `task_source_traces` 蒸馏；回放源任务 `409 REPLAY_TASK_CANNOT_REDISTILL`、多凭证 `409 MULTI_CREDENTIAL_TRAJECTORY_UNSUPPORTED`）；
     - `GET /api/v1/scripts`、`GET /api/v1/scripts/{script_id}`、`GET /api/v1/scripts/{script_id}/versions/{version}`（`PERM_SCRIPT_READ`）；
     - `POST /api/v1/scripts/{script_id}/versions/{version}/approve`、`.../reject`、`POST /api/v1/scripts/{script_id}/rollback`（`PERM_SCRIPT_MANAGE`，`audit.db` 先行落链）；
     - `POST /api/v1/tasks` 新增可选表单字段 **`script_id`** 与 **`script_params`**（JSON 对象串），驱动 `HybridReplayRunner` 回放并经 SSE 推送 `execution_mode` 与精确 `"0.0000"` 成本。
4. **W09 前端画面一极简回放入口与 Vitest 增补护栏**：
   - 仅修改 `types/api.ts`、`api/client.ts`、`stores/cockpit.ts`、`components/TaskSubmitPanel.vue` 与 `tests/task_submit_and_clarify.spec.ts`：
     - 在 `frontend/src/api/client.ts` 的 `CreateTaskFormPayload` 显式新增 `script_id?: string` 与 `script_params?: string`（`frontend/src/types/api.ts` 同步增加剧本摘要类型）；在画面一新增「复用已发布剧本（0-Token 回放，可选）」下拉框（调用 `GET /api/v1/scripts`，仅列有 `published_version` 且匹配所选 `profile_id` 的剧本）及可选业务覆盖参数 JSON 框（`script_params`）；选中后 `POST /api/v1/tasks` 透传 `script_id`（与可选 `script_params`），未选时不传递 `script_id`；
     - `frontend/tests/task_submit_and_clarify.spec.ts` 原有 2 个 `it()` 严禁删改（全前端既有 12 个 `it()` 保持零修改，通过 `git diff` 机检验证对既有 spec 零删除/修改行），仅以**纯追加**方式新增 **3 个独立 `it()`**（令该 spec 增至 5 项、前端全量增至 **`>= 15 passed`**）：① 下拉仅渲染含 `published_version` 且匹配当前 `profile_id` 的剧本；② 选中剧本提交时 payload 携带 `script_id`；③ 未选剧本提交时不携带 `script_id`。

---

## 三、精确文件白名单（严禁越界）

- **允许新建与修改范围**：
  1. `core/settings.py` & `.env.example`
  2. `core/planner_models.py` & `core/task_planner.py`
  3. `core/script_models.py`、`core/trajectory_distiller.py`、`core/script_store.py`、`core/hybrid_replay.py`（新建 4 个内核文件）
  4. `backend/rbac.py`、`backend/models.py`、`backend/task_manager.py`、`backend/app.py`
  5. `frontend/src/types/api.ts`、`frontend/src/api/client.ts`、`frontend/src/stores/cockpit.ts`、`frontend/src/components/TaskSubmitPanel.vue`、`frontend/tests/task_submit_and_clarify.spec.ts`（测试文件仅许纯追加行）
  6. `tests/test_w10_distill_and_hybrid_replay.py`（新建独立验收套件）
  7. `INTERFACE.md`、`HANDOVER.md`（同步 W10 并顺手补全 W09 `0f6fd98` 提交哈希）、`docs/cards/W10-轨迹蒸馏编译器与0-Token混合回放自愈卡.md`（本卡）
- **明确禁止改动**：`core/audit_models.py`、`core/audit_chain_store.py`、`core/safety_gate.py`、`core/action_executor.py`、`core/credential_vault.py`、`core/blind_injector.py`、`backend/state_store.py`、`backend/live_stream.py`、`range/**`、`tests/test_w01~w09_*.py`、其余 `frontend/**`。

---

## 四、精确可机检验收标准（Python `>= 111 passed` + 前端三命令全绿，`0 skipped, 0 failed`）

`tests/test_w10_distill_and_hybrid_replay.py` 全离线覆盖 **9 项** 确定性回归测试（联用真 Chromium + 内置高仿真靶场，零外网依赖，`0 skipped`）：

1. **后端持久化源轨迹蒸馏全闭环 + 三槽位纯净度 + 单凭证/禁二次蒸馏**：通过完整后端跑通含 `fill`/`select_option`/`upload_file`/`click` 的自主任务（确认 `cleanup_state=True` 已弹出内存态），再调用 `POST /api/v1/scripts/distill` 从 `task_source_traces` 成功蒸馏 `DRAFT`；验证仅含语义定位器与 `{{vault_field.*}}` / `{{attachment.*}}` / `{{param.*}}` 槽位及 persisted `amount_columns` / `quantity_columns`（零 XPath / 零绝对上传路径 / 零明文 / 禁止 `pause_for_human`）；构造多凭证 `AgentRunState` 验证 `409 MULTI_CREDENTIAL_TRAJECTORY_UNSUPPORTED`；验证回放任务调用蒸馏接口返回 `409 REPLAY_TASK_CANNOT_REDISTILL`，以及超期源轨迹 `prune_expired_source_traces()` 清理生效。
2. **新批次 0-Token 靶场真实滑块接管 + 同源换凭证与新附件重算 + `SafetyGate` L3 拦截全闭环**：在 `RangeServer(..., require_captcha=True)` 下发布 `PUBLISHED` 剧本，携带新批次 `script_params`、新 `.xlsx` 附件（与源不同金额/条数，按持久化列名重算）及同租户同 `profile_id` 新凭证 `cred_b` 跑通完整申报：**常规填报/下拉/上传步骤由 `HybridReplayRunner` 以 0 次 LLM/VLM 调用、`cost_rmb == Decimal("0.0000")` 完成并按新附件重算金额与条数对账成功；登录滑块仍必挂起 `WAITING_HUMAN_TAKEOVER` 并通过真实 WS `drag` 逐点透传解锁**（严禁设 `require_captcha=False`）；抵达 L3 提交仍被 `SafetyGate` 拦截为 `PENDING_HUMAN_APPROVAL` 并由 `APPROVER` 签章拿新批次回执（篡改 `action_level="L1"` 亦无法绕过）。同时验证 `PROFILE_MISMATCH` 与 `UNAUTHORIZED_UPLOAD_PATH` 在首步前拦截，而缺失业务 `script_params` / 附件索引走 `MISSING_REQUIRED_PARAM` / `MISSING_ATTACHMENT` 回落或澄清续跑。
3. **执行前全步预扫描 + 真实 `BrowserAction` 出口拦截 + 凭证字段存在校验**：针对 `blind_injector.py:101-105` 静默按字面 `.fill()` 隐患，构造未物化漏洞（含执行前模板未绑定及 `select_option.option_label` / `upload_file.file_path` / 未物化 `fill.value` 含 `{{`/`}}`），**通过 Spy 包装断言 `ActionExecutor.execute_action` 收到非法含 `{{`/`}}` 动作次数严格为 `0`**，且写链 `SECURITY_ALERT(reason="PLACEHOLDER_UNRESOLVED")`（含 `reason` 字段不误报）；验证具名越权 `{{vault.other.username}}`、目标凭证缺字段或未授权 `BUSINESS` 侧 Vault 槽位均拦截 `CREDENTIAL_BINDING_MISMATCH`（并测试 `SCRIPT_ADMIN` 显式开启 `allow_business_vault_fields=True` 时合规放行）。
4. **确定性失配（零问模型）+ 授权守卫/透传 `continue_from_state` 自愈 + `vNext` 去重累计**：构造 `NODE_NOT_FOUND` 与 `AMBIGUOUS_MATCH` 场景，验证命中阶段 0 LLM 调用判定失配并写链 `REPLAY_MISMATCH_FALLBACK` → 通过 `continue_from_state`（透传真实 `authorization`；验证 `start_replay` 与 `continue_from_state` 在传入被吊销/未授权 `AuthorizationSpec` **或绑定 `credential_id` 却传 `authorization=None` 时**均必在首步前被确定性守卫或 `SafetyGate.validate_authorization` 拦截，零进入执行）原地自愈通关 → 两次相同失配自愈仅保留 **1 个** `PROPOSAL_PENDING` 且 `occurrence_count == 2`；新 diff 继承累计频次并原子将旧提案置为 `REJECTED(SUPERSEDED_BY_NEWER_PROPOSAL)`，期间线上 `PUBLISHED` 始终未被覆盖。
5. **步后断言 `DECIMAL_MISMATCH` / `ASSERTION_FAILED` 与自愈期间人工暂停续跑**：验证步后 `Decimal` 或 `url_after` 不匹配触发确定性失配回落，以及回落中触发 L3 审批挂起与恢复闭环。
6. **版本治理 RBAC、跨租户隔离、`ROLLED_BACK` 与发布清扫**：验证 `OPERATOR`/`APPROVER`/`AUDITOR` 蒸馏/审批/驳回/回滚全返 `403`、跨租户返 `403`；仅 `SCRIPT_ADMIN` 可发布、驳回与回滚，批准任意版本时同剧本其余 `PROPOSAL_PENDING` 一并转为 `REJECTED(SUPERSEDED_BY_PUBLISHED)`，回滚将旧生效版本迁为 `ROLLED_BACK` 并激活目标版本。
7. **11 枚举审计合规、事实源一致性与盘上 SHA-256 防篡改拦截**：篡改盘上 `v*.json` 触发 `SECURITY_ALERT(reason="SCRIPT_INTEGRITY_TAMPERED")`；验证 `reconcile_script_states_from_audit` 对账恢复能力；全部事件仅使用既有 11 种 `AuditEventKind` 且 `verify_chain().valid == True`。
8. **W10 白名单、向后兼容与前端联动契约核对**：验证 `NextActionDecisionSchema` 与 `StepTraceRecord` 仅追加可选默认字段（`W05`/`W06` 回归全绿）；验证 `GET /api/v1/scripts` 零明文输出与完整前后端字段契约。
9. **非 `PUBLISHED` 回放硬阻断（含 `start_replay`/`resume_after_takeover`/`resume_after_l3_decision` 及双对象漂移）+ 源轨迹落盘全量脱敏**：构造 `DRAFT` / `PROPOSAL_PENDING` / 接管挂起间已 `SUPERSEDED` / L3 挂起间已 `ROLLED_BACK` 与内存-磁盘哈希漂移场景，断言回放入口强制返回 `SCRIPT_NOT_PUBLISHED`（或 `SCRIPT_INTEGRITY_TAMPERED`）且 Spy 断言 `execute_action` / `resume_l3_approved` 调用次数为 `0`；验证 `_persist_source_trace_best_effort` 对 `StepTraceRecord` 文本、`security_reason`、`attachments_meta.filename`、`expected_fields` 执行 `privacy_sanitizer` 脱敏/秘钥替换为 `"[REDACTED]"` 不修改原对象，且 `AgentOrchestrator._resolve_trace_metadata` 对未匹配附件上传将 `file_path_template` 置空不写宿主路径。

**全仓联验硬门槛**：
- Python 全量回归 `.venv\Scripts\python.exe -m pytest tests/ -q --tb=short` 实跑 **`>= 111 passed`（`102 + 9`），`0 skipped, 0 failed`**；
- 前端三命令全绿（`frontend/` 下）：`npm run typecheck`、`npm run build`、`npm run test`（**`>= 15 passed`（`12 + 3`），`0 skipped, 0 failed`**，机检 `frontend/tests/task_submit_and_clarify.spec.ts` 的 `git diff` 零删除/修改行）；
- 全部白名单文件通过 UTF-8 无 BOM + LF、`core/` 与 `backend/` 零 `print()`、`.md` 零交付排期时长词（排除纪律声明与机检说明）与 `git status -s` 严格白名单核验。
