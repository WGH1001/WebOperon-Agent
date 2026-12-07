# W29 · 极限提速：思考预算封顶、免规划直达、全页表单一次批量执行与 Prompt 瘦身卡

> **状态**：已验收待提交（v1.1 · 全量回归全绿，等待用户确认 commit）
> **前置**：`W28`（已入库 `830882a` / 文档回填 `b495a14`；SQLite 245 / PG16 39 / 前端 28 文件 114 / PG 24 表）
> **性质**：V1.0 维护态实机端到端极速执行升级卡；**不新增数据表（PG 保持 24 表）**；**不新增任何前后端第三方依赖**；六项冻结安全语义与 W14 红队门禁（R1–R10）**零降级、零回归**。

---

## 一、实机定位与优化目标

针对 `W28` 实机排查（`task_e2d598dca1a613d5` 在问卷网 10 题场景：规划 38.7s + 第 1 轮决策 40.8s 吐出 2530 tokens + 第 2 轮超 60s 触发重试卡顿，而浏览器连点 3 步仅耗时 0.98s）及硅基流动接口对比实测数据，开展 5 项定向极限提速改造：

1. **P0 · `LLM_THINKING_BUDGET` 强压制隐式长思考 + 端点降级记忆缓存 + 结构化 `max_tokens` 护栏 + 容器 `INFO` 日志可见**：
   - 实测硅基流动 `zai-org/GLM-5.3-Flash` 会忽略 `enable_thinking: false` 继续输出上千推理 Token（`7.88s` 起步、长页达 `40~60s+`），仅 `thinking_budget: 0` 会报 `400`（要求 `> 0`），而附加 **`thinking_budget: 1`** 可将其压至 `rc_len=3`、耗时降至 **`3.67s ~ 4.59s`**（`deepseek-ai/DeepSeek-V4.1-Flash` 亦原生兼容，耗时 **`1.38s ~ 2.51s`**）；
   - 新增 `LLM_THINKING_BUDGET`（代码默认 `0` 保 W28 既有用例零修改；模板与 Compose 默认 `1`）与 `LLM_PARAM_FALLBACK_CACHE`（代码默认 `False` 保 W28 用例零修改；模板与 Compose 默认 `1`，且当 `LLM_THINKING_BUDGET > 0` 时自动启用），在 `LLMGateway` 内按 `(route.base_url, route.model_name)` 缓存首次因 `thinking_budget` 或 `enable_thinking` 返 `400/422` 降级成功的字段，后续请求直接跳过，避免切换服务商后每步重复走 400 往返；
   - 新增 `LLM_STRUCTURED_MAX_TOKENS`（代码默认 `0` 不限；模板与 Compose 默认 `4096`，避免大批量动作 JSON 被截断触发重修）；
   - 在 `backend/app.py` 启用 `core` / `backend` 的 `INFO` 日志输出，**严禁设 `propagate=False`**（保留 `propagate=True` 防打挂 `caplog`），仅在当前 logger 与 root 均无标准 `logging.StreamHandler`（以 `type(h) is logging.StreamHandler` 排除 pytest `LogCaptureHandler`）时幂等挂载 `StreamHandler`。
2. **P0 · 全页长表单无障碍抽取（含 `fixed` 防漂移）+ 问题分组头 + 批量 50 动作扩容 + 离屏 L3 截图**：
   - 当前 `AXTreeExtractor` 丢弃 `1280×800` 视口外所有节点且 `batch_actions` 上限仅 `10` 项，导致 10 题问卷每屏只看到 2 题，被迫拆成 **1 次规划 + 5~6 次决策 = 6~7 轮串行 LLM 往返**；
   - 新增 `AXTreeExtractor` 全页受控抽取模式（`AXTREE_INCLUDE_OFFSCREEN`，代码默认 `False` 保旧测试零回归，模板与 Compose 默认 `1`；`AXTREE_MAX_NODES` 放宽至 `20..500`，代码/模板/Compose 统一默认 **`260`**；视口外纵向距离护栏 `abs(shifted.y)` 放宽至 **`15000`**）：保留全部视口内节点的同时，纳入视口外带唯一 `css_selector`/`testid` 的交互控件；`_FRAME_EXTRACT_JS` 识别元素或其祖先是否 `position: fixed`，对 `fixed` 元素不叠加 `scroll_y` 防止滚动后吸顶/悬浮控件下移触发批内错位早停；
   - 确保 `ActionExecutor` 内部 `axtree_extractor`（含 `backend/app.py` 装配与 `task_planner` 透传）与 `task_planner` 保持相同的 `include_offscreen` / `max_nodes` 口径，防止 `snap_after` 缩回视口内导致批量第 2 步早停；
   - `ActionExecutor` 触发 L3 审批截 ROI 证据图前，若目标节点 `not node.in_viewport`，先只读执行 `scroll_into_view_if_needed()` 并刷新坐标快照再截图（绝不触发点击），确保审批图清晰展示目标按钮；
   - 优化 `_FRAME_EXTRACT_JS::buildCssSelector` 祖先深度（`6 → 14`）并提取问题分组头 `# 组: <group_label>`，`NextActionDecisionSchema.batch_actions` 上限从 `10` 扩至 **`50`**，让单页 10~45 道题目/多字段填表在 **1 轮大模型决策**内一次性下发批量执行（高风险提交按钮不混入批量且仍经 `SafetyGate` 独立物理拦截）。
3. **P0 · 免独立规划直达模式（含澄清闭环与轻量 `plan_ready` 审计/SSE）**：
   - 新增 `LLM_SKIP_PLAN_DIRECT`（代码默认 `False` 保全量既有用例零回归，模板与 Compose 默认 `1`）：当处于 `fast` 或 `balanced` 档位且**无附件、无澄清回答**时，跳过独立的 `create_plan` 大模型调用，构造直达 `TaskPlanSchema` 并发出轻量 `plan_ready` 审计与 SSE 事件（零额外 LLM 耗时），直接以首步上下文进入执行循环；
   - 兼容扩充 `NextActionDecisionSchema.clarification_questions: list[str]`（JSON 示例同步包含 `"clarification_questions": []`，Schema 校验仅 `decision == "ASK_HUMAN"` 时允许非空）：`_run_execution_loop` 中若模型首步判定缺参输出 `decision="ASK_HUMAN"` 且附带非空 `clarification_questions`，同步写入 `AgentRunState.clarification_questions`、将 `plan` 置为 `None`、补发 `clarification_required` 审计与 SSE 事件并挂起为 `NEEDS_CLARIFICATION`（空列表保持既有 `ESCALATED_TO_HUMAN` 行为不变）。
4. **P1 · Prompt 上下文与输出瘦身**：
   - 精简执行系统提示词并限制 `thought` 输出在 35 字以内（保留 `"600～720"` 等既有护栏提示），鼓励单页使用最多 50 项安全 `batch_actions`；
   - `context_obj` 仅序列化非空可选上下文键、`recent_steps` 收敛至近 6 条（`note` 限 80 字）、`page_text_excerpt` 在已含 `# 组:` 分组头时压缩至 `1500` 字（常规 `2200` 字），显著压低单步 `prompt_tokens`。
5. **P1 · 批量子动作轻量刷新提速**：
   - `batch_actions` 中间子动作（`sub_idx < len - 1` 且为同页 `click`/`fill`/`select_option`）向 `ActionExecutor.execute_action` 传入 `skip_cdp_count=True`，跳过重复的 `CDP Accessibility.getFullAXTree` 全树计数调用（保留 `_FRAME_EXTRACT_JS`、`dom_hash`、URL 监控、`SafetyGate` 前后检查与 `StepTraceRecord` 完整执行），并将 `light_settle` 固定睡眠从 `0.08s` 降至 `0.02s`。

---

## 二、详细改造清单

### 2.1 P0 · 配置扩展、思考预算封顶与降级缓存、`max_tokens` 与容器日志（`core/settings.py`, `core/llm_gateway.py`, `backend/app.py`, `docker-compose*.yml`, `.env.example`, `deploy/.env.docker*.example`）

1. **`core/settings.py`**：
   - 新增：
     - `llm_thinking_budget: int = Field(default=0, ge=0, le=32768)`（读 `LLM_THINKING_BUDGET`，默认 `0`）；
     - `llm_param_fallback_cache: bool = Field(default=False)`（读 `LLM_PARAM_FALLBACK_CACHE`，默认 `False`）；
     - `llm_structured_max_tokens: int = Field(default=0, ge=0, le=16384)`（读 `LLM_STRUCTURED_MAX_TOKENS`，默认 `0`）；
     - `llm_skip_plan_direct: bool = Field(default=False)`（读 `LLM_SKIP_PLAN_DIRECT`，默认 `False`）；
     - `axtree_include_offscreen: bool = Field(default=False)`（读 `AXTREE_INCLUDE_OFFSCREEN`，默认 `False`）；
     - `axtree_max_nodes: int = Field(default=260, ge=20, le=500)`（读 `AXTREE_MAX_NODES`，默认 `260`）。
   - `AppSettings.from_env` 同步解析上述 6 项环境变量。
2. **`core/llm_gateway.py`**：
   - 新增 `_ACTIVE_MAX_TOKENS_OVERRIDE: ContextVar[int | None]`（仅在 `chat()` 调用 `_transport` 期间短暂注入并 `finally` 复位，保持 `TransportCallable` 4 参签名向后兼容）；
   - `LLMGateway.chat(..., max_tokens: int | None = None)` 与 `chat_structured_with_repair(..., max_tokens: int | None = None)` 新增可选关键字参数；当 `chat_structured_with_repair` 未显式传 `max_tokens` 且 `settings.llm_structured_max_tokens > 0` 时自动使用 `settings.llm_structured_max_tokens`；
   - `LLMGateway` 实例维护线程安全的进程内端点降级记忆缓存 `_endpoint_downgrade_cache: dict[tuple[str, str], set[str]]`（键为 `(route.base_url, route.model_name)`，当 `settings.llm_param_fallback_cache` 或 `settings.llm_thinking_budget > 0` 时启用，保持 `W28` 默认用例零行为变化）；
   - `_default_openai_transport`：
     - 若 `_ACTIVE_MAX_TOKENS_OVERRIDE.get()` 为正整数，传入 `create_kwargs["max_tokens"] = eff_max_tokens`；
     - 根据设置与 `(route.base_url, route.model_name)` 缓存跳过已知不支持参数，按需构造 `extra_body`（`enable_thinking: False` / `thinking_budget: budget`）；
     - 遇 `APIStatusError` 且 `status_code in (400, 422)` 渐进兼容降级：若当前含 `thinking_budget`，先仅剥离 `thinking_budget` 记脱敏 warning 重试 1 次；若仍返 `400/422` 且含 `enable_thinking`，再剥离 `enable_thinking` 记脱敏 warning 重试 1 次；降级重试成功后把本轮剥离成功的字段写入该 `(route.base_url, route.model_name)` 缓存，后续请求直接跳过。
3. **`backend/app.py`**：
   - 在 `create_backend_app` 中为 `logging.getLogger("core")` 与 `logging.getLogger("backend")` 保持 `propagate = True`、设置 `setLevel(logging.INFO)`（仅当 `level == logging.NOTSET` 或 `> logging.INFO`），且仅当当前 logger 与 root logger 均无精确类型 `type(h) is logging.StreamHandler` 的处理器（排除 pytest `LogCaptureHandler`）时幂等挂一个 `StreamHandler`；
   - 默认装配 `ActionExecutor` 时显式注入 `axtree_extractor=AXTreeExtractor(include_offscreen=cfg.axtree_include_offscreen, max_nodes=cfg.axtree_max_nodes)`，保证与 `TaskPlanner` / `LiveStreamHub` 完全同口径。
4. **模板与容器编排统一口径（严守不改 W28 已有断言）**：
   - 保持 `LLM_BYOK_TIMEOUT_SEC=180`、`LLM_TRANSIENT_MAX_RETRIES=2`、`LLM_DISABLE_THINKING=0` 原样不变（确保 `test_w28_01` / `test_w19` / `test_w20` / `test_w24` 零修改全绿）；
   - 三份 `.env` 模板与两套 Compose 新增：

     | 变量 | 代码 `AppSettings` 默认 | `.env.example` / `deploy/.env.docker*.example` | `docker-compose.yml` / `docker-compose.prod.yml` |
     |---|---:|---:|---:|
     | `LLM_THINKING_BUDGET` | `0` | `1` | `${LLM_THINKING_BUDGET:-1}` |
     | `LLM_PARAM_FALLBACK_CACHE` | `False` | `1` | `${LLM_PARAM_FALLBACK_CACHE:-1}` |
     | `LLM_STRUCTURED_MAX_TOKENS` | `0` | `4096` | `${LLM_STRUCTURED_MAX_TOKENS:-4096}` |
     | `LLM_SKIP_PLAN_DIRECT` | `False` | `1` | `${LLM_SKIP_PLAN_DIRECT:-1}` |
     | `AXTREE_INCLUDE_OFFSCREEN` | `False` | `1` | `${AXTREE_INCLUDE_OFFSCREEN:-1}` |
     | `AXTREE_MAX_NODES` | `260` | `260` | `${AXTREE_MAX_NODES:-260}` |

### 2.2 P0 · 全页无障碍抽取、吸顶防漂移、分组标签与滚动不变性（`core/perception_models.py`, `core/axtree_extractor.py`, `core/som_vision.py`）

1. **`core/perception_models.py`**：
   - `AXNode` 末尾新增：`in_viewport: bool = True`、`group_label: str = ""`；`format_compact_line()` 输出格式保持不变以兼容既有单测。
2. **`core/axtree_extractor.py`**：
   - `_FRAME_EXTRACT_JS`：
     - `buildCssSelector` 祖先路径深度从 `6` 增至 `14`，增加唯一 `[name][value]` / `[aria-label]` 属性选择器兜底，确保长问卷/深层嵌套表单拥有唯一 `css_selector`；
     - 识别元素或其祖先是否 `position: fixed`，输出 `is_fixed: boolean`；
     - 为每节点提取紧凑 `group_label`（≤ 48 字，从最近 `.field, .topic, .question, fieldset, [role="group"], [role="radiogroup"], .el-form-item, .ant-form-item, tr` 或前置题干标题抽取并剔除选项自身文案）；
   - 提供公共辅助 `extract_snapshot_compat(...)` 探测目标 `extract` 签名（兼容 W06/W27/W28 单参测试桩）；
   - `AXTreeExtractor.__init__(*, include_offscreen: bool = False, max_nodes: int = 260)` 与 `extract(page, *, include_offscreen: bool | None = None, max_nodes: int | None = None, skip_cdp_count: bool = False)`：
     - 未显式传参时沿用实例默认 `self.include_offscreen` / `self.max_nodes`；
     - `skip_cdp_count=True` 时跳过 `new_cdp_session` / `Accessibility.getFullAXTree` / `detach`（仅用于同页批量中间步，常规 `extract(page)` 仍强校验 `ChromiumCDPRequiredError` 与 `cdp_node_count`）；
     - `include_offscreen=True` 时：全部视口内节点保留（`in_viewport=True`，沿用视口钳位 `clamped_box`），视口外仅纳入横向处于视口内（`shifted.right > 0 and shifted.x < vw`）、纵向 `abs(shifted.y) <= 15000` 且具备非空 `css_selector` 或 `testid` 的交互控件（`in_viewport=False`，保留原 `shifted` 坐标）；
     - 按文档绝对坐标排序，其中仅对 `not is_fixed` 节点叠加主文档 `scroll_y`（`doc_y = shifted.y + (0 if is_fixed else (main_scroll_y if include_offscreen else 0))`），保证滚屏前后 `fixed` 吸顶/悬浮元素及离屏题项的 `element_id` 顺序完全稳定；超 `max_nodes` 时优先保全全部 `in_viewport=True` 节点后再按 `doc_y` 顺序截取视口外节点；
     - `semantic_vacuum_ids` 仅统计 `in_viewport=True` 的节点，避免视口外未滚到的图标误触发 VLM 截图；`captcha_ids` 仍扫描全量节点（含视口外），绝不遗漏验证码；
     - `compact_text` 构造时若连续节点切换非空 `group_label` 且不为空，插入 `# 组: <group_label>` 分组标题行。
3. **`core/som_vision.py`**：
   - `render_full` 仅对 `n.in_viewport` 为真的节点绘制 SoM 编号框，防止视口外节点被画到截图边缘。

### 2.3 P0/P1 · 批量 50 动作扩容、离屏 L3 ROI 截图、轻量刷新、免规划直达与澄清闭环（`core/action_executor.py`, `core/planner_models.py`, `core/task_planner.py`）

1. **`core/action_executor.py`**：
   - `execute_action` 新增可选参数 `skip_cdp_count: bool = False`、`include_offscreen: bool | None = None`、`max_nodes: int | None = None`，经 `extract_snapshot_compat` 统一透传到内部 `snap_before` / `snap_after` / `snap_err`，保证与 `task_planner` 口径一致；
   - L3 审批拦截触发 `_capture_roi_frame` 前，若 `node is not None and not getattr(node, "in_viewport", True)`：先对目标句柄只读执行 `scroll_into_view_if_needed()`（绝不点击），随后刷新坐标快照再生成 `L3ApprovalPacket` 的 ROI 核验图、`challenge.dom_hash` 与 `snapshot_after`，确保审批弹窗可见目标提交按钮且 `resume_l3_approved` 对账一致；
   - `_settle_page` 对 `light_settle=True` 的固定休眠由 `0.08s` 降为 `0.02s`；
   - `SafetyGate`、`DecimalReconciler`、`DomainAllowlistGuard` 与 `BlindCredentialInjector` 调用链零删减、零绕过。
2. **`core/planner_models.py`**：
   - `NextActionDecisionSchema.batch_actions`：`max_length` 从 `10` 提升至 **`50`**；
   - `NextActionDecisionSchema` 末尾新增 `clarification_questions: list[str] = Field(default_factory=list)`，并在 `@model_validator` 中清洗空白并限定仅 `decision == "ASK_HUMAN"` 时允许非空。
3. **`core/task_planner.py`**：
   - 通过 `extract_snapshot_compat` 统一抽取入口，当 `llm_gateway.settings` 配有 `axtree_include_offscreen` / `axtree_max_nodes` 时自动对齐（兼容 W06/W27/W28 单参 `_Extractor` 测试桩）；
   - **免规划直达**：在 `_plan_and_start_or_clarify` 中，若 `bool(getattr(self.llm_gateway.settings, "llm_skip_plan_direct", False))` 为真、且 `state.tier in ("fast", "balanced")`、且 `not state.attachments`、且 `not state.attachment_paths`、且 `not state.clarification_answers`、且 `state.plan is None`：跳过初始预览与独立 `create_plan` LLM 调用，构造直达 `TaskPlanSchema(status="READY", ...)` 并发出轻量 `plan_ready` 审计与 SSE 事件（零额外 LLM 耗时），直接进入 `_run_execution_loop`；
   - **直达模式澄清闭环**：在 `_run_execution_loop` 处理 `dec.decision == "ASK_HUMAN"` 时，若 `dec.clarification_questions` 非空（去除空白并脱敏后）：同步写入 `AgentRunState.clarification_questions`、将 `plan` 置为 `None`、写入轨迹并补发 `_emit_audit(on_audit, "clarification_required", ...)` 与 `clarification_required` SSE 事件，返回 `status="NEEDS_CLARIFICATION"`；若 `clarification_questions` 为空，保持既有 `ESCALATED_TO_HUMAN` 行为不变；
   - **Prompt 瘦身**：
     - 精简 `_build_step_messages` 系统提示（保留 `"600～720"` 等既有护栏），JSON 示例同步增加 `"clarification_questions": []`，要求 `thought` 限 35 字内，鼓励使用 `batch_actions`（最多 50 项安全非提交动作）一次完成整页表单/问卷，高风险提交按钮不混入同一批；
     - `context_obj` 仅序列化非空的 `clarification_answers` / `expected_fields` / `authorized_attachments` / `credential_placeholders`，`recent_steps` 保留近 6 条（`note` 限 80 字）；
     - `page_text_excerpt` 在 `compact_text` 含 `# 组:` 时截取前 `1500` 字，其余截取前 `2200` 字；
   - **批量中间步轻量提取**：执行 `planned_batch` 且 `sub_idx < len(planned_batch) - 1`、动作属于 `("click", "fill", "select_option")` 时，如 `execute_action` 签名支持则透传 `skip_cdp_count=True`（及一致的 `include_offscreen`/`max_nodes`）。

---

## 三、允许修改白名单

- 核心：`core/settings.py`、`core/llm_gateway.py`、`core/perception_models.py`、`core/axtree_extractor.py`、`core/som_vision.py`、`core/action_executor.py`、`core/planner_models.py`、`core/task_planner.py`；
- 后端：`backend/app.py`；
- 容器与模板：`docker-compose.yml`、`docker-compose.prod.yml`、`.env.example`、`deploy/.env.docker.dev.example`、`deploy/.env.docker.example`；
- 测试：新建 `tests/test_w29_turbo_thinking_budget_direct_and_fullpage_batch.py`；
- 文档：`HANDOVER.md`、`INTERFACE.md`、`docs/cards/00-全量串行任务卡总览与里程碑依赖.md`、本卡。

**禁止修改**：`core/safety_gate.py`、`core/credential_vault.py`、`core/privacy_sanitizer.py`、`core/domain_allowlist.py`、`core/audit_chain_store.py`、`core/audit_frame_store.py`、`backend/auth_store.py`、`config/tier_budgets.yaml`、`tests/test_w14_redteam_sealing.py`、`tests_pg/test_w14_pg_sealing.py`、`tests/test_w28_llm_abort_5xx_thinking_and_live_feedback.py`；不新增数据表（PG 保持 24 表）；不新增任何第三方依赖。

---

## 四、验收标准

1. **思考预算封顶、端点记忆缓存与容器 `INFO` 日志**：
   - `AppSettings` 正确解析 W29 6 项配置且代码默认值向后兼容（`0/False/0/False/False/260`），`axtree_max_nodes` 支持 `20..500`，两套 Compose 与三份 `.env` 模板对齐 `1/1/4096/1/1/260` 且不改变 W28 的 `180/2/0` 断言；
   - `LLM_DISABLE_THINKING=1` 且 `LLM_THINKING_BUDGET=1` 时向 `OpenAI` 透传 `extra_body={"enable_thinking": False, "thinking_budget": 1}`；遇 `400/422` 先剥离 `thinking_budget` 重试、再剥离 `enable_thinking` 重试，降级成功后按 `(route.base_url, route.model_name)` 记忆跳过不支持参数，后续请求不再走 400 往返；`test_w28_01` 与 `test_w28_02` 零修改全绿；
   - `chat_structured_with_repair` 在 `llm_structured_max_tokens=4096` 时向真实 SDK 透传 `max_tokens=4096`，且不破坏 4 参自定义 `TransportCallable`；
   - `create_backend_app` 后 `core` / `backend` 保持 `propagate=True` 与 `INFO` 级别，幂等挂载 `StreamHandler` 且绝不破坏后续 pytest `caplog`。
2. **全页表单抽取、`fixed` 防漂移、单批 10+ 题直达与离屏 L3 ROI 截图（真 Chromium 离线实测）**：
   - 真 Chromium 加载含顶部 `position: fixed` 悬浮条与 10～25 题（含视口外第 3～25 题）的问卷 HTML：
     - `AXTreeExtractor.extract(..., include_offscreen=True)` 一次性抽全全部视口内外题项、`# 组:` 分组头与 `in_viewport` 标记，且点击视口外题目自动滚屏后 `fixed` 元素不随 `scroll_y` 漂移错位、`element_id` 顺序零漂移；
     - `evaluate_vlm_triggers` 对视口外 `is_semantic_vacuum` 节点不误唤醒视觉截图；
     - `AgentOrchestrator` 在 `llm_skip_plan_direct=True` 下跳过 `create_plan` 并发出轻量 `plan_ready` 审计/SSE，**仅用 1 次决策 LLM 调用**产出包含 10+ 个 `click` 的 `batch_actions`（支持到 50 项），真 Chromium 逐个自动滚屏选中并使 `ActionExecutor` 与 `task_planner` 同口径 `snap_after` 无假早停；
     - 离屏「提交」按钮触发 `SafetyGate` 拦截 `PENDING_HUMAN_APPROVAL` 时，`ActionExecutor` 在截图前只读 `scroll_into_view_if_needed()` 并刷新坐标（零点击），ROI 证据图清晰包含目标提交按钮；
     - 直达模式下若首步模型返回 `ASK_HUMAN` + `clarification_questions`，同步写 `clarification_questions`、`plan=None` 并补发 `clarification_required` 审计/SSE 挂起 `NEEDS_CLARIFICATION`；空 `clarification_questions` 保持 `ESCALATED_TO_HUMAN`；非 `ASK_HUMAN` 携带非空 `clarification_questions` 被 Schema 拒绝。
3. **Prompt 瘦身与全量回归**：
   - 空列表/空字典上下文键不再写入决策 Prompt；JSON 示例含 `"clarification_questions": []`，`batch_actions` 支持 `50` 项并保留末尾 `scroll` 限制；
   - SQLite 全量、PG16 全量（含 W14 零改动全绿，保持 24 表）、前端 `vue-tsc` / `vitest run` / `vite build` / 禁用词 `TOTAL_HITS=0`、compose 校验与 UTF-8 无 BOM + 纯 LF + `core/` 零 `print()` 全绿。

---

## 五、实测验收记录

- **SQLite 全量回归**：`.venv\Scripts\python.exe -m pytest tests/ -q --tb=short` -> **`250 passed, 0 failed, 0 skipped`**（33 文件，含 [test_w29_turbo_thinking_budget_direct_and_fullpage_batch.py](file:///e:/agent/WebOperon-Agent/tests/test_w29_turbo_thinking_budget_direct_and_fullpage_batch.py) 5 项、W28 6 项及 W14 红队 R1–R10 全绿）。
- **PG16 实库回归**：`tests_pg/` (`weboperon_test`) -> **`39 passed, 0 failed, 0 skipped`**（13 文件，保持 `24` 表与 W14 PG 封板零回归）。
- **前端回归与构建**：`npx vue-tsc --noEmit` 0 错误、`npx vitest run` **`28 files / 114 passed, 0 failed, 0 skipped`**、`vite build` 构建成功；禁用词扫描 `FILES_SCANNED=39 TOTAL_HITS=0`。
- **容器与工程卫生**：`docker compose config --quiet` = `0`、`docker compose -f docker-compose.prod.yml config --quiet` = `0`、`CORE_PRINTS=0 BOM=0 CRLF=0`、`git diff --check` = `0`。
