# W17 · 通用网页感知解放、执行闭环修复与 LLM 去枷锁卡

> **状态**：已入库（`079703d`，2026-12-01，全量 SQLite 190 / PG16 32 / 前端 17 文件 69 项与构建全部实测全绿；串行推进 W18→W19→W20）
> **前置**：`W16`（v1.4 已入库 `14c3f83` / `1dfeb48`）
> **性质**：V1.0 维护态核心感知/执行闭环修复与热修收口。**严格保持** L3 物理闸门、`Decimal` 反读、Vault 盲填、Domain Allowlist、验证码零绕过、归属/租户隔离六项冻结安全语义，不降级任何安全门禁，严禁触碰外部仓库（`BidGuard-Agent` / `Contract-Review-Agent`）。

---

## 一、背景与真实故障根因

实弹联调外部系统（`BidGuard-Agent`）时暴露出 5 类核心闭环障碍与 3 处工作区待收口热修：

1. **普通交互元素/隐藏上传框感知缺失**：真实 Vue/React 页面大量可点击卡片（如 `<div @click>` / `cursor: pointer`）未标注 `role="button"` 或 `tabindex`，原 `AXTreeExtractor` 漏抓，且不应该要求被测外部系统修改页面适配我们；Element Plus / Ant Design 等组件常将 `<input type="file">` 设为 `display:none` 或 `0x0`，且点击包装区触发原生文件选择器需要 `expect_file_chooser` 兜底。
2. **`SafetyGate` 普通点击全量误拦为 L3**：`classify_action` 对未在 `config/safety_policy.yaml` 白名单登记的普通导航/卡片/展开/复选点击一律 `fail_closed_default_l3`，且非内置模板不会自动进入 `AUTH` 登录阶段，导致第一步点演示账号卡片就被 L3 挂起。
3. **编排闭环两处阻断 Bug**：
   - `AgentOrchestrator.resume_after_l3_decision()` 放行单次 L3 后直接写 `COMPLETED` 并释放会话，未将无终局回执的中间审批交回 `_run_execution_loop()` 继续执行后续步骤；
   - 登录页或未含任何业务字段的中间页触发 L3 时，编排器将整张任务的 `expected_fields` 拿到登录页 DOM 上反读，必然触发 `DECIMAL_MISMATCH` 死循环直至 `HEAL_LIMIT (3/3)` 熔断；
   - 规划阶段未观察初始页面即决策、执行阶段缺少最近步骤摘要与可见正文/滚动状态、且 `COMPLETE` 结论未脱敏写入 `receipt_summary`。
4. **SSE 与审计时间倒流 + `/model-config` 500**：
   - `SSEEvent.format_sse_frame()` 漏发 `timestamp_iso`，前端回退成浏览器接收回放时间；`ExecutionTimeline.vue` 字段名（`round_no`/`message`/`note`/`target_label`）与后端脱节；
   - `TaskManager` 终态写审计与任务更新时间复用任务开始时缓存的 `now_dt`，导致 `TASK_FAILED` 时间戳早于 `ACTION_EXECUTED`；
   - 代理环境下 Fake-IP（如 `198.18.1.13`）触发 `CustomBaseUrlValidationError` 未在 `describe_effective_tenant_config` 捕获，导致 `GET /api/v1/tenant/model-config` 与 `/user/model-config` 直接返回 `500`。
5. **工作区 3 处待收口热修**：`.gitignore` 整目录忽略 `data/`；`core/attachment_parser.py` 读取 `MAX_UPLOAD_FILE_MB`；`core/llm_gateway.py` 读取 `LLM_BYOK_TIMEOUT_SEC`（默认 `180` 秒）。

---

## 二、核心改造口径

### 2.1 通用网页感知与执行（`core/perception_models.py` / `core/axtree_extractor.py` / `core/action_executor.py`）
- `AXNode` 增 `css_selector: str = ""`；`AXSnapshot` 增 `page_text_excerpt: str = ""`、`scroll_y: int = 0`、`scroll_height: int = 0`（不改变既有 `dom_hash` 字段集合）。
- `_FRAME_EXTRACT_JS` 新增：① 稳定 `buildCssSelector(el)`；② 非 ARIA 可点击元素启发式发现（`[onclick]`、`[tabindex]`、`[contenteditable="true"]`、`cursor: pointer`），严格去重（跳过含标准交互后代、纯 `cursor:pointer` 内层子元素及已绑定表单 `<label>`），上限 80 个；③ 隐藏 `<input type="file">` 关联可见祖先容器发现；④ 主文档可见正文摘要（前 3000 字）与滚动坐标。
- `ActionExecutor._resolve_element_handle` 按 `selector_hint -> node.css_selector -> node.testid -> 坐标` 定位并保留 `tag_name` 祖先匹配；`upload_file` 兼容直连隐藏 `<input type="file">`、容器内检索及 Playwright `expect_file_chooser` 兜底；`_get_state` 追加通用可信登录路径 `("/login", "/signin", "/auth/login", "/sso/login")` 保底进入 `AUTH` 阶段。

### 2.2 `SafetyGate` 精准分层（`config/safety_policy.yaml` / `core/safety_gate.py`）
- `high_risk_verbs` 增补 `"核销"`、`"出账"`；单向只升不降铁律不变，所有高危动词、高危端点、DOM `L3` 提示、对账不一致、超授权金额、未知动作、缺失节点、未真实定位 DOM（`dom_meta.found=False`）、语义真空图标（`is_semantic_vacuum`）、金额表单内未白名单按钮、业务 `type="submit"` 按钮 **100% 强制 L3**。
- `AUTH` 登录豁免接入通用登录路径及常见登录动词（含 `"进入"`），仍严格锁死 `phase=="AUTH" & not auth_submit_used & in_form & has_visible_password_in_form & not has_amount_field_in_form` 完整 AND 链。
- 新增 `verified_reversible_ui_click_l2` 豁免：仅当 `dom_meta.found==True`、`not is_semantic_vacuum`、`not has_amount_field_in_form`、`btn_type != "submit"`、且（为非表单交互控件角色 `link/tab/menuitem/option/checkbox/radio/switch/combobox/listbox/treeitem`，或不在表单内 `not in_form`，或非金融表单内显式 `btn_type=="button"`）时判 `L2` 放行，并在点击后继续受 `check_post_action_violation` 补偿锁死保护。

### 2.3 `AgentOrchestrator` 闭环修复（`core/task_planner.py`）
- 规划前尝试读取当前初始页面快照摘要传入 `create_plan(..., initial_page_context=...)`，避免未看页即因缺凭证/缺字段盲目挂 `NEEDS_CLARIFICATION`。
- `_build_step_messages` 注入脱敏 `recent_steps`（最近 12 步）、`scroll_state` 与 `<untrusted_page_observation source="page_text">` 正文块。
- 登录页或无关中间页 L3 不强制拿全局业务 `expected_fields` 触发 `DECIMAL_MISMATCH` 死循环（金额/数量列与页面已有字段值不符仍严格触发自愈）。
- `resume_after_l3_decision()`：存在 `receipt_no` 时直接完成；无 `receipt_no` 且成功放行时回到 `_run_execution_loop()` 继续后续步骤；`COMPLETE` 结论经 `sanitize_text` 脱敏存入 `receipt_summary["summary"]`。

### 2.4 SSE、审计时间戳与网关容错
- `backend/sse_bus.py`：`format_sse_frame()` 写出 `timestamp_iso`。
- `backend/task_manager.py`：终态审计与审批完结写实测 `datetime.now(UTC)`（当外部未显式注入固定测试 `now` 时）。
- `core/llm_gateway.py`：`describe_effective_tenant_config()` 捕获 `CustomBaseUrlValidationError` 回落目录描述，防止 `GET /model-config` 报 500（`PUT`/`/probe`/`chat` 仍严格拦截 SSRF）。
- `frontend/src/components/ExecutionTimeline.vue`：对齐后端字段并可读化展示 `step_trace`、`heal_feedback`、`l3_approval_required`、`plan_ready`、`task_status`、`task_completed`。

---

## 三、允许修改（白名单）

- `.gitignore`
- `config/safety_policy.yaml`
- `core/perception_models.py`、`core/axtree_extractor.py`、`core/safety_gate.py`、`core/action_executor.py`、`core/task_planner.py`、`core/attachment_parser.py`、`core/llm_gateway.py`
- `backend/sse_bus.py`、`backend/task_manager.py`
- `frontend/src/components/ExecutionTimeline.vue`、`frontend/tests/w17_execution_timeline.spec.ts`
- `tests/test_w17_universal_perception_and_execution.py`
- `docs/cards/00-全量串行任务卡总览与里程碑依赖.md`、`docs/cards/W17-*.md`、`docs/cards/W18-*.md`、`docs/cards/W19-*.md`、`HANDOVER.md`、`INTERFACE.md`

**禁止**：改动 `core/credential_vault.py`、`core/domain_allowlist.py`、`core/audit_chain_store.py`、`core/audit_frame_store.py`；改动 W14 封板卡或红队断言；触碰外部仓库；新增第三方依赖。

---

## 四、验收标准（当场实跑）

1. 真 Chromium 离线测试证明：无 `role`/无 `tabindex` 可点击 `div` 卡片、隐藏 `<input type="file">` 与可见正文均可被通用感知与执行（点击判定 `L2`、文件成功注入）；
2. `SafetyGate` 单元测试证明：普通可逆 UI 点击放行 `L2`，通用 `/login` 表单单次提交放行 `L2`，高危动词/提交按钮/金额表单/语义真空/未定位节点/桩页面均仍 100% 强制 `L3`；
3. `AgentOrchestrator` 测试证明：无 `receipt_no` 的中间 L3 放行后继续循环直至 `COMPLETE` 并写 `receipt_summary["summary"]`；登录页 L3 不死循环 `DECIMAL_MISMATCH`；消息含 `recent_steps` 与定界掩码 `page_text`；
4. SSE 帧含 `timestamp_iso`；终态审计时间不早于起始时间；`GET /model-config` 遇代理 Fake-IP DNS 抛 `CustomBaseUrlValidationError` 时不报 `500`；`MAX_UPLOAD_FILE_MB` 与 `LLM_BYOK_TIMEOUT_SEC` 生效；
5. 全量回归：`pytest tests/ -q --tb=short`（含 W14 R1–R10）、`pytest tests_pg/ -q --tb=short`、前端 `vue-tsc --noEmit && vitest run && vite build` 全绿零 `skip`/`xfail`；UTF-8 无 BOM + LF、`core/` 与 `backend/` 零 `print()`、`git status -s` 严格落白名单。

---

## 五、验收回执（实施后填写）

- **全量 SQLite 离线测试**：`.venv\Scripts\python.exe -m pytest tests/ -q --tb=short`（设 `NO_PROXY=127.0.0.1,localhost`）-> **`190 passed, 0 failed, 0 skipped`**（共 21 个测试文件，含 W14 R1–R10 及新增 [test_w17_universal_perception_and_execution.py](file:///e:/agent/WebOperon-Agent/tests/test_w17_universal_perception_and_execution.py) 4 项真 Chromium / SafetyGate / Orchestrator / SSE+网关容错测试；1 warning 为既有 FastAPI TestClient httpx 弃用提示）。
- **全量 PG16 实库测试**：`WEBOPERON_TEST_DATABASE_URL=postgresql+psycopg://...@127.0.0.1:15433/weboperon_test` 下运行 `.venv\Scripts\python.exe -m pytest tests_pg/ -q --tb=short` -> **`32 passed, 0 failed, 0 skipped`**（含 W14 PG 封板 2 项）。
- **全量前端验收**（`frontend/`）：
  - `npx vue-tsc --noEmit` -> 0 错误退出；
  - `npx vitest run` -> **`17 passed (17) / 69 passed (69)`**（含 [w17_execution_timeline.spec.ts](file:///e:/agent/WebOperon-Agent/frontend/tests/w17_execution_timeline.spec.ts)）；
  - `npx vite build` -> 构建通过（`built in 1.81s`）。
- **工程卫生与红线核验**：
  - 全仓变更严格落于 W17 白名单内（18 项已改/新增，含 3 处工作区热修 `.gitignore`、`core/attachment_parser.py`、`core/llm_gateway.py` 与 W17~W19 立卡文档）；
  - UTF-8 无 BOM、`crlf=0`、核心 `core/` 与 `backend/` 零 `print(`；
  - 严格保持六项冻结安全语义不变，未修改外部仓库；已按单笔中文 commit 入库 **`079703d`**（`实现(W17): 通用网页感知解放、执行闭环修复与LLM去枷锁`）。
