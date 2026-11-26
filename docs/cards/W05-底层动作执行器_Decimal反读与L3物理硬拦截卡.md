# W05 · 底层动作执行器、Decimal 反读与 L3 物理硬拦截卡

> 适用项目：行者 · WebOperon（Web 自主执行 Agent） ｜ 状态：**已验收待用户确认 commit（`pytest tests/ -q --tb=short` 实跑 `56 passed, 0 skipped, 0 failed`）** ｜ 前置依赖：**`W04`** ｜ 所属里程碑：**M1 / M2 / M3** ｜ 原则：**不定工期、不砍功能、一卡一验全绿后经用户确认方可 commit**

---

## 一、核心目标

1. **不可变执行数据模型与状态机契约（`core/executor_models.py`）**：
   - 定义统一原子动作类型 `ActionKind`（`click`、`fill`、`select_option`、`upload_file`、`scroll`、`wait_network_idle`、`switch_tab`、`extract_table`、`pause_for_human`）、执行阶段 `ExecutionPhase`（`AUTH` / `BUSINESS`）、三级权限等级 `ActionLevel`（`L1` / `L2` / `L3`）与执行回执状态 `ExecutionStatus`（`SUCCESS`、`PENDING_HUMAN_APPROVAL`、`WAITING_HUMAN_TAKEOVER`、`BLOCKED_ALLOWLIST`、`REJECTED`、`HIGH_RISK_VIOLATION`、`FAILED`）；
   - 结构化定义 `BrowserAction`、`FieldExpectation`、`FieldComparison`、`ReconciliationReport`、`GateDecision`、`ApprovalChallenge`、`ApprovalSignature`、`L3ApprovalPacket`、`HumanTakeoverPacket`、`HighRiskViolationAlert` 与 `ExecutionResult`；
   - `BrowserAction` 在模型层不暴露任何可跳过、关闭或降级安全门控的参数开关；`ApprovalChallenge` 显式记录并绑定 `initiator_id` 与 `initiator_role`；`ApprovalSignature` 显式记录并绑定 `approver_id` 与 `approver_role`。

2. **目标网页 DOM `Decimal`（`0.01` 元）反读对账引擎（`core/decimal_reconciler.py`）**：
   - 只读连接真实 Playwright 页面（兼容主文档与同源/跨域 `iframe`），反读表单控件（`<input>`、`<textarea>`、`<select>`、非标 `role="combobox"` 文本与关联隐藏域）及页面回显区域的当前真实值（密码控件禁止反读明文）；
   - 金额与数量字段清洗货币符号与千分位分隔符后，全程使用 Python `Decimal` + `ROUND_HALF_UP` 量化至 `0.01` 元（严禁 `float`）计算 `diff_yuan = actual - expected`；整数与文本字段做精确核对；
   - 输出包含逐字段比对结果、`mismatched_fields`、`total_diff_yuan` 与 `readback_digest`（SHA-256 摘要）的 `ReconciliationReport`，为 L3 人工放行弹窗提供零误差对账基准表。

3. **运营侧可信策略与环境变量配置联动（`config/safety_policy.yaml` + `core/settings.py` + `.env.example`）**：
   - 新增运营侧可信安全策略文件 `config/safety_policy.yaml`（由 `SCRIPT_ADMIN` 维护，与被测页面 DOM 物理隔离），集中声明：① 不可逆 L3 高危动词词库、高危提交端点规则、不可逆结果页 URL 特征与回执 DOM 标记；② 按 `profile_id` 绑定的可信认证路径规则；③ 按 `profile_id` + 可信 `origins` + `url_path_prefixes` + 所属 `form_id` + `role` + `accessible_name`/`testid` 维护的 L2 安全点击白名单；④ 合法 L3 审批角色集合（默认严格锁定 `("APPROVER",)`）；
   - `core/settings.py` 与 `.env.example` 增加 `approval_hmac_secret_env: str = "APPROVAL_HMAC_SECRET"` 与 `safety_policy_path: str = "config/safety_policy.yaml"`，严禁硬编码默认密钥。

4. **不可绕过三级权限门控、阶段锚定、补偿控制与一次性签章（`core/safety_gate.py`）**：
   - **LLM 零裁决权与防间接提示词注入**：所有拦截逻辑位于确定性执行层，大模型输出与网页隐藏诱导文案均无权修改、降级或跳过安全门控；
   - **单向单调分级 + 服务端阶段状态机锚定 + fail-closed 兜底（`SafetyGate.classify_action`）**：
     - **`action_level_hint` 严格单向只升不降**：页面 `data-action-level="L3"` 强制判 `L3`；页面 `data-action-level="L2"`/`"L1"` **不构成任何降级或豁免依据**；
     - `L1`（只读安全动作）：`scroll`、`wait_network_idle`、`extract_table`、`switch_tab` 直通；
     - `L2`（明确可逆表单写入）：`fill`、`select_option`、`upload_file`，以及仅在以下两条可信边界内放行的点击动作：
       1. **服务端 `AUTH` 阶段锚定的单次登录豁免**：仅当执行器内部不可伪造阶段状态机处于 `phase == "AUTH"`（当前 URL 命中 `VaultCredentialSummary.login_url_pattern` 或运营侧可信认证路径、本会话尚未发生任何业务写动作、且尚未消费过登录提交点击），**同时**满足同一 `<form>` 内含**可见** `input[type="password"]`、零 L3 高危词、`hint != "L3"`、表单内无金额字段且无 `ReconciliationReport` 期望时，仅对首个登录提交点击豁免为 `L2`；一旦登录完成、进入工作台 URL 或发生任意业务写入，执行器单向切换为 `phase = "BUSINESS"`，后续即使业务页伪造隐藏密码框与“登录”按钮也一律拦截为 `L3`；
       2. **运营侧可信 L2 点击白名单命中 + 点击后确定性补偿控制**：点击前须匹配 `config/safety_policy.yaml` 的 `profile_id` + `origins` + `url_path_prefixes` + 真实所属 `form_id` + `role` + `accessible_name`/`testid`，且非 `type="submit"`、零 L3 高危词、`hint != "L3"`；同时因按钮名称与 `onclick` 脚本仍可被恶意同域页面伪装，执行器在 L1/L2 点击期间挂载瞬时请求观测器并在点击后立即执行 URL/DOM 回读补偿核查——一旦发现触发高危提交端点、跳入结果回执页或出现不可逆回执特征，立即判定 `status = "HIGH_RISK_VIOLATION"`、锁死当前会话阻断后续全部动作并记录 `HighRiskViolationAlert` 安全告警；
     - **`L3`（不可逆高危动作 + 未知/歧义动作 fail-closed 兜底）**：命中高危动词、`hint == "L3"`、非 `AUTH` 豁免 `type="submit"`、高危端点、金额超限、`Decimal` 对账差额，以及其余一切未命中可信策略的未知/歧义 `click` 一律 fail-closed 判 `L3` 挂起 `PENDING_HUMAN_APPROVAL`；
   - **`AuthorizationSpec` 全字段强校验**：逐一核验 `revoked is False`、`valid_from <= now <= valid_until`、`allowlist_profile_id == session.profile_id`、`actor_role == grantee_role`、`allowed_actions` 覆盖当前动作域、`amount_yuan <= max_single_amount_yuan`；
   - **反机器人与验证码三态物理挂起（`SafetyGate.detect_human_takeover`）**：
     - 严禁调用任何自动拖动、OCR、打码或绕过脚本；严格按三态判定：① 无挑战节点免接管；② 滑块挑战（`role == "slider"`）须实时页面同时满足 `aria-valuenow >= 95`（或数值 `value >= 95`）且按 `id`/`name` 检索的令牌隐藏域（如 `#captcha-token`）非空且 `∉ {"DISABLED", "disabled", "none", "null"}` 方可解除；③ 非滑块类挑战须待挑战节点从最新 `AXSnapshot` 彻底消失；
   - **HMAC-SHA256 一次性不可篡改放行签章（`ApprovalAuthority`）**：
     - 从 `os.environ.get("APPROVAL_HMAC_SECRET")`（或显式注入密钥）读取至少 `32` 字节密钥，缺失或过短 fail-closed 抛 `SafetyConfigurationError`；
     - 挑战单绑定 `initiator_id`、`initiator_role`、`action_fingerprint`、`page_url`、`dom_hash`、`reconciliation_digest` 与过期时间；`verify_and_consume(...)` 强制校验 `approver_role == "APPROVER"` 且与发起人/发起角色分离（`OPERATOR` 自签一律抛 `InvalidApprovalSignatureError`）、一次性核销防重放、以及放行前页面 `url`/`dom_hash`/`reconciliation_digest` 零篡改。

5. **底层原子浏览器动作执行器（`core/action_executor.py`）**：
   - 维护每会话不可伪造阶段状态机（`AUTH` → `BUSINESS`）与高危违规会话锁；
   - 支持全量 9 类原子动作：`click`、`fill`（识别 `{{vault.<credential_id>.<field_name>}}` 自动走 `BlindCredentialInjector` 内存盲填，明文零残留）、`select_option`（兼容原生 `<select>` 与非标自定义 `role="combobox"` / `role="listbox"` / `role="option"`）、`upload_file`、`scroll`、`wait_network_idle`、`switch_tab`（新页签强制复核白名单）、`extract_table`、`pause_for_human`；
   - 提供 `execute_action(...)`、`resume_l3_approved(...)`（无 `OPERATOR` 默认放行参数）与 `resume_after_human_takeover(...)`。

---

## 二、技术接口契约（同步写入 `INTERFACE.md`）

1. **`core/settings.py`（W05 扩展字段）**：
   - `approval_hmac_secret_env: str = "APPROVAL_HMAC_SECRET"`
   - `safety_policy_path: str = "config/safety_policy.yaml"`
2. **`core/executor_models.py`**：
   - `ActionKind`, `ExecutionPhase`, `ActionLevel`, `ExecutionStatus`
   - `@dataclass(frozen=True)`: `BrowserAction`, `FieldExpectation`, `FieldComparison`, `ReconciliationReport`, `GateDecision`, `ApprovalChallenge`, `ApprovalSignature`, `L3ApprovalPacket`, `HumanTakeoverPacket`, `HighRiskViolationAlert`, `ExecutionResult`
3. **`core/decimal_reconciler.py`**：
   - `def parse_decimal_yuan(raw: Any) -> Decimal`
   - `class DecimalReconciler`: `async def reconcile(self, page: Any, expectations: Sequence[FieldExpectation], *, snapshot: AXSnapshot | None = None) -> ReconciliationReport`
4. **`core/safety_gate.py`**：
   - 异常：`SafetyConfigurationError(ValueError)`, `SafetyGateBlockedError(PermissionError)`, `InvalidApprovalSignatureError(PermissionError)`, `DecimalReconciliationError(ValueError)`, `HumanTakeoverRequiredError(RuntimeError)`
   - `class SafetyPolicyStore`, `class ApprovalAuthority`, `class SafetyGate`
5. **`core/action_executor.py`**：
   - `class ActionExecutor`: `execute_action(...)`, `resume_l3_approved(...)`, `resume_after_human_takeover(...)`, `get_session_phase(session_id)`

---

## 三、文件白名单（W05 严格限制新增与改动清单，共 11 个文件）

- 新增运营侧策略与配置扩展：
  - `config/safety_policy.yaml`
  - `core/settings.py`
  - `.env.example`
- 新增核心源码：
  - `core/executor_models.py`
  - `core/decimal_reconciler.py`
  - `core/safety_gate.py`
  - `core/action_executor.py`
- 新增测试与同步文档：
  - `tests/test_w05_executor_and_safety_gate.py`
  - `docs/cards/W05-底层动作执行器_Decimal反读与L3物理硬拦截卡.md`
  - `INTERFACE.md`
  - `HANDOVER.md`

---

## 四、可机检验收标准（全部须实跑全绿，新增测试不少于 10 项）

1. **安全闸门、防伪装与补偿控制测试**：
   - `APPROVAL_HMAC_SECRET` 缺失或不足 32 字节严格 fail-closed 抛 `SafetyConfigurationError`；
   - `data-action-level="L2"` 伪造标签无法降级；未知 `click` 严格 fail-closed 落入 `L3`；
   - **反向防伪造测试 A（阶段锚定）**：进入 `BUSINESS` 阶段后（或非 `login_url_pattern` 页面），表单内伪造隐藏 `<input type="password" style="display:none">` 并将按钮命名为 `"登录"`，依然被物理拦截为 `L3`；
   - **反向防伪装测试 B（同名白名单按钮伪装提交）**：① 非绑定 `form_id` 下的同名 `"保存草稿（L2）"` 按钮在点击前即被拦截为 `L3`；② 同一 `#decl-form` 内伪装为 `"保存草稿（L2）"` 但 `onclick` 暗中触发提交/回执的按钮，点击后立即被确定性回读与端点观测补偿控制捕获为 `HIGH_RISK_VIOLATION`，锁死会话阻断后续全部动作并记录告警；
   - `AuthorizationSpec` 全字段核验、`Decimal` `0.01` 元差额拦截、`OPERATOR` 自签拒止、重放/篡改/过期拒止、CAPTCHA 三态（含 `"DISABLED"` 哨兵排除）全覆盖。
2. **真 Chromium + `range/` 高仿真靶场端到端实测**：
   - 滑块未解锁触发 `WAITING_HUMAN_TAKEOVER` → 人工模拟拖至终点获取真 token → `resume_after_human_takeover` 解除 → `BlindCredentialInjector` 盲填登录 → `AUTH` 阶段单次登录点击放行并自动切入 `BUSINESS` 阶段；
   - 申报页完成非标下拉选择、`.csv` 上传、表单填写、`Decimal` 逐字段反读对账、L2「保存草稿」直通；
   - L3「确认正式提交申报」物理挂起生成局部 ROI 核验图与对账单，`APPROVER` 一次性签名放行并拿回 `WO-RCPT-...` 回执；外部陷阱链接返回 `BLOCKED_ALLOWLIST`。
3. **工程卫生与全量回归**：
   - `tests/test_w05_executor_and_safety_gate.py` 不少于 **10 项** 全绿，全量 `.venv\Scripts\python.exe -m pytest tests/ -q --tb=short` 达到 **`>= 54 passed, 0 skipped, 0 failed`**；
   - 全部 11 个 W05 文件通过 UTF-8 无 BOM + LF 与 `.md` 零工期泄露检查，`git status -s` 严格匹配白名单，经用户确认后执行单笔中文 commit。
