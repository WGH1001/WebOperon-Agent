# W06 · LLM-First 任务规划、报错回灌自愈与三档降级熔断卡

> 适用项目：行者 · WebOperon（Web 自主执行 Agent） ｜ 状态：**已验收待用户确认 commit（`pytest tests/ -q --tb=short` 实跑 `69 passed, 0 skipped, 0 failed`）** ｜ 前置依赖：**`W05`** ｜ 所属里程碑：**M1 / M2 / M3** ｜ 原则：**不定工期、不砍功能、一卡一验全绿后经用户确认方可 commit**

---

## 一、核心目标

1. **规划、附件解析、自愈回灌与编排契约模型（`core/planner_models.py`）**：
   - 定义编排运行状态 `RunStatus`（`COMPLETED`、`NEEDS_CLARIFICATION`、`PENDING_HUMAN_APPROVAL`、`WAITING_HUMAN_TAKEOVER`、`ESCALATED_TO_HUMAN`、`CIRCUIT_BROKEN`、`TERMINATED_SECURITY`、`FAILED`）与熔断原因 `CircuitBreakReason`（`STEP_LIMIT`、`VISION_LIMIT`、`HEAL_LIMIT`、`TOKEN_BUDGET`、`COST_BUDGET`、`NONE`）；
   - 定义严格受限的 Pydantic v2 大模型输出契约 `TaskPlanSchema`（支持缺必填参数时主动返回 `NEEDS_CLARIFICATION` 澄清提问）与 `NextActionDecisionSchema`（`extra="forbid"`，严禁夹带任何绕过或降级 W05 安全闸门的字段）；
   - 定义 `AttachmentSummary`、`HealFeedback`（6 类错误源：`SCHEMA_REPAIR` / `ACTION_FAILED` / `PAGE_ALERT` / `STAGNATION` / `DECIMAL_MISMATCH` / `APPROVAL_REJECTED`）、`StepTraceRecord` 与 `AgentRunState`（含澄清问题/回答上下文及单任务独立计数值）。

2. **多格式附件确定性解析与 `Decimal` 基准锚定（`core/attachment_parser.py`）**：
   - 严守 `AGENTS.md` 红线：确定性代码只做**无损读取与 `Decimal`（`ROUND_HALF_UP` 至 `0.01` 元）精确汇总**，绝不靠列名正则猜测哪一列是金额列；仅对调用方或任务规划显式点名的 `amount_columns` / `quantity_columns` 执行汇总；
   - 支持 `.csv`（UTF-8-sig / GB18030）、`.xlsx`（标准库 OOXML XML 解析，**口径与 `range/mock_portal.py:_parse_xlsx_rows` 100% 对齐**）、`.docx`（标准库 OOXML 段落与表格无损抽取）、`.pdf`（通过 `pypdf==7.1.1` 解析文本层；扫描件纯图 PDF 诚实标记 `is_scanned_or_empty=True` 绝不编造）及 `.txt`/`.json`；
   - **XLSX 严禁静默错算硬规则**：仅接受 `t in {"", "n", "s", "inlineStr"}`（OOXML 省略 `t` 等价 `t="n"`）；遇到无 `<v>` 缓存值的 `<f>` 公式单元格、错误单元格 `t="e"`、布尔 `t="b"` 等非法类型，以及显式点名金额/数量列命中 `xl/styles.xml` 日期格式序列号或空单元格时，**一律抛出 `AttachmentParseError` fail-closed**，绝不当 `0` 静默跳过（同时非点名的普通“填报日期”列不受误杀）；
   - 内置文件体积上限与 Zip Bomb 防护，将确定性算出的 `row_count` 与 `computed_total_yuan` 锚定进 `FieldExpectation` 防止模型算错。

3. **三档降级策略与单任务硬熔断器（`config/tier_budgets.yaml` + `core/tier_controller.py` + `core/settings.py` + `.env.example`）**：
   - 全部三档阈值外置至 `config/tier_budgets.yaml`（并在 `core/settings.py` 扩展 `tier_budgets_path`），严禁写死在代码内：
     - **`fast`（极速经济档）**：常规步纯文本 AXTree 通道（0 视觉 Token），仅连续停滞或语义真空/`Canvas` 时允许单张 ROI 视觉求助；上限：步数 `25`、视觉 `2` 次、连续自愈 `2` 次、Token `30,000`、费用 `¥0.2000`；
     - **`balanced`（均衡双模护航档，默认）**：AXTree 主驱动 + 命中 4 类条件按需触发 ROI SoM；上限：步数 `40`、视觉 `6` 次、连续自愈 `3` 次、Token `60,000`、费用 `¥0.5000`；
     - **`precision`（高精度全视觉攻坚档）**：开放高频全屏+ROI 联合 SoM 视觉校准；上限：步数 `50`、视觉 `15` 次、连续自愈 `4` 次、Token `60,000`、费用 `¥1.0000`；
   - **单任务独立记账与先检后调**：不混用 `LLMGateway` 全局跨任务账本；触限立即返回 `CIRCUIT_BROKEN` 并回传精确 `CircuitBreakReason`。

4. **LLM-First 任务规划器与报错回灌自愈编排引擎（`core/task_planner.py`）**：
   - **全链路隐私与防间接注入护栏**：
     - 全部推理通过 `asyncio.to_thread` 调用 `LLMGateway.chat_structured_with_repair(...)`（默认走 `config/models.yaml` DeepSeek 路由）并强制传入 `forbidden_secrets`；
     - 页面 `AXSnapshot.compact_text`、`page_alerts`、`status_notices` 统一隔离转义在 `<untrusted_page_observation>...</untrusted_page_observation>` 内；
     - **双层纵深确定性校验**：既在 `validator_fn` 校验 `target_id`、授权附件白名单与绑定 `credential_id`，又在 `AgentOrchestrator` 调用 `ActionExecutor.execute_action(...)` **之前**再做纯 W06 二次确定性复核（阻断越权 `upload_file` 路径与跨凭证 `{{vault.*}}`）；
   - **4 类异常处理与全生命周期续跑入口**：
     - 可自愈异常（Schema 报错、执行报错、表单红字、`STAGNATION_HEAL` 触发 ROI SoM 视觉、`Decimal` 差额、审批官 `REJECT`）回灌大模型自愈；超结构化重修轮次升级 `ESCALATED_TO_HUMAN`，触限熔断返 `CIRCUIT_BROKEN`；
     - W05 返回 `WAITING_HUMAN_TAKEOVER` / `PENDING_HUMAN_APPROVAL` 立即保存断点挂起；返回 `BLOCKED_ALLOWLIST` / `HIGH_RISK_VIOLATION` 严禁自愈重试，立即终止为 `TERMINATED_SECURITY`；
     - 完整提供 `run_task(...)`、`resume_after_clarification(...)`、`resume_after_takeover(...)` 与 `resume_after_l3_decision(...)`。

---

## 二、技术接口契约（已同步写入 `INTERFACE.md`）

1. **`core/settings.py`（W06 扩展字段）**：`tier_budgets_path: str = "config/tier_budgets.yaml"`
2. **`core/planner_models.py`**：`RunStatus`, `CircuitBreakReason`, `HealErrorSource`, `AttachmentFormat`, `VisionMode`, `PlannedFieldExpectationSchema`, `TaskPlanStepSchema`, `TaskPlanSchema`, `NextActionDecisionSchema`, `AttachmentSummary`, `HealFeedback`, `StepTraceRecord`, `AgentRunState`
3. **`core/attachment_parser.py`**：`AttachmentParseError`, `AttachmentParser`
4. **`core/tier_controller.py`**：`TierBudgetSpec`, `CircuitBreakDecision`, `TierPolicyStore`, `TierCircuitBreaker`
5. **`core/task_planner.py`**：`TaskPlanner`, `AgentOrchestrator`（含 `run_task`、`resume_after_clarification`、`resume_after_takeover`、`resume_after_l3_decision`）

---

## 三、文件白名单（W06 严格限制新增与改动清单，共 12 个文件）

- 新增策略、配置与依赖：
  - `config/tier_budgets.yaml`
  - `core/settings.py`
  - `.env.example`
  - `requirements.txt`（精确钉死 `pypdf==7.1.1`）
- 新增核心源码：
  - `core/planner_models.py`
  - `core/attachment_parser.py`
  - `core/tier_controller.py`
  - `core/task_planner.py`
- 新增测试与同步文档：
  - `tests/test_w06_planner_heal_and_circuit_breaker.py`
  - `docs/cards/W06-LLM_First任务规划_报错回灌自愈与三档降级熔断卡.md`（本卡）
  - `INTERFACE.md`
  - `HANDOVER.md`

---

## 四、可机检验收标准（全部实跑全绿）

- `tests/test_w06_planner_heal_and_circuit_breaker.py` **13 项** 验收测试全绿（无 `importorskip`，真 Chromium 端到端全闭环 `0 skipped`，复用 W02 `.xlsx` 夹具并验证本地解析与靶场 `/api/upload` `row_count`/`computed_total_yuan` 完全一致）；
- 全量 `.venv\Scripts\python.exe -m pytest tests/ -q --tb=short` 实跑 **`69 passed, 0 skipped, 0 failed`**（`56 + 13`）；
- 全部 12 个 W06 文件通过 UTF-8 无 BOM + LF、`core/` 零 `print(`、`.md` 零工期泄露检查，`git status -s` 严格匹配白名单，待用户明确确认后执行单笔中文 commit。
