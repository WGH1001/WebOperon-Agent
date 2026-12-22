# -*- coding: utf-8 -*-
"""W06 · LLM-First 任务规划、报错回灌自愈与三档降级熔断契约模型。"""
from __future__ import annotations

from dataclasses import dataclass, field
from decimal import Decimal
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field, model_validator

from core.executor_models import (
    ActionKind,
    ExecutionPhase,
    FieldExpectation,
    FieldKind,
    HumanTakeoverPacket,
    L3ApprovalPacket,
)
from core.settings import TierMode

RunStatus = Literal[
    "COMPLETED",
    "NEEDS_CLARIFICATION",
    "PENDING_HUMAN_APPROVAL",
    "WAITING_HUMAN_TAKEOVER",
    "ESCALATED_TO_HUMAN",
    "CIRCUIT_BROKEN",
    "TERMINATED_SECURITY",
    "FAILED",
]

CircuitBreakReason = Literal[
    "STEP_LIMIT",
    "VISION_LIMIT",
    "HEAL_LIMIT",
    "TOKEN_BUDGET",
    "COST_BUDGET",
    "NONE",
]

HealErrorSource = Literal[
    "SCHEMA_REPAIR",
    "ACTION_FAILED",
    "PAGE_ALERT",
    "STAGNATION",
    "DECIMAL_MISMATCH",
    "APPROVAL_REJECTED",
]

AttachmentFormat = Literal["csv", "xlsx", "docx", "pdf", "txt", "json", "image"]
VisionMode = Literal["roi_only", "roi_first", "full_and_roi"]
VisionRouteSourceKind = Literal["CATALOG", "BYOK", "NONE"]
TaskModelSourceKind = Literal["CATALOG", "BYOK", "MIXED"]
TenantCostStatusKind = Literal["MEASURED", "UNMETERED", "UNKNOWN"]


class PlannedFieldExpectationSchema(BaseModel):
    """规划阶段输出的关键表单字段核对期望（供后续 L3 提交前确定性反读对账）。"""

    model_config = ConfigDict(extra="forbid")

    field_key: str = Field(min_length=1, max_length=128)
    label: str = Field(min_length=1, max_length=128)
    expected_value: str
    kind: FieldKind = "text"


class TaskPlanStepSchema(BaseModel):
    """自然语言与附件规划拆解后的单个结构化阶段步骤。"""

    model_config = ConfigDict(extra="forbid")

    step_no: int = Field(ge=1)
    goal: str = Field(min_length=1, max_length=300)
    expected_phase: ExecutionPhase = "BUSINESS"
    target_field_keys: list[str] = Field(default_factory=list)


class TaskPlanSchema(BaseModel):
    """LLM-First 任务规划器输出契约（缺参主动澄清，严禁编造缺失参数）。"""

    model_config = ConfigDict(extra="forbid")

    status: Literal["READY", "NEEDS_CLARIFICATION"]
    objective_summary: str = Field(min_length=1, max_length=400)
    missing_info_questions: list[str] = Field(default_factory=list)
    amount_columns: list[str] = Field(default_factory=list)
    quantity_columns: list[str] = Field(default_factory=list)
    planned_steps: list[TaskPlanStepSchema] = Field(default_factory=list)
    expected_fields: list[PlannedFieldExpectationSchema] = Field(default_factory=list)

    @model_validator(mode="after")
    def _validate_plan_completeness(self) -> "TaskPlanSchema":
        if self.status == "NEEDS_CLARIFICATION":
            cleaned = [q.strip() for q in self.missing_info_questions if q.strip()]
            if not cleaned:
                raise ValueError("NEEDS_CLARIFICATION 必须提供至少一条澄清问题 (missing_info_questions)")
            self.missing_info_questions = cleaned
        else:
            if not self.planned_steps:
                raise ValueError("READY 状态必须包含至少一条规划步骤 (planned_steps)")
        return self


class SubtaskSpecSchema(BaseModel):
    """W30 · 多标签页并行子代理 DAG 拆解中的单个子任务规格契约。"""

    model_config = ConfigDict(extra="forbid")

    subtask_key: str = Field(min_length=1, max_length=64)
    title: str = Field(min_length=1, max_length=24)
    instruction: str = Field(min_length=1, max_length=2000)
    start_url: str | None = Field(default=None, max_length=1024)
    attachment_indices: list[int] = Field(default_factory=list)
    depends_on: list[str] = Field(default_factory=list)

    @model_validator(mode="after")
    def _validate_subtask_spec(self) -> "SubtaskSpecSchema":
        clean_key = self.subtask_key.strip()
        if not clean_key or any(ch.isspace() for ch in clean_key):
            raise ValueError("subtask_key 不能为空或包含空白字符")
        self.subtask_key = clean_key
        clean_title = self.title.strip()
        if not clean_title:
            raise ValueError("title 不能为空白")
        self.title = clean_title
        clean_inst = self.instruction.strip()
        if not clean_inst:
            raise ValueError("instruction 不能为空白")
        self.instruction = clean_inst
        if self.start_url is not None:
            clean_url = self.start_url.strip()
            self.start_url = clean_url or None
        cleaned_deps: list[str] = []
        for raw_dep in self.depends_on:
            dep = str(raw_dep or "").strip()
            if dep and dep not in cleaned_deps:
                cleaned_deps.append(dep)
        self.depends_on = cleaned_deps
        return self


class ParallelTaskGraphSchema(BaseModel):
    """W30 · LLM-First 多子任务并行 DAG 拆解结构化输出契约。"""

    model_config = ConfigDict(extra="forbid")

    should_parallelize: bool
    reason: str = Field(default="", max_length=400)
    subtasks: list[SubtaskSpecSchema] = Field(default_factory=list)


BatchSubActionKind = Literal["click", "fill", "select_option", "scroll"]


class BatchSubActionSchema(BaseModel):
    """单步同页批量安全动作子项（严禁包含跳转、上传、切页或绕过安全闸门字段）。"""

    model_config = ConfigDict(extra="forbid")

    action: BatchSubActionKind
    target_id: int | None = Field(default=None, ge=1)
    value: str = ""
    option_label: str = ""
    scroll_dx: int = 0
    scroll_dy: int = 400
    target_field_key: str = ""

    @model_validator(mode="after")
    def _validate_sub_action(self) -> "BatchSubActionSchema":
        if self.action in ("click", "fill", "select_option") and self.target_id is None:
            raise ValueError(f"批量子动作 {self.action!r} 必须提供有效的 target_id")
        return self


class NextActionDecisionSchema(BaseModel):
    """单步感知决策结构化输出契约（物理锁死：禁止携带任何绕过或降级安全闸门字段）。"""

    model_config = ConfigDict(extra="forbid")

    decision: Literal["ACT", "COMPLETE", "ASK_HUMAN", "ABSTAIN"]
    thought: str = Field(min_length=1, max_length=800)
    action: ActionKind | None = None
    target_id: int | None = Field(default=None, ge=1)
    value: str = ""
    option_label: str = ""
    file_path: str = ""
    scroll_dx: int = 0
    scroll_dy: int = 400
    tab_index: int | None = Field(default=None, ge=0)
    wait_timeout_ms: int | None = Field(default=None, ge=500, le=120000)
    reason: str = ""
    target_field_key: str = ""
    batch_actions: list[BatchSubActionSchema] = Field(default_factory=list, max_length=50)
    clarification_questions: list[str] = Field(default_factory=list)

    @model_validator(mode="after")
    def _validate_act_payload(self) -> "NextActionDecisionSchema":
        if self.decision == "ACT":
            has_single = self.action is not None
            has_batch = bool(self.batch_actions)
            if not has_single and not has_batch:
                raise ValueError("decision='ACT' 时必须指定具体的 action 类型或非空 batch_actions")
            if has_single and has_batch:
                raise ValueError(
                    "decision='ACT' 时 action 与 batch_actions 不能同时非空："
                    "批量执行请置 action=null、target_id=null 并填 batch_actions，"
                    "单步执行请置 batch_actions=[]"
                )
        else:
            if self.batch_actions:
                raise ValueError("非 ACT 决策禁止携带非空 batch_actions")
            if self.decision == "COMPLETE" and (self.action is not None or self.target_id is not None):
                raise ValueError(
                    "decision='COMPLETE' 仅表示全部动作均已执行完毕，禁止同时携带 action 或 target_id；"
                    "若仍需点击提交或继续操作，请改置 decision='ACT'"
                )
        for idx, sub in enumerate(self.batch_actions):
            if sub.action == "scroll" and idx != len(self.batch_actions) - 1:
                raise ValueError("scroll 仅允许出现在 batch_actions 的最后一项")
        cleaned_questions = [str(q).strip() for q in self.clarification_questions if str(q).strip()]
        if cleaned_questions and self.decision != "ASK_HUMAN":
            raise ValueError("仅 decision='ASK_HUMAN' 允许携带非空 clarification_questions")
        self.clarification_questions = cleaned_questions
        if self.decision in ("ASK_HUMAN", "ABSTAIN") and not (
            self.reason.strip() or self.thought.strip() or cleaned_questions
        ):
            raise ValueError("ASK_HUMAN / ABSTAIN 必须说明理由")
        return self


@dataclass(frozen=True)
class AttachmentSummary:
    """多格式业务附件的确定性解析摘要与 Decimal 精确汇总基准。"""

    file_path: str
    filename: str
    file_format: AttachmentFormat
    sha256: str
    size_bytes: int
    row_count: int
    headers: tuple[str, ...]
    rows: tuple[tuple[str, ...], ...]
    computed_total_yuan: Decimal | None
    computed_quantity_total: Decimal | None
    column_totals: dict[str, Decimal]
    text_preview: str
    page_count: int = 0
    is_scanned_or_empty: bool = False


@dataclass(frozen=True)
class HealFeedback:
    """回灌给大模型的确定性异常上下文（严禁替代安全红线校验）。"""

    round_no: int
    error_source: HealErrorSource
    message: str
    page_url: str
    dom_hash: str
    page_alerts: tuple[str, ...] = ()
    mismatched_fields: tuple[str, ...] = ()
    used_vision: bool = False


@dataclass(frozen=True)
class StepTraceRecord:
    """单步编排轨迹记录（供 W07 审计留痕与 W10 轨迹蒸馏消费）。"""

    step_index: int
    phase: ExecutionPhase
    decision: str
    action: ActionKind | None
    target_id: int | None
    execution_status: str
    action_level: str
    url_before: str
    url_after: str
    dom_hash_before: str
    dom_hash_after: str
    used_vision: bool
    prompt_tokens: int
    vision_tokens: int
    completion_tokens: int
    cost_rmb: Decimal
    heal_feedback: HealFeedback | None = None
    note: str = ""
    target_role: str = ""
    target_name: str = ""
    target_testid: str = ""
    action_value_template: str = ""
    option_label_template: str = ""
    file_path_template: str = ""
    matched_field_key: str = ""
    scroll_dx: int = 0
    scroll_dy: int = 0
    wait_timeout_ms: int = 5000
    execution_mode: Literal["LLM", "REPLAY_0TOKEN"] = "LLM"
    vision_route_source: VisionRouteSourceKind = "NONE"
    model_source: Literal["CATALOG", "BYOK"] = "CATALOG"
    platform_cost_rmb: Decimal = Decimal("0.0000")
    tenant_cost_rmb: Decimal | None = None


@dataclass(frozen=True)
class AgentRunState:
    """任务全生命周期编排状态快照（支持澄清、接管与 L3 审批挂起断点续跑）。"""

    task_id: str
    status: RunStatus
    tier: TierMode
    instruction: str
    credential_id: str | None
    attachment_paths: tuple[str, ...]
    attachments: tuple[AttachmentSummary, ...]
    plan: TaskPlanSchema | None
    expected_fields: tuple[FieldExpectation, ...]
    clarification_questions: tuple[str, ...] = ()
    clarification_answers: tuple[str, ...] = ()
    amount_columns: tuple[str, ...] = ()
    quantity_columns: tuple[str, ...] = ()
    steps_used: int = 0
    vision_calls_used: int = 0
    consecutive_heals: int = 0
    total_prompt_tokens: int = 0
    total_vision_tokens: int = 0
    total_completion_tokens: int = 0
    total_cost_rmb: Decimal = Decimal("0.0000")
    circuit_break_reason: CircuitBreakReason = "NONE"
    trace: tuple[StepTraceRecord, ...] = ()
    recent_dom_hashes: tuple[str, ...] = ()
    recent_urls: tuple[str, ...] = ()
    heal_history: tuple[HealFeedback, ...] = ()
    pending_l3_packet: L3ApprovalPacket | None = None
    pending_takeover_packet: HumanTakeoverPacket | None = None
    receipt_summary: dict[str, Any] = field(default_factory=dict)
    security_reason: str = ""
    error_message: str = ""
    tenant_id: str = ""
    model_source: TaskModelSourceKind = "CATALOG"
    has_byok_usage: bool = False
    platform_cost_rmb: Decimal = Decimal("0.0000")
    tenant_cost_rmb: Decimal | None = None
    tenant_cost_status: TenantCostStatusKind = "UNKNOWN"
    require_byok_vision: bool = False
    effective_channel_env: str = ""
    effective_text_model: str = ""
    effective_vision_model: str = ""
    vision_route_sources: tuple[VisionRouteSourceKind, ...] = ()
    budget_override_max_steps: int | None = None
    budget_override_max_vision_calls: int | None = None
    budget_override_max_total_tokens: int | None = None
    budget_override_max_cost_rmb: Decimal | None = None
    ref_images_sent_in_business: bool = False
