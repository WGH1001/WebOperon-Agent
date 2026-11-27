# -*- coding: utf-8 -*-
"""W08 · 多租户 FastAPI 后端契约模型与 Pydantic v2 请求/响应定义。"""
from __future__ import annotations

from dataclasses import dataclass
from decimal import Decimal, InvalidOperation, ROUND_HALF_UP
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator

from core.executor_models import ApprovalDecisionKind
from core.planner_models import VisionMode
from core.settings import TierMode

RoleKind = Literal["OPERATOR", "APPROVER", "SCRIPT_ADMIN", "AUDITOR"]
ALL_ROLES: tuple[RoleKind, ...] = ("OPERATOR", "APPROVER", "SCRIPT_ADMIN", "AUDITOR")

BackendTaskStatus = Literal[
    "QUEUED",
    "RUNNING",
    "NEEDS_CLARIFICATION",
    "WAITING_HUMAN_TAKEOVER",
    "PENDING_HUMAN_APPROVAL",
    "ESCALATED_TO_HUMAN",
    "CIRCUIT_BROKEN",
    "TERMINATED_SECURITY",
    "NEEDS_RERUN",
    "CANCELLED",
    "COMPLETED",
    "FAILED",
]

ApprovalRecordStatus = Literal[
    "PENDING",
    "AWAITING_SECOND_APPROVER",
    "APPROVED",
    "REJECTED",
    "EXPIRED_OR_STALE",
]

StreamChannelKind = Literal["sse", "ws"]
LiveViewMode = Literal["clean", "som", "axtree"]

_CENT = Decimal("0.01")
_FORBIDDEN_AUTO_CAPTCHA_KEYS = frozenset(
    {
        "target_offset",
        "offset_x",
        "offset_y",
        "auto_drag",
        "auto_solve",
        "target_x",
        "computed_delta",
        "preset_trajectory",
        "slider_gap_x",
    }
)


def parse_optional_decimal_yuan(value: Any) -> Decimal | None:
    """严格将外部输入金额解析为 Decimal(0.01)，严禁 float 混入。"""
    if value is None or value == "":
        return None
    if isinstance(value, float):
        raise ValueError("金额严禁使用 float 类型，请传字符串或整数")
    try:
        dec = value if isinstance(value, Decimal) else Decimal(str(value).strip())
    except InvalidOperation:
        raise ValueError(f"非法金额格式: {value!r}") from None
    if not dec.is_finite() or dec < Decimal("0"):
        raise ValueError("金额必须为有限非负数")
    return dec.quantize(_CENT, rounding=ROUND_HALF_UP)


@dataclass(frozen=True)
class AuthenticatedUser:
    """已鉴权并绑定租户归属的操作员/审批官/管理员/审计员上下文。"""

    user_id: str
    username: str
    tenant_id: str
    role: RoleKind
    display_name: str
    jti: str
    active: bool = True


class LoginRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    tenant_id: str = Field(min_length=1, max_length=64)
    username: str = Field(min_length=1, max_length=64)
    password: str = Field(min_length=1, max_length=256)


class UserProfileResponse(BaseModel):
    user_id: str
    username: str
    tenant_id: str
    role: RoleKind
    display_name: str
    active: bool


class TokenResponse(BaseModel):
    access_token: str
    token_type: Literal["bearer"] = "bearer"
    expires_at_iso: str
    user: UserProfileResponse


class StreamTicketRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    task_id: str = Field(min_length=1, max_length=64)
    channel: StreamChannelKind


class StreamTicketResponse(BaseModel):
    ticket: str
    task_id: str
    channel: StreamChannelKind
    ttl_sec: int
    expires_at_iso: str


class TenantPolicyResponse(BaseModel):
    tenant_id: str
    name: str
    dual_review_enabled: bool
    dual_review_amount_threshold_yuan: str | None = None
    updated_at_iso: str


class TenantPolicyUpdateRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    dual_review_enabled: bool | None = None
    dual_review_amount_threshold_yuan: str | int | Decimal | None = None

    @field_validator("dual_review_amount_threshold_yuan", mode="before")
    @classmethod
    def _validate_threshold(cls, val: Any) -> Decimal | None:
        return parse_optional_decimal_yuan(val)


class CreateUserRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    username: str = Field(min_length=2, max_length=64)
    password: str = Field(min_length=8, max_length=256)
    role: RoleKind
    display_name: str = Field(default="", max_length=128)


class AllowlistCheckRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    profile_id: str = Field(min_length=1, max_length=64)
    url: str = Field(min_length=1, max_length=1024)
    context: Literal["navigation", "auth_redirect", "api_call"] = "navigation"


class CreateAuthorizationRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    authorization_id: str = Field(min_length=3, max_length=64)
    grantor_name: str = Field(min_length=1, max_length=128)
    grantee_role: RoleKind = "OPERATOR"
    allowlist_profile_id: str = Field(min_length=1, max_length=64)
    allowed_actions: list[str] = Field(default_factory=lambda: ["login", "declare"])
    max_single_amount_yuan: str | int | Decimal | None = None
    valid_days: int = Field(default=30, ge=1, le=3650)

    @field_validator("max_single_amount_yuan", mode="before")
    @classmethod
    def _validate_max_amount(cls, val: Any) -> Decimal | None:
        dec = parse_optional_decimal_yuan(val)
        if dec is not None and dec <= Decimal("0.00"):
            raise ValueError("max_single_amount_yuan 必须大于 0")
        return dec


class AuthorizationResponse(BaseModel):
    authorization_id: str
    tenant_id: str
    grantor_name: str
    grantee_role: str
    allowlist_profile_id: str
    allowed_actions: list[str]
    max_single_amount_yuan: str | None
    valid_from_iso: str
    valid_until_iso: str
    revoked: bool
    created_at_iso: str


class CreateCredentialRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    credential_id: str = Field(min_length=2, max_length=64)
    display_name: str = Field(min_length=1, max_length=128)
    allowlist_profile_id: str = Field(min_length=1, max_length=64)
    authorization_id: str = Field(min_length=3, max_length=64)
    login_url_pattern: str = Field(min_length=1, max_length=256)
    username: str = Field(min_length=1, max_length=256)
    password: str = Field(min_length=1, max_length=256)
    extra_fields: dict[str, str] = Field(default_factory=dict)
    allowed_roles: list[RoleKind] = Field(default_factory=lambda: ["OPERATOR"])


class RotateCredentialRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    username: str | None = None
    password: str | None = None
    extra_fields: dict[str, str] = Field(default_factory=dict)


class CredentialSummaryResponse(BaseModel):
    credential_id: str
    tenant_id: str
    display_name: str
    allowlist_profile_id: str
    authorization_id: str
    login_url_pattern: str
    allowed_roles: list[str]
    field_names: list[str]
    placeholders: dict[str, str]
    created_at: str
    updated_at: str


class CredentialOptionResponse(BaseModel):
    """面向有建单权限操作员暴露的最小凭证选项视图，严禁含密文与占位符细节。"""

    credential_id: str
    display_name: str
    allowlist_profile_id: str
    status: Literal["active"] = "active"


class ClarifyTaskRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    answers: str | dict[str, str]


class TakeoverCompleteRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    note: str = Field(default="", max_length=256)


class CancelTaskRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    reason: str = Field(default="操作员主动取消任务", max_length=256)


class TaskSummaryResponse(BaseModel):
    task_id: str
    tenant_id: str
    initiator_id: str
    initiator_role: str
    profile_id: str
    credential_id: str | None
    tier: TierMode
    instruction: str
    status: BackendTaskStatus
    circuit_break_reason: str
    steps_used: int
    vision_calls_used: int
    total_cost_rmb: str
    receipt_summary: dict[str, str]
    error_message: str
    security_reason: str
    pending_approval_id: str | None = None
    clarification_questions: list[str] = Field(default_factory=list)
    created_at_iso: str
    updated_at_iso: str


class CreateTaskResponse(BaseModel):
    task: TaskSummaryResponse


class ApprovalDecisionRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    decision: ApprovalDecisionKind
    comment: str = Field(default="", max_length=500)


class ApprovalSummaryResponse(BaseModel):
    approval_id: str
    task_id: str
    tenant_id: str
    profile_id: str
    initiator_id: str
    status: ApprovalRecordStatus
    dual_review_required: bool
    approval_stage: Literal["AWAITING_FIRST", "AWAITING_SECOND_APPROVER", "RESOLVED"]
    first_approver_id: str | None = None
    second_approver_id: str | None = None
    target_label: str
    page_url: str
    reissued_from: str | None = None
    created_at_iso: str
    expires_at_iso: str


class ApprovalDetailResponse(ApprovalSummaryResponse):
    reconciliation: dict[str, Any]
    roi_image_base64: str
    pending_action: dict[str, Any]
    challenge: dict[str, Any]


class ApprovalDecisionResponse(BaseModel):
    approval: ApprovalSummaryResponse
    task: TaskSummaryResponse


class StorageReclaimRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    retention_days: int | None = Field(default=None, ge=1)
    max_disk_bytes: int | None = Field(default=None, ge=1)


class DragPoint(BaseModel):
    model_config = ConfigDict(extra="forbid")

    x: int = Field(ge=0, le=8192)
    y: int = Field(ge=0, le=8192)
    dt_ms: int = Field(default=0, ge=0, le=10000)


class WSIncomingMessage(BaseModel):
    """WebSocket 入站控制帧严密校验：严格禁止服务端自动打码/偏移计算字段。"""

    model_config = ConfigDict(extra="forbid")

    type: Literal["set_view_mode", "human_input", "ping"]
    view_mode: LiveViewMode | None = None
    input_kind: Literal[
        "mouse_move",
        "mouse_down",
        "mouse_up",
        "click",
        "drag",
        "wheel",
        "key_down",
        "key_up",
        "type_text",
    ] | None = None
    x: int | None = Field(default=None, ge=0, le=8192)
    y: int | None = Field(default=None, ge=0, le=8192)
    button: Literal["left", "right", "middle"] = "left"
    points: list[DragPoint] = Field(default_factory=list)
    dx: int = Field(default=0, ge=-4000, le=4000)
    dy: int = Field(default=0, ge=-4000, le=4000)
    key: str = Field(default="", max_length=64)
    text: str = Field(default="", max_length=512)

    @model_validator(mode="before")
    @classmethod
    def _reject_forbidden_auto_captcha_keys(cls, data: Any) -> Any:
        if isinstance(data, dict):
            hits = set(data.keys()) & _FORBIDDEN_AUTO_CAPTCHA_KEYS
            if hits:
                raise ValueError(f"严禁提交反机器人自动偏移/轨迹参数: {sorted(hits)}")
        return data

    @model_validator(mode="after")
    def _validate_message_shape(self) -> "WSIncomingMessage":
        if self.type == "set_view_mode" and self.view_mode is None:
            raise ValueError("set_view_mode 需要提供 view_mode")
        if self.type == "human_input":
            if self.input_kind is None:
                raise ValueError("human_input 需要提供 input_kind")
            if self.input_kind == "drag" and len(self.points) < 2:
                raise ValueError("drag 必须显式携带不少于 2 个真实人工采样坐标点 points")
            if self.input_kind in ("mouse_move", "mouse_down", "mouse_up", "click"):
                if self.x is None or self.y is None:
                    raise ValueError(f"{self.input_kind} 需要提供 x, y 坐标")
            if self.input_kind in ("key_down", "key_up") and not self.key:
                raise ValueError(f"{self.input_kind} 需要提供 key")
            if self.input_kind == "type_text" and not self.text:
                raise ValueError("type_text 需要提供非空 text")
        return self


class DistillScriptRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    task_id: str = Field(min_length=1, max_length=128)
    script_id: str = Field(min_length=1, max_length=64, pattern=r"^[A-Za-z0-9_\-]+$")
    name: str = Field(default="", max_length=128)
    allow_business_vault_fields: bool = False


class ScriptDecisionRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    comment: str = Field(default="", max_length=512)


class ScriptRollbackRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    to_version: int = Field(ge=1)
    reason: str = Field(default="", max_length=512)


class ScriptSummaryResponse(BaseModel):
    script_id: str
    tenant_id: str
    name: str
    profile_id: str
    latest_version: int
    published_version: int | None = None
    pending_proposal_version: int | None = None
    created_at_iso: str
    updated_at_iso: str


class ScriptVersionResponse(BaseModel):
    script_id: str
    tenant_id: str
    version: int
    status: Literal["DRAFT", "PUBLISHED", "PROPOSAL_PENDING", "REJECTED", "SUPERSEDED", "ROLLED_BACK"]
    name: str
    profile_id: str
    source_task_id: str
    last_seen_task_id: str = ""
    parent_version: int | None = None
    occurrence_count: int = 1
    amount_columns: list[str] = Field(default_factory=list)
    quantity_columns: list[str] = Field(default_factory=list)
    allow_business_vault_fields: bool = False
    content_sha256: str
    required_params: list[dict[str, Any]]
    steps: list[dict[str, Any]]
    diff_summary: dict[str, Any] | None = None
    created_at_iso: str
    updated_at_iso: str


VaultAuthorizationStatus = Literal["ACTIVE", "REVOKED", "EXPIRED", "NOT_YET_VALID"]


class AnalyticsSummaryResponse(BaseModel):
    model_config = ConfigDict(populate_by_name=True)

    from_iso: str = Field(alias="from")
    to_iso: str = Field(alias="to")
    timezone: Literal["UTC"] = "UTC"
    total_tasks: int
    status_counts: dict[str, int]
    tier_counts: dict[str, int]
    total_cost_rmb: str
    steps_total: int
    ax_tree_steps: int
    vision_calls: int
    replay_task_count: int
    script_count: int
    proposal_count: int


class CostSeriesPointResponse(BaseModel):
    bucket_start: str
    task_count: int
    cost_rmb: str


class CostSeriesResponse(BaseModel):
    model_config = ConfigDict(populate_by_name=True)

    from_iso: str = Field(alias="from")
    to_iso: str = Field(alias="to")
    granularity: Literal["day"] = "day"
    timezone: Literal["UTC"] = "UTC"
    points: list[CostSeriesPointResponse]


class TierPolicyItemResponse(BaseModel):
    tier: TierMode
    description: str
    max_steps: int
    max_vision_calls: int
    max_consecutive_heals: int
    max_total_tokens: int
    max_cost_rmb: str
    step_timeout_sec: int
    stagnation_threshold: int
    allow_proactive_vision: bool
    vision_mode: VisionMode


class TierPolicyResponse(BaseModel):
    default_tier: TierMode
    tiers: list[TierPolicyItemResponse]


class AuditTimelineEntryResponse(BaseModel):
    seq: int
    event_id: str
    task_id: str
    step_index: int
    event_kind: str
    actor_role: str
    actor_id: str
    target_url: str
    created_at: str
    created_at_ts: str | None = None
    entry_hash: str
    prev_hash: str
    frame_id: str | None = None


class AuditChainValidOnlyResponse(BaseModel):
    model_config = ConfigDict(extra="forbid")

    valid: bool


class AuditTimelineResponse(BaseModel):
    model_config = ConfigDict(populate_by_name=True)

    from_iso: str | None = Field(default=None, alias="from")
    to_iso: str | None = Field(default=None, alias="to")
    timezone: Literal["UTC"] = "UTC"
    entries: list[AuditTimelineEntryResponse]
    next_before_seq: int | None = None
    chain_verification: AuditChainValidOnlyResponse


class VaultCredentialSummaryItemResponse(BaseModel):
    model_config = ConfigDict(extra="forbid")

    credential_id: str
    display_name: str
    allowlist_profile_id: str
    authorization_id: str
    login_url_pattern: str
    allowed_roles: list[str]
    authorization_status: VaultAuthorizationStatus


class VaultSummaryResponse(BaseModel):
    tenant_id: str
    total_count: int
    credentials: list[VaultCredentialSummaryItemResponse]

