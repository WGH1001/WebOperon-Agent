# -*- coding: utf-8 -*-
"""W08 · 多租户 FastAPI 后端契约模型与 Pydantic v2 请求/响应定义。"""
from __future__ import annotations

from dataclasses import dataclass
from decimal import Decimal, InvalidOperation, ROUND_HALF_UP
import re
from typing import Any, Literal
from urllib.parse import urlsplit

from pydantic import BaseModel, ConfigDict, Field, SecretStr, field_validator, model_validator

from core.executor_models import ApprovalDecisionKind
from core.planner_models import VisionMode
from core.settings import TierMode

RoleKind = Literal["USER", "ADMIN"]
ALL_ROLES: tuple[RoleKind, ...] = ("USER", "ADMIN")
LEGACY_ROLE_MAP: dict[str, RoleKind] = {
    "OPERATOR": "USER",
    "APPROVER": "USER",
    "AUDITOR": "USER",
    "SCRIPT_ADMIN": "ADMIN",
}


def normalize_role(raw: str) -> RoleKind:
    """将两角色或历史四角色值规范化为 USER / ADMIN；未知角色抛出 ValueError。"""
    clean = str(raw or "").strip()
    if clean in ("USER", "ADMIN"):
        return clean  # type: ignore[return-value]
    if clean in LEGACY_ROLE_MAP:
        return LEGACY_ROLE_MAP[clean]
    raise ValueError(f"不支持的角色值: {raw!r}")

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
BrandThemeKind = Literal["light", "dark", "slate"]
NotificationCategoryKind = Literal["task", "approval", "permission", "system"]
DictionaryTypeKind = Literal["task_category", "department", "position"]

_DICT_CODE_RE = re.compile(r"^[a-zA-Z0-9_-]{1,32}$")

_CENT = Decimal("0.01")
_COST_QUANT = Decimal("0.0001")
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
    if isinstance(value, (float, bool)):
        raise ValueError("金额严禁使用 float 类型，请传字符串或整数")
    try:
        dec = value if isinstance(value, Decimal) else Decimal(str(value).strip())
    except InvalidOperation:
        raise ValueError(f"非法金额格式: {value!r}") from None
    if not dec.is_finite() or dec < Decimal("0"):
        raise ValueError("金额必须为有限非负数")
    return dec.quantize(_CENT, rounding=ROUND_HALF_UP)


def parse_optional_decimal_cost(value: Any) -> Decimal | None:
    """严格将单价/成本预算解析为非负 Decimal(0.0001)，严禁 float 或布尔混入。"""
    if value is None or value == "":
        return None
    if isinstance(value, (float, bool)):
        raise ValueError("成本或单价严禁使用 float 类型，请传 Decimal 字符串或整数")
    try:
        dec = value if isinstance(value, Decimal) else Decimal(str(value).strip())
    except InvalidOperation:
        raise ValueError(f"非法单价或预算格式: {value!r}") from None
    if not dec.is_finite() or dec < Decimal("0"):
        raise ValueError("单价或预算必须为有限非负数")
    return dec.quantize(_COST_QUANT, rounding=ROUND_HALF_UP)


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
    captcha_id: str | None = Field(default=None, max_length=64)
    captcha_code: str | None = Field(default=None, max_length=16)
    agreement_accepted: bool | None = None


class CaptchaResponse(BaseModel):
    captcha_id: str
    image_base64: str
    expires_in_sec: int = 180


class ChangePasswordRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    current_password: SecretStr = Field(min_length=1, max_length=256)
    new_password: SecretStr = Field(min_length=1, max_length=256)


class DemoAccountOptionResponse(BaseModel):
    username: str
    role: RoleKind
    label: str


class TenantBrandingPublicResponse(BaseModel):
    brand_title: str = ""
    brand_subtitle: str = ""
    brand_logo_data_url: str | None = None
    brand_theme: BrandThemeKind = "light"


class LoginOptionsResponse(BaseModel):
    demo_login_enabled: bool
    tenant_id: str
    accounts: list[DemoAccountOptionResponse]
    captcha_required: bool | None = None
    agreement_required: bool | None = None
    agreement_version: str | None = None
    branding: TenantBrandingPublicResponse | None = None


class DemoLoginRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    username: str = Field(min_length=1, max_length=64)


class UserProfileResponse(BaseModel):
    user_id: str
    username: str
    tenant_id: str
    role: RoleKind
    display_name: str
    active: bool
    department_code: str | None = None
    position_code: str | None = None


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
    strict_admin_approval: bool = False
    strict_allowlist_mode: bool = True
    allow_user_byok: bool = True
    free_browse_allow_private_ip: bool | None = None
    effective_free_browse_allow_private_ip: bool = True
    login_captcha_required: bool | None = None
    login_agreement_required: bool | None = None
    effective_login_captcha_required: bool = False
    effective_login_agreement_required: bool = False
    password_min_length: int = 8
    password_require_upper: bool = False
    password_require_lower: bool = False
    password_require_digit: bool = False
    password_require_special: bool = False
    updated_at_iso: str


class TenantPolicyUpdateRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    dual_review_enabled: bool | None = None
    dual_review_amount_threshold_yuan: str | int | Decimal | None = None
    strict_admin_approval: bool | None = None
    strict_allowlist_mode: bool | None = None
    allow_user_byok: bool | None = None
    free_browse_allow_private_ip: bool | None = None
    login_captcha_required: bool | None = None
    login_agreement_required: bool | None = None
    password_min_length: int | None = Field(default=None, ge=8, le=32)
    password_require_upper: bool | None = None
    password_require_lower: bool | None = None
    password_require_digit: bool | None = None
    password_require_special: bool | None = None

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
    department_code: str | None = Field(default=None, max_length=64)
    position_code: str | None = Field(default=None, max_length=64)


class UpdateUserRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    active: bool | None = None
    role: RoleKind | None = None
    display_name: str | None = Field(default=None, max_length=128)
    department_code: str | None = Field(default=None, max_length=64)
    position_code: str | None = Field(default=None, max_length=64)


class ResetUserPasswordRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    new_password: SecretStr = Field(min_length=8, max_length=256)


class AllowlistCheckRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    profile_id: str = Field(min_length=1, max_length=64)
    url: str = Field(min_length=1, max_length=1024)
    context: Literal["navigation", "auth_redirect", "api_call"] = "navigation"


class AllowlistHostRule(BaseModel):
    """W16 · 租户白名单主机规则（与 DomainAllowlistGuard 的 HostRule 对齐）。"""

    model_config = ConfigDict(extra="forbid")

    pattern: str = Field(min_length=1, max_length=253)
    ports: list[int] = Field(default_factory=list, max_length=20)
    allow_any_port: bool = False
    schemes: list[Literal["http", "https"]] = Field(
        default_factory=lambda: ["http", "https"],
        min_length=1,
        max_length=2,
    )

    @field_validator("pattern")
    @classmethod
    def _validate_pattern(cls, val: str) -> str:
        clean = str(val or "").strip().lower().rstrip(".")
        if not clean:
            raise ValueError("host pattern 不能为空")
        if any(ch.isspace() or ord(ch) < 32 for ch in clean) or "\\" in clean:
            raise ValueError("host pattern 禁止空白、控制字符或反斜杠")
        if any(ch in clean for ch in "@/?#:"):
            raise ValueError("host pattern 禁止 userinfo、路径、查询串或端口；端口请写入 ports")
        if clean.startswith("*."):
            suffix = clean[2:]
            if not suffix or "*" in suffix:
                raise ValueError("通配仅允许单个 '*.example.com' 形式")
        elif "*" in clean:
            raise ValueError("通配仅允许 '*.example.com' 形式")
        return clean

    @field_validator("ports")
    @classmethod
    def _validate_ports(cls, val: list[int]) -> list[int]:
        for port in val:
            if port < 1 or port > 65535:
                raise ValueError("端口必须在 1–65535")
        return val


class TenantAllowlistProfileCreateRequest(BaseModel):
    """W16 · 租户白名单模板新建/编辑请求（写操作必须再验证当前口令）。"""

    model_config = ConfigDict(extra="forbid")

    current_password: SecretStr
    profile_id: str = Field(pattern=r"^[a-z][a-z0-9_]{2,31}$")
    name: str = Field(min_length=1, max_length=128)
    track: Literal["live_demo", "customer_prod"] = "live_demo"
    valid_days: int = Field(default=30, ge=1, le=365)
    allowed_hosts: list[AllowlistHostRule] = Field(min_length=1, max_length=20)
    auth_redirect_hosts: list[AllowlistHostRule] = Field(default_factory=list, max_length=20)
    path_prefixes: list[str] = Field(default_factory=lambda: ["/"], min_length=1, max_length=10)
    default_start_url: str = Field(default="", max_length=512)
    authorization_id: str | None = Field(default=None, min_length=3, max_length=64)
    grantee_role: RoleKind = "ADMIN"

    @field_validator("default_start_url")
    @classmethod
    def _validate_default_start_url(cls, val: str) -> str:
        clean = str(val or "").strip()
        if not clean:
            return ""
        parsed = urlsplit(clean)
        if parsed.scheme.lower() not in {"http", "https"} or not parsed.netloc:
            raise ValueError("default_start_url 必须为合法的 http:// 或 https:// 网址")
        return clean

    @field_validator("path_prefixes")
    @classmethod
    def _validate_path_prefixes(cls, val: list[str]) -> list[str]:
        cleaned: list[str] = []
        for raw in val:
            prefix = str(raw or "").strip()
            if not prefix.startswith("/") or "*" in prefix:
                raise ValueError("path_prefixes 必须以 / 开头且不得含 *")
            cleaned.append(prefix)
        if not cleaned:
            raise ValueError("path_prefixes 至少一条")
        return cleaned


class TenantAllowlistProfileDisableRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    current_password: SecretStr


class CreateAuthorizationRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    authorization_id: str = Field(min_length=3, max_length=64)
    grantor_name: str = Field(min_length=1, max_length=128)
    grantee_role: RoleKind = "USER"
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
    allowed_roles: list[RoleKind] = Field(default_factory=lambda: ["USER", "ADMIN"])


class RotateCredentialRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    username: str | None = None
    password: str | None = None
    extra_fields: dict[str, str] = Field(default_factory=dict)


class TenantVaultCredentialCreateRequest(BaseModel):
    """W19 · ADMIN 只写不读托管账号录入请求（强制口令再验证，全部秘密 SecretStr）。"""

    model_config = ConfigDict(extra="forbid")

    current_password: SecretStr
    credential_id: str = Field(pattern=r"^[a-z][a-z0-9_-]{2,63}$")
    display_name: str = Field(min_length=1, max_length=128)
    allowlist_profile_id: str = Field(min_length=1, max_length=64)
    authorization_id: str | None = Field(default=None, min_length=3, max_length=64)
    login_url_pattern: str = Field(default="/login", min_length=1, max_length=256)
    username: SecretStr
    password: SecretStr
    extra_fields: dict[str, SecretStr] = Field(default_factory=dict)
    allowed_roles: list[RoleKind] = Field(default_factory=lambda: ["USER", "ADMIN"], min_length=1, max_length=2)
    valid_days: int = Field(default=365, ge=1, le=3650)

    @field_validator("username", "password")
    @classmethod
    def _validate_non_empty_secret(cls, val: SecretStr) -> SecretStr:
        if not val.get_secret_value().strip():
            raise ValueError("账号或密码不能为空")
        return val


class TenantVaultCredentialRotateRequest(BaseModel):
    """W19 · ADMIN 轮换托管账号密码/字段请求（强制口令再验证，零明文回显）。"""

    model_config = ConfigDict(extra="forbid")

    current_password: SecretStr
    username: SecretStr | None = None
    password: SecretStr | None = None
    extra_fields: dict[str, SecretStr] = Field(default_factory=dict)


class TenantVaultCredentialRevokeRequest(BaseModel):
    """W19 · ADMIN 停用托管账号请求（强制口令再验证）。"""

    model_config = ConfigDict(extra="forbid")

    current_password: SecretStr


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


TaskModelSourceKind = Literal["CATALOG", "BYOK", "MIXED"]
TenantCostStatusKind = Literal["MEASURED", "UNMETERED", "UNKNOWN"]
OrchestrationModeKind = Literal["SINGLE", "PARENT_DAG", "CHILD_SUBTASK"]
ExecutionStrategyKind = Literal["single", "parallel_auto"]


class TaskSummaryResponse(BaseModel):
    task_id: str
    tenant_id: str
    initiator_id: str
    initiator_role: str
    profile_id: str
    credential_id: str | None
    tier: TierMode
    instruction: str
    category_code: str | None = None
    status: BackendTaskStatus
    circuit_break_reason: str
    steps_used: int
    vision_calls_used: int
    total_tokens: int = 0
    total_cost_rmb: str
    receipt_summary: dict[str, Any] = Field(default_factory=dict)
    error_message: str
    security_reason: str
    pending_approval_id: str | None = None
    clarification_questions: list[str] = Field(default_factory=list)
    created_at_iso: str
    updated_at_iso: str
    model_source: TaskModelSourceKind | None = None
    tenant_cost_rmb: str | None = None
    tenant_cost_status: TenantCostStatusKind | None = None
    orchestration_mode: OrchestrationModeKind = "SINGLE"
    parent_task_id: str | None = None
    subtask_key: str | None = None
    depends_on: list[str] = Field(default_factory=list)


class DownloadedFileItemResponse(BaseModel):
    """W34 · 浏览器受控捕获并落盘的单文件元数据响应。"""

    file_id: str
    filename: str
    rel_path: str
    size_bytes: int = Field(ge=0)
    sha256: str
    source_url: str = ""
    captured_at_iso: str = ""


class TaskDownloadsResponse(BaseModel):
    """W34 · 任务下载目录与已捕获文件清单响应。"""

    task_id: str
    download_dir: str
    files: list[DownloadedFileItemResponse] = Field(default_factory=list)


class ParentOrchestrationDetailResponse(BaseModel):
    parent: TaskSummaryResponse
    subtasks: list[TaskSummaryResponse] = Field(default_factory=list)
    running_count: int = 0
    waiting_approval_count: int = 0
    waiting_takeover_count: int = 0
    completed_count: int = 0
    failed_count: int = 0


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


class ScriptRenameRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    name: str = Field(min_length=1, max_length=120)

    @field_validator("name")
    @classmethod
    def _validate_name(cls, v: str) -> str:
        clean = str(v or "").strip()
        if not clean:
            raise ValueError("模板名称不能为空")
        return clean


class ScriptSummaryResponse(BaseModel):
    script_id: str
    tenant_id: str
    name: str
    profile_id: str
    created_by_user_id: str | None = None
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
    created_by_user_id: str | None = None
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
TenantCostSourceKind = Literal["SELF_REPORTED"]


class AnalyticsSummaryResponse(BaseModel):
    model_config = ConfigDict(populate_by_name=True)

    from_iso: str = Field(alias="from")
    to_iso: str = Field(alias="to")
    timezone: Literal["UTC"] = "UTC"
    total_tasks: int
    status_counts: dict[str, int]
    tier_counts: dict[str, int]
    total_cost_rmb: str
    platform_cost_rmb: str = "0.0000"
    tenant_cost_rmb: str | None = None
    tenant_cost_status: TenantCostStatusKind = "UNKNOWN"
    tenant_cost_unmetered_count: int = 0
    tenant_cost_unknown_count: int = 0
    tenant_cost_source: TenantCostSourceKind | None = None
    tenant_cost_measured_rmb: str | None = None
    tenant_cost_measured_count: int = 0
    steps_total: int
    ax_tree_steps: int
    vision_calls: int
    total_tokens: int = 0
    replay_task_count: int
    script_count: int
    proposal_count: int

    @model_validator(mode="after")
    def _sync_platform_cost_alias(self) -> "AnalyticsSummaryResponse":
        if "platform_cost_rmb" not in self.model_fields_set:
            self.platform_cost_rmb = self.total_cost_rmb
        elif self.total_cost_rmb != self.platform_cost_rmb:
            raise ValueError("total_cost_rmb 必须与 platform_cost_rmb 恒等")
        return self


class CostSeriesPointResponse(BaseModel):
    bucket_start: str
    task_count: int
    cost_rmb: str
    platform_cost_rmb: str = "0.0000"
    tenant_cost_rmb: str | None = None
    tenant_cost_status: TenantCostStatusKind = "UNKNOWN"
    tenant_cost_unmetered_count: int = 0
    tenant_cost_unknown_count: int = 0
    tenant_cost_source: TenantCostSourceKind | None = None
    tenant_cost_measured_rmb: str | None = None
    tenant_cost_measured_count: int = 0

    @model_validator(mode="after")
    def _sync_platform_cost_alias(self) -> "CostSeriesPointResponse":
        if "platform_cost_rmb" not in self.model_fields_set:
            self.platform_cost_rmb = self.cost_rmb
        elif self.cost_rmb != self.platform_cost_rmb:
            raise ValueError("cost_rmb 必须与 platform_cost_rmb 恒等")
        return self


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


class CatalogModelItemResponse(BaseModel):
    channel_env: str
    channel_kind: str
    model_key: str
    model_name: str
    default_base_url: str
    is_default: bool
    supports_vision: bool
    timeout_sec: float
    temperature: float
    price_in_per_1m: str
    price_out_per_1m: str
    price_in_per_1k: str
    price_out_per_1k: str


class TenantCustomModelItemResponse(BaseModel):
    model_name: str
    channel_kind: Literal["text", "vision"]
    model_source: Literal["BYOK"] = "BYOK"
    base_url_host: str


class TenantModelCatalogResponse(BaseModel):
    strict_inner_model_only: bool
    pricing_unit: Literal["per_1m_tokens"] = "per_1m_tokens"
    platform_models: list[CatalogModelItemResponse]
    tenant_custom_models: list[TenantCustomModelItemResponse]
    default_tier: TierMode
    tier_defaults: list[TierPolicyItemResponse]


class TenantModelConfigStoredResponse(BaseModel):
    tenant_id: str
    configured: bool
    enabled: bool
    preferred_channel_env: Literal["prod", "demo"] | None = None
    text_model: str | None = None
    vision_model: str | None = None
    model_source: Literal["CATALOG", "BYOK"] | None = None
    require_byok_vision: bool = False
    custom_base_url: str | None = None
    has_custom_api_key: bool = False
    api_key_masked: str | None = None
    default_tier: TierMode | None = None
    default_max_steps: int | None = None
    default_max_vision_calls: int | None = None
    default_max_total_tokens: int | None = None
    default_max_cost_rmb: str | None = None
    tenant_price_in_per_1m: str | None = None
    tenant_price_out_per_1m: str | None = None
    tenant_price_in_per_1k: str | None = None
    tenant_price_out_per_1k: str | None = None
    updated_by: str = ""
    updated_at_iso: str | None = None


class TenantModelConfigEffectiveResponse(BaseModel):
    channel_env: str
    text_model: str
    vision_model: str
    model_source: Literal["CATALOG", "BYOK"]
    custom_base_url: str | None = None
    require_byok_vision: bool = False
    vision_route_source: Literal["CATALOG", "BYOK", "NONE"]
    vision_fallback_channel: str
    vision_fallback_endpoint_host: str
    byok_vision_ready: bool
    default_tier: TierMode
    default_max_steps: int
    default_max_vision_calls: int
    default_max_total_tokens: int = 0
    default_max_cost_rmb: str
    strict_inner_model_only: bool
    field_sources: dict[str, str]


class TenantModelConfigResponse(BaseModel):
    stored: TenantModelConfigStoredResponse
    effective: TenantModelConfigEffectiveResponse


def _clean_optional_str(val: Any) -> str | None:
    if val is None:
        return None
    if not isinstance(val, str):
        raise ValueError("必须为字符串")
    stripped = val.strip()
    return stripped or None


class TenantModelConfigUpdateRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    enabled: bool = True
    preferred_channel_env: Literal["prod", "demo"] | None = None
    text_model: str | None = Field(default=None, max_length=128)
    vision_model: str | None = Field(default=None, max_length=128)
    model_source: Literal["CATALOG", "BYOK"] | None = None
    require_byok_vision: bool = False
    custom_base_url: str | None = Field(default=None, max_length=512)
    api_key: str | None = Field(default=None, max_length=512)
    default_tier: TierMode | None = None
    default_max_steps: int | None = Field(default=None, ge=0, le=10000)
    default_max_vision_calls: int | None = Field(default=None, ge=0, le=5000)
    default_max_total_tokens: int | None = None
    default_max_cost_rmb: str | int | Decimal | None = None
    tenant_price_in_per_1m: str | int | Decimal | None = None
    tenant_price_out_per_1m: str | int | Decimal | None = None
    tenant_price_in_per_1k: str | int | Decimal | None = None
    tenant_price_out_per_1k: str | int | Decimal | None = None

    @field_validator("text_model", "vision_model", "custom_base_url", mode="before")
    @classmethod
    def _norm_opt_str(cls, val: Any) -> str | None:
        return _clean_optional_str(val)

    @field_validator("default_max_steps", "default_max_vision_calls", "default_max_total_tokens", mode="before")
    @classmethod
    def _reject_bool_int(cls, val: Any) -> Any:
        if isinstance(val, (bool, float)):
            raise ValueError("步数、次数或 Token 上限必须为整数")
        if isinstance(val, str) and not val.strip():
            return None
        return val

    @field_validator("default_max_total_tokens", mode="after")
    @classmethod
    def _validate_max_total_tokens(cls, val: int | None) -> int | None:
        if val is None or val == 0:
            return val
        if not (10_000 <= val <= 10_000_000):
            raise ValueError("单任务 Token 上限须为 0（不限）或 10000～10000000 之间的整数")
        return val

    @field_validator(
        "default_max_cost_rmb",
        "tenant_price_in_per_1m",
        "tenant_price_out_per_1m",
        "tenant_price_in_per_1k",
        "tenant_price_out_per_1k",
        mode="before",
    )
    @classmethod
    def _validate_decimal_cost_fields(cls, val: Any) -> Decimal | None:
        return parse_optional_decimal_cost(val)

    @field_validator("default_max_cost_rmb", mode="after")
    @classmethod
    def _validate_max_cost_range(cls, val: Decimal | None) -> Decimal | None:
        if val is None or val == Decimal("0.0000"):
            return val
        if not (Decimal("0.0100") <= val <= Decimal("1000.0000")):
            raise ValueError("单任务费用上限须为 0（不限）或 0.0100～1000.0000 元")
        return val


class TenantModelProbeRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    preferred_channel_env: Literal["prod", "demo"] | None = None
    text_model: str | None = Field(default=None, max_length=128)
    vision_model: str | None = Field(default=None, max_length=128)
    channel_kind: Literal["text", "vision"] = "text"
    model_source: Literal["CATALOG", "BYOK"] | None = None
    custom_base_url: str | None = Field(default=None, max_length=512)
    api_key: str | None = Field(default=None, max_length=512)

    @field_validator("preferred_channel_env", "text_model", "vision_model", "custom_base_url", mode="before")
    @classmethod
    def _norm_probe_str(cls, val: Any) -> str | None:
        return _clean_optional_str(val)


class TenantModelProbeResponse(BaseModel):
    ok: bool
    model_present: bool | None = None
    models: list[str] = Field(default_factory=list)
    latency_ms: int
    effective_channel: str
    effective_model: str
    target_endpoint: str
    message: str


class UserModelConfigStoredResponse(TenantModelConfigStoredResponse):
    user_id: str


class UserModelConfigResponse(BaseModel):
    tenant_id: str
    user_id: str
    allow_user_byok: bool = True
    user_byok_blocked: bool = False
    inheriting_tenant_default: bool = True
    stored: UserModelConfigStoredResponse
    tenant_default: TenantModelConfigEffectiveResponse
    effective: TenantModelConfigEffectiveResponse


class UserModelConfigUpdateRequest(BaseModel):
    """W13.5 · 个人模型配置更新请求（extra='forbid'，严禁接收单价字段，仅 ADMIN 端点维护单价）。"""

    model_config = ConfigDict(extra="forbid")

    enabled: bool = True
    preferred_channel_env: Literal["prod", "demo"] | None = None
    text_model: str | None = Field(default=None, max_length=128)
    vision_model: str | None = Field(default=None, max_length=128)
    model_source: Literal["CATALOG", "BYOK"] | None = None
    require_byok_vision: bool = False
    custom_base_url: str | None = Field(default=None, max_length=512)
    api_key: str | None = Field(default=None, max_length=512)
    default_tier: TierMode | None = None
    default_max_steps: int | None = Field(default=None, ge=0, le=10000)
    default_max_vision_calls: int | None = Field(default=None, ge=0, le=5000)
    default_max_total_tokens: int | None = None
    default_max_cost_rmb: str | int | Decimal | None = None

    @field_validator("text_model", "vision_model", "custom_base_url", mode="before")
    @classmethod
    def _norm_opt_str(cls, val: Any) -> str | None:
        return _clean_optional_str(val)

    @field_validator("default_max_steps", "default_max_vision_calls", "default_max_total_tokens", mode="before")
    @classmethod
    def _reject_bool_int(cls, val: Any) -> Any:
        if isinstance(val, (bool, float)):
            raise ValueError("步数、次数或 Token 上限必须为整数")
        if isinstance(val, str) and not val.strip():
            return None
        return val

    @field_validator("default_max_total_tokens", mode="after")
    @classmethod
    def _validate_max_total_tokens(cls, val: int | None) -> int | None:
        if val is None or val == 0:
            return val
        if not (10_000 <= val <= 10_000_000):
            raise ValueError("单任务 Token 上限须为 0（不限）或 10000～10000000 之间的整数")
        return val

    @field_validator("default_max_cost_rmb", mode="before")
    @classmethod
    def _validate_decimal_cost_field(cls, val: Any) -> Decimal | None:
        return parse_optional_decimal_cost(val)

    @field_validator("default_max_cost_rmb", mode="after")
    @classmethod
    def _validate_max_cost_range(cls, val: Decimal | None) -> Decimal | None:
        if val is None or val == Decimal("0.0000"):
            return val
        if not (Decimal("0.0100") <= val <= Decimal("1000.0000")):
            raise ValueError("单任务费用上限须为 0（不限）或 0.0100～1000.0000 元")
        return val


class AdminUserModelConfigItemResponse(BaseModel):
    user_id: str
    username: str
    display_name: str
    role: RoleKind
    active: bool
    allow_user_byok: bool = True
    user_byok_blocked: bool = False
    inheriting_tenant_default: bool = True
    stored: UserModelConfigStoredResponse
    effective: TenantModelConfigEffectiveResponse


class AdminUserModelConfigListResponse(BaseModel):
    tenant_id: str
    allow_user_byok: bool = True
    total: int
    limit: int
    offset: int
    items: list[AdminUserModelConfigItemResponse] = Field(default_factory=list)


BatchExecutionMode = Literal["script", "instruction"]
BatchScheduleMode = Literal["immediate", "offpeak"]
BatchJobStatus = Literal[
    "PENDING",
    "WAITING_OFFPEAK",
    "RUNNING",
    "PENDING_BUDGET",
    "COMPLETED",
    "PARTIAL_FAILED",
    "FAILED",
    "CANCELLED",
]
BatchItemStatus = Literal[
    "PENDING",
    "RUNNING",
    "SUSPENDED",
    "COMPLETED",
    "FAILED",
    "CANCELLED",
    "EXPIRED",
]
BatchSuspendedKind = Literal["", "L3_PARKED", "TAKEOVER_HOLD"]
ExportFormat = Literal["html", "pdf", "zip"]


class BatchPreviewResponse(BaseModel):
    valid: bool
    execution_mode: BatchExecutionMode
    source_filename: str
    file_format: Literal["csv", "xlsx"]
    detected_encoding: str
    row_count: int
    headers: list[str]
    sample_rows: list[dict[str, str]]
    required_params: list[str]
    suggested_mapping: dict[str, str]
    unused_headers: list[str]
    duplicate_headers: list[str]
    missing_params: list[str]
    invalid_row_numbers: list[int] = Field(default_factory=list)
    errors: list[str] = Field(default_factory=list)


class BatchResumeRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    retry_failed: bool = False
    max_cost_rmb: str | int | Decimal | None = None

    @field_validator("max_cost_rmb", mode="before")
    @classmethod
    def _validate_max_cost(cls, val: Any) -> Decimal | None:
        parsed = parse_optional_decimal_cost(val)
        if parsed is not None and parsed < Decimal("0"):
            raise ValueError("批次成本上限 max_cost_rmb 不能为负数")
        return parsed


class BatchItemResponse(BaseModel):
    item_id: str
    batch_id: str
    row_index: int
    status: BatchItemStatus
    suspended_kind: BatchSuspendedKind
    task_id: str | None = None
    parked_approval_id: str | None = None
    attempts: int
    max_retries: int
    error_retryable: bool
    error_code: str = ""
    error_message: str = ""
    receipt_summary: dict[str, Any] = Field(default_factory=dict)
    platform_cost_rmb: str
    tenant_cost_rmb: str | None = None
    tenant_cost_status: Literal["MEASURED", "UNMETERED", "UNKNOWN"] = "UNKNOWN"
    is_offpeak_routed: bool = False
    created_at_iso: str
    updated_at_iso: str


class BatchJobSummaryResponse(BaseModel):
    batch_id: str
    tenant_id: str
    created_by: str
    created_by_role: str
    title: str
    execution_mode: BatchExecutionMode
    schedule_mode: BatchScheduleMode
    status: BatchJobStatus
    profile_id: str
    credential_id: str | None = None
    script_id: str | None = None
    script_version: int | None = None
    tier: TierMode
    source_filename: str
    source_file_format: Literal["csv", "xlsx"]
    source_encoding: str
    total_rows: int
    pending_rows: int
    running_rows: int
    suspended_rows: int
    completed_rows: int
    failed_rows: int
    cancelled_rows: int
    expired_rows: int
    cancel_requested: bool
    max_cost_rmb: str
    platform_cost_rmb: str
    tenant_cost_rmb: str | None = None
    tenant_cost_status: Literal["MEASURED", "UNMETERED", "UNKNOWN"] = "UNKNOWN"
    tenant_cost_source: Literal["SELF_REPORTED"] | None = None
    started_at_iso: str | None = None
    finished_at_iso: str | None = None
    created_at_iso: str
    updated_at_iso: str


class BatchJobDetailResponse(BatchJobSummaryResponse):
    start_url: str = ""
    column_mapping: dict[str, str] = Field(default_factory=dict)
    instruction_template: str = ""
    instruction_column: str = ""
    amount_columns: list[str] = Field(default_factory=list)
    quantity_columns: list[str] = Field(default_factory=list)
    items: list[BatchItemResponse] = Field(default_factory=list)
    items_total: int = 0


class BatchListResponse(BaseModel):
    total: int
    items: list[BatchJobSummaryResponse]


class ParkedSnapshotComparisonItem(BaseModel):
    field_key: str
    label: str
    kind: str
    expected_value: str
    actual_value: str
    matched: bool
    diff_yuan: str | None = None
    error: str | None = None


class ParkedSnapshotResponse(BaseModel):
    batch_id: str
    row_index: int
    item_id: str
    task_id: str | None = None
    parked_approval_id: str
    original_approval_status: ApprovalRecordStatus
    status_note: str
    target_label: str
    page_url: str
    all_matched: bool = False
    total_diff_yuan: str = "0.00"
    comparisons: list[ParkedSnapshotComparisonItem] = Field(default_factory=list)
    roi_image_base64: str = ""
    created_at_iso: str
    expires_at_iso: str


class HttpTrafficLogItemResponse(BaseModel):
    log_id: str
    tenant_id: str
    user_id: str | None = None
    actor_role: str | None = None
    method: str
    path: str
    query_redacted: str = ""
    status_code: int
    latency_ms: int
    client_ip: str = ""
    request_bytes: int = 0
    response_bytes: int = 0
    created_at_iso: str


class HttpTrafficLogSummaryResponse(BaseModel):
    total_requests: int = 0
    error_requests: int = 0
    avg_latency_ms: float = 0.0
    total_response_bytes: int = 0


class HttpTrafficLogListResponse(BaseModel):
    total: int
    items: list[HttpTrafficLogItemResponse]
    summary: HttpTrafficLogSummaryResponse


class TenantBrandingResponse(BaseModel):
    tenant_id: str
    brand_title: str = ""
    brand_subtitle: str = ""
    brand_logo_data_url: str | None = None
    brand_theme: BrandThemeKind = "light"
    updated_at_iso: str = ""


class TenantBrandingUpdateRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    brand_title: str | None = Field(default=None, max_length=64)
    brand_subtitle: str | None = Field(default=None, max_length=128)
    brand_theme: BrandThemeKind | None = None
    clear_logo: bool = False


class NotificationItemResponse(BaseModel):
    notification_id: str
    tenant_id: str
    user_id: str
    category: NotificationCategoryKind
    title: str
    content: str
    related_type: str = "task"
    related_id: str | None = None
    is_read: bool = False
    read_at_iso: str | None = None
    created_at_iso: str


class NotificationListResponse(BaseModel):
    unread_count: int = 0
    total: int = 0
    items: list[NotificationItemResponse] = Field(default_factory=list)


class NotificationReadAllRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    category: NotificationCategoryKind | None = None


class TenantDictionaryItemResponse(BaseModel):
    dict_id: str
    tenant_id: str
    dict_type: DictionaryTypeKind
    code: str
    label: str
    sort_order: int = 0
    enabled: bool = True
    created_by: str = ""
    created_at_iso: str
    updated_at_iso: str


class TenantDictionaryCreateRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    dict_type: DictionaryTypeKind
    code: str = Field(min_length=1, max_length=32)
    label: str = Field(min_length=1, max_length=64)
    sort_order: int = Field(default=0, ge=-9999, le=9999)
    enabled: bool = True

    @field_validator("code")
    @classmethod
    def _validate_code(cls, val: str) -> str:
        clean = str(val or "").strip()
        if not _DICT_CODE_RE.fullmatch(clean):
            raise ValueError("字典编码仅允许 1-32 位字母、数字、下划线或短横线")
        return clean

    @field_validator("label")
    @classmethod
    def _validate_label(cls, val: str) -> str:
        clean = str(val or "").strip()
        if not clean:
            raise ValueError("字典显示名称不能为空")
        return clean


class TenantDictionaryUpdateRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    label: str | None = Field(default=None, min_length=1, max_length=64)
    sort_order: int | None = Field(default=None, ge=-9999, le=9999)
    enabled: bool | None = None

    @field_validator("label")
    @classmethod
    def _validate_opt_label(cls, val: str | None) -> str | None:
        if val is None:
            return None
        clean = str(val).strip()
        if not clean:
            raise ValueError("字典显示名称不能为空")
        return clean


class TenantDictionaryToggleRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    enabled: bool | None = None


