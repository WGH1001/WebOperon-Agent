# -*- coding: utf-8 -*-
"""W10 · 轨迹蒸馏语义剧本、源轨迹留存与 0-Token 混合回放自愈数据契约。"""
from __future__ import annotations

from dataclasses import asdict, dataclass
from decimal import Decimal
import hashlib
import json
from typing import Any, Literal, Sequence

from core.executor_models import ActionKind, ExecutionPhase, FieldExpectation, FieldKind
from core.planner_models import AgentRunState, AttachmentSummary, RunStatus, StepTraceRecord

ScriptVersionStatus = Literal[
    "DRAFT",
    "PROPOSAL_PENDING",
    "PUBLISHED",
    "SUPERSEDED",
    "REJECTED",
    "ROLLED_BACK",
]

ReplayBlockReason = Literal[
    "PROFILE_MISMATCH",
    "CREDENTIAL_BINDING_MISMATCH",
    "UNAUTHORIZED_UPLOAD_PATH",
    "PLACEHOLDER_UNRESOLVED",
    "SCRIPT_INTEGRITY_TAMPERED",
    "SCRIPT_NOT_PUBLISHED",
]

ReplayFallbackReason = Literal[
    "NODE_NOT_FOUND",
    "AMBIGUOUS_MATCH",
    "ASSERTION_FAILED",
    "DECIMAL_MISMATCH",
    "MISSING_REQUIRED_PARAM",
    "MISSING_ATTACHMENT",
    "UNSUPPORTED_REPLAY_ACTION",
]

ReplayableActionKind = Literal[
    "click",
    "fill",
    "select_option",
    "upload_file",
    "scroll",
    "wait_network_idle",
]

REPLAYABLE_ACTIONS: frozenset[str] = frozenset(
    {"click", "fill", "select_option", "upload_file", "scroll", "wait_network_idle"}
)


@dataclass(frozen=True)
class SemanticLocator:
    """零硬编码 XPath 的纯语义定位器。"""

    role: str
    accessible_name: str
    testid: str = ""
    expected_phase: ExecutionPhase = "BUSINESS"
    url_path_prefix: str = ""

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> "SemanticLocator":
        return cls(
            role=str(data.get("role") or ""),
            accessible_name=str(data.get("accessible_name") or ""),
            testid=str(data.get("testid") or ""),
            expected_phase=str(data.get("expected_phase") or "BUSINESS"),  # type: ignore[arg-type]
            url_path_prefix=str(data.get("url_path_prefix") or ""),
        )


@dataclass(frozen=True)
class StepAssertion:
    """确定性步后断言（不询问大模型）。"""

    expected_url_path_prefix: str = ""
    expected_field_key: str = ""
    expected_decimal_param: str = ""

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> "StepAssertion":
        return cls(
            expected_url_path_prefix=str(data.get("expected_url_path_prefix") or ""),
            expected_field_key=str(data.get("expected_field_key") or ""),
            expected_decimal_param=str(data.get("expected_decimal_param") or ""),
        )


@dataclass(frozen=True)
class DistilledStep:
    """蒸馏后的单步可执行语义剧本指令。"""

    step_index: int
    action: ActionKind
    locator: SemanticLocator
    action_value_template: str = ""
    option_label_template: str = ""
    file_path_template: str = ""
    matched_field_key: str = ""
    scroll_dx: int = 0
    scroll_dy: int = 0
    wait_timeout_ms: int = 5000
    recorded_action_level: str = "L1"
    assertion: StepAssertion = StepAssertion()

    def to_dict(self) -> dict[str, Any]:
        return {
            "step_index": self.step_index,
            "action": self.action,
            "locator": self.locator.to_dict(),
            "action_value_template": self.action_value_template,
            "option_label_template": self.option_label_template,
            "file_path_template": self.file_path_template,
            "matched_field_key": self.matched_field_key,
            "scroll_dx": self.scroll_dx,
            "scroll_dy": self.scroll_dy,
            "wait_timeout_ms": self.wait_timeout_ms,
            "recorded_action_level": self.recorded_action_level,
            "assertion": self.assertion.to_dict(),
        }

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> "DistilledStep":
        return cls(
            step_index=int(data["step_index"]),
            action=str(data["action"]),  # type: ignore[arg-type]
            locator=SemanticLocator.from_dict(dict(data.get("locator") or {})),
            action_value_template=str(data.get("action_value_template") or ""),
            option_label_template=str(data.get("option_label_template") or ""),
            file_path_template=str(data.get("file_path_template") or ""),
            matched_field_key=str(data.get("matched_field_key") or ""),
            scroll_dx=int(data.get("scroll_dx") or 0),
            scroll_dy=int(data.get("scroll_dy") or 0),
            wait_timeout_ms=int(data.get("wait_timeout_ms") or 5000),
            recorded_action_level=str(data.get("recorded_action_level") or "L1"),
            assertion=StepAssertion.from_dict(dict(data.get("assertion") or {})),
        )


@dataclass(frozen=True)
class RequiredParamSpec:
    """剧本声明的可参数化业务字段清单。"""

    field_key: str
    label: str
    kind: FieldKind = "text"

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> "RequiredParamSpec":
        return cls(
            field_key=str(data["field_key"]),
            label=str(data.get("label") or data["field_key"]),
            kind=str(data.get("kind") or "text"),  # type: ignore[arg-type]
        )


@dataclass(frozen=True)
class ExpectedFieldTemplate:
    """L3 表单反读预期字段模板（支持 {{param.<key>}} 绑定当前批次值与附件重算值）。"""

    field_key: str
    label: str
    expected_value_template: str
    kind: FieldKind = "text"

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> "ExpectedFieldTemplate":
        return cls(
            field_key=str(data["field_key"]),
            label=str(data.get("label") or data["field_key"]),
            expected_value_template=str(data.get("expected_value_template") or ""),
            kind=str(data.get("kind") or "text"),  # type: ignore[arg-type]
        )


@dataclass(frozen=True)
class ScriptDiffItem:
    change_kind: Literal["ADDED", "REMOVED", "MODIFIED"]
    step_index: int
    detail: str
    before_summary: str = ""
    after_summary: str = ""

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> "ScriptDiffItem":
        return cls(
            change_kind=str(data["change_kind"]),  # type: ignore[arg-type]
            step_index=int(data.get("step_index") or 0),
            detail=str(data.get("detail") or ""),
            before_summary=str(data.get("before_summary") or ""),
            after_summary=str(data.get("after_summary") or ""),
        )


@dataclass(frozen=True)
class ScriptDiffSummary:
    parent_version: int | None
    items: tuple[ScriptDiffItem, ...] = ()

    def to_dict(self) -> dict[str, Any]:
        return {
            "parent_version": self.parent_version,
            "items": [it.to_dict() for it in self.items],
        }

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> "ScriptDiffSummary":
        return cls(
            parent_version=data.get("parent_version"),
            items=tuple(ScriptDiffItem.from_dict(x) for x in data.get("items") or ()),
        )


def compute_script_content_sha256(
    *,
    profile_id: str,
    required_params: Sequence[RequiredParamSpec],
    amount_columns: Sequence[str],
    quantity_columns: Sequence[str],
    allow_business_vault_fields: bool,
    steps: Sequence[DistilledStep],
    expected_field_templates: Sequence[ExpectedFieldTemplate] = (),
) -> str:
    """严格对规范化剧本核心语义字段计算 SHA-256（排除时间戳、来源任务与发生次数，保证同结构去重）。"""
    canonical_obj = {
        "profile_id": profile_id,
        "required_params": [p.to_dict() for p in required_params],
        "amount_columns": list(amount_columns),
        "quantity_columns": list(quantity_columns),
        "allow_business_vault_fields": bool(allow_business_vault_fields),
        "expected_field_templates": [f.to_dict() for f in expected_field_templates],
        "steps": [s.to_dict() for s in steps],
    }
    raw = json.dumps(canonical_obj, sort_keys=True, ensure_ascii=False, separators=(",", ":"))
    return hashlib.sha256(raw.encode("utf-8")).hexdigest()


@dataclass(frozen=True)
class DistilledScriptVersion:
    """不可变蒸馏剧本版本快照（含防篡改内容哈希与提案累计频次）。"""

    script_id: str
    tenant_id: str
    name: str
    profile_id: str
    version: int
    status: ScriptVersionStatus
    parent_version: int | None
    source_task_id: str
    last_seen_task_id: str
    occurrence_count: int
    required_params: tuple[RequiredParamSpec, ...]
    amount_columns: tuple[str, ...]
    quantity_columns: tuple[str, ...]
    allow_business_vault_fields: bool
    steps: tuple[DistilledStep, ...]
    expected_field_templates: tuple[ExpectedFieldTemplate, ...]
    diff_summary: ScriptDiffSummary
    content_sha256: str
    created_at_iso: str
    updated_at_iso: str
    created_by_user_id: str | None = None

    def recompute_canonical_sha256(self) -> str:
        return compute_script_content_sha256(
            profile_id=self.profile_id,
            required_params=self.required_params,
            amount_columns=self.amount_columns,
            quantity_columns=self.quantity_columns,
            allow_business_vault_fields=self.allow_business_vault_fields,
            steps=self.steps,
            expected_field_templates=self.expected_field_templates,
        )

    def to_dict(self) -> dict[str, Any]:
        return {
            "script_id": self.script_id,
            "tenant_id": self.tenant_id,
            "name": self.name,
            "profile_id": self.profile_id,
            "version": self.version,
            "status": self.status,
            "parent_version": self.parent_version,
            "source_task_id": self.source_task_id,
            "last_seen_task_id": self.last_seen_task_id,
            "occurrence_count": self.occurrence_count,
            "required_params": [p.to_dict() for p in self.required_params],
            "amount_columns": list(self.amount_columns),
            "quantity_columns": list(self.quantity_columns),
            "allow_business_vault_fields": self.allow_business_vault_fields,
            "steps": [s.to_dict() for s in self.steps],
            "expected_field_templates": [f.to_dict() for f in self.expected_field_templates],
            "diff_summary": self.diff_summary.to_dict(),
            "content_sha256": self.content_sha256,
            "created_at_iso": self.created_at_iso,
            "updated_at_iso": self.updated_at_iso,
            "created_by_user_id": self.created_by_user_id,
        }

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> "DistilledScriptVersion":
        raw_owner = data.get("created_by_user_id")
        clean_owner = str(raw_owner).strip() if raw_owner not in (None, "") else None
        return cls(
            script_id=str(data["script_id"]),
            tenant_id=str(data["tenant_id"]),
            name=str(data.get("name") or data["script_id"]),
            profile_id=str(data["profile_id"]),
            version=int(data["version"]),
            status=str(data["status"]),  # type: ignore[arg-type]
            parent_version=data.get("parent_version"),
            source_task_id=str(data.get("source_task_id") or ""),
            last_seen_task_id=str(data.get("last_seen_task_id") or ""),
            occurrence_count=int(data.get("occurrence_count") or 1),
            required_params=tuple(
                RequiredParamSpec.from_dict(x) for x in data.get("required_params") or ()
            ),
            amount_columns=tuple(str(x) for x in data.get("amount_columns") or ()),
            quantity_columns=tuple(str(x) for x in data.get("quantity_columns") or ()),
            allow_business_vault_fields=bool(data.get("allow_business_vault_fields", False)),
            steps=tuple(DistilledStep.from_dict(x) for x in data.get("steps") or ()),
            expected_field_templates=tuple(
                ExpectedFieldTemplate.from_dict(x) for x in data.get("expected_field_templates") or ()
            ),
            diff_summary=ScriptDiffSummary.from_dict(dict(data.get("diff_summary") or {})),
            content_sha256=str(data.get("content_sha256") or ""),
            created_at_iso=str(data.get("created_at_iso") or ""),
            updated_at_iso=str(data.get("updated_at_iso") or ""),
            created_by_user_id=clean_owner,
        )


def serialize_step_trace(rec: StepTraceRecord) -> dict[str, Any]:
    return {
        "step_index": rec.step_index,
        "phase": rec.phase,
        "decision": rec.decision,
        "action": rec.action,
        "target_id": rec.target_id,
        "execution_status": rec.execution_status,
        "action_level": rec.action_level,
        "url_before": rec.url_before,
        "url_after": rec.url_after,
        "dom_hash_before": rec.dom_hash_before,
        "dom_hash_after": rec.dom_hash_after,
        "used_vision": rec.used_vision,
        "prompt_tokens": rec.prompt_tokens,
        "vision_tokens": rec.vision_tokens,
        "completion_tokens": rec.completion_tokens,
        "cost_rmb": str(rec.cost_rmb),
        "note": rec.note,
        "target_role": rec.target_role,
        "target_name": rec.target_name,
        "target_testid": rec.target_testid,
        "action_value_template": rec.action_value_template,
        "option_label_template": rec.option_label_template,
        "file_path_template": rec.file_path_template,
        "matched_field_key": rec.matched_field_key,
        "scroll_dx": rec.scroll_dx,
        "scroll_dy": rec.scroll_dy,
        "wait_timeout_ms": rec.wait_timeout_ms,
        "execution_mode": rec.execution_mode,
    }


def deserialize_step_trace(data: dict[str, Any]) -> StepTraceRecord:
    return StepTraceRecord(
        step_index=int(data["step_index"]),
        phase=str(data["phase"]),  # type: ignore[arg-type]
        decision=str(data["decision"]),
        action=data.get("action"),  # type: ignore[arg-type]
        target_id=data.get("target_id"),
        execution_status=str(data["execution_status"]),
        action_level=str(data["action_level"]),
        url_before=str(data.get("url_before") or ""),
        url_after=str(data.get("url_after") or ""),
        dom_hash_before=str(data.get("dom_hash_before") or ""),
        dom_hash_after=str(data.get("dom_hash_after") or ""),
        used_vision=bool(data.get("used_vision", False)),
        prompt_tokens=int(data.get("prompt_tokens") or 0),
        vision_tokens=int(data.get("vision_tokens") or 0),
        completion_tokens=int(data.get("completion_tokens") or 0),
        cost_rmb=Decimal(str(data.get("cost_rmb") or "0.0000")),
        heal_feedback=None,
        note=str(data.get("note") or ""),
        target_role=str(data.get("target_role") or ""),
        target_name=str(data.get("target_name") or ""),
        target_testid=str(data.get("target_testid") or ""),
        action_value_template=str(data.get("action_value_template") or ""),
        option_label_template=str(data.get("option_label_template") or ""),
        file_path_template=str(data.get("file_path_template") or ""),
        matched_field_key=str(data.get("matched_field_key") or ""),
        scroll_dx=int(data.get("scroll_dx") or 0),
        scroll_dy=int(data.get("scroll_dy") or 0),
        wait_timeout_ms=int(data.get("wait_timeout_ms") or 5000),
        execution_mode=str(data.get("execution_mode") or "LLM"),  # type: ignore[arg-type]
    )


@dataclass(frozen=True)
class TaskSourceTraceRecord:
    """持久化源轨迹记录（于任务释放内存态之前写盘，支撑事后独立蒸馏）。"""

    task_id: str
    tenant_id: str
    profile_id: str
    credential_id: str | None
    origin_script_id: str | None
    origin_script_version: int | None
    has_replay_steps: bool
    status: str
    security_reason: str
    amount_columns: tuple[str, ...]
    quantity_columns: tuple[str, ...]
    expected_fields: tuple[FieldExpectation, ...]
    attachments_meta: tuple[dict[str, Any], ...]
    trace: tuple[StepTraceRecord, ...]
    created_at_iso: str


@dataclass(frozen=True)
class HybridReplayState:
    """混合回放与自愈断点续跑统一状态（run_state 原样承载 W08 接管与 L3 审批包）。"""

    run_state: AgentRunState
    tenant_id: str
    profile_id: str
    script_id: str
    script_version: int
    next_step_index: int
    script_params: dict[str, str]
    mode: Literal["REPLAYING", "FALLBACK_HEALING"] = "REPLAYING"
    fallback_reason: ReplayFallbackReason | None = None
    block_reason: ReplayBlockReason | None = None
    generated_proposal_version: int | None = None
    replay_steps_hit: int = 0


@dataclass(frozen=True)
class HybridReplayResult:
    """单次混合回放结果摘要。"""

    replay_state: HybridReplayState
    status: RunStatus
    replay_steps_hit: int
    fallback_triggered: bool
    generated_proposal: DistilledScriptVersion | None
    block_reason: ReplayBlockReason | None
    total_cost_rmb: Decimal


def build_attachment_meta(att: AttachmentSummary, index: int) -> dict[str, Any]:
    return {
        "index": index,
        "filename": att.filename,
        "file_format": att.file_format,
        "sha256": att.sha256,
        "row_count": att.row_count,
        "computed_total_yuan": f"{att.computed_total_yuan:.2f}" if att.computed_total_yuan is not None else None,
        "computed_quantity_total": f"{att.computed_quantity_total:.2f}" if att.computed_quantity_total is not None else None,
    }
