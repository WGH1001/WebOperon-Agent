# -*- coding: utf-8 -*-
"""W05 · 底层动作执行器、Decimal 反读与 L3 物理硬拦截不可变数据模型。"""
from __future__ import annotations

from dataclasses import dataclass, field
from decimal import Decimal
from typing import Any, Literal

from core.blind_injector import BlindInjectionResult
from core.browser_pool import DownloadedFileRecord
from core.perception_models import AXSnapshot, VisionFrame

ActionKind = Literal[
    "click",
    "fill",
    "select_option",
    "upload_file",
    "scroll",
    "wait_network_idle",
    "switch_tab",
    "extract_table",
    "pause_for_human",
]

ExecutionPhase = Literal["AUTH", "BUSINESS"]
ActionLevel = Literal["L1", "L2", "L3"]

ExecutionStatus = Literal[
    "SUCCESS",
    "PENDING_HUMAN_APPROVAL",
    "WAITING_HUMAN_TAKEOVER",
    "BLOCKED_ALLOWLIST",
    "REJECTED",
    "HIGH_RISK_VIOLATION",
    "FAILED",
]

FieldKind = Literal["decimal", "int", "text"]
ApprovalDecisionKind = Literal["APPROVE", "REJECT"]


@dataclass(frozen=True)
class FieldExpectation:
    """待从目标网页真实 DOM 反向读取并对账的单个字段期望。"""

    field_key: str
    label: str
    expected_value: str
    kind: FieldKind = "text"
    element_id: int | None = None
    selector: str = ""


@dataclass(frozen=True)
class FieldComparison:
    """单个字段的目标网页 DOM 反读核对明细（金额全程 Decimal 0.01 元，禁 float）。"""

    field_key: str
    label: str
    kind: FieldKind
    expected_value: str
    actual_value: str
    matched: bool
    diff_yuan: Decimal | None = None
    error: str = ""


@dataclass(frozen=True)
class ReconciliationReport:
    """全表单逐字段 DOM 反读对账报告与不可篡改摘要。"""

    checked_at_iso: str
    all_matched: bool
    comparisons: tuple[FieldComparison, ...]
    mismatched_fields: tuple[str, ...]
    total_diff_yuan: Decimal
    readback_digest: str


@dataclass(frozen=True)
class BrowserAction:
    """原子浏览器动作指令契约（物理锁死：不暴露任何绕过或降级安全门控字段）。"""

    action: ActionKind
    target_id: int | None = None
    value: str = ""
    option_label: str = ""
    file_path: str = ""
    scroll_dx: int = 0
    scroll_dy: int = 400
    tab_index: int | None = None
    wait_timeout_ms: int = 5000
    selector_hint: str = ""
    expected_fields: tuple[FieldExpectation, ...] = ()
    credential_id: str | None = None
    amount_yuan_hint: Decimal | None = None
    reason: str = ""


@dataclass(frozen=True)
class GateDecision:
    """底层确定性安全闸门的三级权限与人机挑战判定结果。"""

    level: ActionLevel
    requires_approval: bool
    requires_takeover: bool
    matched_rules: tuple[str, ...]
    target_element_id: int | None
    target_label: str
    phase: ExecutionPhase
    reason: str


@dataclass(frozen=True)
class ApprovalChallenge:
    """L3 挂起时签发的一次性审批挑战单（绑定发起人、DOM 指纹与对账摘要）。"""

    approval_id: str
    task_id: str
    profile_id: str
    initiator_id: str
    initiator_role: str
    action_fingerprint: str
    target_element_id: int | None
    target_label: str
    page_url: str
    dom_hash: str
    reconciliation_digest: str
    issued_at_iso: str
    expires_at_iso: str
    hmac_digest: str


@dataclass(frozen=True)
class ApprovalSignature:
    """由独立审批官签发的一次性放行/驳回数字签章。"""

    approval_id: str
    approver_id: str
    approver_role: str
    decision: ApprovalDecisionKind
    comment: str
    signed_at_iso: str
    signature_hex: str


@dataclass(frozen=True)
class L3ApprovalPacket:
    """推送至右侧「人工放行」驾驶舱的完整 L3 审批证据包。"""

    challenge: ApprovalChallenge
    gate_decision: GateDecision
    reconciliation: ReconciliationReport
    roi_frame: VisionFrame
    pending_action: BrowserAction


@dataclass(frozen=True)
class HumanTakeoverPacket:
    """命中滑块/图形验证码/扫码等挑战时推送至实时画布的人工接管挂起包。"""

    takeover_id: str
    task_id: str
    profile_id: str
    page_url: str
    dom_hash: str
    captcha_element_ids: tuple[int, ...]
    roi_frame: VisionFrame
    reason: str
    manual_requested: bool = False


@dataclass(frozen=True)
class HighRiskViolationAlert:
    """L1/L2 动作在点击后补偿监控中检出伪装高危提交时触发的安全违规告警。"""

    alert_id: str
    timestamp_iso: str
    task_id: str
    session_id: str
    profile_id: str
    action: ActionKind
    target_element_id: int | None
    target_label: str
    triggered_endpoints: tuple[str, ...]
    url_after: str
    matched_markers: tuple[str, ...]
    reason: str


@dataclass(frozen=True)
class ExecutionResult:
    """单步动作执行或挂起的结构化全量回执（供 W06 自愈与 W07 审计留痕消费）。"""

    status: ExecutionStatus
    action: ActionKind
    action_level: ActionLevel
    phase_before: ExecutionPhase
    phase_after: ExecutionPhase
    url_before: str
    url_after: str
    dom_hash_before: str
    dom_hash_after: str
    dom_changed: bool
    snapshot_after: AXSnapshot | None = None
    page_alerts: tuple[str, ...] = ()
    status_notices: tuple[str, ...] = ()
    extracted_table: tuple[tuple[str, ...], ...] = ()
    receipt_summary: dict[str, Any] = field(default_factory=dict)
    reconciliation: ReconciliationReport | None = None
    blind_injection: BlindInjectionResult | None = None
    l3_packet: L3ApprovalPacket | None = None
    takeover_packet: HumanTakeoverPacket | None = None
    violation_alert: HighRiskViolationAlert | None = None
    error_message: str = ""
    downloaded_files: tuple[DownloadedFileRecord, ...] = ()
