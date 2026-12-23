# -*- coding: utf-8 -*-
"""W08 · 多租户任务编排调度器、双人复核 L3 语义重定位重签与挂起超时席位释放引擎。"""
from __future__ import annotations

import asyncio
import base64
from contextlib import suppress
from dataclasses import replace
from datetime import UTC, datetime, timedelta
from decimal import Decimal, ROUND_HALF_UP
import inspect
import json
import logging
from pathlib import Path
import secrets
import threading
from typing import Any, Callable, Mapping, Sequence

from backend.auth_store import AuthStore
from backend.dag_scheduler import ParallelDagScheduler
from backend.live_stream import LiveStreamHub
from backend.models import (
    ApprovalDecisionResponse,
    ApprovalDetailResponse,
    ApprovalSummaryResponse,
    AuthenticatedUser,
    BackendTaskStatus,
    ScriptVersionResponse,
    TaskSummaryResponse,
)
from backend.rbac import assert_owner_or_admin
from backend.sse_bus import TaskEventBus
from backend.state_store import (
    AuditPersistenceError,
    BackendApprovalModel,
    BackendStateStore,
    BackendTaskModel,
    TaskCostLedgerModel,
    TenantAuditGateway,
    TenantIsolationViolationError,
)
from core.action_executor import ActionExecutor
from core.audit_frame_store import AuditFrameStore
from core.audit_models import AuditEventKind
from core.browser_pool import (
    AsyncBrowserPool,
    BrowserPoolExhaustedError,
    BrowserSession,
    BrowserSessionClosedError,
    ensure_no_symlink_escape,
    resolve_downloads_root,
    resolve_task_download_dir,
    validate_download_subdir,
)
from core.credential_vault import AuthorizationSpec, CredentialVault
from core.tier_controller import UNLIMITED_BUDGET_MAX_CONSECUTIVE_HEALS
from core.domain_allowlist import (
    AllowlistProfile,
    DomainAllowlistGuard,
    DomainNotAllowedError,
    FREE_BROWSE_PROFILE_ID,
    FreeBrowseGuard,
    HostRule,
)
from core.executor_models import (
    ApprovalChallenge,
    ApprovalDecisionKind,
    BrowserAction,
    FieldExpectation,
    L3ApprovalPacket,
)
from core.hybrid_replay import HybridReplayRunner
from core.llm_gateway import (
    FieldSourceKind,
    LLMCallAbortedError,
    StructuredRepairError,
    TenantLLMContext,
    VisionByokRequiredError,
)
from core.perception_models import AXNode
from core.planner_models import AgentRunState
from core.privacy_sanitizer import SecretLeakBlockedError, sanitize_text
from core.safety_gate import HumanTakeoverRequiredError, InvalidApprovalSignatureError, SafetyGateBlockedError
from core.script_models import (
    DistilledScriptVersion,
    HybridReplayState,
    TaskSourceTraceRecord,
    build_attachment_meta,
)
from core.script_store import (
    DistilledScriptStore,
    ScriptVersionConflictError,
)
from core.settings import AppSettings, TierMode
from core.task_planner import (
    AgentOrchestrator,
    SubtaskDagValidationError,
    merge_downloaded_files_into_receipt,
    validate_subtask_dag,
)
from core.trajectory_distiller import DistillationError, TrajectoryDistiller

_LOGGER = logging.getLogger(__name__)

_TERMINAL_TASK_STATUSES: frozenset[str] = frozenset(
    {
        "COMPLETED",
        "FAILED",
        "CANCELLED",
        "CIRCUIT_BROKEN",
        "TERMINATED_SECURITY",
        "ESCALATED_TO_HUMAN",
        "NEEDS_RERUN",
    }
)
_DEFERRED_TERMINAL_SSE_EVENTS: frozenset[str] = frozenset(
    {
        "task_completed",
        "circuit_broken",
        "task_failed",
    }
)
_SUSPEND_TASK_STATUSES: frozenset[str] = frozenset(
    {
        "PENDING_HUMAN_APPROVAL",
        "WAITING_HUMAN_TAKEOVER",
        "NEEDS_CLARIFICATION",
    }
)
_DEFERRED_SUSPEND_SSE_EVENTS: frozenset[str] = frozenset(
    {
        "l3_approval_required",
        "takeover_required",
        "clarification_required",
    }
)


class TaskConflictError(RuntimeError):
    """409 Conflict 业务状态冲突（挑战过期/DOM 漂移重签/需重跑等）。"""

    def __init__(
        self,
        *,
        status_code: int = 409,
        error_code: str,
        detail: str,
        extra: Mapping[str, Any] | None = None,
    ) -> None:
        self.status_code = status_code
        self.error_code = error_code
        self.detail = detail
        self.extra = dict(extra or {})
        super().__init__(f"[{error_code}] {detail}")


def _ensure_utc(dt: datetime | None) -> datetime:
    if dt is None:
        return datetime.now(UTC)
    if dt.tzinfo is None:
        return dt.replace(tzinfo=UTC)
    return dt.astimezone(UTC)


def has_effective_clarification_answers(answers: str | Mapping[str, Any]) -> bool:
    if isinstance(answers, Mapping):
        return any(str(v).strip() for v in answers.values())
    return bool(str(answers).strip())


def _deserialize_pending_action(raw: Mapping[str, Any]) -> BrowserAction:
    expected = tuple(
        FieldExpectation(
            field_key=str(item["field_key"]),
            label=str(item["label"]),
            expected_value=str(item["expected_value"]),
            kind=item.get("kind", "text"),
            element_id=item.get("element_id"),
            selector=str(item.get("selector") or ""),
        )
        for item in (raw.get("expected_fields") or ())
    )
    amt_raw = raw.get("amount_yuan_hint")
    return BrowserAction(
        action=raw["action"],
        target_id=raw.get("target_id"),
        value=str(raw.get("value") or ""),
        option_label=str(raw.get("option_label") or ""),
        file_path=str(raw.get("file_path") or ""),
        scroll_dx=int(raw.get("scroll_dx", 0)),
        scroll_dy=int(raw.get("scroll_dy", 400)),
        tab_index=raw.get("tab_index"),
        wait_timeout_ms=int(raw.get("wait_timeout_ms", 5000)),
        selector_hint=str(raw.get("selector_hint") or ""),
        expected_fields=expected,
        credential_id=raw.get("credential_id"),
        amount_yuan_hint=Decimal(str(amt_raw)) if amt_raw is not None else None,
        reason=str(raw.get("reason") or ""),
    )


def _serialize_pending_action(act: BrowserAction) -> dict[str, Any]:
    return {
        "action": act.action,
        "target_id": act.target_id,
        "value": act.value,
        "option_label": act.option_label,
        "file_path": act.file_path,
        "scroll_dx": act.scroll_dx,
        "scroll_dy": act.scroll_dy,
        "tab_index": act.tab_index,
        "wait_timeout_ms": act.wait_timeout_ms,
        "selector_hint": act.selector_hint,
        "expected_fields": [
            {
                "field_key": f.field_key,
                "label": f.label,
                "expected_value": f.expected_value,
                "kind": f.kind,
                "element_id": f.element_id,
                "selector": f.selector,
            }
            for f in act.expected_fields
        ],
        "credential_id": act.credential_id,
        "amount_yuan_hint": f"{act.amount_yuan_hint:.2f}" if act.amount_yuan_hint is not None else None,
        "reason": act.reason,
    }


def _serialize_challenge(ch: ApprovalChallenge) -> dict[str, Any]:
    return {
        "approval_id": ch.approval_id,
        "task_id": ch.task_id,
        "profile_id": ch.profile_id,
        "initiator_id": ch.initiator_id,
        "initiator_role": ch.initiator_role,
        "action_fingerprint": ch.action_fingerprint,
        "target_element_id": ch.target_element_id,
        "target_label": ch.target_label,
        "page_url": ch.page_url,
        "dom_hash": ch.dom_hash,
        "reconciliation_digest": ch.reconciliation_digest,
        "issued_at_iso": ch.issued_at_iso,
        "expires_at_iso": ch.expires_at_iso,
        "hmac_digest": ch.hmac_digest,
    }


def _serialize_reconciliation(rec: Any) -> dict[str, Any]:
    return {
        "checked_at_iso": rec.checked_at_iso,
        "all_matched": bool(rec.all_matched),
        "mismatched_fields": list(rec.mismatched_fields),
        "total_diff_yuan": f"{rec.total_diff_yuan:.2f}",
        "readback_digest": rec.readback_digest,
        "comparisons": [
            {
                "field_key": c.field_key,
                "label": c.label,
                "kind": c.kind,
                "expected_value": c.expected_value,
                "actual_value": c.actual_value,
                "matched": bool(c.matched),
                "diff_yuan": f"{c.diff_yuan:.2f}" if c.diff_yuan is not None else None,
                "error": c.error,
            }
            for c in rec.comparisons
        ],
    }


def get_tenant_budget_ceilings(tenant_row: Any | None) -> tuple[int | None, Decimal | None]:
    """提取租户全局启用态正数预算天花板；未设或设为 0（不限）时返回 None。"""
    if tenant_row is None or not bool(getattr(tenant_row, "enabled", False)):
        return None, None
    tok_ceil: int | None = None
    raw_tok = getattr(tenant_row, "default_max_total_tokens", None)
    if raw_tok is not None and int(raw_tok) > 0:
        tok_ceil = int(raw_tok)
    cost_ceil: Decimal | None = None
    raw_cost = getattr(tenant_row, "default_max_cost_rmb", None)
    if raw_cost is not None:
        dec_cost = Decimal(str(raw_cost))
        if dec_cost > Decimal("0.0000"):
            cost_ceil = dec_cost
    return tok_ceil, cost_ceil


def _model_config_row_prices(
    row: Any,
) -> tuple[Decimal | None, Decimal | None, Decimal | None, Decimal | None]:
    """W32 · 返回 (in_1m, out_1m, in_1k, out_1k)；优先 *_per_1m，历史仅 *_per_1k 时按 ×1000 派生。"""

    def _one(raw_1m: Any, raw_1k: Any) -> tuple[Decimal | None, Decimal | None]:
        s_1m = str(raw_1m).strip() if raw_1m is not None and str(raw_1m).strip() else None
        s_1k = str(raw_1k).strip() if raw_1k is not None and str(raw_1k).strip() else None
        dec_1m = Decimal(s_1m) if s_1m is not None else None
        dec_1k = Decimal(s_1k) if s_1k is not None else None
        if dec_1m is None and dec_1k is not None:
            dec_1m = dec_1k * Decimal("1000")
        if dec_1k is None and dec_1m is not None:
            dec_1k = (dec_1m / Decimal("1000")).quantize(Decimal("0.0001"), rounding=ROUND_HALF_UP)
        return dec_1m, dec_1k

    in_1m, in_1k = _one(
        getattr(row, "tenant_price_in_per_1m", None),
        getattr(row, "tenant_price_in_per_1k", None),
    )
    out_1m, out_1k = _one(
        getattr(row, "tenant_price_out_per_1m", None),
        getattr(row, "tenant_price_out_per_1k", None),
    )
    return in_1m, out_1m, in_1k, out_1k


def resolve_effective_model_snapshot(
    auth_store: AuthStore,
    *,
    tenant_id: str,
    default_tier: TierMode,
    user_id: str | None = None,
    explicit_tier: TierMode | None = None,
) -> tuple[TierMode, TenantLLMContext, dict[str, Any], dict[str, Any]]:
    """W13.5 · 合并租户全局默认与个人模型配置（单一真相源，供运行时与 API 共用）。

    安全红线：
    - 凭据原子组（model_source / custom_base_url / api_key）必须整组覆盖，严禁跨层混拼：
      个人声明 BYOK 或 custom_base_url 时只能用个人 api_key，绝不继承租户 Key；
      个人选择 CATALOG 时强制清空继承自租户的 custom_base_url 与租户 Key。
    - allow_user_byok=False 时：非 ADMIN 用户的整行个人配置不参与路由（含个人 CATALOG 与预算覆盖），
      全部回落租户全局默认；ADMIN 不受影响。
    - 租户级 require_byok_vision=True 为下限：个人配置（含 CATALOG / 缺视觉模型的 BYOK / 仅档位覆盖）
      不得把最终 require_byok_vision 置为 False。
    """
    clean_tid = tenant_id.strip()
    allow_user_byok = True
    try:
        pol = auth_store.get_tenant_policy(clean_tid)
        allow_user_byok = bool(pol.allow_user_byok)
    except KeyError:
        allow_user_byok = True

    t_row = auth_store.get_tenant_model_config(clean_tid)
    t_enabled = bool(t_row is not None and t_row.enabled)
    t_key = auth_store.decrypt_tenant_model_api_key(clean_tid) if t_enabled else None
    tenant_req_byok_vis = bool(t_enabled and t_row is not None and t_row.require_byok_vision)

    clean_uid = (user_id or "").strip() or None
    is_admin = False
    u_row = None
    if clean_uid:
        u_obj = auth_store.get_user(clean_uid)
        if u_obj is not None and u_obj.tenant_id == clean_tid:
            is_admin = u_obj.role == "ADMIN"
            u_row = auth_store.get_user_model_config(clean_tid, clean_uid)
        elif u_obj is None:
            # 轻量级单测可能未建 UserModel 仅写了个人模型配置行，此时按非 ADMIN 处理
            u_row = auth_store.get_user_model_config(clean_tid, clean_uid)

    user_byok_blocked = bool(clean_uid and (not allow_user_byok) and (not is_admin))
    user_row_active = bool(u_row is not None and u_row.enabled and (allow_user_byok or is_admin))

    # 无生效个人行：完全沿用 W12.5 租户默认路径
    if not user_row_active:
        if t_row is None:
            eff_tier: TierMode = explicit_tier or default_tier
            return (
                eff_tier,
                TenantLLMContext(
                    tenant_id=clean_tid,
                    enabled=False,
                    require_byok_vision=False,
                    config_source="TENANT_CUSTOM",
                ),
                {},
                {
                    "allow_user_byok": allow_user_byok,
                    "user_byok_blocked": user_byok_blocked,
                    "user_row_active": False,
                    "default_tier_override": None,
                },
            )
        t_p_in_1m, t_p_out_1m, t_p_in_1k, t_p_out_1k = _model_config_row_prices(t_row)
        t_raw_key = auth_store.decrypt_tenant_model_api_key(clean_tid)
        llm_ctx = TenantLLMContext(
            tenant_id=clean_tid,
            enabled=t_enabled,
            preferred_channel_env=t_row.preferred_channel_env,
            text_model=t_row.text_model,
            vision_model=t_row.vision_model,
            model_source=t_row.model_source,  # type: ignore[arg-type]
            require_byok_vision=bool(t_row.require_byok_vision),
            custom_base_url=t_row.custom_base_url,
            api_key=t_raw_key,
            tenant_price_in_per_1k=t_p_in_1k,
            tenant_price_out_per_1k=t_p_out_1k,
            tenant_price_in_per_1m=t_p_in_1m,
            tenant_price_out_per_1m=t_p_out_1m,
            config_source="TENANT_CUSTOM",
        )
        t_tier_override: TierMode | None = t_row.default_tier if (t_enabled and t_row.default_tier) else None  # type: ignore[assignment]
        eff_tier = explicit_tier or t_tier_override or default_tier
        budget_ov: dict[str, Any] = {}
        if t_enabled:
            if t_row.default_max_steps is not None:
                budget_ov["default_max_steps"] = t_row.default_max_steps
            if t_row.default_max_vision_calls is not None:
                budget_ov["default_max_vision_calls"] = t_row.default_max_vision_calls
            if getattr(t_row, "default_max_total_tokens", None) is not None:
                budget_ov["default_max_total_tokens"] = int(t_row.default_max_total_tokens)
            if t_row.default_max_cost_rmb is not None:
                budget_ov["default_max_cost_rmb"] = Decimal(t_row.default_max_cost_rmb)
        return (
            eff_tier,
            llm_ctx,
            budget_ov,
            {
                "allow_user_byok": allow_user_byok,
                "user_byok_blocked": user_byok_blocked,
                "user_row_active": False,
                "default_tier_override": t_tier_override,
            },
        )

    assert u_row is not None and clean_uid is not None
    u_key = auth_store.decrypt_user_model_api_key(clean_tid, clean_uid)
    field_sources: dict[str, FieldSourceKind] = {}

    # 1) 平台内置通道环境
    if u_row.preferred_channel_env:
        eff_pref_env: str | None = u_row.preferred_channel_env
        field_sources["channel_env"] = "USER_CUSTOM"
    elif t_enabled and t_row is not None and t_row.preferred_channel_env:
        eff_pref_env = t_row.preferred_channel_env
        field_sources["channel_env"] = "TENANT_CUSTOM"
    else:
        eff_pref_env = None

    # 2) 凭据原子组：model_source / custom_base_url / api_key 整组覆盖，严禁跨层混拼
    u_url = (u_row.custom_base_url or "").strip() or None
    user_is_byok = (u_row.model_source == "BYOK") or bool(u_url)
    user_is_catalog = (u_row.model_source == "CATALOG") and (not u_url)

    eff_model_source: str | None = None
    eff_custom_base_url: str | None = None
    eff_api_key: str | None = None
    eff_p_in_1m: Decimal | None = None
    eff_p_out_1m: Decimal | None = None
    eff_p_in_1k: Decimal | None = None
    eff_p_out_1k: Decimal | None = None
    eff_req_byok_vis: bool = False
    eff_text_model: str | None = None
    eff_vision_model: str | None = None

    if user_is_byok:
        # 个人 BYOK 凭据组完全隔离：严禁继承租户 api_key、custom_base_url 或租户端点单价
        eff_model_source = "BYOK"
        eff_custom_base_url = u_url
        eff_api_key = u_key
        eff_p_in_1m, eff_p_out_1m, eff_p_in_1k, eff_p_out_1k = _model_config_row_prices(u_row)
        eff_req_byok_vis = tenant_req_byok_vis or bool(u_row.require_byok_vision)
        field_sources["custom_base_url"] = "USER_CUSTOM"
        if u_row.text_model:
            eff_text_model = u_row.text_model
            field_sources["text_model"] = "USER_CUSTOM"
        if u_row.vision_model:
            eff_vision_model = u_row.vision_model
            field_sources["vision_model"] = "USER_CUSTOM"
    elif user_is_catalog:
        # 个人选择 CATALOG：强制清空继承自租户的 custom_base_url 与租户 api_key
        eff_model_source = "CATALOG"
        eff_custom_base_url = None
        eff_api_key = None
        eff_p_in_1m = None
        eff_p_out_1m = None
        eff_p_in_1k = None
        eff_p_out_1k = None
        eff_req_byok_vis = tenant_req_byok_vis or bool(u_row.require_byok_vision)
        tenant_is_catalog = bool(
            t_enabled and t_row is not None and (t_row.model_source or "CATALOG") == "CATALOG" and not t_row.custom_base_url
        )
        if u_row.text_model:
            eff_text_model = u_row.text_model
            field_sources["text_model"] = "USER_CUSTOM"
        elif tenant_is_catalog and t_row is not None and t_row.text_model:
            eff_text_model = t_row.text_model
            field_sources["text_model"] = "TENANT_CUSTOM"
        if u_row.vision_model:
            eff_vision_model = u_row.vision_model
            field_sources["vision_model"] = "USER_CUSTOM"
        elif tenant_is_catalog and t_row is not None and t_row.vision_model:
            eff_vision_model = t_row.vision_model
            field_sources["vision_model"] = "TENANT_CUSTOM"
    else:
        # 个人未声明凭据组（例如仅覆盖档位/预算/通道）：凭据原子组整组继承租户默认
        eff_req_byok_vis = tenant_req_byok_vis or bool(u_row.require_byok_vision)
        if t_enabled and t_row is not None:
            eff_model_source = t_row.model_source
            eff_custom_base_url = t_row.custom_base_url
            eff_api_key = t_key
            eff_p_in_1m, eff_p_out_1m, eff_p_in_1k, eff_p_out_1k = _model_config_row_prices(t_row)
            if eff_custom_base_url:
                field_sources["custom_base_url"] = "TENANT_CUSTOM"
        else:
            eff_model_source = "CATALOG" if (u_row.text_model or u_row.vision_model) else None
        if u_row.text_model:
            eff_text_model = u_row.text_model
            field_sources["text_model"] = "USER_CUSTOM"
        elif t_enabled and t_row is not None and t_row.text_model:
            eff_text_model = t_row.text_model
            field_sources["text_model"] = "TENANT_CUSTOM"
        if u_row.vision_model:
            eff_vision_model = u_row.vision_model
            field_sources["vision_model"] = "USER_CUSTOM"
        elif t_enabled and t_row is not None and t_row.vision_model:
            eff_vision_model = t_row.vision_model
            field_sources["vision_model"] = "TENANT_CUSTOM"

    # 解析层防御性二次隔离兜底
    if eff_model_source == "CATALOG":
        eff_custom_base_url = None
        eff_api_key = None
    if u_url is not None:
        eff_api_key = u_key

    # 3) 默认档位与预算封顶（逐字段个人覆盖租户）
    merged_tier_override: TierMode | None = None
    if u_row.default_tier:
        merged_tier_override = u_row.default_tier  # type: ignore[assignment]
        field_sources["default_tier"] = "USER_CUSTOM"
    elif t_enabled and t_row is not None and t_row.default_tier:
        merged_tier_override = t_row.default_tier  # type: ignore[assignment]
        field_sources["default_tier"] = "TENANT_CUSTOM"

    budget_ov = {}
    if u_row.default_max_steps is not None:
        budget_ov["default_max_steps"] = u_row.default_max_steps
        field_sources["default_max_steps"] = "USER_CUSTOM"
    elif t_enabled and t_row is not None and t_row.default_max_steps is not None:
        budget_ov["default_max_steps"] = t_row.default_max_steps
        field_sources["default_max_steps"] = "TENANT_CUSTOM"

    if u_row.default_max_vision_calls is not None:
        budget_ov["default_max_vision_calls"] = u_row.default_max_vision_calls
        field_sources["default_max_vision_calls"] = "USER_CUSTOM"
    elif t_enabled and t_row is not None and t_row.default_max_vision_calls is not None:
        budget_ov["default_max_vision_calls"] = t_row.default_max_vision_calls
        field_sources["default_max_vision_calls"] = "TENANT_CUSTOM"

    t_tok_ceil, t_cost_ceil = get_tenant_budget_ceilings(t_row)
    u_raw_tok = getattr(u_row, "default_max_total_tokens", None)
    if u_raw_tok is not None:
        u_tok = int(u_raw_tok)
        if (not is_admin) and t_tok_ceil is not None and (u_tok == 0 or u_tok > t_tok_ceil):
            budget_ov["default_max_total_tokens"] = t_tok_ceil
            field_sources["default_max_total_tokens"] = "TENANT_CUSTOM"
        else:
            budget_ov["default_max_total_tokens"] = u_tok
            field_sources["default_max_total_tokens"] = "USER_CUSTOM"
    elif t_enabled and t_row is not None and getattr(t_row, "default_max_total_tokens", None) is not None:
        budget_ov["default_max_total_tokens"] = int(t_row.default_max_total_tokens)
        field_sources["default_max_total_tokens"] = "TENANT_CUSTOM"

    if u_row.default_max_cost_rmb is not None:
        u_cost = Decimal(str(u_row.default_max_cost_rmb))
        if (not is_admin) and t_cost_ceil is not None and (u_cost == Decimal("0.0000") or u_cost > t_cost_ceil):
            budget_ov["default_max_cost_rmb"] = t_cost_ceil
            field_sources["default_max_cost_rmb"] = "TENANT_CUSTOM"
        else:
            budget_ov["default_max_cost_rmb"] = u_cost
            field_sources["default_max_cost_rmb"] = "USER_CUSTOM"
    elif t_enabled and t_row is not None and t_row.default_max_cost_rmb is not None:
        budget_ov["default_max_cost_rmb"] = Decimal(str(t_row.default_max_cost_rmb))
        field_sources["default_max_cost_rmb"] = "TENANT_CUSTOM"

    eff_tier = explicit_tier or merged_tier_override or default_tier
    llm_ctx = TenantLLMContext(
        tenant_id=clean_tid,
        enabled=True,
        preferred_channel_env=eff_pref_env,
        text_model=eff_text_model,
        vision_model=eff_vision_model,
        model_source=eff_model_source,  # type: ignore[arg-type]
        require_byok_vision=eff_req_byok_vis,
        custom_base_url=eff_custom_base_url,
        api_key=eff_api_key,
        tenant_price_in_per_1k=eff_p_in_1k,
        tenant_price_out_per_1k=eff_p_out_1k,
        tenant_price_in_per_1m=eff_p_in_1m,
        tenant_price_out_per_1m=eff_p_out_1m,
        config_source="USER_CUSTOM",
        field_source_overrides=field_sources,
    )
    return (
        eff_tier,
        llm_ctx,
        budget_ov,
        {
            "allow_user_byok": allow_user_byok,
            "user_byok_blocked": user_byok_blocked,
            "user_row_active": True,
            "default_tier_override": merged_tier_override,
        },
    )


def to_task_summary(
    row: BackendTaskModel,
    *,
    cost_ledger: TaskCostLedgerModel | None = None,
) -> TaskSummaryResponse:
    return TaskSummaryResponse(
        task_id=row.task_id,
        tenant_id=row.tenant_id,
        initiator_id=row.initiator_id,
        initiator_role=row.initiator_role,
        profile_id=row.profile_id,
        credential_id=row.credential_id,
        tier=row.tier,  # type: ignore[arg-type]
        instruction=row.instruction,
        category_code=getattr(row, "category_code", None),
        status=row.status,  # type: ignore[arg-type]
        circuit_break_reason=row.circuit_break_reason,
        steps_used=row.steps_used,
        vision_calls_used=row.vision_calls_used,
        total_tokens=int(getattr(row, "total_tokens", 0) or 0),
        total_cost_rmb=row.total_cost_rmb,
        receipt_summary=json.loads(row.receipt_summary_json or "{}"),
        error_message=row.error_message,
        security_reason=row.security_reason,
        pending_approval_id=row.pending_approval_id,
        clarification_questions=json.loads(row.clarification_questions_json or "[]"),
        created_at_iso=row.created_at_iso,
        updated_at_iso=row.updated_at_iso,
        model_source=(cost_ledger.model_source if cost_ledger is not None else None),  # type: ignore[arg-type]
        tenant_cost_rmb=(cost_ledger.tenant_cost_rmb if cost_ledger is not None else None),
        tenant_cost_status=(cost_ledger.tenant_cost_status if cost_ledger is not None else None),  # type: ignore[arg-type]
        orchestration_mode=str(getattr(row, "orchestration_mode", "SINGLE") or "SINGLE"),  # type: ignore[arg-type]
        parent_task_id=getattr(row, "parent_task_id", None),
        subtask_key=getattr(row, "subtask_key", None),
        depends_on=json.loads(getattr(row, "depends_on_json", "[]") or "[]"),
    )


def to_approval_summary(row: BackendApprovalModel) -> ApprovalSummaryResponse:
    return ApprovalSummaryResponse(
        approval_id=row.approval_id,
        task_id=row.task_id,
        tenant_id=row.tenant_id,
        profile_id=row.profile_id,
        initiator_id=row.initiator_id,
        status=row.status,  # type: ignore[arg-type]
        dual_review_required=bool(row.dual_review_required),
        approval_stage=row.approval_stage,  # type: ignore[arg-type]
        first_approver_id=row.first_approver_id,
        second_approver_id=row.second_approver_id,
        target_label=row.target_label,
        page_url=row.page_url,
        reissued_from=row.reissued_from,
        created_at_iso=row.created_at_iso,
        expires_at_iso=row.expires_at_iso,
    )


def to_approval_detail(row: BackendApprovalModel) -> ApprovalDetailResponse:
    base = to_approval_summary(row)
    return ApprovalDetailResponse(
        **base.model_dump(),
        reconciliation=json.loads(row.reconciliation_json or "{}"),
        roi_image_base64=row.roi_image_base64,
        pending_action=json.loads(row.pending_action_json or "{}"),
        challenge=json.loads(row.challenge_json or "{}"),
    )


class BackendTaskManager:
    """串联 M1 执行内核与多租户调度、SSE/WS 推送、双人复核、DOM 漂移重签与超时释放。"""

    def __init__(
        self,
        *,
        settings: AppSettings,
        auth_store: AuthStore,
        state_store: BackendStateStore,
        audit_gateway: TenantAuditGateway,
        sse_bus: TaskEventBus,
        live_hub: LiveStreamHub,
        browser_pool: AsyncBrowserPool,
        vault: CredentialVault,
        executor: ActionExecutor,
        orchestrator: AgentOrchestrator,
        frame_store: AuditFrameStore,
        script_store: DistilledScriptStore | None = None,
        replay_runner: HybridReplayRunner | None = None,
        distiller: TrajectoryDistiller | None = None,
    ) -> None:
        self.settings = settings
        self.auth_store = auth_store
        self.state_store = state_store
        self.audit_gateway = audit_gateway
        self.sse_bus = sse_bus
        self.live_hub = live_hub
        self.browser_pool = browser_pool
        self.vault = vault
        self.executor = executor
        self.orchestrator = orchestrator
        self.frame_store = frame_store
        self.script_store = script_store or DistilledScriptStore(settings=settings)
        self.distiller = distiller or TrajectoryDistiller()
        self.replay_runner = replay_runner or HybridReplayRunner(
            action_executor=executor,
            orchestrator=orchestrator,
            script_store=self.script_store,
            attachment_parser=getattr(orchestrator, "attachment_parser", None),
            vault=vault,
        )

        self._lock = threading.Lock()
        self._sessions_by_task: dict[str, BrowserSession] = {}
        self._run_states_by_task: dict[str, AgentRunState] = {}
        self._replay_states_by_task: dict[str, HybridReplayState] = {}
        self._origin_script_by_task: dict[str, tuple[str, int]] = {}
        self._authorizations_by_task: dict[str, AuthorizationSpec | None] = {}
        self._llm_contexts_by_task: dict[str, TenantLLMContext] = {}
        self._budget_overrides_by_task: dict[str, dict[str, Any]] = {}
        self._download_subdir_by_task: dict[str, str] = {}
        self._emitted_download_ids_by_task: dict[str, set[str]] = {}
        self._bg_tasks: dict[str, asyncio.Task[Any]] = {}
        self._task_async_locks: dict[str, asyncio.Lock] = {}
        self._reaper_task: asyncio.Task[None] | None = None
        self._stopping = False
        self._batch_terminal_callback: Callable[..., Any] | None = None
        self._batch_park_l3_tasks: set[str] = set()
        self._allowlist_guards_by_task: dict[str, DomainAllowlistGuard] = {}
        self.browser_pool.set_guard_resolver(self._resolve_task_allowlist_guard)
        self._batch_is_batch_tasks: set[str] = set()
        self._batch_now_local_by_task: dict[str, datetime | None] = {}
        self._mem_status_by_task: dict[str, tuple[str, str]] = {}
        self._deferred_terminal_sse_by_task: dict[str, list[tuple[str, dict[str, Any]]]] = {}
        self._deferred_suspend_sse_by_task: dict[str, list[tuple[str, dict[str, Any]]]] = {}
        self._cancel_requested_tasks: set[str] = set()
        self._protected_upload_roots: set[str] = set()
        self.dag_scheduler = ParallelDagScheduler(self)

    def is_cancel_requested(self, task_id: str) -> bool:
        with self._lock:
            return task_id in self._cancel_requested_tasks

    def mark_upload_root_protected(self, upload_root: Path | str | None) -> None:
        if upload_root is None:
            return
        with self._lock:
            self._protected_upload_roots.add(str(Path(upload_root).resolve()))

    def is_upload_root_protected(self, upload_root: Path | str | None) -> bool:
        if upload_root is None:
            return False
        with self._lock:
            return str(Path(upload_root).resolve()) in self._protected_upload_roots

    def _to_task_summary(
        self,
        row: BackendTaskModel,
        *,
        cost_ledger: TaskCostLedgerModel | None = None,
    ) -> TaskSummaryResponse:
        ledger = cost_ledger
        if ledger is None:
            with suppress(Exception):
                ledger = self.state_store.get_task_cost_ledger(row.task_id)
        return to_task_summary(row, cost_ledger=ledger)

    def _update_task_and_sync_takeover(self, task_id: str, **kwargs: Any) -> BackendTaskModel:
        """先持久化任务状态，再于短锁 self._lock 中同步状态缓存并清理终态人工接管登记。"""
        updated = self.state_store.update_task(task_id, **kwargs)
        if "status" in kwargs:
            with self._lock:
                self._mem_status_by_task[task_id] = (updated.status, updated.updated_at_iso)
                if updated.status in _TERMINAL_TASK_STATUSES:
                    self.orchestrator.clear_manual_takeover(task_id)
            if (
                str(getattr(updated, "orchestration_mode", "SINGLE") or "SINGLE") == "CHILD_SUBTASK"
                and getattr(updated, "parent_task_id", None)
            ):
                with suppress(Exception):
                    self.dag_scheduler.on_subtask_status_changed(updated)
        return updated

    def _notify_users_best_effort(
        self,
        *,
        tenant_id: str,
        user_ids: Sequence[str],
        category: str,
        title: str,
        content: str,
        related_type: str = "task",
        related_id: str | None = None,
        forbidden_secrets: Sequence[str] = (),
        now: datetime | None = None,
    ) -> None:
        def _scrub(raw: str) -> str:
            text = str(raw or "")
            for sec in forbidden_secrets:
                if sec:
                    text = text.replace(sec, "***")
            try:
                sanitized, _ = sanitize_text(text, forbidden_secrets=forbidden_secrets)
                return sanitized
            except SecretLeakBlockedError:
                sanitized, _ = sanitize_text(text, forbidden_secrets=())
                return sanitized

        clean_title = _scrub(title)[:160]
        clean_content = _scrub(content)
        with suppress(Exception):
            self.state_store.create_notifications_bulk(
                tenant_id=tenant_id,
                user_ids=user_ids,
                category=category,
                title=clean_title,
                content=clean_content,
                related_type=related_type,
                related_id=related_id,
                now=now,
            )

    def _eligible_approver_user_ids(
        self,
        *,
        tenant_id: str,
        initiator_id: str,
        dual_review_required: bool,
        exclude_user_ids: Sequence[str] = (),
    ) -> list[str]:
        excluded = {str(uid).strip() for uid in exclude_user_ids if str(uid).strip()}
        with suppress(Exception):
            pol = self.auth_store.get_tenant_policy(tenant_id)
            if bool(getattr(pol, "strict_admin_approval", False)) or dual_review_required:
                excluded.add(str(initiator_id).strip())
            rows = self.auth_store.list_users(tenant_id, active=True)
            return [r.user_id for r in rows if r.user_id not in excluded]
        return []

    def _notify_task_state_event(
        self,
        *,
        tenant_id: str,
        user_id: str,
        task_id: str,
        status_val: str,
        error_message: str = "",
        security_reason: str = "",
        forbidden_secrets: Sequence[str] = (),
        now: datetime | None = None,
    ) -> None:
        title_map = {
            "COMPLETED": "任务已完成",
            "FAILED": "任务执行失败",
            "CIRCUIT_BROKEN": "任务已保护性中止",
            "TERMINATED_SECURITY": "任务已保护性中止",
            "ESCALATED_TO_HUMAN": "任务已转人工核查",
            "NEEDS_CLARIFICATION": "任务待补充信息",
            "WAITING_HUMAN_TAKEOVER": "需人工接管验证",
        }
        title = title_map.get(status_val)
        if not title:
            return
        if status_val == "COMPLETED":
            content = f"任务 {task_id} 已执行完成。"
        elif status_val == "NEEDS_CLARIFICATION":
            content = f"任务 {task_id} 需要您补充说明后继续执行。"
        elif status_val == "WAITING_HUMAN_TAKEOVER":
            content = f"任务 {task_id} 遇到人工核验或验证码画面，请及时接管完成。"
        else:
            detail = (security_reason or error_message or "").strip()[:240]
            content = f"任务 {task_id} 状态为 {status_val}" + (f"：{detail}" if detail else "。")
        self._notify_users_best_effort(
            tenant_id=tenant_id,
            user_ids=[user_id],
            category="task",
            title=title,
            content=content,
            related_type="task",
            related_id=task_id,
            forbidden_secrets=forbidden_secrets,
            now=now,
        )

    def set_batch_terminal_callback(self, cb: Callable[..., Any] | None) -> None:
        self._batch_terminal_callback = cb

    async def _notify_dag_subtask_terminal(
        self,
        *,
        task_id: str,
        event: str,
        approval_id: str | None = None,
        error_code: str = "",
        error_message: str = "",
        now: datetime | None = None,
    ) -> None:
        """W30 · lock-free 子任务终局/挂起通知钩子（绝不获取异步任务锁）。"""
        _ = now
        try:
            self.dag_scheduler.on_subtask_terminal(
                task_id=task_id,
                event=event,
                approval_id=approval_id,
                error_code=error_code,
                error_message=error_message,
            )
        except Exception as exc:
            _LOGGER.warning("DAG subtask terminal callback failed on task %s (%s): %s", task_id, event, exc)

    async def _notify_batch_terminal(
        self,
        *,
        task_id: str,
        event: str,
        approval_id: str | None = None,
        error_code: str = "",
        error_message: str = "",
        is_offpeak_routed: bool = False,
        now: datetime | None = None,
    ) -> None:
        cb = self._batch_terminal_callback
        if cb is not None:
            try:
                res = cb(
                    task_id=task_id,
                    event=event,
                    approval_id=approval_id,
                    error_code=error_code,
                    error_message=error_message,
                    is_offpeak_routed=is_offpeak_routed,
                    now=now,
                )
                if inspect.isawaitable(res):
                    await res
            except Exception as exc:
                _LOGGER.warning("Batch terminal callback failed on task %s (%s): %s", task_id, event, exc)
        await self._notify_dag_subtask_terminal(
            task_id=task_id,
            event=event,
            approval_id=approval_id,
            error_code=error_code,
            error_message=error_message,
            now=now,
        )

    def get_task_lock(self, task_id: str) -> asyncio.Lock:
        with self._lock:
            lk = self._task_async_locks.get(task_id)
            if lk is None:
                lk = asyncio.Lock()
                self._task_async_locks[task_id] = lk
            return lk

    def get_forbidden_secrets_for_task(self, task_id: str) -> tuple[str, ...]:
        task = self.state_store.get_task(task_id)
        if task is None:
            return ()
        return self._forbidden_secrets_for(
            task.credential_id,
            tenant_id=task.tenant_id,
            user_id=task.initiator_id,
        )

    def get_session(self, task_id: str) -> BrowserSession | None:
        with self._lock:
            return self._sessions_by_task.get(task_id)

    def get_run_state(self, task_id: str) -> AgentRunState | None:
        with self._lock:
            return self._run_states_by_task.get(task_id)

    async def start_reaper(self) -> None:
        if self._reaper_task is not None and not self._reaper_task.done():
            return
        self._stopping = False

        async def _loop() -> None:
            while not self._stopping:
                try:
                    await self.reap_expired_suspended_tasks()
                except Exception as exc:
                    _LOGGER.warning("Suspended task reaper tick error: %s", exc)
                await asyncio.sleep(float(self.settings.suspended_reap_interval_sec))

        self._reaper_task = asyncio.create_task(_loop(), name="backend-suspended-reaper")

    async def stop(self) -> None:
        self._stopping = True
        if self._reaper_task is not None:
            self._reaper_task.cancel()
            with suppress(asyncio.CancelledError):
                await self._reaper_task
            self._reaper_task = None

        await self.dag_scheduler.stop_all()

        with self._lock:
            bg_list = list(self._bg_tasks.values())
            bg_task_ids = list(self._bg_tasks.keys())
            task_ids = list(self._sessions_by_task.keys())
        for tid in set(bg_task_ids) | set(task_ids):
            self.orchestrator.abort_task_llm(tid)
        for t in bg_list:
            t.cancel()
            with suppress(asyncio.CancelledError):
                await t
        for tid in task_ids:
            await self._release_task_session(tid)

    def register_tenant_authorization(
        self,
        *,
        tenant_id: str,
        authorization_id: str,
        grantor_name: str,
        grantee_role: str = "USER",
        allowlist_profile_id: str,
        allowed_actions: Sequence[str] = ("login", "declare"),
        max_single_amount_yuan: Decimal | str | None = None,
        valid_from: datetime,
        valid_until: datetime,
        now: datetime | None = None,
    ) -> AuthorizationSpec:
        """在 Vault 注册授权并将严格归属绑定至租户映射与后台投影表。"""
        spec = self.vault.register_authorization(
            authorization_id=authorization_id,
            grantor_name=grantor_name,
            grantee_role=grantee_role,
            allowlist_profile_id=allowlist_profile_id,
            valid_from=valid_from,
            valid_until=valid_until,
            allowed_actions=allowed_actions,
            max_single_amount_yuan=max_single_amount_yuan,
            now=now,
        )
        self.state_store.bind_vault_resource(
            resource_type="authorization",
            resource_id=spec.authorization_id,
            tenant_id=tenant_id,
            now=now,
        )
        self.state_store.save_authorization_projection(tenant_id, spec)
        return spec

    def register_tenant_credential(
        self,
        *,
        tenant_id: str,
        credential_id: str,
        display_name: str,
        allowlist_profile_id: str,
        authorization_id: str,
        login_url_pattern: str,
        username: str,
        password: str,
        extra_fields: Mapping[str, str] | None = None,
        allowed_roles: Sequence[str] = ("USER", "ADMIN"),
        actor_role: str = "ADMIN",
        now: datetime | None = None,
    ) -> Any:
        """核验授权归属本租户后在 Vault 落盘凭证并绑定租户映射（绝不回显明文）。"""
        auth_owner = self.state_store.get_resource_tenant("authorization", authorization_id)
        if auth_owner != tenant_id:
            raise TenantIsolationViolationError(
                f"授权 {authorization_id!r} 不属于租户 {tenant_id!r}，拒绝绑定凭证"
            )
        summary = self.vault.store_credential(
            credential_id=credential_id,
            display_name=display_name,
            allowlist_profile_id=allowlist_profile_id,
            authorization_id=authorization_id,
            login_url_pattern=login_url_pattern,
            username=username,
            password=password,
            extra_fields=extra_fields,
            allowed_roles=allowed_roles,
            actor_role=actor_role,
            task_id=f"admin-{tenant_id}",
        )
        self.state_store.bind_vault_resource(
            resource_type="credential",
            resource_id=summary.credential_id,
            tenant_id=tenant_id,
            now=now,
        )
        return summary

    def _forbidden_secrets_for(
        self,
        credential_id: str | None,
        *,
        tenant_id: str | None = None,
        user_id: str | None = None,
    ) -> tuple[str, ...]:
        secrets_out: list[str] = []
        if credential_id:
            with suppress(Exception):
                secrets_out.extend(self.vault.get_forbidden_secrets(credential_id))
        if tenant_id:
            with suppress(Exception):
                byok_key = self.auth_store.decrypt_tenant_model_api_key(tenant_id)
                if byok_key:
                    secrets_out.append(byok_key)
            if user_id:
                with suppress(Exception):
                    user_byok_key = self.auth_store.decrypt_user_model_api_key(tenant_id, user_id)
                    if user_byok_key:
                        secrets_out.append(user_byok_key)
        return tuple(dict.fromkeys(str(s) for s in secrets_out if s))

    def _build_tenant_llm_snapshot(
        self,
        tenant_id: str,
        *,
        user_id: str | None = None,
        explicit_tier: TierMode | None = None,
    ) -> tuple[TierMode, TenantLLMContext, dict[str, Any]]:
        eff_tier, llm_ctx, budget_ov, _ = resolve_effective_model_snapshot(
            self.auth_store,
            tenant_id=tenant_id,
            default_tier=self.settings.default_tier,
            user_id=user_id,
            explicit_tier=explicit_tier,
        )
        return eff_tier, llm_ctx, budget_ov

    def _is_dual_review_required(self, tenant_id: str, state: AgentRunState) -> bool:
        pol = self.auth_store.get_tenant_policy(tenant_id)
        if pol.dual_review_enabled:
            return True
        if not pol.dual_review_amount_threshold_yuan:
            return False
        threshold = Decimal(pol.dual_review_amount_threshold_yuan)
        for att in state.attachments:
            if att.computed_total_yuan is not None and att.computed_total_yuan >= threshold:
                return True
        for exp in state.expected_fields:
            if exp.kind == "decimal":
                with suppress(Exception):
                    if Decimal(exp.expected_value) >= threshold:
                        return True
        if state.pending_l3_packet is not None:
            for comp in state.pending_l3_packet.reconciliation.comparisons:
                if comp.kind == "decimal":
                    for candidate in (comp.actual_value, comp.expected_value):
                        with suppress(Exception):
                            if Decimal(candidate) >= threshold:
                                return True
        return False

    @staticmethod
    def _host_rules_from_json(raw: str) -> tuple[HostRule, ...]:
        try:
            data = json.loads(raw or "[]")
        except (json.JSONDecodeError, TypeError):
            return ()
        rules: list[HostRule] = []
        for item in data if isinstance(data, list) else ():
            if not isinstance(item, dict):
                continue
            try:
                rules.append(
                    HostRule(
                        pattern=str(item.get("pattern") or "").strip().lower().rstrip("."),
                        ports=tuple(int(p) for p in (item.get("ports") or ())),
                        allow_any_port=bool(item.get("allow_any_port", False)),
                        schemes=tuple(str(s).strip().lower() for s in (item.get("schemes") or ("http", "https"))),
                    )
                )
            except (TypeError, ValueError):
                continue
        return tuple(rules)

    def _allowlist_profile_from_row(self, row: Any) -> AllowlistProfile:
        return AllowlistProfile(
            profile_id=str(row.profile_id),
            name=str(row.name),
            track=str(row.track),  # type: ignore[arg-type]
            enabled=bool(row.enabled),
            authorization_id=str(row.authorization_id),
            valid_until=_ensure_utc(datetime.fromisoformat(str(row.valid_until))),
            allowed_hosts=self._host_rules_from_json(str(row.allowed_hosts_json)),
            auth_redirect_hosts=self._host_rules_from_json(str(row.auth_redirect_hosts_json)),
            path_prefixes=tuple(str(x) for x in (json.loads(row.path_prefixes_json or '["/"]') or ("/",))),
            default_start_url=str(getattr(row, "default_start_url", "") or "").strip(),
        )

    def _builtin_allowlist_ids(self) -> set[str]:
        return {p.profile_id for p in self.browser_pool.allowlist_guard.list_profiles()}

    def build_tenant_allowlist_guard(
        self,
        tenant_id: str,
        *,
        include_disabled: bool = False,
        now: datetime | None = None,
    ) -> DomainAllowlistGuard:
        """合并全局内置模板与本租户模板；内置模板优先，租户模板 ID 不得覆盖内置。"""
        now_dt = _ensure_utc(now)
        merged: dict[str, AllowlistProfile] = {
            p.profile_id: p for p in self.browser_pool.allowlist_guard.list_profiles()
        }
        for row in self.state_store.list_allowlist_profiles(tenant_id, include_disabled=True):
            if row.profile_id in merged:
                continue
            profile = self._allowlist_profile_from_row(row)
            if not include_disabled:
                if not profile.enabled or _ensure_utc(profile.valid_until) <= now_dt:
                    continue
            merged[profile.profile_id] = profile
        return DomainAllowlistGuard(profiles=tuple(merged.values()))

    def is_strict_allowlist_mode(self, tenant_id: str) -> bool:
        """读取租户是否启用严格白名单模式；租户不存在时默认严格模式（Fail-Closed）。"""
        row = self.auth_store.get_tenant_or_none(tenant_id)
        if row is None:
            return True
        val = getattr(row, "strict_allowlist_mode", True)
        return True if val is None else bool(val)

    def is_free_browse_allow_private_ip(self, tenant_id: str) -> bool:
        """读取租户级自由访问允许内网/局域网地址开关（None 继承 env FREE_BROWSE_ALLOW_PRIVATE_IP）。"""
        val = None
        try:
            pol = self.auth_store.get_tenant_policy(tenant_id)
            val = getattr(pol, "free_browse_allow_private_ip", None)
        except Exception:
            val = None
        if val is None:
            return bool(self.settings.free_browse_allow_private_ip)
        return bool(val)

    def build_free_browse_guard(self, tenant_id: str | None = None) -> FreeBrowseGuard:
        """构造尊重租户覆盖值或环境变量 FREE_BROWSE_ALLOW_PRIVATE_IP 的自由访问域门禁实例。"""
        allow_private = (
            self.is_free_browse_allow_private_ip(tenant_id)
            if tenant_id
            else bool(self.settings.free_browse_allow_private_ip)
        )
        return FreeBrowseGuard(allow_private_ip=allow_private)

    def resolve_allowlist_guard(self, tenant_id: str, profile_id: str) -> DomainAllowlistGuard:
        """唯一解析入口：自由访问校验严格模式开关，内置模板走全局 guard，租户模板走本租户快照 guard。"""
        if profile_id == FREE_BROWSE_PROFILE_ID:
            if self.is_strict_allowlist_mode(tenant_id):
                raise TaskConflictError(
                    status_code=403,
                    error_code="FREE_BROWSE_DISABLED",
                    detail="当前企业已开启严格白名单模式，禁止自由访问未配置网站",
                )
            return self.build_free_browse_guard(tenant_id)
        if profile_id in self._builtin_allowlist_ids():
            return self.browser_pool.allowlist_guard
        row = self.state_store.get_allowlist_profile(tenant_id, profile_id)
        if row is None:
            raise KeyError(f"Unknown domain allowlist profile: {profile_id!r}")
        return self.build_tenant_allowlist_guard(tenant_id, include_disabled=True)

    def list_allowlist_profiles_for_tenant(self, tenant_id: str) -> list[dict[str, Any]]:
        out: list[dict[str, Any]] = []
        for p in self.browser_pool.allowlist_guard.list_profiles():
            out.append(
                {
                    "profile_id": p.profile_id,
                    "name": p.name,
                    "track": p.track,
                    "enabled": p.enabled,
                    "authorization_id": p.authorization_id,
                    "valid_until": p.valid_until.isoformat(),
                    "path_prefixes": list(p.path_prefixes),
                    "allowed_hosts": [
                        {
                            "pattern": r.pattern,
                            "ports": list(r.ports),
                            "allow_any_port": r.allow_any_port,
                            "schemes": list(r.schemes),
                        }
                        for r in p.allowed_hosts
                    ],
                    "auth_redirect_hosts": [
                        {
                            "pattern": r.pattern,
                            "ports": list(r.ports),
                            "allow_any_port": r.allow_any_port,
                            "schemes": list(r.schemes),
                        }
                        for r in p.auth_redirect_hosts
                    ],
                    "source": "builtin",
                    "editable": False,
                    "tenant_id": None,
                    "default_start_url": p.default_start_url,
                }
            )
        for row in self.state_store.list_allowlist_profiles(tenant_id, include_disabled=True):
            p = self._allowlist_profile_from_row(row)
            out.append(
                {
                    "profile_id": p.profile_id,
                    "name": p.name,
                    "track": p.track,
                    "enabled": p.enabled,
                    "authorization_id": p.authorization_id,
                    "valid_until": p.valid_until.isoformat(),
                    "path_prefixes": list(p.path_prefixes),
                    "allowed_hosts": [
                        {
                            "pattern": r.pattern,
                            "ports": list(r.ports),
                            "allow_any_port": r.allow_any_port,
                            "schemes": list(r.schemes),
                        }
                        for r in p.allowed_hosts
                    ],
                    "auth_redirect_hosts": [
                        {
                            "pattern": r.pattern,
                            "ports": list(r.ports),
                            "allow_any_port": r.allow_any_port,
                            "schemes": list(r.schemes),
                        }
                        for r in p.auth_redirect_hosts
                    ],
                    "source": "tenant",
                    "editable": True,
                    "tenant_id": row.tenant_id,
                    "default_start_url": p.default_start_url,
                }
            )
        return out

    def _resolve_task_allowlist_guard(self, task_id: str, profile_id: str) -> DomainAllowlistGuard:
        with self._lock:
            guard = self._allowlist_guards_by_task.get(task_id)
        if guard is None:
            # fail-closed：缓存 miss 时内置模板仍可用；租户模板会因 get_profile KeyError 被拒绝。
            return self.browser_pool.allowlist_guard
        return guard

    @staticmethod
    def _ensure_allowlist_profile_active(
        guard: DomainAllowlistGuard,
        profile_id: str,
        *,
        now: datetime,
    ) -> None:
        profile = guard.get_profile(profile_id)
        if not profile.enabled:
            raise TaskConflictError(
                status_code=403,
                error_code="ALLOWLIST_PROFILE_UNAVAILABLE",
                detail=f"白名单模板 {profile_id!r} 已停用，拒绝启动新任务",
            )
        if _ensure_utc(profile.valid_until) <= now:
            raise TaskConflictError(
                status_code=403,
                error_code="ALLOWLIST_PROFILE_UNAVAILABLE",
                detail=f"白名单模板 {profile_id!r} 已过期，拒绝启动新任务",
            )

    async def _release_task_session(self, task_id: str, *, cleanup_state: bool = False) -> None:
        with self._lock:
            self._allowlist_guards_by_task.pop(task_id, None)
            sess = self._sessions_by_task.pop(task_id, None)
            if cleanup_state:
                self._run_states_by_task.pop(task_id, None)
                self._replay_states_by_task.pop(task_id, None)
                self._origin_script_by_task.pop(task_id, None)
                self._authorizations_by_task.pop(task_id, None)
                self._llm_contexts_by_task.pop(task_id, None)
                self._budget_overrides_by_task.pop(task_id, None)
                self._download_subdir_by_task.pop(task_id, None)
                self._emitted_download_ids_by_task.pop(task_id, None)
                self._bg_tasks.pop(task_id, None)
                self._batch_park_l3_tasks.discard(task_id)
                self._batch_is_batch_tasks.discard(task_id)
                self._batch_now_local_by_task.pop(task_id, None)
                self._deferred_terminal_sse_by_task.pop(task_id, None)
                self._deferred_suspend_sse_by_task.pop(task_id, None)
                self.orchestrator.clear_task_offpeak_routed(task_id)
                self.orchestrator.clear_manual_takeover(task_id)
                self.orchestrator.clear_task_inputs(task_id)
        if sess is not None:
            try:
                await self.browser_pool.release(sess.session_id)
            except Exception as exc:
                _LOGGER.warning("BrowserPool release failed on task %s session %s: %s", task_id, sess.session_id, exc)
        with suppress(KeyError):
            self.state_store.update_task(task_id, active_session_id=None)

    def _to_script_version_response(self, ver: DistilledScriptVersion) -> ScriptVersionResponse:
        return ScriptVersionResponse(
            script_id=ver.script_id,
            tenant_id=ver.tenant_id,
            version=ver.version,
            status=ver.status,
            name=ver.name,
            profile_id=ver.profile_id,
            created_by_user_id=ver.created_by_user_id,
            source_task_id=ver.source_task_id,
            last_seen_task_id=ver.last_seen_task_id,
            parent_version=ver.parent_version,
            occurrence_count=ver.occurrence_count,
            amount_columns=list(ver.amount_columns),
            quantity_columns=list(ver.quantity_columns),
            allow_business_vault_fields=ver.allow_business_vault_fields,
            content_sha256=ver.content_sha256,
            required_params=[p.to_dict() for p in ver.required_params],
            steps=[s.to_dict() for s in ver.steps],
            diff_summary=ver.diff_summary.to_dict() if ver.diff_summary is not None else None,
            created_at_iso=ver.created_at_iso,
            updated_at_iso=ver.updated_at_iso,
        )

    def _sanitize_source_trace_text(
        self,
        raw: str,
        forbidden_secrets: Sequence[str],
        *,
        field_name: str,
        task_id: str,
    ) -> str:
        if not raw:
            return ""
        try:
            masked, _ = sanitize_text(raw, forbidden_secrets=forbidden_secrets)
            return masked
        except SecretLeakBlockedError:
            _LOGGER.warning(
                "Source trace sanitization redacted forbidden secret on task %s field %s",
                task_id,
                field_name,
            )
            return "[REDACTED]"

    def _persist_source_trace_best_effort(
        self,
        *,
        tenant_id: str,
        state: AgentRunState,
        now: datetime,
    ) -> None:
        """终局清理前全量脱敏并 best-effort 持久化任务运行轨迹，绝不落盘秘钥明文或阻断任务收尾。"""
        try:
            task_row = self.state_store.get_task(state.task_id)
            profile_id = task_row.profile_id if task_row is not None else ""
            with self._lock:
                origin_pair = self._origin_script_by_task.get(state.task_id)
            has_replay_steps = any(r.execution_mode == "REPLAY_0TOKEN" for r in state.trace)
            origin_sid = origin_pair[0] if origin_pair is not None else ("__REPLAY__" if has_replay_steps else None)
            origin_ver = origin_pair[1] if origin_pair is not None else None
            forbidden = self._forbidden_secrets_for(
                state.credential_id,
                tenant_id=tenant_id,
                user_id=task_row.initiator_id if task_row is not None else None,
            )

            sanitized_trace = tuple(
                replace(
                    r,
                    note=self._sanitize_source_trace_text(r.note, forbidden, field_name="trace.note", task_id=state.task_id),
                    target_role=self._sanitize_source_trace_text(r.target_role, forbidden, field_name="trace.target_role", task_id=state.task_id),
                    target_name=self._sanitize_source_trace_text(r.target_name, forbidden, field_name="trace.target_name", task_id=state.task_id),
                    target_testid=self._sanitize_source_trace_text(r.target_testid, forbidden, field_name="trace.target_testid", task_id=state.task_id),
                    url_before=self._sanitize_source_trace_text(r.url_before, forbidden, field_name="trace.url_before", task_id=state.task_id),
                    url_after=self._sanitize_source_trace_text(r.url_after, forbidden, field_name="trace.url_after", task_id=state.task_id),
                    action_value_template=self._sanitize_source_trace_text(r.action_value_template, forbidden, field_name="trace.action_value_template", task_id=state.task_id),
                    option_label_template=self._sanitize_source_trace_text(r.option_label_template, forbidden, field_name="trace.option_label_template", task_id=state.task_id),
                    file_path_template=self._sanitize_source_trace_text(r.file_path_template, forbidden, field_name="trace.file_path_template", task_id=state.task_id),
                )
                for r in state.trace
            )
            sanitized_security_reason = self._sanitize_source_trace_text(
                state.security_reason,
                forbidden,
                field_name="security_reason",
                task_id=state.task_id,
            )
            sanitized_expected = tuple(
                replace(
                    exp,
                    label=self._sanitize_source_trace_text(exp.label, forbidden, field_name="expected_fields.label", task_id=state.task_id),
                    expected_value=self._sanitize_source_trace_text(exp.expected_value, forbidden, field_name="expected_fields.expected_value", task_id=state.task_id),
                    selector=self._sanitize_source_trace_text(exp.selector, forbidden, field_name="expected_fields.selector", task_id=state.task_id),
                )
                for exp in state.expected_fields
            )
            sanitized_atts = []
            for idx, att in enumerate(state.attachments):
                meta = dict(build_attachment_meta(att, idx))
                if meta.get("filename"):
                    meta["filename"] = self._sanitize_source_trace_text(
                        str(meta["filename"]),
                        forbidden,
                        field_name="attachments_meta.filename",
                        task_id=state.task_id,
                    )
                sanitized_atts.append(meta)

            rec = TaskSourceTraceRecord(
                task_id=state.task_id,
                tenant_id=tenant_id,
                profile_id=profile_id,
                credential_id=state.credential_id,
                origin_script_id=origin_sid,
                origin_script_version=origin_ver,
                has_replay_steps=has_replay_steps,
                status=state.status,
                security_reason=sanitized_security_reason,
                amount_columns=state.amount_columns,
                quantity_columns=state.quantity_columns,
                expected_fields=sanitized_expected,
                attachments_meta=tuple(sanitized_atts),
                trace=sanitized_trace,
                created_at_iso=now.astimezone(UTC).isoformat(),
            )
            self.script_store.save_task_source_trace(rec)
        except Exception as exc:
            _LOGGER.warning("Persist task source trace failed (non-fatal) for %s: %s", state.task_id, exc)

    def _append_audit_strict(
        self,
        *,
        tenant_id: str,
        task_id: str,
        step_index: int = 0,
        actor_role: str = "SYSTEM",
        actor_id: str = "backend",
        event_kind: AuditEventKind,
        target_url: str = "",
        payload: Mapping[str, Any] | None = None,
        frame_id: str | None = None,
        frame_rel_path: str | None = None,
        frame_sha256: str | None = None,
        forbidden_secrets: Sequence[str] = (),
        created_at: datetime | None = None,
    ) -> None:
        try:
            self.audit_gateway.append_tenant_event(
                tenant_id=tenant_id,
                task_id=task_id,
                step_index=step_index,
                actor_role=actor_role,
                actor_id=actor_id,
                event_kind=event_kind,
                target_url=target_url,
                payload=payload,
                frame_id=frame_id,
                frame_rel_path=frame_rel_path,
                frame_sha256=frame_sha256,
                forbidden_secrets=forbidden_secrets,
                created_at=created_at,
            )
        except Exception as exc:
            _LOGGER.error("Audit ledger write failed on task %s (%s): %s", task_id, event_kind.value, exc)
            raise AuditPersistenceError(f"审计链写入失败（fail-closed 中止）: {exc}") from exc

    async def _escalate_on_audit_failure(
        self,
        *,
        task_id: str,
        tenant_id: str,
        reason: str,
        forbidden: Sequence[str] = (),
        now: datetime | None = None,
    ) -> TaskSummaryResponse:
        await self._release_task_session(task_id, cleanup_state=True)
        updated = self._update_task_and_sync_takeover(
            task_id,
            status="ESCALATED_TO_HUMAN",
            pending_approval_id=None,
            suspended_since_iso=None,
            error_message=f"AUDIT_WRITE_FAILED: {reason}",
            now=now,
        )
        self.sse_bus.publish(
            task_id,
            tenant_id=tenant_id,
            event_type="task_failed",
            data={"reason": "AUDIT_WRITE_FAILED", "error_message": reason},
            forbidden_secrets=forbidden,
        )
        self.sse_bus.publish(
            task_id,
            tenant_id=tenant_id,
            event_type="task_status",
            data={"status": "ESCALATED_TO_HUMAN", "reason": "AUDIT_WRITE_FAILED"},
            forbidden_secrets=forbidden,
        )
        await self._notify_batch_terminal(
            task_id=task_id,
            event="FAILED",
            error_code="AUDIT_WRITE_FAILED",
            error_message=reason,
            now=now,
        )
        return to_task_summary(updated)

    async def _capture_and_log_frame(
        self,
        *,
        tenant_id: str,
        task_id: str,
        session: BrowserSession | None,
        step_index: int,
        actor_role: str,
        actor_id: str,
        forbidden_secrets: Sequence[str],
    ) -> None:
        if session is None or not session.is_alive():
            return
        try:
            art = await self.frame_store.capture_and_save_page_frame(
                session.page,
                task_id,
                step_index=step_index,
            )
        except Exception as exc:
            _LOGGER.warning("Audit frame screenshot/save failed on task %s step %s: %s", task_id, step_index, exc)
            return

        try:
            self._append_audit_strict(
                tenant_id=tenant_id,
                task_id=task_id,
                step_index=step_index,
                actor_role=actor_role,
                actor_id=actor_id,
                event_kind=AuditEventKind.FRAME_CAPTURED,
                target_url=session.current_url,
                payload={"step_index": step_index, "frame_id": art.frame_id},
                frame_id=art.frame_id,
                frame_rel_path=art.rel_path,
                frame_sha256=art.sha256,
                forbidden_secrets=forbidden_secrets,
            )
        except AuditPersistenceError:
            with suppress(Exception):
                self.frame_store.resolve_frame_path(art.rel_path).unlink(missing_ok=True)
            raise

    def _is_terminal_sse_event(self, event_type: str, data: Mapping[str, Any]) -> bool:
        if event_type in _DEFERRED_TERMINAL_SSE_EVENTS:
            return True
        if event_type == "task_status":
            return str(data.get("status") or "").strip() in _TERMINAL_TASK_STATUSES
        return False

    def _is_suspend_sse_event(self, event_type: str, data: Mapping[str, Any]) -> bool:
        if event_type in _DEFERRED_SUSPEND_SSE_EVENTS:
            return True
        if event_type == "task_status":
            return str(data.get("status") or "").strip() in _SUSPEND_TASK_STATUSES
        return False

    def _discard_deferred_terminal_sse(self, task_id: str) -> None:
        with self._lock:
            self._deferred_terminal_sse_by_task.pop(task_id, None)

    def _pop_deferred_terminal_sse(self, task_id: str) -> list[tuple[str, dict[str, Any]]]:
        with self._lock:
            return list(self._deferred_terminal_sse_by_task.pop(task_id, []))

    def _discard_deferred_suspend_sse(self, task_id: str) -> None:
        with self._lock:
            self._deferred_suspend_sse_by_task.pop(task_id, None)

    def _pop_deferred_suspend_sse(self, task_id: str) -> list[tuple[str, dict[str, Any]]]:
        with self._lock:
            return list(self._deferred_suspend_sse_by_task.pop(task_id, []))

    @staticmethod
    def _sanitize_audit_note(raw: Any, forbidden_secrets: Sequence[str], *, limit: int = 500) -> str:
        text = str(raw or "")
        for sec in forbidden_secrets:
            if sec:
                text = text.replace(sec, "***")
        if not text:
            return ""
        try:
            sanitized, _ = sanitize_text(text, forbidden_secrets=forbidden_secrets)
        except SecretLeakBlockedError:
            sanitized, _ = sanitize_text(text, forbidden_secrets=())
        return sanitized[:limit]

    def downloads_root(self) -> Path:
        return resolve_downloads_root(self.settings)

    def _apply_unlimited_budget_overrides(
        self,
        *,
        tenant_id: str,
        user_role: str,
        base_budget_ov: dict[str, Any],
    ) -> dict[str, Any]:
        """W34 / W34.1 · 在不突破租户正数硬上限的前提下跳过步数与看图上限，并放宽连续自愈阈值至 8。"""
        merged = dict(base_budget_ov)
        merged["default_max_consecutive_heals"] = UNLIMITED_BUDGET_MAX_CONSECUTIVE_HEALS
        if user_role == "ADMIN":
            merged["default_max_steps"] = 0
            merged["default_max_vision_calls"] = 0
            return merged
        t_row = self.auth_store.get_tenant_model_config(tenant_id)
        t_enabled = bool(t_row is not None and t_row.enabled)
        t_max_steps = (
            int(t_row.default_max_steps)
            if (t_enabled and t_row is not None and t_row.default_max_steps is not None)
            else None
        )
        t_max_vis = (
            int(t_row.default_max_vision_calls)
            if (t_enabled and t_row is not None and t_row.default_max_vision_calls is not None)
            else None
        )
        merged["default_max_steps"] = t_max_steps if (t_max_steps is not None and t_max_steps > 0) else 0
        merged["default_max_vision_calls"] = t_max_vis if (t_max_vis is not None and t_max_vis > 0) else 0
        return merged

    def _record_downloaded_file(
        self,
        *,
        tenant_id: str,
        task_id: str,
        download_dir_rel: str,
        record_dict: dict[str, Any],
        forbidden_secrets: Sequence[str],
        publish_sse: bool = True,
    ) -> None:
        fid = str(record_dict.get("file_id") or "").strip()
        if not fid:
            return
        should_emit = False
        with self._lock:
            emitted = self._emitted_download_ids_by_task.setdefault(task_id, set())
            if fid not in emitted:
                emitted.add(fid)
                should_emit = True
        with suppress(Exception):
            cur_row = self.state_store.get_task(task_id)
            if cur_row is not None:
                cur_receipt = json.loads(cur_row.receipt_summary_json or "{}")
                merged = merge_downloaded_files_into_receipt(
                    cur_receipt if isinstance(cur_receipt, dict) else {},
                    download_dir_rel=download_dir_rel,
                    records=(record_dict,),
                )
                self.state_store.update_task(task_id, receipt_summary=merged)
        if publish_sse and should_emit:
            self.sse_bus.publish(
                task_id,
                tenant_id=tenant_id,
                event_type="file_downloaded",
                data={"download_dir": download_dir_rel, **record_dict},
                forbidden_secrets=forbidden_secrets,
            )

    def _configure_session_downloads(
        self,
        session: BrowserSession,
        *,
        tenant_id: str,
        task_id: str,
        download_subdir: str,
        forbidden_secrets: Sequence[str],
    ) -> None:
        cfg_fn = getattr(session, "configure_downloads", None)
        if not callable(cfg_fn):
            return

        def _on_dl(rec: Any) -> None:
            rec_dict = rec.to_dict() if hasattr(rec, "to_dict") else dict(rec)
            self._record_downloaded_file(
                tenant_id=tenant_id,
                task_id=task_id,
                download_dir_rel=str(getattr(session, "download_dir_rel", "") or ""),
                record_dict=rec_dict,
                forbidden_secrets=forbidden_secrets,
                publish_sse=True,
            )

        try:
            cfg_fn(
                downloads_root=self.downloads_root(),
                tenant_id=tenant_id,
                download_subdir=download_subdir,
                on_download_captured=_on_dl,
            )
        except Exception as exc:
            _LOGGER.warning("Failed to configure downloads for task %s: %s", task_id, exc)

    def get_task_downloads_info(self, task_row: BackendTaskModel) -> tuple[str, list[dict[str, Any]]]:
        """读取任务作用域内的受控下载目录与文件清单（绝不跨任务泄露共享目录中他人文件）。"""
        raw_rcpt = json.loads(task_row.receipt_summary_json or "{}")
        rcpt = raw_rcpt if isinstance(raw_rcpt, dict) else {}
        files = [
            dict(item)
            for item in (rcpt.get("downloaded_files") or [])
            if isinstance(item, dict) and item.get("file_id") and item.get("rel_path")
        ]
        dl_dir = str(rcpt.get("download_dir") or "").strip()
        if not dl_dir:
            with self._lock:
                sub = self._download_subdir_by_task.get(task_row.task_id, "")
            leaf = sub if sub else task_row.task_id
            dl_dir = f"downloads/{task_row.tenant_id}/{leaf}"
        return dl_dir, files

    def resolve_task_download_file(self, task_row: BackendTaskModel, file_id: str) -> tuple[dict[str, Any], Path]:
        """解析并物理校验单个任务下载文件（防路径穿越与符号链接逃逸）。"""
        _, files = self.get_task_downloads_info(task_row)
        hit = next((item for item in files if str(item.get("file_id")) == file_id), None)
        if hit is None:
            raise FileNotFoundError(f"下载文件不存在: {file_id}")
        rel_path_str = str(hit.get("rel_path") or "").strip().replace("\\", "/")
        if not rel_path_str or rel_path_str.startswith("/") or ".." in rel_path_str.split("/"):
            raise ValueError("下载文件路径非法")
        root = self.downloads_root()
        tenant_root = root / task_row.tenant_id
        ensure_no_symlink_escape(root, tenant_root)
        target_path = ensure_no_symlink_escape(tenant_root, root / rel_path_str)
        if not target_path.is_file():
            raise FileNotFoundError(f"下载文件已缺失或被清理: {file_id}")
        return hit, target_path

    def _build_event_callback(
        self,
        *,
        tenant_id: str,
        task_id: str,
        credential_id: str | None,
        user_id: str | None = None,
    ):
        """SSE 专用 best-effort 事件回调：终态类事件先缓冲，待 DB 终态落盘后统一发布。"""
        eff_uid = user_id
        if eff_uid is None:
            with suppress(Exception):
                t_row = self.state_store.get_task(task_id)
                if t_row is not None:
                    eff_uid = t_row.initiator_id
        forbidden = self._forbidden_secrets_for(credential_id, tenant_id=tenant_id, user_id=eff_uid)
        self._discard_deferred_terminal_sse(task_id)
        self._discard_deferred_suspend_sse(task_id)

        async def _cb(evt: dict[str, Any]) -> None:
            etype = str(evt.get("event_type") or "task_status")
            data = {k: v for k, v in evt.items() if k != "event_type"}
            if self._is_terminal_sse_event(etype, data):
                with self._lock:
                    bucket = self._deferred_terminal_sse_by_task.setdefault(task_id, [])
                    bucket.append((etype, data))
                return
            if self._is_suspend_sse_event(etype, data):
                with self._lock:
                    s_bucket = self._deferred_suspend_sse_by_task.setdefault(task_id, [])
                    s_bucket.append((etype, data))
                return
            if etype == "file_downloaded":
                fid = str(data.get("file_id") or "").strip()
                if fid:
                    with self._lock:
                        emitted = self._emitted_download_ids_by_task.setdefault(task_id, set())
                        if fid in emitted:
                            return
                        emitted.add(fid)
                    self._record_downloaded_file(
                        tenant_id=tenant_id,
                        task_id=task_id,
                        download_dir_rel=str(data.get("download_dir") or ""),
                        record_dict={k: v for k, v in data.items() if k not in ("download_dir", "task_id")},
                        forbidden_secrets=forbidden,
                        publish_sse=False,
                    )
            self.sse_bus.publish(
                task_id,
                tenant_id=tenant_id,
                event_type=etype,
                data=data,
                forbidden_secrets=forbidden,
            )

        return _cb

    def _build_audit_callback(
        self,
        *,
        tenant_id: str,
        task_id: str,
        actor_role: str,
        actor_id: str,
        credential_id: str | None,
        user_id: str | None = None,
    ):
        """审计链专用严格回调（fail-closed）：写链失败直接抛 AuditPersistenceError 中止任务。"""
        eff_uid = user_id
        if eff_uid is None:
            with suppress(Exception):
                t_row = self.state_store.get_task(task_id)
                if t_row is not None:
                    eff_uid = t_row.initiator_id
        if eff_uid is None:
            eff_uid = actor_id
        forbidden = self._forbidden_secrets_for(credential_id, tenant_id=tenant_id, user_id=eff_uid)

        async def _audit_cb(evt: dict[str, Any]) -> None:
            etype = str(evt.get("event_type") or "")
            if etype == "step_trace":
                raw_model_source = str(evt.get("model_source") or "").strip()
                total_tok_val = int(evt.get("total_tokens") or 0)
                cost_rmb_str = str(evt.get("cost_rmb") or "0.0000").strip()
                if raw_model_source:
                    step_model_source = raw_model_source
                elif total_tok_val == 0 and cost_rmb_str in ("", "0", "0.0", "0.00", "0.000", "0.0000"):
                    step_model_source = ""
                else:
                    step_model_source = "CATALOG"
                raw_tenant_cost = evt.get("tenant_cost_rmb")
                step_tenant_cost = (
                    str(raw_tenant_cost).strip()
                    if raw_tenant_cost not in (None, "")
                    else None
                )
                raw_tenant_status = str(evt.get("tenant_cost_status") or "").strip().upper()
                if raw_tenant_status in ("MEASURED", "UNMETERED", "UNKNOWN"):
                    step_tenant_status = raw_tenant_status
                elif step_model_source == "BYOK":
                    step_tenant_status = "MEASURED" if step_tenant_cost is not None else "UNMETERED"
                else:
                    step_tenant_status = "MEASURED" if step_tenant_cost is not None else "UNKNOWN"
                raw_decision = evt.get("decision")
                raw_target_id = evt.get("target_id")
                step_payload: dict[str, Any] = {
                    "decision": str(raw_decision) if raw_decision is not None else None,
                    "action": evt.get("action"),
                    "target_id": str(raw_target_id) if raw_target_id is not None else None,
                    "action_level": evt.get("action_level"),
                    "execution_status": evt.get("execution_status"),
                    "used_vision": bool(evt.get("used_vision", False)),
                    "vision_route_source": str(evt.get("vision_route_source") or "NONE"),
                    "model_source": step_model_source,
                    "prompt_tokens": int(evt.get("prompt_tokens") or 0),
                    "vision_tokens": int(evt.get("vision_tokens") or 0),
                    "completion_tokens": int(evt.get("completion_tokens") or 0),
                    "total_tokens": int(evt.get("total_tokens") or 0),
                    "cost_rmb": str(evt.get("cost_rmb") or "0.0000"),
                    "tenant_cost_rmb": step_tenant_cost,
                    "tenant_cost_status": step_tenant_status,
                    "execution_mode": str(evt.get("execution_mode") or "LLM"),
                    "note": self._sanitize_audit_note(evt.get("note"), forbidden),
                }
                if evt.get("script_id"):
                    step_payload["script_id"] = str(evt["script_id"])
                    step_payload["script_version"] = evt.get("script_version")
                self._append_audit_strict(
                    tenant_id=tenant_id,
                    task_id=task_id,
                    step_index=int(evt.get("step_index") or 0),
                    actor_role=actor_role,
                    actor_id=actor_id,
                    event_kind=AuditEventKind.ACTION_EXECUTED,
                    target_url=str(evt.get("url_after") or evt.get("url_before") or ""),
                    payload=step_payload,
                    forbidden_secrets=forbidden,
                )
            elif etype == "plan_ready":
                self._append_audit_strict(
                    tenant_id=tenant_id,
                    task_id=task_id,
                    actor_role=actor_role,
                    actor_id=actor_id,
                    event_kind=AuditEventKind.ACTION_PLANNED,
                    payload={"plan_status": "READY", "step_count": int(evt.get("step_count") or 0)},
                    forbidden_secrets=forbidden,
                )
            elif etype == "clarification_required":
                self._append_audit_strict(
                    tenant_id=tenant_id,
                    task_id=task_id,
                    actor_role=actor_role,
                    actor_id=actor_id,
                    event_kind=AuditEventKind.ACTION_PLANNED,
                    payload={"plan_status": "NEEDS_CLARIFICATION", "step_count": 0},
                    forbidden_secrets=forbidden,
                )
            elif etype == "takeover_resumed":
                res_actor_id = str(evt.get("actor_id") or actor_id)
                res_actor_role = str(evt.get("actor_role") or actor_role)
                self._append_audit_strict(
                    tenant_id=tenant_id,
                    task_id=task_id,
                    step_index=int(evt.get("step_index") or 0),
                    actor_role=res_actor_role,
                    actor_id=res_actor_id,
                    event_kind=AuditEventKind.HUMAN_TAKEOVER,
                    target_url=str(evt.get("target_url") or ""),
                    payload={
                        "takeover_stage": "RESUMED",
                        "actor_id": res_actor_id,
                        "actor_role": res_actor_role,
                        "connection_id": "",
                        "client_ip": "",
                        "input_kind": "takeover_complete",
                    },
                    forbidden_secrets=forbidden,
                )
                self._update_task_and_sync_takeover(
                    task_id,
                    status="RUNNING",
                    suspended_since_iso=None,
                )
                self.sse_bus.publish(
                    task_id,
                    tenant_id=tenant_id,
                    event_type="task_status",
                    data={"status": "RUNNING"},
                    forbidden_secrets=forbidden,
                )
            elif etype == "replay_mismatch_fallback":
                self._append_audit_strict(
                    tenant_id=tenant_id,
                    task_id=task_id,
                    step_index=int(evt.get("step_index") or 0),
                    actor_role=actor_role,
                    actor_id=actor_id,
                    event_kind=AuditEventKind.ACTION_PLANNED,
                    payload={
                        "script_event": "REPLAY_MISMATCH_FALLBACK",
                        "script_id": str(evt.get("script_id") or ""),
                        "script_version": evt.get("script_version"),
                        "step_index": int(evt.get("step_index") or 0),
                        "mismatch_reason": str(evt.get("mismatch_reason") or ""),
                        "detail": str(evt.get("detail") or ""),
                    },
                    forbidden_secrets=forbidden,
                )
            elif etype == "script_proposal_created":
                sid = str(evt.get("script_id") or "")
                gov_tid = f"script-gov:{sid}" if sid else task_id
                self._append_audit_strict(
                    tenant_id=tenant_id,
                    task_id=gov_tid,
                    step_index=int(evt.get("step_index") or 0),
                    actor_role=actor_role,
                    actor_id=actor_id,
                    event_kind=AuditEventKind.ACTION_PLANNED,
                    payload={
                        "script_event": "SCRIPT_PROPOSAL_CREATED",
                        "script_id": sid,
                        "script_version": evt.get("script_version"),
                        "parent_version": evt.get("parent_version"),
                        "occurrence_count": int(evt.get("occurrence_count") or 1),
                        "source_task_id": str(evt.get("source_task_id") or task_id),
                        "diff_count": int(evt.get("diff_count") or 0),
                        "content_sha256": str(evt.get("content_sha256") or ""),
                    },
                    forbidden_secrets=forbidden,
                )
                target_uid = ""
                if sid:
                    with suppress(Exception):
                        target_uid = str(self.script_store.get_script_owner(tenant_id, sid) or "").strip()
                if not target_uid:
                    target_uid = str(actor_id or "").strip()
                if target_uid:
                    ver_str = (
                        f"v{evt.get('script_version')}" if evt.get("script_version") is not None else "新版本"
                    )
                    self._notify_users_best_effort(
                        tenant_id=tenant_id,
                        user_ids=[target_uid],
                        category="system",
                        title="操作模板更新提案待审核",
                        content=f"操作模板 {sid} 已生成 {ver_str} 更新提案，请前往模板管理审核。",
                        related_type="script",
                        related_id=sid or None,
                        forbidden_secrets=forbidden,
                    )
            elif etype == "script_proposal_rejected":
                sid = str(evt.get("script_id") or "")
                gov_tid = f"script-gov:{sid}" if sid else task_id
                self._append_audit_strict(
                    tenant_id=tenant_id,
                    task_id=gov_tid,
                    step_index=int(evt.get("step_index") or 0),
                    actor_role="SYSTEM",
                    actor_id="script-store",
                    event_kind=AuditEventKind.ACTION_EXECUTED,
                    payload={
                        "script_event": "SCRIPT_PROPOSAL_REJECTED",
                        "script_id": sid,
                        "script_version": evt.get("script_version"),
                        "reason": str(evt.get("reason") or ""),
                        "superseded_by_version": evt.get("superseded_by_version"),
                    },
                    forbidden_secrets=forbidden,
                )
            elif etype == "replay_security_block":
                self._append_audit_strict(
                    tenant_id=tenant_id,
                    task_id=task_id,
                    step_index=int(evt.get("step_index") or 0),
                    actor_role=actor_role,
                    actor_id=actor_id,
                    event_kind=AuditEventKind.SECURITY_ALERT,
                    payload={
                        "reason": str(evt.get("reason") or "REPLAY_SECURITY_BLOCK"),
                        "script_id": str(evt.get("script_id") or ""),
                        "script_version": evt.get("script_version"),
                        "detail": str(evt.get("detail") or ""),
                    },
                    forbidden_secrets=forbidden,
                )

        return _audit_cb

    async def _finalize_orchestrator_state(
        self,
        *,
        tenant_id: str,
        user_id: str,
        user_role: str,
        state: AgentRunState,
        session: BrowserSession | None,
        now: datetime | None = None,
    ) -> TaskSummaryResponse:
        now_dt = _ensure_utc(now)
        p_tok = int(state.total_prompt_tokens)
        v_tok = int(state.total_vision_tokens)
        c_tok = int(state.total_completion_tokens)
        state_total_tokens = p_tok + v_tok + c_tok
        forbidden = self._forbidden_secrets_for(state.credential_id, tenant_id=tenant_id, user_id=user_id)
        with self._lock:
            self._run_states_by_task[state.task_id] = state
            replay_state = self._replay_states_by_task.get(state.task_id)
            park_on_l3 = state.task_id in self._batch_park_l3_tasks
        is_offpeak_routed = self.orchestrator.was_task_offpeak_routed(state.task_id)

        ledger_row = self.state_store.upsert_task_cost_ledger(
            task_id=state.task_id,
            tenant_id=tenant_id,
            model_source=state.model_source,
            has_byok_usage=bool(state.has_byok_usage),
            tenant_cost_rmb=state.tenant_cost_rmb,
            tenant_cost_status=state.tenant_cost_status,
            vision_route_sources=state.vision_route_sources,
            now=now_dt,
        )

        if state.status in ("WAITING_HUMAN_TAKEOVER", "PENDING_HUMAN_APPROVAL"):
            self._discard_deferred_terminal_sse(state.task_id)
            await self._capture_and_log_frame(
                tenant_id=tenant_id,
                task_id=state.task_id,
                session=session,
                step_index=state.steps_used,
                actor_role=user_role,
                actor_id=user_id,
                forbidden_secrets=forbidden,
            )

        if state.status == "PENDING_HUMAN_APPROVAL" and state.pending_l3_packet is not None:
            pkt = state.pending_l3_packet
            dual_req = self._is_dual_review_required(tenant_id, state)
            semantic_fp = await self._extract_semantic_fingerprint(session, pkt)
            roi_b64 = base64.b64encode(pkt.roi_frame.som_png_bytes).decode("ascii")
            self._append_audit_strict(
                tenant_id=tenant_id,
                task_id=state.task_id,
                step_index=state.steps_used,
                actor_role=user_role,
                actor_id=user_id,
                event_kind=AuditEventKind.L3_APPROVAL_REQUESTED,
                target_url=pkt.challenge.page_url,
                payload={
                    "approval_id": pkt.challenge.approval_id,
                    "dual_review_required": dual_req,
                },
                forbidden_secrets=forbidden,
                created_at=now_dt,
            )
            self.state_store.create_approval(
                approval_id=pkt.challenge.approval_id,
                task_id=state.task_id,
                tenant_id=tenant_id,
                profile_id=pkt.challenge.profile_id,
                initiator_id=pkt.challenge.initiator_id,
                initiator_role=pkt.challenge.initiator_role,
                dual_review_required=dual_req,
                target_label=pkt.gate_decision.target_label,
                page_url=pkt.challenge.page_url,
                target_semantic=semantic_fp,
                challenge_dict=_serialize_challenge(pkt.challenge),
                reconciliation_dict=_serialize_reconciliation(pkt.reconciliation),
                roi_image_base64=roi_b64,
                pending_action_dict=_serialize_pending_action(pkt.pending_action),
                expires_at_iso=pkt.challenge.expires_at_iso,
                now=now_dt,
            )
            if park_on_l3:
                self._discard_deferred_suspend_sse(state.task_id)
                await self._release_task_session(state.task_id, cleanup_state=True)
                with suppress(ValueError):
                    self.state_store.mark_approval_resolved(
                        pkt.challenge.approval_id,
                        status="EXPIRED_OR_STALE",
                        expected_statuses=None,
                        now=now_dt,
                    )
                updated = self._update_task_and_sync_takeover(
                    state.task_id,
                    status="NEEDS_RERUN",
                    steps_used=state.steps_used,
                    vision_calls_used=state.vision_calls_used,
                    total_tokens=state_total_tokens,
                    total_cost_rmb=state.total_cost_rmb,
                    pending_approval_id=None,
                    active_session_id=None,
                    suspended_since_iso=None,
                    error_message="批量行命中 L3 高危闸门已自动停靠并释放席位，请重放后由人工对鲜活快照重新签批",
                    now=now_dt,
                )
                self.sse_bus.publish(
                    state.task_id,
                    tenant_id=tenant_id,
                    event_type="task_status",
                    data={"status": "NEEDS_RERUN", "reason": "L3_PARKED", "parked_approval_id": pkt.challenge.approval_id},
                    forbidden_secrets=forbidden,
                )
                await self._notify_batch_terminal(
                    task_id=state.task_id,
                    event="L3_PARKED",
                    approval_id=pkt.challenge.approval_id,
                    is_offpeak_routed=is_offpeak_routed,
                    now=now_dt,
                )
                return self._to_task_summary(updated, cost_ledger=ledger_row)

            updated = self._update_task_and_sync_takeover(
                state.task_id,
                status="PENDING_HUMAN_APPROVAL",
                steps_used=state.steps_used,
                vision_calls_used=state.vision_calls_used,
                total_tokens=state_total_tokens,
                total_cost_rmb=state.total_cost_rmb,
                pending_approval_id=pkt.challenge.approval_id,
                suspended_since_iso=now_dt.isoformat(),
                error_message=state.error_message,
                now=now_dt,
            )
            for s_type, s_data in self._pop_deferred_suspend_sse(state.task_id):
                self.sse_bus.publish(
                    state.task_id,
                    tenant_id=tenant_id,
                    event_type=s_type,
                    data=s_data,
                    forbidden_secrets=forbidden,
                )
            self.sse_bus.publish(
                state.task_id,
                tenant_id=tenant_id,
                event_type="task_status",
                data={"status": "PENDING_HUMAN_APPROVAL", "approval_id": pkt.challenge.approval_id},
                forbidden_secrets=forbidden,
            )
            self.live_hub.notify_frame_dirty(state.task_id)
            await self._notify_batch_terminal(
                task_id=state.task_id,
                event="PENDING_HUMAN_APPROVAL",
                approval_id=pkt.challenge.approval_id,
                is_offpeak_routed=is_offpeak_routed,
                now=now_dt,
            )
            approver_ids = self._eligible_approver_user_ids(
                tenant_id=tenant_id,
                initiator_id=user_id,
                dual_review_required=dual_req,
            )
            self._notify_users_best_effort(
                tenant_id=tenant_id,
                user_ids=approver_ids,
                category="approval",
                title="提交前人工确认待处理",
                content=f"任务 {state.task_id} 已暂停在「{pkt.gate_decision.target_label}」，请核对确认。",
                related_type="approval",
                related_id=pkt.challenge.approval_id,
                forbidden_secrets=forbidden,
                now=now_dt,
            )
            return self._to_task_summary(updated, cost_ledger=ledger_row)

        if state.status == "WAITING_HUMAN_TAKEOVER":
            takeover_input_kind = (
                "manual_requested"
                if (state.pending_takeover_packet and state.pending_takeover_packet.manual_requested)
                else "challenge_detected"
            )
            self._append_audit_strict(
                tenant_id=tenant_id,
                task_id=state.task_id,
                step_index=state.steps_used,
                actor_role=user_role,
                actor_id=user_id,
                event_kind=AuditEventKind.HUMAN_TAKEOVER,
                target_url=session.current_url if session and session.is_alive() else "",
                payload={
                    "takeover_stage": "SUSPENDED",
                    "actor_id": user_id,
                    "actor_role": user_role,
                    "connection_id": "",
                    "client_ip": "",
                    "input_kind": takeover_input_kind,
                },
                forbidden_secrets=forbidden,
                created_at=now_dt,
            )
            updated = self._update_task_and_sync_takeover(
                state.task_id,
                status="WAITING_HUMAN_TAKEOVER",
                steps_used=state.steps_used,
                vision_calls_used=state.vision_calls_used,
                total_tokens=state_total_tokens,
                total_cost_rmb=state.total_cost_rmb,
                pending_approval_id=None,
                suspended_since_iso=now_dt.isoformat(),
                error_message=state.error_message,
                now=now_dt,
            )
            for s_type, s_data in self._pop_deferred_suspend_sse(state.task_id):
                self.sse_bus.publish(
                    state.task_id,
                    tenant_id=tenant_id,
                    event_type=s_type,
                    data=s_data,
                    forbidden_secrets=forbidden,
                )
            self.sse_bus.publish(
                state.task_id,
                tenant_id=tenant_id,
                event_type="task_status",
                data={"status": "WAITING_HUMAN_TAKEOVER"},
                forbidden_secrets=forbidden,
            )
            self.live_hub.notify_frame_dirty(state.task_id)
            await self._notify_batch_terminal(
                task_id=state.task_id,
                event="TAKEOVER_HOLD",
                is_offpeak_routed=is_offpeak_routed,
                now=now_dt,
            )
            self._notify_task_state_event(
                tenant_id=tenant_id,
                user_id=user_id,
                task_id=state.task_id,
                status_val="WAITING_HUMAN_TAKEOVER",
                forbidden_secrets=forbidden,
                now=now_dt,
            )
            return self._to_task_summary(updated, cost_ledger=ledger_row)

        if state.status == "NEEDS_CLARIFICATION":
            self._discard_deferred_terminal_sse(state.task_id)
            updated = self._update_task_and_sync_takeover(
                state.task_id,
                status="NEEDS_CLARIFICATION",
                steps_used=state.steps_used,
                vision_calls_used=state.vision_calls_used,
                total_tokens=state_total_tokens,
                total_cost_rmb=state.total_cost_rmb,
                clarification_questions=state.clarification_questions,
                suspended_since_iso=None,
                error_message=state.error_message,
                now=now_dt,
            )
            for s_type, s_data in self._pop_deferred_suspend_sse(state.task_id):
                self.sse_bus.publish(
                    state.task_id,
                    tenant_id=tenant_id,
                    event_type=s_type,
                    data=s_data,
                    forbidden_secrets=forbidden,
                )
            self.sse_bus.publish(
                state.task_id,
                tenant_id=tenant_id,
                event_type="task_status",
                data={"status": "NEEDS_CLARIFICATION"},
                forbidden_secrets=forbidden,
            )
            await self._notify_batch_terminal(
                task_id=state.task_id,
                event="NEEDS_CLARIFICATION",
                error_code="NEEDS_CLARIFICATION",
                error_message=state.error_message,
                is_offpeak_routed=is_offpeak_routed,
                now=now_dt,
            )
            self._notify_task_state_event(
                tenant_id=tenant_id,
                user_id=user_id,
                task_id=state.task_id,
                status_val="NEEDS_CLARIFICATION",
                forbidden_secrets=forbidden,
                now=now_dt,
            )
            return self._to_task_summary(updated, cost_ledger=ledger_row)

        # 终局态（COMPLETED / CIRCUIT_BROKEN / TERMINATED_SECURITY / ESCALATED_TO_HUMAN / FAILED）：先取 final_url 与落帧写链，再释放会话写投影
        final_url = session.current_url if session and session.is_alive() else ""
        await self._capture_and_log_frame(
            tenant_id=tenant_id,
            task_id=state.task_id,
            session=session,
            step_index=state.steps_used,
            actor_role=user_role,
            actor_id=user_id,
            forbidden_secrets=forbidden,
        )

        # 合并运行时捕获的下载文件与既有 DB receipt_summary，防止终态写盘覆盖下载清单
        final_receipt_summary: dict[str, Any] = dict(state.receipt_summary or {})
        with suppress(Exception):
            cur_db_row = self.state_store.get_task(state.task_id)
            if cur_db_row is not None:
                db_rcpt = json.loads(cur_db_row.receipt_summary_json or "{}")
                if isinstance(db_rcpt, dict):
                    merged_base = dict(db_rcpt)
                    for k, v in final_receipt_summary.items():
                        if k == "downloaded_files":
                            continue
                        merged_base[k] = v
                    final_receipt_summary = merge_downloaded_files_into_receipt(
                        merged_base,
                        download_dir_rel=str(final_receipt_summary.get("download_dir") or db_rcpt.get("download_dir") or ""),
                        records=tuple(final_receipt_summary.get("downloaded_files") or ()),
                    )
        if session is not None:
            final_receipt_summary = merge_downloaded_files_into_receipt(
                final_receipt_summary,
                download_dir_rel=str(getattr(session, "download_dir_rel", "") or ""),
                records=tuple(getattr(session, "downloaded_files", ()) or ()),
            )
        state = replace(state, receipt_summary=final_receipt_summary)

        emit_manager_task_failed = False
        if state.status == "COMPLETED":
            self._append_audit_strict(
                tenant_id=tenant_id,
                task_id=state.task_id,
                step_index=state.steps_used,
                actor_role=user_role,
                actor_id=user_id,
                event_kind=AuditEventKind.TASK_COMPLETED,
                target_url=final_url,
                payload={
                    "receipt_summary": dict(state.receipt_summary),
                    "prompt_tokens": p_tok,
                    "vision_tokens": v_tok,
                    "completion_tokens": c_tok,
                    "total_tokens": state_total_tokens,
                    "total_cost_rmb": str(state.total_cost_rmb),
                    "model_source": state.model_source,
                    "tenant_cost_rmb": (
                        f"{state.tenant_cost_rmb:.4f}"
                        if state.tenant_cost_rmb is not None
                        else None
                    ),
                    "tenant_cost_status": state.tenant_cost_status,
                },
                forbidden_secrets=forbidden,
                created_at=now_dt,
            )
        elif state.status == "TERMINATED_SECURITY":
            self._append_audit_strict(
                tenant_id=tenant_id,
                task_id=state.task_id,
                step_index=state.steps_used,
                actor_role=user_role,
                actor_id=user_id,
                event_kind=AuditEventKind.SECURITY_ALERT,
                target_url=final_url,
                payload={
                    "reason": "TERMINATED_SECURITY",
                    "detail": state.security_reason,
                    "prompt_tokens": p_tok,
                    "vision_tokens": v_tok,
                    "completion_tokens": c_tok,
                    "total_tokens": state_total_tokens,
                },
                forbidden_secrets=forbidden,
                created_at=now_dt,
            )
        elif state.status == "CIRCUIT_BROKEN":
            self._append_audit_strict(
                tenant_id=tenant_id,
                task_id=state.task_id,
                step_index=state.steps_used,
                actor_role=user_role,
                actor_id=user_id,
                event_kind=AuditEventKind.TASK_FAILED,
                target_url=final_url,
                payload={
                    "reason": "CIRCUIT_BROKEN",
                    "circuit_break_reason": state.circuit_break_reason,
                    "prompt_tokens": p_tok,
                    "vision_tokens": v_tok,
                    "completion_tokens": c_tok,
                    "total_tokens": state_total_tokens,
                },
                forbidden_secrets=forbidden,
                created_at=now_dt,
            )
        else:
            emit_manager_task_failed = True
            self._append_audit_strict(
                tenant_id=tenant_id,
                task_id=state.task_id,
                step_index=state.steps_used,
                actor_role=user_role,
                actor_id=user_id,
                event_kind=AuditEventKind.TASK_FAILED,
                target_url=final_url,
                payload={
                    "reason": "EXECUTION_FAILED",
                    "detail": state.error_message,
                    "prompt_tokens": p_tok,
                    "vision_tokens": v_tok,
                    "completion_tokens": c_tok,
                    "total_tokens": state_total_tokens,
                },
                forbidden_secrets=forbidden,
                created_at=now_dt,
            )

        self._persist_source_trace_best_effort(tenant_id=tenant_id, state=state, now=now_dt)
        self._discard_deferred_suspend_sse(state.task_id)
        deferred_terminal = self._pop_deferred_terminal_sse(state.task_id)
        await self._release_task_session(state.task_id, cleanup_state=True)
        updated = self._update_task_and_sync_takeover(
            state.task_id,
            status=state.status,  # type: ignore[arg-type]
            circuit_break_reason=state.circuit_break_reason,
            steps_used=state.steps_used,
            vision_calls_used=state.vision_calls_used,
            total_tokens=state_total_tokens,
            total_cost_rmb=state.total_cost_rmb,
            receipt_summary=state.receipt_summary,
            pending_approval_id=None,
            suspended_since_iso=None,
            error_message=state.error_message,
            security_reason=state.security_reason,
            now=now_dt,
        )
        for deferred_type, deferred_data in deferred_terminal:
            self.sse_bus.publish(
                state.task_id,
                tenant_id=tenant_id,
                event_type=deferred_type,
                data=deferred_data,
                forbidden_secrets=forbidden,
            )
        if emit_manager_task_failed:
            self.sse_bus.publish(
                state.task_id,
                tenant_id=tenant_id,
                event_type="task_failed",
                data={
                    "reason": state.status,
                    "error_message": state.error_message,
                    "prompt_tokens": p_tok,
                    "vision_tokens": v_tok,
                    "completion_tokens": c_tok,
                    "total_tokens": state_total_tokens,
                },
                forbidden_secrets=forbidden,
            )
        self.sse_bus.publish(
            state.task_id,
            tenant_id=tenant_id,
            event_type="task_status",
            data={"status": state.status},
            forbidden_secrets=forbidden,
        )
        term_err_code = ""
        if state.status != "COMPLETED":
            if replay_state is not None and replay_state.block_reason:
                term_err_code = str(replay_state.block_reason)
            elif state.status == "CIRCUIT_BROKEN" and state.circuit_break_reason:
                term_err_code = str(state.circuit_break_reason)
            elif "VISION_BYOK_REQUIRED" in (state.error_message or ""):
                term_err_code = "VISION_BYOK_REQUIRED"
            elif any(r.decision == "L3_REJECTED" for r in state.trace):
                term_err_code = "L3_REJECTED"
            elif state.status == "TERMINATED_SECURITY":
                term_err_code = "TERMINATED_SECURITY"
            else:
                term_err_code = "EXECUTION_FAILED"
        await self._notify_batch_terminal(
            task_id=state.task_id,
            event=str(state.status),
            error_code=term_err_code,
            error_message=state.security_reason or state.error_message,
            is_offpeak_routed=is_offpeak_routed,
            now=now_dt,
        )
        self._notify_task_state_event(
            tenant_id=tenant_id,
            user_id=user_id,
            task_id=state.task_id,
            status_val=str(state.status),
            error_message=state.error_message,
            security_reason=state.security_reason,
            forbidden_secrets=forbidden,
            now=now_dt,
        )
        return self._to_task_summary(updated, cost_ledger=ledger_row)

    async def _extract_semantic_fingerprint(
        self,
        session: BrowserSession | None,
        pkt: L3ApprovalPacket,
    ) -> dict[str, Any]:
        role = "button"
        name = pkt.gate_decision.target_label
        testid = ""
        form_id = ""
        if session is not None and session.is_alive() and pkt.challenge.target_element_id is not None:
            with suppress(Exception):
                snap = await self.executor.axtree_extractor.extract(session.page)
                node = snap.get_node(pkt.challenge.target_element_id)
                if node is not None:
                    role = node.role
                    name = node.name or name
                    testid = node.testid
                    dom_meta = await self.executor.safety_gate._inspect_click_dom(
                        session.page,
                        node,
                        pkt.pending_action.selector_hint,
                    )
                    form_id = str(dom_meta.get("form_id") or "")
        return {"role": role, "accessible_name": name, "testid": testid, "form_id": form_id}

    async def start_task(
        self,
        *,
        user: AuthenticatedUser,
        instruction: str,
        profile_id: str,
        start_url: str = "",
        credential_id: str | None = None,
        tier: TierMode | None = None,
        attachments: Sequence[Path | str] = (),
        amount_columns: Sequence[str] = (),
        quantity_columns: Sequence[str] = (),
        extra_expected_fields: Sequence[FieldExpectation] = (),
        script_id: str | None = None,
        script_params: Mapping[str, str] | None = None,
        expected_script_version: int | None = None,
        is_batch: bool = False,
        now_local: datetime | None = None,
        park_on_l3: bool = False,
        batch_item_id: str | None = None,
        now: datetime | None = None,
        wait_for_initial_pause: bool = True,
        category_code: str | None = None,
        execution_strategy: str = "single",
        orchestration_mode: str = "SINGLE",
        parent_task_id: str | None = None,
        subtask_key: str | None = None,
        depends_on: Sequence[str] = (),
        existing_task_id: str | None = None,
        upload_root: Path | None = None,
        download_subdir: str = "",
        unlimited_budget: bool = False,
    ) -> TaskSummaryResponse:
        """创建任务、前置超保活抢占巡检、启动执行并在需要时保留挂起浏览器席位。"""
        try:
            clean_download_subdir = validate_download_subdir(download_subdir)
        except ValueError as exc:
            raise TaskConflictError(
                status_code=422,
                error_code="INVALID_DOWNLOAD_SUBDIR",
                detail=str(exc),
            ) from None
        now_dt = _ensure_utc(now)
        eff_strategy = str(execution_strategy or "single").strip().lower()
        if eff_strategy not in ("single", "parallel_auto"):
            raise TaskConflictError(
                status_code=422,
                error_code="INVALID_EXECUTION_STRATEGY",
                detail=f"不支持的执行策略 {execution_strategy!r}，仅允许 'single' 或 'parallel_auto'",
            )
        if script_id or existing_task_id is not None or str(orchestration_mode or "SINGLE").strip().upper() != "SINGLE":
            eff_strategy = "single"
        if credential_id:
            owner = self.state_store.get_resource_tenant("credential", credential_id)
            if owner != user.tenant_id:
                raise TenantIsolationViolationError(f"无权使用非本租户凭证 {credential_id!r}")

        published_script: DistilledScriptVersion | None = None
        if script_id:
            with suppress(KeyError):
                script_owner = self.script_store.get_script_owner(user.tenant_id, script_id)
                assert_owner_or_admin(user, script_owner, resource_label="剧本", resource_id=script_id)
            published_script = self.script_store.get_published_version_verified(user.tenant_id, script_id)
            if published_script is None:
                if self.script_store.is_script_archived(user.tenant_id, script_id):
                    raise TaskConflictError(
                        status_code=409,
                        error_code="SCRIPT_NOT_PUBLISHED",
                        detail=f"操作模板 {script_id!r} 已归档，禁止触发执行",
                    )
                if expected_script_version is not None:
                    raise TaskConflictError(
                        status_code=409,
                        error_code="SCRIPT_NOT_PUBLISHED",
                        detail=f"剧本 {script_id!r} 钉死版本 v{expected_script_version} 未处于 PUBLISHED 状态",
                    )
                self.script_store.list_script_versions(user.tenant_id, script_id)
                raise ScriptVersionConflictError(
                    f"剧本 {script_id!r} 尚无 PUBLISHED 生效版本，无法启动 0-Token 回放"
                )
            if expected_script_version is not None and published_script.version != expected_script_version:
                raise TaskConflictError(
                    status_code=409,
                    error_code="SCRIPT_NOT_PUBLISHED",
                    detail=f"剧本 {script_id!r} 钉死版本为 v{expected_script_version}，当前已发布版本为 v{published_script.version}",
                )

        task_id = existing_task_id.strip() if (existing_task_id and existing_task_id.strip()) else f"task_{secrets.token_hex(8)}"
        is_free_browse = profile_id == FREE_BROWSE_PROFILE_ID
        if is_free_browse:
            if self.is_strict_allowlist_mode(user.tenant_id):
                self._append_audit_strict(
                    tenant_id=user.tenant_id,
                    task_id=task_id,
                    step_index=0,
                    actor_role=user.role,
                    actor_id=user.user_id,
                    event_kind=AuditEventKind.SECURITY_ALERT,
                    target_url=start_url or "",
                    payload={
                        "reason": "FREE_BROWSE_DISABLED",
                        "profile_id": profile_id,
                        "detail": "当前企业已开启严格白名单模式，禁止自由访问未配置网站",
                    },
                    forbidden_secrets=(),
                    created_at=now_dt,
                )
                raise TaskConflictError(
                    status_code=403,
                    error_code="FREE_BROWSE_DISABLED",
                    detail="当前企业已开启严格白名单模式，禁止自由访问未配置网站",
                )
            if credential_id:
                raise TaskConflictError(
                    status_code=400,
                    error_code="FREE_BROWSE_VAULT_FORBIDDEN",
                    detail="自由访问模式下禁止绑定托管账号，请使用临时人工接管登录",
                )
            if script_id:
                raise TaskConflictError(
                    status_code=400,
                    error_code="FREE_BROWSE_SCRIPT_FORBIDDEN",
                    detail="自由访问模式下不支持运行自动化脚本模板",
                )
            if not (start_url or "").strip():
                raise TaskConflictError(
                    status_code=400,
                    error_code="FREE_BROWSE_START_URL_REQUIRED",
                    detail="自由访问模式必须填写起始访问网址",
                )

        check_guard = self.resolve_allowlist_guard(user.tenant_id, profile_id)
        check_guard.get_profile(profile_id)
        self._ensure_allowlist_profile_active(check_guard, profile_id, now=now_dt)
        if start_url:
            check_guard.assert_allowed(
                start_url,
                profile_id=profile_id,
                context="navigation",
                now=now_dt,
            )

        await self.reap_expired_suspended_tasks(now=now_dt)

        eff_tier, llm_ctx, budget_ov = self._build_tenant_llm_snapshot(
            user.tenant_id,
            user_id=user.user_id,
            explicit_tier=tier,
        )
        if unlimited_budget:
            budget_ov = self._apply_unlimited_budget_overrides(
                tenant_id=user.tenant_id,
                user_role=user.role,
                base_budget_ov=budget_ov,
            )
        if llm_ctx.require_byok_vision:
            try:
                self.orchestrator.llm_gateway.validate_vision_byok_ready(llm_ctx)
            except VisionByokRequiredError as exc:
                raise TaskConflictError(
                    status_code=422,
                    error_code="VISION_BYOK_REQUIRED",
                    detail=str(exc),
                ) from None

        authorization: AuthorizationSpec | None = None
        if credential_id:
            summary = self.vault.get_credential_summary(credential_id)
            authorization = self.state_store.get_authorization_for_tenant(
                summary.authorization_id,
                tenant_id=user.tenant_id,
            )

        forbidden = self._forbidden_secrets_for(credential_id, tenant_id=user.tenant_id, user_id=user.user_id)
        safe_instruction = self.orchestrator.register_task_inputs_from_text(task_id, instruction)
        safe_extra_expected = tuple(
            replace(
                exp,
                expected_value=self.orchestrator.register_task_inputs_from_text(task_id, exp.expected_value),
            )
            for exp in extra_expected_fields
        )
        try:
            # TOCTOU 防护：在创建 TASK_STARTED/任务行前再次复核租户严格模式与归属会话白名单快照（随后无 await）
            if profile_id == FREE_BROWSE_PROFILE_ID:
                if self.is_strict_allowlist_mode(user.tenant_id):
                    self._append_audit_strict(
                        tenant_id=user.tenant_id,
                        task_id=task_id,
                        step_index=0,
                        actor_role=user.role,
                        actor_id=user.user_id,
                        event_kind=AuditEventKind.SECURITY_ALERT,
                        target_url=start_url or "",
                        payload={
                            "reason": "FREE_BROWSE_DISABLED",
                            "profile_id": profile_id,
                            "detail": "当前企业已开启严格白名单模式，禁止自由访问未配置网站",
                        },
                        forbidden_secrets=(),
                        created_at=now_dt,
                    )
                    raise TaskConflictError(
                        status_code=403,
                        error_code="FREE_BROWSE_DISABLED",
                        detail="当前企业已开启严格白名单模式，禁止自由访问未配置网站",
                    )
                session_guard = self.build_free_browse_guard(user.tenant_id)
            elif profile_id in self._builtin_allowlist_ids():
                session_guard = self.browser_pool.allowlist_guard
            else:
                session_guard = self.build_tenant_allowlist_guard(
                    user.tenant_id,
                    include_disabled=False,
                    now=now_dt,
                )
                session_guard.get_profile(profile_id)

            start_payload: dict[str, Any] = {
                "profile_id": profile_id,
                "tier": eff_tier,
                "credential_id": credential_id,
            }
            if published_script is not None:
                start_payload["script_id"] = published_script.script_id
                start_payload["script_version"] = published_script.version
            # 事实源口径 audit.db > backend.db：先写入 TASK_STARTED，再创建任务投影
            self._append_audit_strict(
                tenant_id=user.tenant_id,
                task_id=task_id,
                step_index=0,
                actor_role=user.role,
                actor_id=user.user_id,
                event_kind=AuditEventKind.TASK_STARTED,
                target_url=start_url,
                payload=start_payload,
                forbidden_secrets=forbidden,
                created_at=now_dt,
            )
            if existing_task_id is not None:
                created_task = self.state_store.get_task_for_tenant(task_id, tenant_id=user.tenant_id)
            else:
                created_task = self.state_store.create_task(
                    task_id=task_id,
                    tenant_id=user.tenant_id,
                    initiator_id=user.user_id,
                    initiator_role=user.role,
                    profile_id=profile_id,
                    credential_id=credential_id,
                    tier=eff_tier,
                    instruction=safe_instruction,
                    category_code=category_code,
                    amount_columns=amount_columns,
                    quantity_columns=quantity_columns,
                    attachment_paths=[str(a) for a in attachments],
                    orchestration_mode=orchestration_mode,
                    parent_task_id=parent_task_id,
                    subtask_key=subtask_key,
                    depends_on=depends_on,
                    now=now_dt,
                )
            with self._lock:
                self._mem_status_by_task[task_id] = (created_task.status, created_task.updated_at_iso)
            if batch_item_id:
                try:
                    self.state_store.update_batch_item_and_recompute(
                        batch_item_id,
                        task_id=task_id,
                        now=now_dt,
                    )
                except Exception as exc:
                    _LOGGER.warning(
                        "Failed to bind batch_item_id=%s to task_id=%s: %s",
                        batch_item_id,
                        task_id,
                        exc,
                    )
        except Exception:
            if existing_task_id is None:
                self.orchestrator.clear_task_inputs(task_id)
            raise

        should_navigate = bool(start_url)
        if published_script is not None:
            if published_script.profile_id != profile_id:
                should_navigate = False
            elif credential_id:
                cred_sum = self.vault.get_credential_summary(credential_id)
                if cred_sum.allowlist_profile_id != published_script.profile_id:
                    should_navigate = False

        with self._lock:
            self._allowlist_guards_by_task[task_id] = session_guard
            self._authorizations_by_task[task_id] = authorization
            self._llm_contexts_by_task[task_id] = llm_ctx
            self._budget_overrides_by_task[task_id] = budget_ov
            self._download_subdir_by_task[task_id] = clean_download_subdir
            if published_script is not None:
                self._origin_script_by_task[task_id] = (published_script.script_id, published_script.version)
            if park_on_l3:
                self._batch_park_l3_tasks.add(task_id)
            if is_batch:
                self._batch_is_batch_tasks.add(task_id)
            if now_local is not None:
                self._batch_now_local_by_task[task_id] = now_local

        if clean_download_subdir:
            _, init_dl_dir_rel = resolve_task_download_dir(
                self.downloads_root(),
                tenant_id=user.tenant_id,
                task_id=task_id,
                download_subdir=clean_download_subdir,
            )
            with suppress(Exception):
                cur_init = self.state_store.get_task(task_id)
                cur_init_rcpt = json.loads(cur_init.receipt_summary_json or "{}") if cur_init else {}
                if isinstance(cur_init_rcpt, dict):
                    cur_init_rcpt["download_dir"] = init_dl_dir_rel
                    self.state_store.update_task(task_id, receipt_summary=cur_init_rcpt)

        self.sse_bus.publish(
            task_id,
            tenant_id=user.tenant_id,
            event_type="task_status",
            data={"status": "QUEUED"},
            forbidden_secrets=forbidden,
        )

        on_event = self._build_event_callback(
            tenant_id=user.tenant_id,
            task_id=task_id,
            credential_id=credential_id,
            user_id=user.user_id,
        )
        on_audit = self._build_audit_callback(
            tenant_id=user.tenant_id,
            task_id=task_id,
            actor_role=user.role,
            actor_id=user.user_id,
            credential_id=credential_id,
            user_id=user.user_id,
        )

        async def _runner() -> TaskSummaryResponse:
            session: BrowserSession | None = None
            decompose_resps: list[Any] = []
            try:
                if eff_strategy == "parallel_auto" and published_script is None:
                    cur_pre = self.state_store.get_task(task_id)
                    if self.is_cancel_requested(task_id) or (
                        cur_pre is not None and cur_pre.status in _TERMINAL_TASK_STATUSES
                    ):
                        await self._release_task_session(task_id, cleanup_state=True)
                        return self._to_task_summary(cur_pre if cur_pre is not None else created_task)

                    dag_graph = None
                    dag_topo: list[str] = []
                    max_sub = max(2, min(6, max(int(getattr(self.settings, "max_parallel_subtasks", 3) or 3), 6)))
                    att_names = [Path(str(a)).name for a in attachments]
                    cred_sum_for_dag = self.orchestrator._get_credential_summary(credential_id)
                    self.sse_bus.publish(
                        task_id,
                        tenant_id=user.tenant_id,
                        event_type="llm_thinking",
                        data={"stage": "decompose", "channel": "text", "step_no": 0},
                        forbidden_secrets=forbidden,
                    )
                    try:
                        with self.orchestrator.bind_task_runtime(
                            task_id,
                            tenant_llm_context=llm_ctx,
                            extra_forbidden_secrets=forbidden,
                            budget_overrides=budget_ov,
                            is_batch=is_batch,
                            now_local=now_local,
                        ):
                            dag_graph, decompose_resps = await self.orchestrator._run_abortable_llm_call(
                                task_id,
                                self.orchestrator.task_planner.decompose_parallel_dag,
                                safe_instruction,
                                attachment_names=att_names,
                                start_url=start_url,
                                max_subtasks=max_sub,
                                credential_summary=cred_sum_for_dag,
                                forbidden_secrets=forbidden,
                                tenant_llm_context=llm_ctx,
                                is_batch=is_batch,
                                now_local=now_local,
                                text_scrubber=lambda s: self.orchestrator.replace_task_inputs_in_text(task_id, s),
                            )
                    except asyncio.CancelledError:
                        await self._release_task_session(task_id, cleanup_state=True)
                        raise
                    except LLMCallAbortedError:
                        cur_aborted = self.state_store.get_task(task_id)
                        if self.is_cancel_requested(task_id) or (
                            cur_aborted is not None and cur_aborted.status == "CANCELLED"
                        ):
                            await self._release_task_session(task_id, cleanup_state=True)
                            return self._to_task_summary(cur_aborted if cur_aborted is not None else created_task)
                        dag_graph = None
                    except SecretLeakBlockedError as sec_exc:
                        await self._release_task_session(task_id, cleanup_state=True)
                        async with self.get_task_lock(task_id):
                            with suppress(AuditPersistenceError):
                                self._append_audit_strict(
                                    tenant_id=user.tenant_id,
                                    task_id=task_id,
                                    actor_role=user.role,
                                    actor_id=user.user_id,
                                    event_kind=AuditEventKind.SECURITY_ALERT,
                                    target_url=start_url,
                                    payload={"reason": "TERMINATED_SECURITY", "detail": str(sec_exc)},
                                    forbidden_secrets=forbidden,
                                    created_at=now_dt,
                                )
                            row_leak = self._update_task_and_sync_takeover(
                                task_id,
                                status="TERMINATED_SECURITY",
                                security_reason=str(sec_exc),
                                error_message=str(sec_exc),
                                now=now_dt,
                            )
                            self.sse_bus.publish(
                                task_id,
                                tenant_id=user.tenant_id,
                                event_type="security_alert",
                                data={"reason": "TERMINATED_SECURITY", "detail": str(sec_exc)},
                                forbidden_secrets=forbidden,
                            )
                            self.sse_bus.publish(
                                task_id,
                                tenant_id=user.tenant_id,
                                event_type="task_status",
                                data={"status": "TERMINATED_SECURITY"},
                                forbidden_secrets=forbidden,
                            )
                            await self._notify_batch_terminal(
                                task_id=task_id,
                                event="TERMINATED_SECURITY",
                                error_code="SECRET_LEAK_BLOCKED",
                                error_message=str(sec_exc),
                                now=now_dt,
                            )
                            return self._to_task_summary(row_leak)
                    except (SubtaskDagValidationError, StructuredRepairError, Exception) as deg_exc:
                        _LOGGER.warning(
                            "Parallel DAG decompose failed on task %s, falling back to SINGLE: %s",
                            task_id,
                            deg_exc,
                        )
                        dag_graph = None

                    if dag_graph is not None and dag_graph.should_parallelize:
                        try:
                            dag_topo = validate_subtask_dag(
                                dag_graph,
                                max_subtasks=max_sub,
                                attachment_count=len(attachments),
                            )
                        except SubtaskDagValidationError as val_exc:
                            _LOGGER.warning(
                                "Parallel DAG deterministic validation failed on task %s, falling back to SINGLE: %s",
                                task_id,
                                val_exc,
                            )
                            dag_topo = []

                    if dag_graph is not None and dag_graph.should_parallelize and len(dag_topo) >= 2:
                        upgraded = False
                        async with self.get_task_lock(task_id):
                            cur_up = self.state_store.get_task(task_id)
                            if (
                                self.is_cancel_requested(task_id)
                                or (cur_up is not None and cur_up.status in _TERMINAL_TASK_STATUSES)
                            ):
                                await self._release_task_session(task_id, cleanup_state=True)
                                return self._to_task_summary(cur_up if cur_up is not None else created_task)
                            try:
                                self._append_audit_strict(
                                    tenant_id=user.tenant_id,
                                    task_id=task_id,
                                    step_index=0,
                                    actor_role=user.role,
                                    actor_id=user.user_id,
                                    event_kind=AuditEventKind.ACTION_PLANNED,
                                    target_url=start_url,
                                    payload={
                                        "plan_status": "READY",
                                        "orchestration_mode": "PARENT_DAG",
                                        "subtask_count": len(dag_topo),
                                        "subtask_keys": list(dag_topo),
                                    },
                                    forbidden_secrets=forbidden,
                                    created_at=now_dt,
                                )
                            except AuditPersistenceError as aud_exc:
                                return await self._escalate_on_audit_failure(
                                    task_id=task_id,
                                    tenant_id=user.tenant_id,
                                    reason=str(aud_exc),
                                    forbidden=forbidden,
                                    now=now_dt,
                                )
                            self._update_task_and_sync_takeover(
                                task_id,
                                orchestration_mode="PARENT_DAG",
                                status="RUNNING",
                                now=now_dt,
                            )
                            upgraded = True
                        if upgraded:
                            self.sse_bus.publish(
                                task_id,
                                tenant_id=user.tenant_id,
                                event_type="task_status",
                                data={"status": "RUNNING", "orchestration_mode": "PARENT_DAG"},
                                forbidden_secrets=forbidden,
                            )
                            dag_ctx = await self.dag_scheduler.start_dag(
                                parent_task_id=task_id,
                                user=user,
                                profile_id=profile_id,
                                start_url=start_url,
                                credential_id=credential_id,
                                tier=eff_tier,
                                category_code=category_code,
                                attachments=[str(a) for a in attachments],
                                amount_columns=amount_columns,
                                quantity_columns=quantity_columns,
                                extra_expected_fields=safe_extra_expected,
                                is_batch=is_batch,
                                now_local=now_local,
                                now=now,
                                upload_root=upload_root,
                                graph=dag_graph,
                                topo_order=dag_topo,
                            )
                            if wait_for_initial_pause:
                                await dag_ctx.initial_dispatch_ready.wait()
                            return self._to_task_summary(
                                self.state_store.get_task_for_tenant(task_id, tenant_id=user.tenant_id)
                            )

                try:
                    session = await self.browser_pool.acquire(task_id, profile_id)
                except asyncio.CancelledError:
                    await self._release_task_session(task_id, cleanup_state=True)
                    raise
                except BrowserPoolExhaustedError as exc:
                    await self._release_task_session(task_id, cleanup_state=True)
                    row_pool: BackendTaskModel | None = None
                    async with self.get_task_lock(task_id):
                        cur_row = self.state_store.get_task(task_id)
                        if cur_row is not None and cur_row.status in (
                            "COMPLETED",
                            "FAILED",
                            "CANCELLED",
                            "TERMINATED_SECURITY",
                        ):
                            row_pool = cur_row
                        else:
                            try:
                                self._append_audit_strict(
                                    tenant_id=user.tenant_id,
                                    task_id=task_id,
                                    actor_role=user.role,
                                    actor_id=user.user_id,
                                    event_kind=AuditEventKind.TASK_FAILED,
                                    target_url=start_url,
                                    payload={
                                        "reason": "EXECUTION_FAILED",
                                        "sub_reason": "BROWSER_POOL_EXHAUSTED",
                                        "detail": str(exc),
                                        "prompt_tokens": 0,
                                        "vision_tokens": 0,
                                        "completion_tokens": 0,
                                        "total_tokens": 0,
                                    },
                                    forbidden_secrets=forbidden,
                                )
                            except AuditPersistenceError as aud_exc:
                                if wait_for_initial_pause:
                                    with suppress(Exception):
                                        await self._escalate_on_audit_failure(
                                            task_id=task_id,
                                            tenant_id=user.tenant_id,
                                            reason=str(aud_exc),
                                            forbidden=forbidden,
                                            now=now_dt,
                                        )
                                    raise exc from None
                                return await self._escalate_on_audit_failure(
                                    task_id=task_id,
                                    tenant_id=user.tenant_id,
                                    reason=str(aud_exc),
                                    forbidden=forbidden,
                                    now=now_dt,
                                )
                            row_pool = self._update_task_and_sync_takeover(
                                task_id,
                                status="FAILED",
                                error_message=str(exc),
                            )
                            self.sse_bus.publish(
                                task_id,
                                tenant_id=user.tenant_id,
                                event_type="task_failed",
                                data={
                                    "reason": "EXECUTION_FAILED",
                                    "error_message": str(exc),
                                    "prompt_tokens": 0,
                                    "vision_tokens": 0,
                                    "completion_tokens": 0,
                                    "total_tokens": 0,
                                },
                                forbidden_secrets=forbidden,
                            )
                            self.sse_bus.publish(
                                task_id,
                                tenant_id=user.tenant_id,
                                event_type="task_status",
                                data={"status": "FAILED"},
                                forbidden_secrets=forbidden,
                            )
                            await self._notify_batch_terminal(
                                task_id=task_id,
                                event="FAILED",
                                error_code="BROWSER_POOL_EXHAUSTED",
                                error_message=str(exc),
                                now=now_dt,
                            )
                            self._notify_task_state_event(
                                tenant_id=user.tenant_id,
                                user_id=user.user_id,
                                task_id=task_id,
                                status_val="FAILED",
                                error_message=str(exc),
                                forbidden_secrets=forbidden,
                                now=now_dt,
                            )
                    if wait_for_initial_pause:
                        raise
                    assert row_pool is not None
                    return to_task_summary(row_pool)
                except Exception as exc:
                    await self._release_task_session(task_id, cleanup_state=True)
                    async with self.get_task_lock(task_id):
                        cur_row = self.state_store.get_task(task_id)
                        if cur_row is not None and cur_row.status in (
                            "COMPLETED",
                            "FAILED",
                            "CANCELLED",
                            "TERMINATED_SECURITY",
                        ):
                            return to_task_summary(cur_row)
                        try:
                            self._append_audit_strict(
                                tenant_id=user.tenant_id,
                                task_id=task_id,
                                actor_role=user.role,
                                actor_id=user.user_id,
                                event_kind=AuditEventKind.TASK_FAILED,
                                target_url=start_url,
                                payload={
                                    "reason": "EXECUTION_FAILED",
                                    "detail": str(exc),
                                    "prompt_tokens": 0,
                                    "vision_tokens": 0,
                                    "completion_tokens": 0,
                                    "total_tokens": 0,
                                },
                                forbidden_secrets=forbidden,
                            )
                        except AuditPersistenceError as aud_exc:
                            return await self._escalate_on_audit_failure(
                                task_id=task_id,
                                tenant_id=user.tenant_id,
                                reason=str(aud_exc),
                                forbidden=forbidden,
                                now=now_dt,
                            )
                        row_acq = self._update_task_and_sync_takeover(
                            task_id,
                            status="FAILED",
                            error_message=str(exc),
                        )
                        self.sse_bus.publish(
                            task_id,
                            tenant_id=user.tenant_id,
                            event_type="task_failed",
                            data={"reason": "EXECUTION_FAILED", "error_message": str(exc)},
                            forbidden_secrets=forbidden,
                        )
                        self.sse_bus.publish(
                            task_id,
                            tenant_id=user.tenant_id,
                            event_type="task_status",
                            data={"status": "FAILED"},
                            forbidden_secrets=forbidden,
                        )
                        await self._notify_batch_terminal(
                            task_id=task_id,
                            event="FAILED",
                            error_code="EXECUTION_FAILED",
                            error_message=str(exc),
                            now=now_dt,
                        )
                        self._notify_task_state_event(
                            tenant_id=user.tenant_id,
                            user_id=user.user_id,
                            task_id=task_id,
                            status_val="FAILED",
                            error_message=str(exc),
                            forbidden_secrets=forbidden,
                            now=now_dt,
                        )
                        return to_task_summary(row_acq)

                try:
                    async with self.get_task_lock(task_id):
                        cur_row = self.state_store.get_task(task_id)
                        if cur_row is not None and cur_row.status in (
                            "CANCELLED",
                            "COMPLETED",
                            "FAILED",
                            "TERMINATED_SECURITY",
                        ):
                            with suppress(Exception):
                                await self.browser_pool.release(session.session_id)
                            await self._release_task_session(task_id, cleanup_state=True)
                            return to_task_summary(cur_row)
                        with self._lock:
                            self._sessions_by_task[task_id] = session
                        self._configure_session_downloads(
                            session,
                            tenant_id=user.tenant_id,
                            task_id=task_id,
                            download_subdir=clean_download_subdir,
                            forbidden_secrets=forbidden,
                        )
                        self._update_task_and_sync_takeover(
                            task_id,
                            status="RUNNING",
                            active_session_id=session.session_id,
                            now=now_dt,
                        )
                        self.sse_bus.publish(
                            task_id,
                            tenant_id=user.tenant_id,
                            event_type="task_status",
                            data={"status": "RUNNING"},
                            forbidden_secrets=forbidden,
                        )
                        self.live_hub.notify_frame_dirty(task_id)
                except asyncio.CancelledError:
                    with self._lock:
                        tracked = self._sessions_by_task.get(task_id)
                    if session is not None and tracked is not session:
                        with suppress(Exception):
                            await self.browser_pool.release(session.session_id)
                    await self._release_task_session(task_id, cleanup_state=True)
                    raise

                try:
                    if should_navigate:
                        await session.goto(start_url)
                        self.live_hub.notify_frame_dirty(task_id)
                except asyncio.CancelledError:
                    await self._release_task_session(task_id, cleanup_state=True)
                    raise
                except DomainNotAllowedError as exc:
                    await self._release_task_session(task_id, cleanup_state=True)
                    row_sec: BackendTaskModel | None = None
                    async with self.get_task_lock(task_id):
                        cur_row = self.state_store.get_task(task_id)
                        if cur_row is not None and cur_row.status in (
                            "CANCELLED",
                            "COMPLETED",
                            "FAILED",
                            "TERMINATED_SECURITY",
                        ):
                            row_sec = cur_row
                        else:
                            with suppress(AuditPersistenceError):
                                self._append_audit_strict(
                                    tenant_id=user.tenant_id,
                                    task_id=task_id,
                                    actor_role=user.role,
                                    actor_id=user.user_id,
                                    event_kind=AuditEventKind.SECURITY_ALERT,
                                    target_url=start_url,
                                    payload={
                                        "reason": "TERMINATED_SECURITY",
                                        "detail": str(exc),
                                        "prompt_tokens": 0,
                                        "vision_tokens": 0,
                                        "completion_tokens": 0,
                                        "total_tokens": 0,
                                    },
                                    forbidden_secrets=forbidden,
                                )
                            row_sec = self._update_task_and_sync_takeover(
                                task_id,
                                status="TERMINATED_SECURITY",
                                security_reason=str(exc),
                                error_message=str(exc),
                            )
                            self.sse_bus.publish(
                                task_id,
                                tenant_id=user.tenant_id,
                                event_type="security_alert",
                                data={"reason": "TERMINATED_SECURITY", "detail": str(exc)},
                                forbidden_secrets=forbidden,
                            )
                            self.sse_bus.publish(
                                task_id,
                                tenant_id=user.tenant_id,
                                event_type="task_status",
                                data={"status": "TERMINATED_SECURITY"},
                                forbidden_secrets=forbidden,
                            )
                            await self._notify_batch_terminal(
                                task_id=task_id,
                                event="TERMINATED_SECURITY",
                                error_code="DOMAIN_NOT_ALLOWED",
                                error_message=str(exc),
                                now=now_dt,
                            )
                            self._notify_task_state_event(
                                tenant_id=user.tenant_id,
                                user_id=user.user_id,
                                task_id=task_id,
                                status_val="TERMINATED_SECURITY",
                                security_reason=str(exc),
                                forbidden_secrets=forbidden,
                                now=now_dt,
                            )
                    if wait_for_initial_pause:
                        raise
                    assert row_sec is not None
                    return to_task_summary(row_sec)
                except Exception as exc:
                    await self._release_task_session(task_id, cleanup_state=True)
                    async with self.get_task_lock(task_id):
                        cur_row = self.state_store.get_task(task_id)
                        if cur_row is not None and cur_row.status in (
                            "CANCELLED",
                            "COMPLETED",
                            "FAILED",
                            "TERMINATED_SECURITY",
                        ):
                            return to_task_summary(cur_row)
                        try:
                            self._append_audit_strict(
                                tenant_id=user.tenant_id,
                                task_id=task_id,
                                actor_role=user.role,
                                actor_id=user.user_id,
                                event_kind=AuditEventKind.TASK_FAILED,
                                target_url=start_url,
                                payload={
                                    "reason": "EXECUTION_FAILED",
                                    "detail": str(exc),
                                    "prompt_tokens": 0,
                                    "vision_tokens": 0,
                                    "completion_tokens": 0,
                                    "total_tokens": 0,
                                },
                                forbidden_secrets=forbidden,
                            )
                        except AuditPersistenceError as aud_exc:
                            return await self._escalate_on_audit_failure(
                                task_id=task_id,
                                tenant_id=user.tenant_id,
                                reason=str(aud_exc),
                                forbidden=forbidden,
                                now=now_dt,
                            )
                        row_goto = self._update_task_and_sync_takeover(task_id, status="FAILED", error_message=str(exc))
                        self.sse_bus.publish(
                            task_id,
                            tenant_id=user.tenant_id,
                            event_type="task_failed",
                            data={"reason": "EXECUTION_FAILED", "error_message": str(exc)},
                            forbidden_secrets=forbidden,
                        )
                        self.sse_bus.publish(
                            task_id,
                            tenant_id=user.tenant_id,
                            event_type="task_status",
                            data={"status": "FAILED"},
                            forbidden_secrets=forbidden,
                        )
                        await self._notify_batch_terminal(
                            task_id=task_id,
                            event="FAILED",
                            error_code="EXECUTION_FAILED",
                            error_message=str(exc),
                            now=now_dt,
                        )
                        self._notify_task_state_event(
                            tenant_id=user.tenant_id,
                            user_id=user.user_id,
                            task_id=task_id,
                            status_val="FAILED",
                            error_message=str(exc),
                            forbidden_secrets=forbidden,
                            now=now_dt,
                        )
                        return to_task_summary(row_goto)

                try:
                    with self.orchestrator.bind_task_runtime(
                        task_id,
                        tenant_llm_context=llm_ctx,
                        extra_forbidden_secrets=forbidden,
                        budget_overrides=budget_ov,
                        is_batch=is_batch,
                        now_local=now_local,
                    ):
                        if published_script is not None:
                            replay_state = await self.replay_runner.start_replay(
                                session,
                                published_script,
                                task_id=task_id,
                                tenant_id=user.tenant_id,
                                profile_id=profile_id,
                                start_url=start_url,
                                instruction=safe_instruction,
                                credential_id=credential_id,
                                tier=eff_tier,
                                attachment_paths=attachments,
                                script_params=dict(script_params or {}),
                                extra_expected_fields=safe_extra_expected,
                                actor_role=user.role,
                                actor_id=user.user_id,
                                authorization=authorization,
                                now=now_dt,
                                now_local=now_local,
                                on_event=on_event,
                                on_audit=on_audit,
                            )
                            with self._lock:
                                self._replay_states_by_task[task_id] = replay_state
                            run_state = replay_state.run_state
                        else:
                            run_state = await self.orchestrator.run_task(
                                session,
                                instruction=safe_instruction,
                                attachments=attachments,
                                amount_columns=amount_columns,
                                quantity_columns=quantity_columns,
                                extra_expected_fields=safe_extra_expected,
                                tier=eff_tier,
                                credential_id=credential_id,
                                authorization=authorization,
                                actor_role=user.role,
                                actor_id=user.user_id,
                                task_id=task_id,
                                now=now_dt,
                                on_event=on_event,
                                on_audit=on_audit,
                                tenant_id=user.tenant_id,
                                tenant_llm_context=llm_ctx,
                                extra_forbidden_secrets=forbidden,
                                budget_overrides=budget_ov,
                                is_batch=is_batch,
                                now_local=now_local,
                            )
                    if decompose_resps:
                        run_state = self.orchestrator.merge_extra_llm_responses(run_state, decompose_resps)
                    async with self.get_task_lock(task_id):
                        cur_row = self.state_store.get_task(task_id)
                        if cur_row is not None and cur_row.status == "CANCELLED":
                            await self._release_task_session(task_id, cleanup_state=True)
                            return to_task_summary(cur_row)
                        return await self._finalize_orchestrator_state(
                            tenant_id=user.tenant_id,
                            user_id=user.user_id,
                            user_role=user.role,
                            state=run_state,
                            session=session,
                            now=now,
                        )
                except asyncio.CancelledError:
                    await self._release_task_session(task_id, cleanup_state=True)
                    raise
                except LLMCallAbortedError:
                    await self._release_task_session(task_id, cleanup_state=True)
                    cur_row = self.state_store.get_task(task_id)
                    if cur_row is not None:
                        return to_task_summary(cur_row)
                    raise
                except AuditPersistenceError as exc:
                    async with self.get_task_lock(task_id):
                        cur_row = self.state_store.get_task(task_id)
                        if cur_row is not None and cur_row.status == "CANCELLED":
                            await self._release_task_session(task_id, cleanup_state=True)
                            return to_task_summary(cur_row)
                        return await self._escalate_on_audit_failure(
                            task_id=task_id,
                            tenant_id=user.tenant_id,
                            reason=str(exc),
                            forbidden=forbidden,
                        )
                except Exception as exc:
                    await self._release_task_session(task_id, cleanup_state=True)
                    async with self.get_task_lock(task_id):
                        cur_row = self.state_store.get_task(task_id)
                        if cur_row is not None and cur_row.status == "CANCELLED":
                            return to_task_summary(cur_row)
                        try:
                            self._append_audit_strict(
                                tenant_id=user.tenant_id,
                                task_id=task_id,
                                actor_role=user.role,
                                actor_id=user.user_id,
                                event_kind=AuditEventKind.TASK_FAILED,
                                payload={
                                    "reason": "EXECUTION_FAILED",
                                    "detail": str(exc),
                                    "prompt_tokens": 0,
                                    "vision_tokens": 0,
                                    "completion_tokens": 0,
                                    "total_tokens": 0,
                                },
                                forbidden_secrets=forbidden,
                            )
                        except AuditPersistenceError as aud_exc:
                            return await self._escalate_on_audit_failure(
                                task_id=task_id,
                                tenant_id=user.tenant_id,
                                reason=str(aud_exc),
                                forbidden=forbidden,
                            )
                        row_err = self._update_task_and_sync_takeover(task_id, status="FAILED", error_message=str(exc))
                        self.sse_bus.publish(
                            task_id,
                            tenant_id=user.tenant_id,
                            event_type="task_failed",
                            data={"reason": "EXECUTION_FAILED", "error_message": str(exc)},
                            forbidden_secrets=forbidden,
                        )
                        self.sse_bus.publish(
                            task_id,
                            tenant_id=user.tenant_id,
                            event_type="task_status",
                            data={"status": "FAILED"},
                            forbidden_secrets=forbidden,
                        )
                        await self._notify_batch_terminal(
                            task_id=task_id,
                            event="FAILED",
                            error_code="EXECUTION_FAILED",
                            error_message=str(exc),
                            now=now,
                        )
                        self._notify_task_state_event(
                            tenant_id=user.tenant_id,
                            user_id=user.user_id,
                            task_id=task_id,
                            status_val="FAILED",
                            error_message=str(exc),
                            forbidden_secrets=forbidden,
                            now=now,
                        )
                        return to_task_summary(row_err)
            finally:
                cur_bg = asyncio.current_task()
                with self._lock:
                    if cur_bg is not None and self._bg_tasks.get(task_id) is cur_bg:
                        self._bg_tasks.pop(task_id, None)

        if wait_for_initial_pause:
            return await _runner()

        bg = asyncio.create_task(_runner(), name=f"backend-task-{task_id}")
        with self._lock:
            self._bg_tasks[task_id] = bg
        return self._to_task_summary(self.state_store.get_task_for_tenant(task_id, tenant_id=user.tenant_id))

    async def submit_clarification(
        self,
        *,
        user: AuthenticatedUser,
        task_id: str,
        answers: str | dict[str, str],
        extra_attachments: Sequence[Path | str] = (),
        now: datetime | None = None,
        wait_for_completion: bool = True,
    ) -> TaskSummaryResponse:
        async with self.get_task_lock(task_id):
            task = self.state_store.get_task_for_tenant(task_id, tenant_id=user.tenant_id)
            assert_owner_or_admin(user, task.initiator_id, resource_label="任务", resource_id=task.task_id)
            with self._lock:
                existing_bg = self._bg_tasks.get(task_id)
            if existing_bg is not None and not existing_bg.done():
                raise TaskConflictError(
                    status_code=409,
                    error_code="TASK_ALREADY_RUNNING",
                    detail="任务正在后台执行中，请勿重复提交补充信息",
                )
            if task.status != "NEEDS_CLARIFICATION":
                raise TaskConflictError(
                    error_code="INVALID_TASK_STATE",
                    detail=f"任务状态为 {task.status}，无法提交澄清",
                )
            session = self.get_session(task_id)
            run_state = self.get_run_state(task_id)
            if session is None or not session.is_alive() or run_state is None:
                await self._release_task_session(task_id, cleanup_state=True)
                self._update_task_and_sync_takeover(task_id, status="NEEDS_RERUN", suspended_since_iso=None)
                await self._notify_batch_terminal(
                    task_id=task_id,
                    event="NEEDS_RERUN",
                    error_code="SESSION_EXPIRED_REQUIRES_RERUN",
                    error_message="浏览器会话已失效，任务需要重新执行",
                    now=now,
                )
                raise TaskConflictError(
                    error_code="SESSION_EXPIRED_REQUIRES_RERUN",
                    detail="浏览器会话已失效，任务需要重新执行",
                )
            if not has_effective_clarification_answers(answers) and not extra_attachments:
                raise TaskConflictError(
                    status_code=422,
                    error_code="EMPTY_CLARIFICATION",
                    detail="请至少填写补充说明或上传至少一个附件",
                )
            preparsed_extra: tuple[tuple[str, ...], tuple[Any, ...]] | None = None
            merged_attachment_paths: list[str] | None = None
            if extra_attachments:
                extra_norm_paths, extra_summaries = self.orchestrator._prepare_attachments(
                    extra_attachments,
                    amount_columns=run_state.amount_columns,
                    quantity_columns=run_state.quantity_columns,
                )
                preparsed_extra = (extra_norm_paths, extra_summaries)
                try:
                    existing_paths = json.loads(task.attachment_paths_json or "[]")
                except json.JSONDecodeError:
                    existing_paths = []
                if not isinstance(existing_paths, list):
                    existing_paths = []
                seen_paths = {str(p) for p in existing_paths}
                merged_attachment_paths = [str(p) for p in existing_paths]
                for norm_p in extra_norm_paths:
                    if norm_p not in seen_paths:
                        seen_paths.add(norm_p)
                        merged_attachment_paths.append(norm_p)
            auth = self._authorizations_by_task.get(task_id)
            with self._lock:
                llm_ctx = self._llm_contexts_by_task.get(task_id)
                budget_ov = self._budget_overrides_by_task.get(task_id)
                eff_is_batch = task_id in self._batch_is_batch_tasks
                eff_now_local = self._batch_now_local_by_task.get(task_id)
                replay_state = self._replay_states_by_task.get(task_id)
            forbidden = self._forbidden_secrets_for(
                task.credential_id,
                tenant_id=user.tenant_id,
                user_id=task.initiator_id,
            )
            on_event = self._build_event_callback(
                tenant_id=user.tenant_id,
                task_id=task_id,
                credential_id=task.credential_id,
                user_id=task.initiator_id,
            )
            on_audit = self._build_audit_callback(
                tenant_id=user.tenant_id,
                task_id=task_id,
                actor_role=user.role,
                actor_id=user.user_id,
                credential_id=task.credential_id,
                user_id=task.initiator_id,
            )
            if isinstance(answers, Mapping):
                sanitized_answers: str | dict[str, str] = {
                    str(k): self.orchestrator.register_task_inputs_from_text(task_id, str(v))
                    for k, v in answers.items()
                }
            else:
                sanitized_answers = self.orchestrator.register_task_inputs_from_text(task_id, str(answers))
            updated_running = self._update_task_and_sync_takeover(
                task_id,
                status="RUNNING",
                suspended_since_iso=None,
                attachment_paths=merged_attachment_paths,
                now=now,
            )
            if not wait_for_completion:
                self.sse_bus.publish(
                    task_id,
                    tenant_id=user.tenant_id,
                    event_type="task_status",
                    data={"status": "RUNNING"},
                    forbidden_secrets=forbidden,
                )

            async def _run_clarify_body(*, hold_lock_already: bool) -> TaskSummaryResponse:
                try:
                    with self.orchestrator.bind_task_runtime(
                        task_id,
                        tenant_llm_context=llm_ctx,
                        extra_forbidden_secrets=forbidden,
                        budget_overrides=budget_ov,
                        is_batch=eff_is_batch,
                        now_local=eff_now_local,
                    ):
                        if replay_state is not None:
                            next_replay = await self.replay_runner.resume_after_clarification(
                                session,
                                replay_state,
                                sanitized_answers,
                                extra_attachments=extra_attachments,
                                preparsed_extra_attachments=preparsed_extra,
                                actor_role=user.role,
                                actor_id=user.user_id,
                                authorization=auth,
                                now=now,
                                on_event=on_event,
                                on_audit=on_audit,
                            )
                            with self._lock:
                                self._replay_states_by_task[task_id] = next_replay
                            next_state = next_replay.run_state
                        else:
                            next_state = await self.orchestrator.resume_after_clarification(
                                session,
                                run_state,
                                sanitized_answers,
                                extra_attachments=extra_attachments,
                                preparsed_extra_attachments=preparsed_extra,
                                actor_role=user.role,
                                actor_id=user.user_id,
                                authorization=auth,
                                now=now,
                                on_event=on_event,
                                on_audit=on_audit,
                                tenant_llm_context=llm_ctx,
                                extra_forbidden_secrets=forbidden,
                                budget_overrides=budget_ov,
                                is_batch=eff_is_batch,
                                now_local=eff_now_local,
                            )
                    if hold_lock_already:
                        return await self._finalize_orchestrator_state(
                            tenant_id=user.tenant_id,
                            user_id=user.user_id,
                            user_role=user.role,
                            state=next_state,
                            session=session,
                            now=now,
                        )
                    async with self.get_task_lock(task_id):
                        cur_row = self.state_store.get_task(task_id)
                        if cur_row is not None and cur_row.status == "CANCELLED":
                            await self._release_task_session(task_id, cleanup_state=True)
                            return to_task_summary(cur_row)
                        return await self._finalize_orchestrator_state(
                            tenant_id=user.tenant_id,
                            user_id=user.user_id,
                            user_role=user.role,
                            state=next_state,
                            session=session,
                            now=now,
                        )
                except asyncio.CancelledError:
                    await self._release_task_session(task_id, cleanup_state=True)
                    raise
                except LLMCallAbortedError:
                    await self._release_task_session(task_id, cleanup_state=True)
                    cur_row = self.state_store.get_task(task_id)
                    if cur_row is not None:
                        return to_task_summary(cur_row)
                    raise
                except AuditPersistenceError as exc:
                    if hold_lock_already:
                        await self._escalate_on_audit_failure(
                            task_id=task_id,
                            tenant_id=user.tenant_id,
                            reason=str(exc),
                            forbidden=forbidden,
                            now=now,
                        )
                        raise TaskConflictError(
                            status_code=503,
                            error_code="AUDIT_PERSISTENCE_FAILED",
                            detail=str(exc),
                        ) from None
                    async with self.get_task_lock(task_id):
                        cur_row = self.state_store.get_task(task_id)
                        if cur_row is not None and cur_row.status == "CANCELLED":
                            await self._release_task_session(task_id, cleanup_state=True)
                            return to_task_summary(cur_row)
                        return await self._escalate_on_audit_failure(
                            task_id=task_id,
                            tenant_id=user.tenant_id,
                            reason=str(exc),
                            forbidden=forbidden,
                            now=now,
                        )
                except Exception as exc:
                    if hold_lock_already:
                        await self._release_task_session(task_id, cleanup_state=True)
                        with suppress(AuditPersistenceError):
                            self._append_audit_strict(
                                tenant_id=user.tenant_id,
                                task_id=task_id,
                                step_index=run_state.steps_used,
                                actor_role=user.role,
                                actor_id=user.user_id,
                                event_kind=AuditEventKind.TASK_FAILED,
                                payload={"reason": "EXECUTION_FAILED", "detail": str(exc)},
                                forbidden_secrets=forbidden,
                                created_at=now,
                            )
                        self._update_task_and_sync_takeover(task_id, status="FAILED", error_message=str(exc), now=now)
                        await self._notify_batch_terminal(
                            task_id=task_id,
                            event="FAILED",
                            error_code="EXECUTION_FAILED",
                            error_message=str(exc),
                            now=now,
                        )
                        raise TaskConflictError(
                            status_code=500,
                            error_code="EXECUTION_FAILED",
                            detail=str(exc),
                        ) from None
                    await self._release_task_session(task_id, cleanup_state=True)
                    async with self.get_task_lock(task_id):
                        cur_row = self.state_store.get_task(task_id)
                        if cur_row is not None and cur_row.status in (
                            "CANCELLED",
                            "COMPLETED",
                            "FAILED",
                            "TERMINATED_SECURITY",
                        ):
                            return to_task_summary(cur_row)
                        try:
                            self._append_audit_strict(
                                tenant_id=user.tenant_id,
                                task_id=task_id,
                                step_index=run_state.steps_used,
                                actor_role=user.role,
                                actor_id=user.user_id,
                                event_kind=AuditEventKind.TASK_FAILED,
                                payload={"reason": "EXECUTION_FAILED", "detail": str(exc)},
                                forbidden_secrets=forbidden,
                                created_at=now,
                            )
                        except AuditPersistenceError as aud_exc:
                            return await self._escalate_on_audit_failure(
                                task_id=task_id,
                                tenant_id=user.tenant_id,
                                reason=str(aud_exc),
                                forbidden=forbidden,
                                now=now,
                            )
                        row_err = self._update_task_and_sync_takeover(
                            task_id,
                            status="FAILED",
                            suspended_since_iso=None,
                            error_message=str(exc),
                            now=now,
                        )
                        self.sse_bus.publish(
                            task_id,
                            tenant_id=user.tenant_id,
                            event_type="task_failed",
                            data={"reason": "EXECUTION_FAILED", "error_message": str(exc)},
                            forbidden_secrets=forbidden,
                        )
                        self.sse_bus.publish(
                            task_id,
                            tenant_id=user.tenant_id,
                            event_type="task_status",
                            data={"status": "FAILED"},
                            forbidden_secrets=forbidden,
                        )
                        await self._notify_batch_terminal(
                            task_id=task_id,
                            event="FAILED",
                            error_code="EXECUTION_FAILED",
                            error_message=str(exc),
                            now=now,
                        )
                        self._notify_task_state_event(
                            tenant_id=user.tenant_id,
                            user_id=user.user_id,
                            task_id=task_id,
                            status_val="FAILED",
                            error_message=str(exc),
                            forbidden_secrets=forbidden,
                            now=now,
                        )
                        return to_task_summary(row_err)
                finally:
                    cur_bg = asyncio.current_task()
                    with self._lock:
                        if cur_bg is not None and self._bg_tasks.get(task_id) is cur_bg:
                            self._bg_tasks.pop(task_id, None)

            if wait_for_completion:
                return await _run_clarify_body(hold_lock_already=True)

            bg = asyncio.create_task(_run_clarify_body(hold_lock_already=False), name=f"backend-clarify-{task_id}")
            with self._lock:
                self._bg_tasks[task_id] = bg
            return to_task_summary(updated_running)

    async def request_takeover(
        self,
        *,
        user: AuthenticatedUser,
        task_id: str,
        now: datetime | None = None,
    ) -> TaskSummaryResponse:
        """短锁 self._lock 复核非终态并登记主动请求人工接管，不等待耗时任务执行锁。"""
        _ = now
        task = self.state_store.get_task_for_tenant(task_id, tenant_id=user.tenant_id)
        assert_owner_or_admin(user, task.initiator_id, resource_label="任务", resource_id=task.task_id)
        if str(getattr(task, "orchestration_mode", "SINGLE") or "SINGLE") == "PARENT_DAG":
            raise TaskConflictError(
                status_code=409,
                error_code="INVALID_TASK_STATE",
                detail="并行编排父任务不持有独立浏览器会话，请切换至具体子任务页签发起人工接管",
            )
        with self._lock:
            eff_status = task.status
            mem = self._mem_status_by_task.get(task_id)
            if mem is not None:
                mem_status, mem_ts = mem
                if (
                    mem_ts > task.updated_at_iso
                    or (mem_ts == task.updated_at_iso and mem_status in _TERMINAL_TASK_STATUSES)
                ):
                    eff_status = mem_status
            if eff_status == "WAITING_HUMAN_TAKEOVER":
                return to_task_summary(task)
            if eff_status not in ("QUEUED", "RUNNING"):
                raise TaskConflictError(
                    status_code=409,
                    error_code="INVALID_TASK_STATE",
                    detail=f"当前任务状态为 {eff_status}，无法主动切入人工接管",
                )
            self.orchestrator.request_manual_takeover(task_id)
        forbidden = self._forbidden_secrets_for(
            task.credential_id,
            tenant_id=user.tenant_id,
            user_id=task.initiator_id,
        )
        self.sse_bus.publish(
            task_id,
            tenant_id=user.tenant_id,
            event_type="task_status",
            data={"status": eff_status, "manual_takeover_requested": True},
            forbidden_secrets=forbidden,
        )
        self.live_hub.notify_frame_dirty(task_id)
        return to_task_summary(task)

    async def complete_takeover(
        self,
        *,
        user: AuthenticatedUser,
        task_id: str,
        now: datetime | None = None,
        wait_for_completion: bool = True,
    ) -> TaskSummaryResponse:
        async with self.get_task_lock(task_id):
            task = self.state_store.get_task_for_tenant(task_id, tenant_id=user.tenant_id)
            assert_owner_or_admin(user, task.initiator_id, resource_label="任务", resource_id=task.task_id)
            with self._lock:
                existing_bg = self._bg_tasks.get(task_id)
            if existing_bg is not None and not existing_bg.done():
                raise TaskConflictError(
                    status_code=409,
                    error_code="TASK_ALREADY_RUNNING",
                    detail="任务正在后台核验交回并继续执行中，请勿重复提交",
                )
            if task.status != "WAITING_HUMAN_TAKEOVER":
                raise TaskConflictError(
                    error_code="INVALID_TASK_STATE",
                    detail=f"任务状态为 {task.status}，非人工接管挂起态",
                )
            session = self.get_session(task_id)
            run_state = self.get_run_state(task_id)
            if session is None or not session.is_alive() or run_state is None:
                await self._release_task_session(task_id, cleanup_state=True)
                self._update_task_and_sync_takeover(task_id, status="NEEDS_RERUN", suspended_since_iso=None)
                await self._notify_batch_terminal(
                    task_id=task_id,
                    event="NEEDS_RERUN",
                    error_code="SESSION_EXPIRED_REQUIRES_RERUN",
                    error_message="会话已失效，请重新发起任务",
                    now=now,
                )
                raise TaskConflictError(
                    error_code="SESSION_EXPIRED_REQUIRES_RERUN",
                    detail="会话已失效，请重新发起任务",
                )
            auth = self._authorizations_by_task.get(task_id)
            with self._lock:
                llm_ctx = self._llm_contexts_by_task.get(task_id)
                budget_ov = self._budget_overrides_by_task.get(task_id)
                eff_is_batch = task_id in self._batch_is_batch_tasks
                eff_now_local = self._batch_now_local_by_task.get(task_id)
                replay_state = self._replay_states_by_task.get(task_id)
            on_event = self._build_event_callback(
                tenant_id=user.tenant_id,
                task_id=task_id,
                credential_id=task.credential_id,
                user_id=task.initiator_id,
            )
            on_audit = self._build_audit_callback(
                tenant_id=user.tenant_id,
                task_id=task_id,
                actor_role=user.role,
                actor_id=user.user_id,
                credential_id=task.credential_id,
                user_id=task.initiator_id,
            )
            forbidden = self._forbidden_secrets_for(
                task.credential_id,
                tenant_id=user.tenant_id,
                user_id=task.initiator_id,
            )

            async def _run_takeover_body(*, hold_lock_already: bool) -> TaskSummaryResponse:
                try:
                    with self.orchestrator.bind_task_runtime(
                        task_id,
                        tenant_llm_context=llm_ctx,
                        extra_forbidden_secrets=forbidden,
                        budget_overrides=budget_ov,
                        is_batch=eff_is_batch,
                        now_local=eff_now_local,
                    ):
                        if replay_state is not None:
                            next_replay = await self.replay_runner.resume_after_takeover(
                                session,
                                replay_state,
                                actor_role=user.role,
                                actor_id=user.user_id,
                                authorization=auth,
                                now=now,
                                on_event=on_event,
                                on_audit=on_audit,
                            )
                            with self._lock:
                                self._replay_states_by_task[task_id] = next_replay
                            next_state = next_replay.run_state
                        else:
                            next_state = await self.orchestrator.resume_after_takeover(
                                session,
                                run_state,
                                actor_role=user.role,
                                actor_id=user.user_id,
                                authorization=auth,
                                now=now,
                                on_event=on_event,
                                on_audit=on_audit,
                                tenant_llm_context=llm_ctx,
                                extra_forbidden_secrets=forbidden,
                                budget_overrides=budget_ov,
                                is_batch=eff_is_batch,
                                now_local=eff_now_local,
                            )
                    if hold_lock_already:
                        return await self._finalize_orchestrator_state(
                            tenant_id=user.tenant_id,
                            user_id=user.user_id,
                            user_role=user.role,
                            state=next_state,
                            session=session,
                            now=now,
                        )
                    async with self.get_task_lock(task_id):
                        cur_row = self.state_store.get_task(task_id)
                        if cur_row is not None and cur_row.status == "CANCELLED":
                            await self._release_task_session(task_id, cleanup_state=True)
                            return to_task_summary(cur_row)
                        return await self._finalize_orchestrator_state(
                            tenant_id=user.tenant_id,
                            user_id=user.user_id,
                            user_role=user.role,
                            state=next_state,
                            session=session,
                            now=now,
                        )
                except asyncio.CancelledError:
                    await self._release_task_session(task_id, cleanup_state=True)
                    raise
                except LLMCallAbortedError:
                    await self._release_task_session(task_id, cleanup_state=True)
                    cur_row = self.state_store.get_task(task_id)
                    if cur_row is not None:
                        return to_task_summary(cur_row)
                    raise
                except HumanTakeoverRequiredError as exc:
                    if hold_lock_already:
                        raise TaskConflictError(
                            error_code="TAKEOVER_CHALLENGE_STILL_ACTIVE",
                            detail=str(exc),
                        ) from None
                    self.sse_bus.publish(
                        task_id,
                        tenant_id=user.tenant_id,
                        event_type="takeover_required",
                        data={
                            "reason": "TAKEOVER_CHALLENGE_STILL_ACTIVE",
                            "error_message": str(exc),
                        },
                        forbidden_secrets=forbidden,
                    )
                    cur_row = self.state_store.get_task(task_id)
                    return to_task_summary(cur_row if cur_row is not None else task)
                except BrowserSessionClosedError:
                    if hold_lock_already:
                        await self._release_task_session(task_id, cleanup_state=True)
                        self._update_task_and_sync_takeover(
                            task_id, status="NEEDS_RERUN", suspended_since_iso=None, now=now
                        )
                        await self._notify_batch_terminal(
                            task_id=task_id,
                            event="NEEDS_RERUN",
                            error_code="SESSION_EXPIRED_REQUIRES_RERUN",
                            error_message="会话已关闭，请重新发起任务",
                            now=now,
                        )
                        raise TaskConflictError(
                            error_code="SESSION_EXPIRED_REQUIRES_RERUN",
                            detail="会话已关闭，请重新发起任务",
                        ) from None
                    async with self.get_task_lock(task_id):
                        cur_row = self.state_store.get_task(task_id)
                        if cur_row is not None and cur_row.status == "CANCELLED":
                            await self._release_task_session(task_id, cleanup_state=True)
                            return to_task_summary(cur_row)
                        await self._release_task_session(task_id, cleanup_state=True)
                        updated_rerun = self._update_task_and_sync_takeover(
                            task_id, status="NEEDS_RERUN", suspended_since_iso=None, now=now
                        )
                        await self._notify_batch_terminal(
                            task_id=task_id,
                            event="NEEDS_RERUN",
                            error_code="SESSION_EXPIRED_REQUIRES_RERUN",
                            error_message="会话已关闭，请重新发起任务",
                            now=now,
                        )
                        self.sse_bus.publish(
                            task_id,
                            tenant_id=user.tenant_id,
                            event_type="task_failed",
                            data={"reason": "SESSION_EXPIRED_REQUIRES_RERUN", "error_message": "会话已关闭，请重新发起任务"},
                            forbidden_secrets=forbidden,
                        )
                        self.sse_bus.publish(
                            task_id,
                            tenant_id=user.tenant_id,
                            event_type="task_status",
                            data={"status": "NEEDS_RERUN", "reason": "SESSION_EXPIRED_REQUIRES_RERUN"},
                            forbidden_secrets=forbidden,
                        )
                        return to_task_summary(updated_rerun)
                except AuditPersistenceError as exc:
                    cur_row = None
                    with suppress(KeyError):
                        cur_row = self.state_store.get_task_for_tenant(task_id, tenant_id=user.tenant_id)
                    if cur_row is not None and cur_row.status == "WAITING_HUMAN_TAKEOVER":
                        if hold_lock_already:
                            raise TaskConflictError(
                                status_code=503,
                                error_code="AUDIT_PERSISTENCE_FAILED",
                                detail=str(exc),
                            ) from None
                        self.sse_bus.publish(
                            task_id,
                            tenant_id=user.tenant_id,
                            event_type="takeover_required",
                            data={
                                "reason": "AUDIT_PERSISTENCE_FAILED",
                                "error_message": str(exc),
                            },
                            forbidden_secrets=forbidden,
                        )
                        return to_task_summary(cur_row)
                    if hold_lock_already:
                        await self._escalate_on_audit_failure(
                            task_id=task_id,
                            tenant_id=user.tenant_id,
                            reason=str(exc),
                            forbidden=forbidden,
                            now=now,
                        )
                        raise TaskConflictError(
                            status_code=503,
                            error_code="AUDIT_PERSISTENCE_FAILED",
                            detail=str(exc),
                        ) from None
                    async with self.get_task_lock(task_id):
                        cur_row2 = self.state_store.get_task(task_id)
                        if cur_row2 is not None and cur_row2.status == "CANCELLED":
                            await self._release_task_session(task_id, cleanup_state=True)
                            return to_task_summary(cur_row2)
                        return await self._escalate_on_audit_failure(
                            task_id=task_id,
                            tenant_id=user.tenant_id,
                            reason=str(exc),
                            forbidden=forbidden,
                            now=now,
                        )
                except Exception as exc:
                    if hold_lock_already:
                        await self._release_task_session(task_id, cleanup_state=True)
                        with suppress(AuditPersistenceError):
                            self._append_audit_strict(
                                tenant_id=user.tenant_id,
                                task_id=task_id,
                                step_index=run_state.steps_used,
                                actor_role=user.role,
                                actor_id=user.user_id,
                                event_kind=AuditEventKind.TASK_FAILED,
                                payload={"reason": "EXECUTION_FAILED", "detail": str(exc)},
                                forbidden_secrets=forbidden,
                                created_at=now,
                            )
                        self._update_task_and_sync_takeover(
                            task_id,
                            status="FAILED",
                            suspended_since_iso=None,
                            error_message=str(exc),
                            now=now,
                        )
                        await self._notify_batch_terminal(
                            task_id=task_id,
                            event="FAILED",
                            error_code="EXECUTION_FAILED",
                            error_message=str(exc),
                            now=now,
                        )
                        raise TaskConflictError(
                            status_code=500,
                            error_code="EXECUTION_FAILED",
                            detail=str(exc),
                        ) from None
                    await self._release_task_session(task_id, cleanup_state=True)
                    async with self.get_task_lock(task_id):
                        cur_row = self.state_store.get_task(task_id)
                        if cur_row is not None and cur_row.status in (
                            "CANCELLED",
                            "COMPLETED",
                            "FAILED",
                            "TERMINATED_SECURITY",
                        ):
                            return to_task_summary(cur_row)
                        try:
                            self._append_audit_strict(
                                tenant_id=user.tenant_id,
                                task_id=task_id,
                                step_index=run_state.steps_used,
                                actor_role=user.role,
                                actor_id=user.user_id,
                                event_kind=AuditEventKind.TASK_FAILED,
                                payload={"reason": "EXECUTION_FAILED", "detail": str(exc)},
                                forbidden_secrets=forbidden,
                                created_at=now,
                            )
                        except AuditPersistenceError as aud_exc:
                            return await self._escalate_on_audit_failure(
                                task_id=task_id,
                                tenant_id=user.tenant_id,
                                reason=str(aud_exc),
                                forbidden=forbidden,
                                now=now,
                            )
                        row_err = self._update_task_and_sync_takeover(
                            task_id,
                            status="FAILED",
                            suspended_since_iso=None,
                            error_message=str(exc),
                            now=now,
                        )
                        self.sse_bus.publish(
                            task_id,
                            tenant_id=user.tenant_id,
                            event_type="task_failed",
                            data={"reason": "EXECUTION_FAILED", "error_message": str(exc)},
                            forbidden_secrets=forbidden,
                        )
                        self.sse_bus.publish(
                            task_id,
                            tenant_id=user.tenant_id,
                            event_type="task_status",
                            data={"status": "FAILED"},
                            forbidden_secrets=forbidden,
                        )
                        await self._notify_batch_terminal(
                            task_id=task_id,
                            event="FAILED",
                            error_code="EXECUTION_FAILED",
                            error_message=str(exc),
                            now=now,
                        )
                        self._notify_task_state_event(
                            tenant_id=user.tenant_id,
                            user_id=user.user_id,
                            task_id=task_id,
                            status_val="FAILED",
                            error_message=str(exc),
                            forbidden_secrets=forbidden,
                            now=now,
                        )
                        return to_task_summary(row_err)
                finally:
                    cur_bg = asyncio.current_task()
                    with self._lock:
                        if cur_bg is not None and self._bg_tasks.get(task_id) is cur_bg:
                            self._bg_tasks.pop(task_id, None)

            if wait_for_completion:
                return await _run_takeover_body(hold_lock_already=True)

            bg = asyncio.create_task(_run_takeover_body(hold_lock_already=False), name=f"backend-takeover-{task_id}")
            with self._lock:
                self._bg_tasks[task_id] = bg
            return to_task_summary(task)

    async def cancel_task(
        self,
        *,
        user: AuthenticatedUser,
        task_id: str,
        reason: str = "操作员主动取消任务",
        now: datetime | None = None,
    ) -> TaskSummaryResponse:
        task = self.state_store.get_task_for_tenant(task_id, tenant_id=user.tenant_id)
        assert_owner_or_admin(user, task.initiator_id, resource_label="任务", resource_id=task.task_id)
        if task.status in ("COMPLETED", "FAILED", "CANCELLED", "TERMINATED_SECURITY"):
            return to_task_summary(task)

        with self._lock:
            self._cancel_requested_tasks.add(task_id)
        try:
            self.dag_scheduler.request_cancel_parent(task_id)
            self.orchestrator.abort_task_llm(task_id)
            with self._lock:
                bg = self._bg_tasks.pop(task_id, None)
            if bg is not None and not bg.done():
                bg.cancel()
                with suppress(asyncio.CancelledError):
                    await bg

            # W30 锁序红线（Guardrail A）：在未持有父任务 get_task_lock(parent_id) 前级联取消全部子任务并停调度器
            pre_children = self.state_store.list_subtasks_for_parent(task_id, tenant_id=user.tenant_id)
            if (
                str(getattr(task, "orchestration_mode", "SINGLE") or "SINGLE") == "PARENT_DAG"
                or pre_children
            ):
                for sub_row in pre_children:
                    if sub_row.status not in ("COMPLETED", "FAILED", "CANCELLED", "TERMINATED_SECURITY"):
                        with suppress(Exception):
                            await self.cancel_task(
                                user=user,
                                task_id=sub_row.task_id,
                                reason=reason,
                                now=now,
                            )
                await self.dag_scheduler.stop_parent(task_id)
                late_children = self.state_store.list_subtasks_for_parent(task_id, tenant_id=user.tenant_id)
                for sub_row in late_children:
                    if sub_row.status not in ("COMPLETED", "FAILED", "CANCELLED", "TERMINATED_SECURITY"):
                        with suppress(Exception):
                            await self.cancel_task(
                                user=user,
                                task_id=sub_row.task_id,
                                reason=reason,
                                now=now,
                            )

            async with self.get_task_lock(task_id):
                with self._lock:
                    late_bg = self._bg_tasks.pop(task_id, None)
                if late_bg is not None and not late_bg.done():
                    late_bg.cancel()
                    with suppress(asyncio.CancelledError):
                        await late_bg
                task = self.state_store.get_task_for_tenant(task_id, tenant_id=user.tenant_id)
                if task.status in ("COMPLETED", "FAILED", "CANCELLED", "TERMINATED_SECURITY"):
                    return to_task_summary(task)

                await self._release_task_session(task_id, cleanup_state=True)
                self._discard_deferred_terminal_sse(task_id)
                self._discard_deferred_suspend_sse(task_id)
                forbidden = self._forbidden_secrets_for(
                    task.credential_id,
                    tenant_id=user.tenant_id,
                    user_id=task.initiator_id,
                )
                self._append_audit_strict(
                    tenant_id=user.tenant_id,
                    task_id=task_id,
                    step_index=task.steps_used,
                    actor_role=user.role,
                    actor_id=user.user_id,
                    event_kind=AuditEventKind.TASK_FAILED,
                    payload={"reason": "CANCELLED", "detail": reason},
                    forbidden_secrets=forbidden,
                    created_at=now,
                )
                if task.pending_approval_id:
                    with suppress(Exception):
                        self.state_store.mark_approval_resolved(
                            task.pending_approval_id,
                            status="EXPIRED_OR_STALE",
                            now=now,
                        )
                updated = self._update_task_and_sync_takeover(
                    task_id,
                    status="CANCELLED",
                    pending_approval_id=None,
                    suspended_since_iso=None,
                    error_message=reason,
                    now=now,
                )
                self.sse_bus.publish(
                    task_id,
                    tenant_id=user.tenant_id,
                    event_type="task_failed",
                    data={"reason": "CANCELLED", "error_message": reason},
                    forbidden_secrets=forbidden,
                )
                self.sse_bus.publish(
                    task_id,
                    tenant_id=user.tenant_id,
                    event_type="task_status",
                    data={"status": "CANCELLED"},
                    forbidden_secrets=forbidden,
                )
                await self._notify_batch_terminal(
                    task_id=task_id,
                    event="CANCELLED",
                    error_code="CANCELLED",
                    error_message=reason,
                    now=now,
                )
                return self._to_task_summary(updated)
        finally:
            with self._lock:
                self._cancel_requested_tasks.discard(task_id)

    async def _relocalize_and_reissue_l3(
        self,
        *,
        approval: BackendApprovalModel,
        task: BackendTaskModel,
        session: BrowserSession | None,
        run_state: AgentRunState | None,
        drift_reason: str,
        now: datetime | None = None,
    ) -> TaskConflictError:
        """L3 过期或 DOM 漂移时：严禁重放旧 target_id，严格只读语义重定位并重新拍照签发。"""
        now_dt = _ensure_utc(now)
        forbidden = self._forbidden_secrets_for(
            task.credential_id,
            tenant_id=task.tenant_id,
            user_id=task.initiator_id,
        )
        self._append_audit_strict(
            tenant_id=task.tenant_id,
            task_id=task.task_id,
            step_index=task.steps_used,
            actor_role="SYSTEM",
            actor_id="l3-reconciler",
            event_kind=AuditEventKind.SECURITY_ALERT,
            target_url=approval.page_url,
            payload={"reason": drift_reason, "old_approval_id": approval.approval_id},
            forbidden_secrets=forbidden,
            created_at=now_dt,
        )
        with suppress(ValueError):
            self.state_store.mark_approval_resolved(
                approval.approval_id,
                status="EXPIRED_OR_STALE",
                expected_statuses=None,
                now=now_dt,
            )
        self.state_store.update_task(
            task.task_id,
            pending_approval_id=None,
            now=now_dt,
        )

        if session is None or not session.is_alive() or run_state is None:
            await self._release_task_session(task.task_id, cleanup_state=True)
            self._update_task_and_sync_takeover(
                task.task_id,
                status="NEEDS_RERUN",
                pending_approval_id=None,
                suspended_since_iso=None,
                error_message="浏览器会话已关闭或失效，需要重新执行任务",
                now=now_dt,
            )
            await self._notify_batch_terminal(
                task_id=task.task_id,
                event="NEEDS_RERUN",
                error_code="SESSION_EXPIRED_REQUIRES_RERUN",
                error_message="浏览器会话已关闭或失效，需要重新执行任务",
                now=now_dt,
            )
            return TaskConflictError(
                error_code="SESSION_EXPIRED_REQUIRES_RERUN",
                detail="浏览器会话已失效，任务已转为 NEEDS_RERUN",
            )

        exec_state = self.executor._session_states.get(session.session_id)
        if exec_state is not None and exec_state.locked_violation is not None:
            violation_reason = exec_state.locked_violation.reason
            await self._release_task_session(task.task_id, cleanup_state=True)
            self._append_audit_strict(
                tenant_id=task.tenant_id,
                task_id=task.task_id,
                step_index=task.steps_used,
                actor_role="SYSTEM",
                actor_id="l3-reconciler",
                event_kind=AuditEventKind.SECURITY_ALERT,
                target_url=session.current_url,
                payload={"reason": "TERMINATED_SECURITY", "detail": violation_reason},
                forbidden_secrets=forbidden,
                created_at=now_dt,
            )
            self._update_task_and_sync_takeover(
                task.task_id,
                status="TERMINATED_SECURITY",
                pending_approval_id=None,
                suspended_since_iso=None,
                security_reason=violation_reason,
                error_message=violation_reason,
                now=now_dt,
            )
            await self._notify_batch_terminal(
                task_id=task.task_id,
                event="TERMINATED_SECURITY",
                error_code="SESSION_LOCKED_HIGH_RISK_VIOLATION",
                error_message=violation_reason,
                now=now_dt,
            )
            return TaskConflictError(
                error_code="SESSION_LOCKED_HIGH_RISK_VIOLATION",
                detail=f"会话因高危违规已锁死，拒绝重签: {violation_reason}",
            )

        # 纯只读抽取最新页面无障碍快照
        snap_now = await self.executor.axtree_extractor.extract(session.page)
        sem = json.loads(approval.target_semantic_json or "{}")
        target_role = str(sem.get("role") or "button").strip().lower()
        target_name = str(sem.get("accessible_name") or approval.target_label or "").strip()
        target_form_id = str(sem.get("form_id") or "").strip()
        target_testid = str(sem.get("testid") or "").strip()

        matches: list[AXNode] = [
            n
            for n in snap_now.nodes
            if n.bbox.area > 0
            and not n.disabled
            and n.role.lower() == target_role
            and n.name.strip() == target_name
        ]

        # 若多个同 role/name 节点位于不同表单且旧语义指明了 form_id，尝试按所属 form_id 跨表单消歧（同表单内重复按钮仍保留多命中拒签）
        if len(matches) > 1 and target_form_id:
            form_matched: list[AXNode] = []
            for cand in matches:
                with suppress(Exception):
                    cand_meta = await self.executor.safety_gate._inspect_click_dom(session.page, cand, "")
                    if str(cand_meta.get("form_id") or "").strip() == target_form_id:
                        form_matched.append(cand)
            if form_matched:
                matches = form_matched

        if len(matches) == 1 and target_testid:
            cand_tid = matches[0].testid.strip()
            if cand_tid and cand_tid != target_testid:
                matches = []

        if len(matches) != 1:
            return TaskConflictError(
                error_code="L3_REISSUE_FAILED_REQUIRES_REPLAN",
                detail=(
                    f"语义重定位命中数为 {len(matches)}（期望唯一命中 1 个控件，"
                    f"role={target_role!r}, name={target_name!r}），绝不猜测或点击"
                ),
            )

        new_node = matches[0]
        old_action = _deserialize_pending_action(json.loads(approval.pending_action_json or "{}"))
        candidate_action = replace(old_action, target_id=new_node.element_id, selector_hint="")
        auth = self._authorizations_by_task.get(task.task_id)

        # 先执行页面 Decimal 反读对账（内存解析 {{task_input.*}} 后输出脱敏副本），再送入只读 SafetyGate.classify_action
        rec_now = await self.executor.reconcile_with_task_inputs(
            session.page,
            candidate_action.expected_fields,
            task_id=task.task_id,
            snapshot=snap_now,
            now=now_dt,
        )
        if not rec_now.all_matched:
            return TaskConflictError(
                error_code="L3_REISSUE_FAILED_REQUIRES_REPLAN",
                detail=f"漂移重定位后页面 Decimal 对账不一致: {rec_now.mismatched_fields}",
            )

        # 铁律：real_phase 必须实时取自执行器真实状态，profile_id 取自会话绑定，严禁后端猜测或硬编码 "AUTH"
        real_phase = self.executor.get_session_phase(session.session_id)
        gate_dec = await self.executor.safety_gate.classify_action(
            session.page,
            snap_now,
            candidate_action,
            profile_id=session.profile_id,
            phase=real_phase,
            auth_submit_used=bool(exec_state.auth_submit_used) if exec_state else False,
            trusted_login_patterns=tuple(exec_state.trusted_login_patterns) if exec_state else (),
            reconciliation=rec_now,
            authorization=auth,
        )
        if not gate_dec.requires_approval:
            return TaskConflictError(
                error_code="L3_REISSUE_FAILED_REQUIRES_REPLAN",
                detail="漂移重定位后控件不再属于 L3 高危动作，拒绝继续重签",
            )

        clean_png = await session.page.screenshot(type="png", full_page=False)
        roi_frame = self.executor.som_renderer.render_roi(
            clean_png,
            snap_now,
            (new_node.element_id,),
        )
        new_challenge = self.executor.approval_authority.issue_challenge(
            task_id=task.task_id,
            profile_id=session.profile_id,
            initiator_id=approval.initiator_id,
            initiator_role=approval.initiator_role,
            action=candidate_action,
            target_element_id=new_node.element_id,
            target_label=gate_dec.target_label,
            page_url=snap_now.url,
            dom_hash=snap_now.dom_hash,
            reconciliation_digest=rec_now.readback_digest,
            now=now_dt,
        )
        new_pkt = L3ApprovalPacket(
            challenge=new_challenge,
            gate_decision=gate_dec,
            reconciliation=rec_now,
            roi_frame=roi_frame,
            pending_action=candidate_action,
        )
        with self._lock:
            self._run_states_by_task[task.task_id] = replace(run_state, pending_l3_packet=new_pkt)

        roi_b64 = base64.b64encode(roi_frame.som_png_bytes).decode("ascii")
        self._append_audit_strict(
            tenant_id=task.tenant_id,
            task_id=task.task_id,
            step_index=task.steps_used,
            actor_role="SYSTEM",
            actor_id="l3-reconciler",
            event_kind=AuditEventKind.L3_APPROVAL_REQUESTED,
            target_url=new_challenge.page_url,
            payload={
                "approval_id": new_challenge.approval_id,
                "dual_review_required": bool(approval.dual_review_required),
                "reissued_from": approval.approval_id,
            },
            forbidden_secrets=forbidden,
            created_at=now_dt,
        )
        self.state_store.create_approval(
            approval_id=new_challenge.approval_id,
            task_id=task.task_id,
            tenant_id=task.tenant_id,
            profile_id=new_challenge.profile_id,
            initiator_id=new_challenge.initiator_id,
            initiator_role=new_challenge.initiator_role,
            dual_review_required=bool(approval.dual_review_required),
            target_label=gate_dec.target_label,
            page_url=new_challenge.page_url,
            target_semantic=sem,
            challenge_dict=_serialize_challenge(new_challenge),
            reconciliation_dict=_serialize_reconciliation(rec_now),
            roi_image_base64=roi_b64,
            pending_action_dict=_serialize_pending_action(candidate_action),
            expires_at_iso=new_challenge.expires_at_iso,
            reissued_from=approval.approval_id,
            now=now_dt,
        )
        self.state_store.update_task(
            task.task_id,
            pending_approval_id=new_challenge.approval_id,
            now=now_dt,
        )
        self.sse_bus.publish(
            task.task_id,
            tenant_id=task.tenant_id,
            event_type="l3_approval_required",
            data={
                "approval_id": new_challenge.approval_id,
                "reissued_from": approval.approval_id,
                "target_label": gate_dec.target_label,
                "page_url": new_challenge.page_url,
            },
            forbidden_secrets=forbidden,
        )

        err_code = "L3_CHALLENGE_EXPIRED" if drift_reason == "CHALLENGE_EXPIRED" else "L3_DOM_DRIFT_REISSUED"
        return TaskConflictError(
            error_code=err_code,
            detail=f"旧审批单 {approval.approval_id} 已失效，已安全只读重拍并签发新挑战 {new_challenge.approval_id}",
            extra={"new_approval_id": new_challenge.approval_id, "reissued_from": approval.approval_id},
        )

    async def decide_approval(
        self,
        *,
        user: AuthenticatedUser,
        approval_id: str,
        decision: ApprovalDecisionKind,
        comment: str = "",
        now: datetime | None = None,
        wait_for_completion: bool = True,
    ) -> ApprovalDecisionResponse:
        """L3 审批签章：Phase A 验签点击与 Phase B 异步续跑拆分 + 四重取消防竞态。"""
        now_dt = _ensure_utc(now)
        initial_apr = self.state_store.get_approval_for_tenant(approval_id, tenant_id=user.tenant_id)

        def _is_cancel_requested(tid: str) -> bool:
            with self._lock:
                return tid in self._cancel_requested_tasks

        async with self.get_task_lock(initial_apr.task_id):
            approval = self.state_store.get_approval_for_tenant(approval_id, tenant_id=user.tenant_id)
            task = self.state_store.get_task_for_tenant(approval.task_id, tenant_id=user.tenant_id)
            with self._lock:
                existing_bg = self._bg_tasks.get(task.task_id)
            if existing_bg is not None and not existing_bg.done():
                raise TaskConflictError(
                    status_code=409,
                    error_code="TASK_ALREADY_RUNNING",
                    detail="任务正在后台执行中，请勿重复提交审批决策",
                )
            pol = self.auth_store.get_tenant_policy(user.tenant_id)
            # W13.4 纵深防御：自批判定同时比对审批单发起人与任务发起人，任一命中即视为自批。
            is_self = user.user_id in (approval.initiator_id, task.initiator_id)
            if is_self and approval.dual_review_required:
                raise TaskConflictError(
                    status_code=403,
                    error_code="SELF_APPROVAL_FORBIDDEN",
                    detail="双人复核场景下禁止发起人自批，必须由另一名用户完成二审",
                )
            if is_self and pol.strict_admin_approval:
                raise TaskConflictError(
                    status_code=403,
                    error_code="SELF_APPROVAL_FORBIDDEN",
                    detail="当前租户已开启严格审批模式，发起人与放行人必须分离",
                )
            allow_self_flag = (not pol.strict_admin_approval) and (not approval.dual_review_required)
            allow_same_role_flag = True
            decision_event_kind = AuditEventKind.SELF_APPROVAL if is_self else AuditEventKind.L3_APPROVAL_DECISION
            approval_mode = "SELF" if is_self else "PEER"
            if approval.status not in ("PENDING", "AWAITING_SECOND_APPROVER"):
                raise TaskConflictError(
                    error_code="APPROVAL_ALREADY_RESOLVED",
                    detail=f"审批单当前状态为 {approval.status}，不可重复操作",
                )

            # 第 1 重取消防竞态：进入 Phase A 之前拦截已取消/取消意图已登记的任务，严禁触发不可逆点击
            if task.status == "CANCELLED" or _is_cancel_requested(task.task_id):
                if approval.status in ("PENDING", "AWAITING_SECOND_APPROVER"):
                    with suppress(ValueError):
                        self.state_store.mark_approval_resolved(
                            approval_id,
                            status="EXPIRED_OR_STALE",
                            expected_statuses=("PENDING", "AWAITING_SECOND_APPROVER"),
                            now=now_dt,
                        )
                raise TaskConflictError(
                    status_code=409,
                    error_code="TASK_CANCELLED",
                    detail="任务已取消，终止提交前人工确认",
                )

            session = self.get_session(task.task_id)
            run_state = self.get_run_state(task.task_id)
            expires_dt = _ensure_utc(datetime.fromisoformat(approval.expires_at_iso))

            # 鲜活度预检（过期 / 会话关闭 / URL 或 DOM 漂移）：严格走重定位重签流，绝不返回 500
            if now_dt > expires_dt:
                raise await self._relocalize_and_reissue_l3(
                    approval=approval,
                    task=task,
                    session=session,
                    run_state=run_state,
                    drift_reason="CHALLENGE_EXPIRED",
                    now=now_dt,
                )
            if session is None or not session.is_alive() or run_state is None or run_state.pending_l3_packet is None:
                raise await self._relocalize_and_reissue_l3(
                    approval=approval,
                    task=task,
                    session=session,
                    run_state=run_state,
                    drift_reason="DOM_DRIFT",
                    now=now_dt,
                )

            snap_check = await self.executor.axtree_extractor.extract(session.page)
            challenge_obj = run_state.pending_l3_packet.challenge
            if session.current_url != challenge_obj.page_url or snap_check.dom_hash != challenge_obj.dom_hash:
                raise await self._relocalize_and_reissue_l3(
                    approval=approval,
                    task=task,
                    session=session,
                    run_state=run_state,
                    drift_reason="DOM_DRIFT",
                    now=now_dt,
                )

            forbidden = self._forbidden_secrets_for(task.credential_id, tenant_id=user.tenant_id, user_id=task.initiator_id)

            # 双人复核一审放行：写入一审审计并通知二审人
            if decision == "APPROVE" and approval.dual_review_required and approval.status == "PENDING":
                self._append_audit_strict(
                    tenant_id=user.tenant_id,
                    task_id=task.task_id,
                    step_index=task.steps_used,
                    actor_role=user.role,
                    actor_id=user.user_id,
                    event_kind=AuditEventKind.L3_APPROVAL_DECISION,
                    target_url=challenge_obj.page_url,
                    payload={
                        "approval_id": approval_id,
                        "approval_stage": "FIRST",
                        "decision": "APPROVE",
                        "approver_id": user.user_id,
                        "initiator_id": approval.initiator_id,
                        "self_approval": False,
                        "approval_mode": "PEER",
                    },
                    forbidden_secrets=forbidden,
                    created_at=now_dt,
                )
                try:
                    updated_apr = self.state_store.mark_approval_first_approved(
                        approval_id,
                        approver_id=user.user_id,
                        approver_role=user.role,
                        comment=comment,
                        now=now_dt,
                    )
                except ValueError as exc:
                    raise TaskConflictError(
                        error_code="APPROVAL_ALREADY_RESOLVED",
                        detail=str(exc),
                    ) from None
                self.sse_bus.publish(
                    task.task_id,
                    tenant_id=user.tenant_id,
                    event_type="l3_approval_progressed",
                    data={
                        "approval_id": approval_id,
                        "approval_stage": "AWAITING_SECOND_APPROVER",
                        "first_approver_id": user.user_id,
                    },
                    forbidden_secrets=forbidden,
                )
                second_ids = self._eligible_approver_user_ids(
                    tenant_id=user.tenant_id,
                    initiator_id=task.initiator_id,
                    dual_review_required=True,
                    exclude_user_ids=[user.user_id],
                )
                self._notify_users_best_effort(
                    tenant_id=user.tenant_id,
                    user_ids=second_ids,
                    category="approval",
                    title="二次复核待确认",
                    content=f"任务 {task.task_id}「{approval.target_label}」已完成一审，等待二次复核确认。",
                    related_type="approval",
                    related_id=approval_id,
                    forbidden_secrets=forbidden,
                    now=now_dt,
                )
                return ApprovalDecisionResponse(
                    approval=to_approval_summary(updated_apr),
                    task=to_task_summary(task),
                )

            is_second = (
                decision == "APPROVE"
                and approval.dual_review_required
                and approval.status == "AWAITING_SECOND_APPROVER"
            )
            if is_second and approval.first_approver_id == user.user_id:
                raise TaskConflictError(
                    status_code=403,
                    error_code="DUAL_REVIEW_SAME_APPROVER",
                    detail="双人复核要求两位不同的用户独立会签，一审人与二审人不可为同一人",
                )

            sig = self.executor.approval_authority.sign_approval(
                challenge_obj,
                approver_id=user.user_id,
                approver_role=user.role,
                decision=decision,
                comment=comment,
                allow_self_approval=allow_self_flag,
                allow_same_role=allow_same_role_flag,
                now=now_dt,
            )
            auth = self._authorizations_by_task.get(task.task_id)
            with self._lock:
                llm_ctx = self._llm_contexts_by_task.get(task.task_id)
                budget_ov = self._budget_overrides_by_task.get(task.task_id)
                eff_is_batch = task.task_id in self._batch_is_batch_tasks
                eff_now_local = self._batch_now_local_by_task.get(task.task_id)
                replay_state = self._replay_states_by_task.get(task.task_id)
            on_event = self._build_event_callback(
                tenant_id=user.tenant_id,
                task_id=task.task_id,
                credential_id=task.credential_id,
            )
            on_audit = self._build_audit_callback(
                tenant_id=user.tenant_id,
                task_id=task.task_id,
                actor_role=task.initiator_role,
                actor_id=task.initiator_id,
                credential_id=task.credential_id,
            )

            # Phase A：仅完成一次性签章校验 + 单次 L3 点击/驳回（不阻塞等待 Phase B 大模型循环）；
            # 若调用方显式覆写了历史 mock 入口 resume_after_l3_decision，则保持向后兼容调用
            use_legacy_replay_mock = (
                replay_state is not None
                and "execute_l3_decision_phase" not in vars(self.replay_runner)
                and (
                    "resume_after_l3_decision" in vars(self.replay_runner)
                    or (
                        replay_state.mode == "FALLBACK_HEALING"
                        and "resume_after_l3_decision" in vars(self.orchestrator)
                    )
                )
            )
            use_legacy_orch_mock = (
                replay_state is None
                and "execute_l3_decision_phase" not in vars(self.orchestrator)
                and "resume_after_l3_decision" in vars(self.orchestrator)
            )
            try:
                with self.orchestrator.bind_task_runtime(
                    task.task_id,
                    tenant_llm_context=llm_ctx,
                    extra_forbidden_secrets=forbidden,
                    budget_overrides=budget_ov,
                    is_batch=eff_is_batch,
                    now_local=eff_now_local,
                ):
                    if use_legacy_replay_mock and replay_state is not None:
                        next_replay_legacy = await self.replay_runner.resume_after_l3_decision(
                            session,
                            replay_state,
                            signature=sig,
                            actor_role=task.initiator_role,
                            actor_id=task.initiator_id,
                            authorization=auth,
                            now=now_dt,
                            on_event=on_event,
                            on_audit=on_audit,
                        )
                        with self._lock:
                            self._replay_states_by_task[task.task_id] = next_replay_legacy
                        phase_a_state = next_replay_legacy.run_state
                        needs_continuation = False
                        initial_heal = None
                    elif replay_state is not None:
                        phase_a_replay = await self.replay_runner.execute_l3_decision_phase(
                            session,
                            replay_state,
                            signature=sig,
                            authorization=auth,
                            now=now_dt,
                            on_event=on_event,
                            on_audit=on_audit,
                        )
                        with self._lock:
                            self._replay_states_by_task[task.task_id] = phase_a_replay.replay_state
                        phase_a_state = phase_a_replay.replay_state.run_state
                        needs_continuation = phase_a_replay.needs_continuation
                        initial_heal = phase_a_replay.initial_heal
                    elif use_legacy_orch_mock:
                        phase_a_state = await self.orchestrator.resume_after_l3_decision(
                            session,
                            run_state,
                            sig,
                            actor_role=task.initiator_role,
                            actor_id=task.initiator_id,
                            authorization=auth,
                            now=now_dt,
                            on_event=on_event,
                            on_audit=on_audit,
                            tenant_llm_context=llm_ctx,
                            extra_forbidden_secrets=forbidden,
                            budget_overrides=budget_ov,
                            is_batch=eff_is_batch,
                            now_local=eff_now_local,
                        )
                        needs_continuation = False
                        initial_heal = None
                    else:
                        phase_a_out = await self.orchestrator.execute_l3_decision_phase(
                            session,
                            run_state,
                            sig,
                            authorization=auth,
                            now=now_dt,
                            on_event=on_event,
                            on_audit=on_audit,
                            budget_overrides=budget_ov,
                        )
                        phase_a_state = phase_a_out.state
                        needs_continuation = phase_a_out.needs_continuation
                        initial_heal = phase_a_out.initial_heal
            except InvalidApprovalSignatureError as exc:
                drift = "CHALLENGE_EXPIRED" if "expired" in str(exc).lower() else "DOM_DRIFT"
                raise await self._relocalize_and_reissue_l3(
                    approval=approval,
                    task=task,
                    session=session,
                    run_state=run_state,
                    drift_reason=drift,
                    now=now_dt,
                ) from None
            except AuditPersistenceError as exc:
                await self._escalate_on_audit_failure(
                    task_id=task.task_id,
                    tenant_id=user.tenant_id,
                    reason=str(exc),
                    forbidden=forbidden,
                    now=now_dt,
                )
                raise TaskConflictError(
                    status_code=503,
                    error_code="AUDIT_PERSISTENCE_FAILED",
                    detail=str(exc),
                ) from None
            except Exception as exc:
                await self._release_task_session(task.task_id, cleanup_state=True)
                self._discard_deferred_terminal_sse(task.task_id)
                self._discard_deferred_suspend_sse(task.task_id)
                cur_row_err = self.state_store.get_task(task.task_id)
                if _is_cancel_requested(task.task_id) or (
                    cur_row_err is not None and cur_row_err.status == "CANCELLED"
                ):
                    raise TaskConflictError(
                        status_code=409,
                        error_code="TASK_CANCELLED",
                        detail="任务已取消，终止提交前人工确认",
                    ) from None
                with suppress(AuditPersistenceError):
                    self._append_audit_strict(
                        tenant_id=user.tenant_id,
                        task_id=task.task_id,
                        step_index=task.steps_used,
                        actor_role=task.initiator_role,
                        actor_id=task.initiator_id,
                        event_kind=AuditEventKind.TASK_FAILED,
                        payload={"reason": "EXECUTION_FAILED", "detail": str(exc)},
                        forbidden_secrets=forbidden,
                        created_at=now_dt,
                    )
                self._update_task_and_sync_takeover(
                    task.task_id,
                    status="FAILED",
                    pending_approval_id=None,
                    suspended_since_iso=None,
                    error_message=str(exc),
                    now=now_dt,
                )
                await self._notify_batch_terminal(
                    task_id=task.task_id,
                    event="FAILED",
                    error_code="EXECUTION_FAILED",
                    error_message=str(exc),
                    now=now_dt,
                )
                raise TaskConflictError(
                    status_code=500,
                    error_code="EXECUTION_FAILED",
                    detail=str(exc),
                ) from None

            finish_now = _ensure_utc(now)
            if phase_a_state.status == "TERMINATED_SECURITY":
                updated_apr = approval
                with suppress(ValueError):
                    updated_apr = self.state_store.mark_approval_resolved(
                        approval_id,
                        status="EXPIRED_OR_STALE",
                        expected_statuses=None,
                        now=finish_now,
                    )
                task_summary = await self._finalize_orchestrator_state(
                    tenant_id=user.tenant_id,
                    user_id=task.initiator_id,
                    user_role=task.initiator_role,
                    state=phase_a_state,
                    session=session,
                    now=finish_now,
                )
                return ApprovalDecisionResponse(approval=to_approval_summary(updated_apr), task=task_summary)

            stage_label = (
                "SECOND"
                if approval.status == "AWAITING_SECOND_APPROVER"
                else ("FIRST" if (decision == "REJECT" and approval.dual_review_required) else "SINGLE")
            )
            self._append_audit_strict(
                tenant_id=user.tenant_id,
                task_id=task.task_id,
                step_index=task.steps_used,
                actor_role=user.role,
                actor_id=user.user_id,
                event_kind=decision_event_kind,
                target_url=challenge_obj.page_url,
                payload={
                    "approval_id": approval_id,
                    "approval_stage": stage_label,
                    "decision": decision,
                    "approver_id": user.user_id,
                    "initiator_id": approval.initiator_id,
                    "self_approval": is_self,
                    "approval_mode": approval_mode,
                },
                forbidden_secrets=forbidden,
                created_at=finish_now,
            )
            try:
                updated_apr = self.state_store.mark_approval_resolved(
                    approval_id,
                    status="APPROVED" if decision == "APPROVE" else "REJECTED",
                    approver_id=user.user_id,
                    decision=decision,
                    comment=comment,
                    is_second_stage=(stage_label == "SECOND"),
                    now=finish_now,
                )
            except ValueError as exc:
                raise TaskConflictError(
                    error_code="APPROVAL_ALREADY_RESOLVED",
                    detail=str(exc),
                ) from None

            if not needs_continuation:
                try:
                    task_summary = await self._finalize_orchestrator_state(
                        tenant_id=user.tenant_id,
                        user_id=task.initiator_id,
                        user_role=task.initiator_role,
                        state=phase_a_state,
                        session=session,
                        now=finish_now,
                    )
                except AuditPersistenceError as exc:
                    await self._escalate_on_audit_failure(
                        task_id=task.task_id,
                        tenant_id=user.tenant_id,
                        reason=str(exc),
                        forbidden=forbidden,
                        now=finish_now,
                    )
                    raise TaskConflictError(
                        status_code=503,
                        error_code="AUDIT_PERSISTENCE_FAILED",
                        detail=str(exc),
                    ) from None
                return ApprovalDecisionResponse(approval=to_approval_summary(updated_apr), task=task_summary)

            # 第 2 重取消防竞态：Phase A 完成后、启动 Phase B 之前复核取消标记/DB状态
            cur_row_post_a = self.state_store.get_task(task.task_id)
            if _is_cancel_requested(task.task_id) or (
                cur_row_post_a is not None and cur_row_post_a.status == "CANCELLED"
            ):
                await self._release_task_session(task.task_id, cleanup_state=True)
                self._discard_deferred_terminal_sse(task.task_id)
                self._discard_deferred_suspend_sse(task.task_id)
                return ApprovalDecisionResponse(
                    approval=to_approval_summary(updated_apr),
                    task=(
                        self._to_task_summary(cur_row_post_a)
                        if cur_row_post_a is not None
                        else self._to_task_summary(task)
                    ),
                )

            with self._lock:
                self._run_states_by_task[task.task_id] = phase_a_state
            p_tok_a = int(phase_a_state.total_prompt_tokens)
            v_tok_a = int(phase_a_state.total_vision_tokens)
            c_tok_a = int(phase_a_state.total_completion_tokens)
            updated_running = self._update_task_and_sync_takeover(
                task.task_id,
                status="RUNNING",
                steps_used=phase_a_state.steps_used,
                vision_calls_used=phase_a_state.vision_calls_used,
                total_tokens=p_tok_a + v_tok_a + c_tok_a,
                total_cost_rmb=phase_a_state.total_cost_rmb,
                pending_approval_id=None,
                suspended_since_iso=None,
                now=finish_now,
            )
            if not wait_for_completion:
                self.sse_bus.publish(
                    task.task_id,
                    tenant_id=user.tenant_id,
                    event_type="task_status",
                    data={"status": "RUNNING"},
                    forbidden_secrets=forbidden,
                )

            async def _run_approval_continue_body(*, hold_lock_already: bool) -> TaskSummaryResponse:
                try:
                    # 第 3 重取消防竞态：后台真正进入 Phase B 前再次复核取消意图与任务态
                    if not hold_lock_already:
                        pre_row = self.state_store.get_task(task.task_id)
                        if _is_cancel_requested(task.task_id) or (
                            pre_row is not None and pre_row.status != "RUNNING"
                        ):
                            await self._release_task_session(task.task_id, cleanup_state=True)
                            self._discard_deferred_terminal_sse(task.task_id)
                            self._discard_deferred_suspend_sse(task.task_id)
                            return (
                                self._to_task_summary(pre_row)
                                if pre_row is not None
                                else self._to_task_summary(updated_running)
                            )

                    with self.orchestrator.bind_task_runtime(
                        task.task_id,
                        tenant_llm_context=llm_ctx,
                        extra_forbidden_secrets=forbidden,
                        budget_overrides=budget_ov,
                        is_batch=eff_is_batch,
                        now_local=eff_now_local,
                    ):
                        with self._lock:
                            cur_replay = self._replay_states_by_task.get(task.task_id)
                        if cur_replay is not None:
                            next_replay = await self.replay_runner.continue_after_l3_phase(
                                session,
                                cur_replay,
                                actor_role=task.initiator_role,
                                actor_id=task.initiator_id,
                                authorization=auth,
                                now=now_dt,
                                initial_heal=initial_heal,
                                on_event=on_event,
                                on_audit=on_audit,
                            )
                            with self._lock:
                                self._replay_states_by_task[task.task_id] = next_replay
                            next_state = next_replay.run_state
                        else:
                            next_state = await self.orchestrator.continue_after_l3_phase(
                                session,
                                phase_a_state,
                                actor_role=task.initiator_role,
                                actor_id=task.initiator_id,
                                authorization=auth,
                                now=now_dt,
                                initial_heal=initial_heal,
                                on_event=on_event,
                                on_audit=on_audit,
                                tenant_llm_context=llm_ctx,
                                extra_forbidden_secrets=forbidden,
                                budget_overrides=budget_ov,
                                is_batch=eff_is_batch,
                                now_local=eff_now_local,
                            )
                    done_now = _ensure_utc(now)
                    if hold_lock_already:
                        return await self._finalize_orchestrator_state(
                            tenant_id=user.tenant_id,
                            user_id=task.initiator_id,
                            user_role=task.initiator_role,
                            state=next_state,
                            session=session,
                            now=done_now,
                        )
                    # 第 4 重取消防竞态：写库前锁内复核非 CANCELLED / 非终态
                    async with self.get_task_lock(task.task_id):
                        cur_row = self.state_store.get_task(task.task_id)
                        if _is_cancel_requested(task.task_id) or (
                            cur_row is not None
                            and cur_row.status in ("CANCELLED", "COMPLETED", "FAILED", "TERMINATED_SECURITY")
                        ):
                            await self._release_task_session(task.task_id, cleanup_state=True)
                            self._discard_deferred_terminal_sse(task.task_id)
                            self._discard_deferred_suspend_sse(task.task_id)
                            return (
                                self._to_task_summary(cur_row)
                                if cur_row is not None
                                else self._to_task_summary(updated_running)
                            )
                        return await self._finalize_orchestrator_state(
                            tenant_id=user.tenant_id,
                            user_id=task.initiator_id,
                            user_role=task.initiator_role,
                            state=next_state,
                            session=session,
                            now=done_now,
                        )
                except asyncio.CancelledError:
                    await self._release_task_session(task.task_id, cleanup_state=True)
                    self._discard_deferred_terminal_sse(task.task_id)
                    self._discard_deferred_suspend_sse(task.task_id)
                    raise
                except LLMCallAbortedError:
                    await self._release_task_session(task.task_id, cleanup_state=True)
                    self._discard_deferred_terminal_sse(task.task_id)
                    self._discard_deferred_suspend_sse(task.task_id)
                    cur_row = self.state_store.get_task(task.task_id)
                    if cur_row is not None:
                        return self._to_task_summary(cur_row)
                    raise
                except AuditPersistenceError as exc:
                    esc_now = _ensure_utc(now)
                    if hold_lock_already:
                        await self._escalate_on_audit_failure(
                            task_id=task.task_id,
                            tenant_id=user.tenant_id,
                            reason=str(exc),
                            forbidden=forbidden,
                            now=esc_now,
                        )
                        raise TaskConflictError(
                            status_code=503,
                            error_code="AUDIT_PERSISTENCE_FAILED",
                            detail=str(exc),
                        ) from None
                    async with self.get_task_lock(task.task_id):
                        cur_row = self.state_store.get_task(task.task_id)
                        if _is_cancel_requested(task.task_id) or (
                            cur_row is not None
                            and cur_row.status in ("CANCELLED", "COMPLETED", "FAILED", "TERMINATED_SECURITY")
                        ):
                            await self._release_task_session(task.task_id, cleanup_state=True)
                            self._discard_deferred_terminal_sse(task.task_id)
                            self._discard_deferred_suspend_sse(task.task_id)
                            return (
                                self._to_task_summary(cur_row)
                                if cur_row is not None
                                else self._to_task_summary(updated_running)
                            )
                        return await self._escalate_on_audit_failure(
                            task_id=task.task_id,
                            tenant_id=user.tenant_id,
                            reason=str(exc),
                            forbidden=forbidden,
                            now=esc_now,
                        )
                except Exception as exc:
                    err_now = _ensure_utc(now)
                    if hold_lock_already:
                        cur_row = self.state_store.get_task(task.task_id)
                        await self._release_task_session(task.task_id, cleanup_state=True)
                        self._discard_deferred_terminal_sse(task.task_id)
                        self._discard_deferred_suspend_sse(task.task_id)
                        if _is_cancel_requested(task.task_id) or (
                            cur_row is not None and cur_row.status == "CANCELLED"
                        ):
                            raise TaskConflictError(
                                status_code=409,
                                error_code="TASK_CANCELLED",
                                detail="任务已取消，终止提交前人工确认",
                            ) from None
                        with suppress(AuditPersistenceError):
                            self._append_audit_strict(
                                tenant_id=user.tenant_id,
                                task_id=task.task_id,
                                step_index=phase_a_state.steps_used,
                                actor_role=task.initiator_role,
                                actor_id=task.initiator_id,
                                event_kind=AuditEventKind.TASK_FAILED,
                                payload={"reason": "EXECUTION_FAILED", "detail": str(exc)},
                                forbidden_secrets=forbidden,
                                created_at=err_now,
                            )
                        self._update_task_and_sync_takeover(
                            task.task_id,
                            status="FAILED",
                            pending_approval_id=None,
                            suspended_since_iso=None,
                            error_message=str(exc),
                            now=err_now,
                        )
                        await self._notify_batch_terminal(
                            task_id=task.task_id,
                            event="FAILED",
                            error_code="EXECUTION_FAILED",
                            error_message=str(exc),
                            now=err_now,
                        )
                        raise TaskConflictError(
                            status_code=500,
                            error_code="EXECUTION_FAILED",
                            detail=str(exc),
                        ) from None
                    await self._release_task_session(task.task_id, cleanup_state=True)
                    self._discard_deferred_terminal_sse(task.task_id)
                    self._discard_deferred_suspend_sse(task.task_id)
                    async with self.get_task_lock(task.task_id):
                        cur_row = self.state_store.get_task(task.task_id)
                        if _is_cancel_requested(task.task_id) or (
                            cur_row is not None
                            and cur_row.status in ("CANCELLED", "COMPLETED", "FAILED", "TERMINATED_SECURITY")
                        ):
                            return (
                                self._to_task_summary(cur_row)
                                if cur_row is not None
                                else self._to_task_summary(updated_running)
                            )
                        try:
                            self._append_audit_strict(
                                tenant_id=user.tenant_id,
                                task_id=task.task_id,
                                step_index=phase_a_state.steps_used,
                                actor_role=task.initiator_role,
                                actor_id=task.initiator_id,
                                event_kind=AuditEventKind.TASK_FAILED,
                                payload={"reason": "EXECUTION_FAILED", "detail": str(exc)},
                                forbidden_secrets=forbidden,
                                created_at=err_now,
                            )
                        except AuditPersistenceError as aud_exc:
                            return await self._escalate_on_audit_failure(
                                task_id=task.task_id,
                                tenant_id=user.tenant_id,
                                reason=str(aud_exc),
                                forbidden=forbidden,
                                now=err_now,
                            )
                        row_err = self._update_task_and_sync_takeover(
                            task.task_id,
                            status="FAILED",
                            pending_approval_id=None,
                            suspended_since_iso=None,
                            error_message=str(exc),
                            now=err_now,
                        )
                        self.sse_bus.publish(
                            task.task_id,
                            tenant_id=user.tenant_id,
                            event_type="task_failed",
                            data={"reason": "EXECUTION_FAILED", "error_message": str(exc)},
                            forbidden_secrets=forbidden,
                        )
                        self.sse_bus.publish(
                            task.task_id,
                            tenant_id=user.tenant_id,
                            event_type="task_status",
                            data={"status": "FAILED"},
                            forbidden_secrets=forbidden,
                        )
                        await self._notify_batch_terminal(
                            task_id=task.task_id,
                            event="FAILED",
                            error_code="EXECUTION_FAILED",
                            error_message=str(exc),
                            now=err_now,
                        )
                        self._notify_task_state_event(
                            tenant_id=user.tenant_id,
                            user_id=task.initiator_id,
                            task_id=task.task_id,
                            status_val="FAILED",
                            error_message=str(exc),
                            forbidden_secrets=forbidden,
                            now=err_now,
                        )
                        return self._to_task_summary(row_err)
                finally:
                    cur_bg = asyncio.current_task()
                    with self._lock:
                        if cur_bg is not None and self._bg_tasks.get(task.task_id) is cur_bg:
                            self._bg_tasks.pop(task.task_id, None)

            if wait_for_completion:
                task_summary = await _run_approval_continue_body(hold_lock_already=True)
                return ApprovalDecisionResponse(approval=to_approval_summary(updated_apr), task=task_summary)

            bg = asyncio.create_task(
                _run_approval_continue_body(hold_lock_already=False),
                name=f"backend-approval-{task.task_id}",
            )
            with self._lock:
                self._bg_tasks[task.task_id] = bg
            return ApprovalDecisionResponse(
                approval=to_approval_summary(updated_apr),
                task=self._to_task_summary(updated_running),
            )

    async def reap_expired_suspended_tasks(
        self,
        *,
        now: datetime | None = None,
        max_hold_sec: int | None = None,
    ) -> list[str]:
        """巡检挂起态任务：单任务锁与单条异常隔离，超时强释席位、先写链再更新状态并推送 SSE/WS 通知。"""
        eff_now = _ensure_utc(now)
        eff_hold = max_hold_sec if max_hold_sec is not None else self.settings.suspended_task_max_hold_sec
        reaped_ids: list[str] = []

        for stub in self.state_store.list_suspended_tasks():
            try:
                async with self.get_task_lock(stub.task_id):
                    task = self.state_store.get_task(stub.task_id)
                    if task is None or task.status not in ("WAITING_HUMAN_TAKEOVER", "PENDING_HUMAN_APPROVAL"):
                        continue
                    with self._lock:
                        in_flight_bg = self._bg_tasks.get(stub.task_id)
                    if in_flight_bg is not None and not in_flight_bg.done():
                        continue
                    if not task.suspended_since_iso:
                        continue
                    since_dt = _ensure_utc(datetime.fromisoformat(task.suspended_since_iso))
                    held = (eff_now - since_dt).total_seconds()
                    if held <= eff_hold:
                        sess = self.get_session(task.task_id)
                        if sess is not None and sess.is_alive():
                            sess.touch()
                        continue

                    prev_status = task.status
                    released_sid = task.active_session_id or ""
                    forbidden = self._forbidden_secrets_for(
                        task.credential_id,
                        tenant_id=task.tenant_id,
                        user_id=task.initiator_id,
                    )
                    await self._release_task_session(task.task_id, cleanup_state=True)

                    try:
                        self._append_audit_strict(
                            tenant_id=task.tenant_id,
                            task_id=task.task_id,
                            step_index=task.steps_used,
                            actor_role="SYSTEM",
                            actor_id="suspended-reaper",
                            event_kind=AuditEventKind.TASK_FAILED,
                            payload={
                                "reason": "SUSPEND_TIMEOUT_REQUIRES_RERUN",
                                "held_seconds": int(round(held)),
                                "previous_status": prev_status,
                                "released_session_id": released_sid,
                            },
                            forbidden_secrets=forbidden,
                            created_at=eff_now,
                        )
                    except AuditPersistenceError as aud_exc:
                        await self._escalate_on_audit_failure(
                            task_id=task.task_id,
                            tenant_id=task.tenant_id,
                            reason=str(aud_exc),
                            forbidden=forbidden,
                            now=eff_now,
                        )
                        continue

                    if task.pending_approval_id:
                        with suppress(Exception):
                            self.state_store.mark_approval_resolved(
                                task.pending_approval_id,
                                status="EXPIRED_OR_STALE",
                                expected_statuses=None,
                                now=eff_now,
                            )

                    self._update_task_and_sync_takeover(
                        task.task_id,
                        status="NEEDS_RERUN",
                        pending_approval_id=None,
                        active_session_id=None,
                        suspended_since_iso=None,
                        error_message="任务挂起保活超时，已自动释放浏览器席位并转 NEEDS_RERUN",
                        now=eff_now,
                    )
                    self.sse_bus.publish(
                        task.task_id,
                        tenant_id=task.tenant_id,
                        event_type="task_status",
                        data={"status": "NEEDS_RERUN", "reason": "SUSPEND_TIMEOUT_REQUIRES_RERUN"},
                        forbidden_secrets=forbidden,
                    )
                    self.sse_bus.publish(
                        task.task_id,
                        tenant_id=task.tenant_id,
                        event_type="task_failed",
                        data={"reason": "SUSPEND_TIMEOUT_REQUIRES_RERUN", "held_seconds": int(round(held))},
                        forbidden_secrets=forbidden,
                    )
                    await self.live_hub.broadcast_session_released(
                        task.task_id,
                        reason="SUSPEND_TIMEOUT_REQUIRES_RERUN",
                    )
                    reap_ev = "TAKEOVER_TIMEOUT" if prev_status == "WAITING_HUMAN_TAKEOVER" else "NEEDS_RERUN"
                    reap_code = "TAKEOVER_TIMEOUT" if prev_status == "WAITING_HUMAN_TAKEOVER" else "SUSPEND_TIMEOUT_REQUIRES_RERUN"
                    await self._notify_batch_terminal(
                        task_id=task.task_id,
                        event=reap_ev,
                        error_code=reap_code,
                        error_message="任务挂起保活超时，已自动释放浏览器席位并转 NEEDS_RERUN",
                        now=eff_now,
                    )
                    reaped_ids.append(task.task_id)
            except Exception as exc:
                _LOGGER.warning("Suspended task reaper failed on task %s (isolated): %s", stub.task_id, exc)
                continue

        return reaped_ids

    def distill_script_from_task(
        self,
        *,
        user: AuthenticatedUser,
        task_id: str,
        script_id: str,
        name: str = "",
        allow_business_vault_fields: bool = False,
        now: datetime | None = None,
    ) -> ScriptVersionResponse:
        """从已完成的非回放任务轨迹确定性蒸馏 DRAFT 剧本（audit-first）。"""
        now_dt = _ensure_utc(now)
        task_row = self.state_store.get_task_for_tenant(task_id, tenant_id=user.tenant_id)
        assert_owner_or_admin(user, task_row.initiator_id, resource_label="任务", resource_id=task_row.task_id)
        if task_row.status != "COMPLETED":
            raise DistillationError(
                f"仅允许蒸馏 COMPLETED 终态任务，当前状态为 {task_row.status!r}",
                error_code="TASK_NOT_COMPLETED",
            )
        source_trace = self.script_store.get_task_source_trace(task_id, tenant_id=user.tenant_id)
        if source_trace is None:
            raise DistillationError(
                f"任务 {task_id!r} 缺少持久化的运行轨迹记录，无法蒸馏",
                error_code="SOURCE_TRACE_NOT_FOUND",
            )
        try:
            existing_owner = self.script_store.get_script_owner(user.tenant_id, script_id)
            assert_owner_or_admin(user, existing_owner, resource_label="剧本", resource_id=script_id)
            if self.script_store.is_script_archived(user.tenant_id, script_id):
                raise ScriptVersionConflictError(f"操作模板 {script_id!r} 已归档，禁止再次蒸馏")
            existing_vers = self.script_store.list_script_versions(user.tenant_id, script_id)
            next_ver = max(v.version for v in existing_vers) + 1
        except KeyError:
            next_ver = 1

        draft = self.distiller.distill_from_source_trace(
            source_trace,
            script_id=script_id,
            name=name,
            allow_business_vault_fields=allow_business_vault_fields,
            forbidden_secrets=self._forbidden_secrets_for(
                source_trace.credential_id,
                tenant_id=user.tenant_id,
                user_id=task_row.initiator_id,
            ),
            now=now_dt,
        )
        draft = replace(draft, created_by_user_id=task_row.initiator_id)
        self._append_audit_strict(
            tenant_id=user.tenant_id,
            task_id=f"script-gov:{script_id}",
            step_index=next_ver,
            actor_role=user.role,
            actor_id=user.user_id,
            event_kind=AuditEventKind.ACTION_PLANNED,
            payload={
                "script_event": "SCRIPT_DISTILLED",
                "script_id": draft.script_id,
                "script_version": next_ver,
                "source_task_id": task_id,
                "profile_id": draft.profile_id,
                "content_sha256": draft.content_sha256,
                "step_count": len(draft.steps),
            },
            created_at=now_dt,
        )
        saved = self.script_store.save_draft(draft)
        with suppress(Exception):
            self.script_store.prune_expired_source_traces(self.settings.task_source_trace_ttl_days, now=now_dt)
        return self._to_script_version_response(saved)

    def approve_script_version(
        self,
        *,
        user: AuthenticatedUser,
        script_id: str,
        version: int,
        comment: str = "",
        now: datetime | None = None,
    ) -> ScriptVersionResponse:
        """审批准许发布剧本版本：先校验归属、SHA-256 与写 audit.db，再原子切换 PUBLISHED。"""
        now_dt = _ensure_utc(now)
        owner_uid = self.script_store.get_script_owner(user.tenant_id, script_id)
        assert_owner_or_admin(user, owner_uid, resource_label="剧本", resource_id=script_id)
        if self.script_store.is_script_archived(user.tenant_id, script_id):
            raise ScriptVersionConflictError(f"操作模板 {script_id!r} 已归档，禁止审批发布")
        loaded = self.script_store.load_version_verified(user.tenant_id, script_id, version)
        if loaded.status not in ("DRAFT", "PROPOSAL_PENDING", "SUPERSEDED", "ROLLED_BACK"):
            raise ScriptVersionConflictError(
                f"剧本 {script_id!r} v{version} 当前状态为 {loaded.status!r}，不允许审批发布"
            )
        prev_meta = self.script_store.get_active_published_meta(user.tenant_id, script_id)
        prev_ver = prev_meta[0] if prev_meta is not None else None
        pending_vers = [
            v for v in self.script_store.list_pending_proposal_versions(user.tenant_id, script_id) if v != version
        ]
        self._append_audit_strict(
            tenant_id=user.tenant_id,
            task_id=f"script-gov:{script_id}",
            step_index=version,
            actor_role=user.role,
            actor_id=user.user_id,
            event_kind=AuditEventKind.ACTION_EXECUTED,
            payload={
                "script_event": "SCRIPT_PUBLISHED",
                "script_id": script_id,
                "script_version": version,
                "previous_published_version": prev_ver,
                "swept_proposal_versions": pending_vers,
                "comment": comment,
                "content_sha256": loaded.content_sha256,
            },
            created_at=now_dt,
        )
        for swept_v in pending_vers:
            self._append_audit_strict(
                tenant_id=user.tenant_id,
                task_id=f"script-gov:{script_id}",
                step_index=swept_v,
                actor_role="SYSTEM",
                actor_id="script-store",
                event_kind=AuditEventKind.ACTION_EXECUTED,
                payload={
                    "script_event": "SCRIPT_PROPOSAL_REJECTED",
                    "script_id": script_id,
                    "script_version": swept_v,
                    "reason": "SUPERSEDED_BY_PUBLISHED",
                    "superseded_by_version": version,
                },
                created_at=now_dt,
            )
        published_obj, _, _ = self.script_store.apply_publish_transition(
            user.tenant_id,
            script_id,
            version,
            now=now_dt,
        )
        return self._to_script_version_response(published_obj)

    def reject_script_version(
        self,
        *,
        user: AuthenticatedUser,
        script_id: str,
        version: int,
        comment: str = "",
        now: datetime | None = None,
    ) -> ScriptVersionResponse:
        """驳回自愈修订提案：先校验归属与写 audit.db，再落盘 REJECTED。"""
        now_dt = _ensure_utc(now)
        owner_uid = self.script_store.get_script_owner(user.tenant_id, script_id)
        assert_owner_or_admin(user, owner_uid, resource_label="剧本", resource_id=script_id)
        if self.script_store.is_script_archived(user.tenant_id, script_id):
            raise ScriptVersionConflictError(f"操作模板 {script_id!r} 已归档，禁止驳回提案")
        loaded = self.script_store.load_version_verified(user.tenant_id, script_id, version)
        if loaded.status != "PROPOSAL_PENDING":
            raise ScriptVersionConflictError(
                f"仅允许驳回 PROPOSAL_PENDING 提案，当前状态为 {loaded.status!r}"
            )
        self._append_audit_strict(
            tenant_id=user.tenant_id,
            task_id=f"script-gov:{script_id}",
            step_index=version,
            actor_role=user.role,
            actor_id=user.user_id,
            event_kind=AuditEventKind.ACTION_EXECUTED,
            payload={
                "script_event": "SCRIPT_PROPOSAL_REJECTED",
                "script_id": script_id,
                "script_version": version,
                "reason": "ADMIN_REJECTED",
                "comment": comment,
                "content_sha256": loaded.content_sha256,
            },
            created_at=now_dt,
        )
        rejected = self.script_store.apply_reject_transition(
            user.tenant_id,
            script_id,
            version,
            now=now_dt,
        )
        return self._to_script_version_response(rejected)

    def rollback_script_version(
        self,
        *,
        user: AuthenticatedUser,
        script_id: str,
        to_version: int,
        reason: str = "",
        now: datetime | None = None,
    ) -> ScriptVersionResponse:
        """回滚激活目标历史版本：先校验归属、SHA-256 与写 audit.db，再原子切换状态。"""
        now_dt = _ensure_utc(now)
        owner_uid = self.script_store.get_script_owner(user.tenant_id, script_id)
        assert_owner_or_admin(user, owner_uid, resource_label="剧本", resource_id=script_id)
        if self.script_store.is_script_archived(user.tenant_id, script_id):
            raise ScriptVersionConflictError(f"操作模板 {script_id!r} 已归档，禁止回滚版本")
        target = self.script_store.load_version_verified(user.tenant_id, script_id, to_version)
        if target.status == "PUBLISHED":
            raise ScriptVersionConflictError(f"版本 v{to_version} 当前已是 PUBLISHED，无需回滚")
        if target.status not in ("SUPERSEDED", "ROLLED_BACK", "DRAFT"):
            raise ScriptVersionConflictError(f"状态为 {target.status!r} 的版本不可作为回滚目标")

        prev_meta = self.script_store.get_active_published_meta(user.tenant_id, script_id)
        prev_ver = prev_meta[0] if prev_meta is not None else None
        pending_vers = [
            v for v in self.script_store.list_pending_proposal_versions(user.tenant_id, script_id) if v != to_version
        ]
        self._append_audit_strict(
            tenant_id=user.tenant_id,
            task_id=f"script-gov:{script_id}",
            step_index=to_version,
            actor_role=user.role,
            actor_id=user.user_id,
            event_kind=AuditEventKind.ACTION_EXECUTED,
            payload={
                "script_event": "SCRIPT_ROLLED_BACK",
                "script_id": script_id,
                "from_version": prev_ver,
                "to_version": to_version,
                "swept_proposal_versions": pending_vers,
                "reason": reason,
                "content_sha256": target.content_sha256,
            },
            created_at=now_dt,
        )
        for swept_v in pending_vers:
            self._append_audit_strict(
                tenant_id=user.tenant_id,
                task_id=f"script-gov:{script_id}",
                step_index=swept_v,
                actor_role="SYSTEM",
                actor_id="script-store",
                event_kind=AuditEventKind.ACTION_EXECUTED,
                payload={
                    "script_event": "SCRIPT_PROPOSAL_REJECTED",
                    "script_id": script_id,
                    "script_version": swept_v,
                    "reason": "SUPERSEDED_BY_PUBLISHED",
                    "superseded_by_version": to_version,
                },
                created_at=now_dt,
            )
        activated_obj, _, _ = self.script_store.apply_rollback_transition(
            user.tenant_id,
            script_id,
            to_version,
            now=now_dt,
        )
        return self._to_script_version_response(activated_obj)

    def rename_script(
        self,
        *,
        user: AuthenticatedUser,
        script_id: str,
        name: str,
        now: datetime | None = None,
    ) -> dict[str, Any]:
        """重命名操作模板（先校验归属与未归档并写 SCRIPT_RENAMED 审计，再更新 DB 投影列）。"""
        now_dt = _ensure_utc(now)
        owner_uid = self.script_store.get_script_owner(user.tenant_id, script_id)
        assert_owner_or_admin(user, owner_uid, resource_label="操作模板", resource_id=script_id)
        summary = self.script_store.get_script_summary(user.tenant_id, script_id, include_archived=True)
        if summary is None:
            raise KeyError(f"操作模板 {script_id!r} 不存在")
        if bool(summary.get("archived", False)):
            raise ScriptVersionConflictError(f"操作模板 {script_id!r} 已归档，禁止重命名")
        clean_name = str(name or "").strip()
        if not clean_name or len(clean_name) > 120:
            raise ScriptVersionConflictError("操作模板名称不能为空且长度不能超过 120 个字符")
        before_name = str(summary.get("name") or "")
        self._append_audit_strict(
            tenant_id=user.tenant_id,
            task_id=f"script-gov:{script_id}",
            step_index=int(summary.get("latest_version") or 1),
            actor_role=user.role,
            actor_id=user.user_id,
            event_kind=AuditEventKind.ACTION_EXECUTED,
            payload={
                "tenant_id": user.tenant_id,
                "script_event": "SCRIPT_RENAMED",
                "script_id": script_id,
                "before_name": before_name,
                "after_name": clean_name,
                "actor_id": user.user_id,
            },
            created_at=now_dt,
        )
        self.script_store.rename_script(user.tenant_id, script_id, clean_name, now=now_dt)
        updated = self.script_store.get_script_summary(user.tenant_id, script_id, include_archived=False)
        return updated or {**summary, "name": clean_name, "updated_at_iso": now_dt.isoformat()}

    def archive_script(
        self,
        *,
        user: AuthenticatedUser,
        script_id: str,
        now: datetime | None = None,
    ) -> dict[str, str]:
        """归档删除操作模板（audit-first 写 SCRIPT_ARCHIVED，保留只读历史版本与审计链）。"""
        now_dt = _ensure_utc(now)
        owner_uid = self.script_store.get_script_owner(user.tenant_id, script_id)
        assert_owner_or_admin(user, owner_uid, resource_label="操作模板", resource_id=script_id)
        summary = self.script_store.get_script_summary(user.tenant_id, script_id, include_archived=True)
        if summary is None:
            raise KeyError(f"操作模板 {script_id!r} 不存在")
        if bool(summary.get("archived", False)):
            return {"status": "archived", "script_id": script_id}
        self._append_audit_strict(
            tenant_id=user.tenant_id,
            task_id=f"script-gov:{script_id}",
            step_index=int(summary.get("latest_version") or 1),
            actor_role=user.role,
            actor_id=user.user_id,
            event_kind=AuditEventKind.ACTION_EXECUTED,
            payload={
                "tenant_id": user.tenant_id,
                "script_event": "SCRIPT_ARCHIVED",
                "script_id": script_id,
                "script_name": str(summary.get("name") or ""),
                "published_version": summary.get("published_version"),
                "actor_id": user.user_id,
            },
            created_at=now_dt,
        )
        self.script_store.archive_script(user.tenant_id, script_id, now=now_dt)
        return {"status": "archived", "script_id": script_id}
