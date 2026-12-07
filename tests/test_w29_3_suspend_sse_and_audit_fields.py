# -*- coding: utf-8 -*-
"""W29.3 · 挂起态 SSE 缓冲隔离/时序对齐与 ACTION_EXECUTED 审计字段脱敏测试。"""
from __future__ import annotations

import asyncio
from datetime import datetime, timedelta, timezone
from decimal import Decimal
import json
from pathlib import Path
from typing import Any

from backend.app import create_backend_app
from core.audit_models import AuditEventKind
from backend.auth_store import AuthStore
from backend.models import AuthenticatedUser
from backend.task_manager import to_approval_detail
from core.credential_vault import CredentialVault
from core.executor_models import (
    ApprovalChallenge,
    BrowserAction,
    FieldComparison,
    GateDecision,
    HumanTakeoverPacket,
    L3ApprovalPacket,
    ReconciliationReport,
)
from core.perception_models import BoundingBox, VisionFrame
from core.planner_models import AgentRunState
from core.safety_gate import ApprovalAuthority
from core.settings import AppSettings


def _make_settings(tmp_path: Path, **extra: str) -> AppSettings:
    return AppSettings.from_env(
        {
            "MODEL_ENV": "demo",
            "BACKEND_DB_PATH": str(tmp_path / "backend.db"),
            "AUDIT_DB_PATH": str(tmp_path / "audit.db"),
            "VAULT_DB_PATH": str(tmp_path / "vault.db"),
            "AUDIT_FRAMES_DIR": str(tmp_path / "frames"),
            "UPLOAD_DIR": str(tmp_path / "uploads"),
            "DISTILLED_SCRIPTS_DIR": str(tmp_path / "scripts"),
            **extra,
        }
    )


def _create_app(tmp_path: Path, **extra: str):
    return create_backend_app(
        settings=_make_settings(tmp_path, **extra),
        jwt_secret=AuthStore.generate_jwt_secret(),
        approval_hmac_secret=ApprovalAuthority.generate_hmac_secret(),
        vault_master_key=CredentialVault.generate_master_key(),
        start_background_reaper=False,
    )


def _seed_user(app: Any, *, username: str = "op_w29_3") -> tuple[Any, AuthenticatedUser]:
    ctx = app.state.backend_ctx
    ctx.auth_store.ensure_tenant("tenant_w29_3", name="W29.3 测试租户")
    row = ctx.auth_store.create_user(
        username=username,
        password="OpW293!StrongPass123",
        tenant_id="tenant_w29_3",
        role="USER",
        display_name="操作员",
    )
    user = AuthenticatedUser(
        user_id=row.user_id,
        username=row.username,
        tenant_id=row.tenant_id,
        role=row.role,
        display_name=row.display_name,
        jti=f"jti_{username}",
    )
    return row, user


def _make_l3_packet(*, task_id: str, approval_id: str, user: AuthenticatedUser) -> L3ApprovalPacket:
    roi = VisionFrame(
        mode="roi",
        clean_png_bytes=b"\x89PNG\r\n\x1a\n",
        som_png_bytes=b"\x89PNG\r\n\x1a\n",
        source_size=(1280, 800),
        output_size=(640, 400),
        crop_box=BoundingBox(x=100, y=100, width=640, height=400),
        visible_element_ids=(52,),
        pixel_reduction_ratio=Decimal("0.2500"),
    )
    challenge = ApprovalChallenge(
        approval_id=approval_id,
        task_id=task_id,
        profile_id="builtin_range",
        initiator_id=user.user_id,
        initiator_role=user.role,
        action_fingerprint="fp_submit_52",
        target_element_id=52,
        target_label="提交报销单",
        page_url="https://example.local/expense/submit",
        dom_hash="dom_l3_ready",
        reconciliation_digest="rec_digest_01",
        issued_at_iso="2026-12-07T02:00:00+00:00",
        expires_at_iso="2099-12-07T02:10:00+00:00",
        hmac_digest="hmac_01",
    )
    gate = GateDecision(
        level="L3",
        requires_approval=True,
        requires_takeover=False,
        matched_rules=("submit_keyword",),
        target_element_id=52,
        target_label="提交报销单",
        phase="BUSINESS",
        reason="点击提交将正式提交报销单",
    )
    reconciliation = ReconciliationReport(
        checked_at_iso="2026-12-07T02:00:00+00:00",
        all_matched=True,
        comparisons=(
            FieldComparison(
                field_key="amount_yuan",
                label="报销总额",
                kind="decimal",
                expected_value="128.50",
                actual_value="128.50",
                matched=True,
                diff_yuan=Decimal("0.00"),
            ),
        ),
        mismatched_fields=(),
        total_diff_yuan=Decimal("0.00"),
        readback_digest="rec_digest_01",
    )
    action = BrowserAction(
        action="click",
        target_id=52,
        reason="提交报销单",
        amount_yuan_hint=Decimal("128.50"),
    )
    return L3ApprovalPacket(
        challenge=challenge,
        gate_decision=gate,
        reconciliation=reconciliation,
        roi_frame=roi,
        pending_action=action,
    )


def test_w29_3_01_pending_l3_suspend_sse_buffered_until_approval_persisted_and_bucket_isolated(
    tmp_path: Path,
) -> None:
    app = _create_app(tmp_path)
    ctx = app.state.backend_ctx
    mgr = ctx.task_manager
    u_row, auth_u = _seed_user(app)
    tid = "task_w29_3_l3_ok"
    aid = "apr_w29_3_01"

    ctx.state_store.create_task(
        task_id=tid,
        tenant_id=u_row.tenant_id,
        initiator_id=u_row.user_id,
        initiator_role=u_row.role,
        profile_id="builtin_range",
        credential_id=None,
        tier="balanced",
        instruction="提交报销单",
    )
    ctx.state_store.update_task(tid, status="RUNNING")

    observed: list[tuple[str, str, bool, list[str], int, int]] = []
    orig_publish = ctx.sse_bus.publish

    def _spy_publish(task_id: str, *, tenant_id: str, event_type: str, data: Any = None, **kwargs: Any):
        if task_id == tid:
            t_row = ctx.state_store.get_task(task_id)
            has_apr = False
            try:
                apr_row = ctx.state_store.get_approval_for_tenant(aid, tenant_id=tenant_id)
                has_apr = apr_row.status == "PENDING"
            except KeyError:
                has_apr = False
            pending_ids = [r.approval_id for r in ctx.state_store.list_pending_approvals(tenant_id)]
            observed.append(
                (
                    event_type,
                    t_row.status if t_row else "MISSING",
                    has_apr,
                    pending_ids,
                    t_row.steps_used if t_row else -1,
                    t_row.total_tokens if t_row else -1,
                )
            )
        return orig_publish(task_id, tenant_id=tenant_id, event_type=event_type, data=data, **kwargs)

    async def _run() -> None:
        ctx.sse_bus.publish = _spy_publish  # type: ignore[method-assign]
        try:
            cb = mgr._build_event_callback(
                tenant_id=u_row.tenant_id,
                task_id=tid,
                credential_id=None,
                user_id=u_row.user_id,
            )
            await cb({"event_type": "step_trace", "step_index": 3, "action": "click", "execution_status": "SUCCEEDED"})
            # 同轮既存在脏终态缓冲，又存在合法 L3 挂起缓冲；_discard_deferred_terminal_sse 不得误清挂起桶
            await cb({"event_type": "task_completed", "task_id": tid, "receipt_summary": {"summary": "不应发送"}})
            await cb(
                {
                    "event_type": "l3_approval_required",
                    "task_id": tid,
                    "approval_id": aid,
                    "target_label": "提交报销单",
                    "page_url": "https://example.local/expense/submit",
                }
            )

            mid_events = [e.event_type for e in ctx.sse_bus.history_since(tid, tenant_id=u_row.tenant_id)]
            assert mid_events == ["step_trace"]
            assert tid in mgr._deferred_terminal_sse_by_task
            assert tid in mgr._deferred_suspend_sse_by_task

            pkt = _make_l3_packet(task_id=tid, approval_id=aid, user=auth_u)
            l3_state = AgentRunState(
                task_id=tid,
                status="PENDING_HUMAN_APPROVAL",
                tier="balanced",
                instruction="提交报销单",
                credential_id=None,
                attachment_paths=(),
                attachments=(),
                plan=None,
                expected_fields=(),
                steps_used=3,
                total_prompt_tokens=120,
                total_completion_tokens=45,
                total_cost_rmb=Decimal("0.0025"),
                pending_l3_packet=pkt,
            )
            await mgr._finalize_orchestrator_state(
                tenant_id=u_row.tenant_id,
                user_id=u_row.user_id,
                user_role=u_row.role,
                state=l3_state,
                session=None,
            )

            assert tid not in mgr._deferred_terminal_sse_by_task
            assert tid not in mgr._deferred_suspend_sse_by_task
            assert observed == [
                ("step_trace", "RUNNING", False, [], 0, 0),
                ("l3_approval_required", "PENDING_HUMAN_APPROVAL", True, [aid], 3, 165),
                ("task_status", "PENDING_HUMAN_APPROVAL", True, [aid], 3, 165),
            ]
            # 立即回查审批详情 & 待审批列表（模拟前端收到挂起 SSE 后立刻发起 HTTP 查询）立即可得
            apr_row = ctx.state_store.get_approval_for_tenant(aid, tenant_id=u_row.tenant_id)
            detail = to_approval_detail(apr_row)
            assert detail.approval_id == aid
            assert detail.status == "PENDING"
            pending = ctx.state_store.list_pending_approvals(u_row.tenant_id)
            assert [p.approval_id for p in pending] == [aid]
        finally:
            ctx.sse_bus.publish = orig_publish  # type: ignore[method-assign]

    asyncio.run(_run())


def test_w29_3_02_park_on_l3_discards_suspend_sse_and_emits_needs_rerun(tmp_path: Path) -> None:
    app = _create_app(tmp_path)
    ctx = app.state.backend_ctx
    mgr = ctx.task_manager
    u_row, auth_u = _seed_user(app, username="op_w29_3_park")
    tid = "task_w29_3_l3_park"
    aid = "apr_w29_3_park"

    ctx.state_store.create_task(
        task_id=tid,
        tenant_id=u_row.tenant_id,
        initiator_id=u_row.user_id,
        initiator_role=u_row.role,
        profile_id="builtin_range",
        credential_id=None,
        tier="balanced",
        instruction="批量行停靠测试",
    )
    ctx.state_store.update_task(tid, status="RUNNING")

    async def _run() -> None:
        cb = mgr._build_event_callback(
            tenant_id=u_row.tenant_id,
            task_id=tid,
            credential_id=None,
            user_id=u_row.user_id,
        )
        await cb(
            {
                "event_type": "l3_approval_required",
                "task_id": tid,
                "approval_id": aid,
                "target_label": "提交报销单",
            }
        )
        assert tid in mgr._deferred_suspend_sse_by_task
        with mgr._lock:
            mgr._batch_park_l3_tasks.add(tid)

        pkt = _make_l3_packet(task_id=tid, approval_id=aid, user=auth_u)
        park_state = AgentRunState(
            task_id=tid,
            status="PENDING_HUMAN_APPROVAL",
            tier="balanced",
            instruction="批量行停靠测试",
            credential_id=None,
            attachment_paths=(),
            attachments=(),
            plan=None,
            expected_fields=(),
            steps_used=2,
            pending_l3_packet=pkt,
        )
        out = await mgr._finalize_orchestrator_state(
            tenant_id=u_row.tenant_id,
            user_id=u_row.user_id,
            user_role=u_row.role,
            state=park_state,
            session=None,
        )
        assert out.status == "NEEDS_RERUN"
        assert tid not in mgr._deferred_suspend_sse_by_task
        ev_types = [e.event_type for e in ctx.sse_bus.history_since(tid, tenant_id=u_row.tenant_id)]
        assert "l3_approval_required" not in ev_types
        assert ev_types == ["task_status"]
        apr = ctx.state_store.get_approval_for_tenant(aid, tenant_id=u_row.tenant_id)
        assert apr.status == "EXPIRED_OR_STALE"

    asyncio.run(_run())


def test_w29_3_03_takeover_and_clarification_suspend_sse_buffered_until_db_persisted(
    tmp_path: Path,
) -> None:
    app = _create_app(tmp_path)
    ctx = app.state.backend_ctx
    mgr = ctx.task_manager
    u_row, _ = _seed_user(app, username="op_w29_3_tk")

    async def _run() -> None:
        # 1) WAITING_HUMAN_TAKEOVER
        t_tk = "task_w29_3_tk"
        ctx.state_store.create_task(
            task_id=t_tk,
            tenant_id=u_row.tenant_id,
            initiator_id=u_row.user_id,
            initiator_role=u_row.role,
            profile_id="builtin_range",
            credential_id=None,
            tier="balanced",
            instruction="人工接管验证",
        )
        ctx.state_store.update_task(t_tk, status="RUNNING")

        tk_observed: list[tuple[str, str]] = []
        orig_publish = ctx.sse_bus.publish

        def _spy_tk(task_id: str, *, tenant_id: str, event_type: str, data: Any = None, **kwargs: Any):
            if task_id in (t_tk, "task_w29_3_clr"):
                row = ctx.state_store.get_task(task_id)
                extra = ""
                if task_id == "task_w29_3_clr" and row is not None:
                    extra = f"|{len(json.loads(row.clarification_questions_json))}"
                tk_observed.append((f"{task_id}:{event_type}", f"{row.status if row else 'MISSING'}{extra}"))
            return orig_publish(task_id, tenant_id=tenant_id, event_type=event_type, data=data, **kwargs)

        ctx.sse_bus.publish = _spy_tk  # type: ignore[method-assign]
        try:
            cb_tk = mgr._build_event_callback(
                tenant_id=u_row.tenant_id,
                task_id=t_tk,
                credential_id=None,
                user_id=u_row.user_id,
            )
            await cb_tk({"event_type": "takeover_required", "task_id": t_tk, "takeover_id": "tk_01"})
            assert [e.event_type for e in ctx.sse_bus.history_since(t_tk, tenant_id=u_row.tenant_id)] == []

            roi = VisionFrame(
                mode="roi",
                clean_png_bytes=b"\x89PNG\r\n\x1a\n",
                som_png_bytes=b"\x89PNG\r\n\x1a\n",
                source_size=(1280, 800),
                output_size=(640, 400),
                crop_box=BoundingBox(x=0, y=0, width=640, height=400),
                visible_element_ids=(1,),
                pixel_reduction_ratio=Decimal("0.2500"),
            )
            tk_pkt = HumanTakeoverPacket(
                takeover_id="tk_01",
                task_id=t_tk,
                profile_id="builtin_range",
                page_url="https://example.local/login",
                dom_hash="dom_tk",
                captcha_element_ids=(9,),
                roi_frame=roi,
                reason="检测到滑块挑战",
            )
            await mgr._finalize_orchestrator_state(
                tenant_id=u_row.tenant_id,
                user_id=u_row.user_id,
                user_role=u_row.role,
                state=AgentRunState(
                    task_id=t_tk,
                    status="WAITING_HUMAN_TAKEOVER",
                    tier="balanced",
                    instruction="人工接管验证",
                    credential_id=None,
                    attachment_paths=(),
                    attachments=(),
                    plan=None,
                    expected_fields=(),
                    steps_used=1,
                    pending_takeover_packet=tk_pkt,
                    error_message="检测到滑块挑战",
                ),
                session=None,
            )
            assert t_tk not in mgr._deferred_suspend_sse_by_task

            # 2) NEEDS_CLARIFICATION：含脏终态与合法 clarification_required 混合缓冲
            t_clr = "task_w29_3_clr"
            ctx.state_store.create_task(
                task_id=t_clr,
                tenant_id=u_row.tenant_id,
                initiator_id=u_row.user_id,
                initiator_role=u_row.role,
                profile_id="builtin_range",
                credential_id=None,
                tier="balanced",
                instruction="待澄清测试",
            )
            ctx.state_store.update_task(t_clr, status="RUNNING")
            cb_clr = mgr._build_event_callback(
                tenant_id=u_row.tenant_id,
                task_id=t_clr,
                credential_id=None,
                user_id=u_row.user_id,
            )
            await cb_clr({"event_type": "task_completed", "task_id": t_clr, "receipt_summary": {"summary": "不应发"}})
            await cb_clr(
                {
                    "event_type": "clarification_required",
                    "task_id": t_clr,
                    "questions": ["请确认报销月份", "是否含税"],
                }
            )
            await mgr._finalize_orchestrator_state(
                tenant_id=u_row.tenant_id,
                user_id=u_row.user_id,
                user_role=u_row.role,
                state=AgentRunState(
                    task_id=t_clr,
                    status="NEEDS_CLARIFICATION",
                    tier="balanced",
                    instruction="待澄清测试",
                    credential_id=None,
                    attachment_paths=(),
                    attachments=(),
                    plan=None,
                    expected_fields=(),
                    clarification_questions=("请确认报销月份", "是否含税"),
                    steps_used=1,
                ),
                session=None,
            )
            clr_row = ctx.state_store.get_task(t_clr)
            assert clr_row is not None
            assert json.loads(clr_row.clarification_questions_json) == ["请确认报销月份", "是否含税"]
            assert t_clr not in mgr._deferred_suspend_sse_by_task
            assert t_clr not in mgr._deferred_terminal_sse_by_task

            assert tk_observed == [
                (f"{t_tk}:takeover_required", "WAITING_HUMAN_TAKEOVER"),
                (f"{t_tk}:task_status", "WAITING_HUMAN_TAKEOVER"),
                (f"{t_clr}:clarification_required", "NEEDS_CLARIFICATION|2"),
                (f"{t_clr}:task_status", "NEEDS_CLARIFICATION|2"),
            ]
        finally:
            ctx.sse_bus.publish = orig_publish  # type: ignore[method-assign]

    asyncio.run(_run())


def test_w29_3_04_cancel_and_audit_failure_discard_suspend_sse(tmp_path: Path) -> None:
    app = _create_app(tmp_path)
    ctx = app.state.backend_ctx
    mgr = ctx.task_manager
    u_row, auth_u = _seed_user(app, username="op_w29_3_disc")

    async def _run() -> None:
        t_can = "task_w29_3_can"
        ctx.state_store.create_task(
            task_id=t_can,
            tenant_id=u_row.tenant_id,
            initiator_id=u_row.user_id,
            initiator_role=u_row.role,
            profile_id="builtin_range",
            credential_id=None,
            tier="balanced",
            instruction="取消清理挂起缓冲",
        )
        ctx.state_store.update_task(t_can, status="RUNNING")
        cb_can = mgr._build_event_callback(
            tenant_id=u_row.tenant_id,
            task_id=t_can,
            credential_id=None,
            user_id=u_row.user_id,
        )
        await cb_can({"event_type": "l3_approval_required", "task_id": t_can, "approval_id": "apr_stale"})
        res_can = await mgr.cancel_task(user=auth_u, task_id=t_can, reason="人工取消")
        assert res_can.status == "CANCELLED"
        assert t_can not in mgr._deferred_suspend_sse_by_task
        can_types = [e.event_type for e in ctx.sse_bus.history_since(t_can, tenant_id=u_row.tenant_id)]
        assert "l3_approval_required" not in can_types
        assert can_types == ["task_failed", "task_status"]

        t_esc = "task_w29_3_esc"
        ctx.state_store.create_task(
            task_id=t_esc,
            tenant_id=u_row.tenant_id,
            initiator_id=u_row.user_id,
            initiator_role=u_row.role,
            profile_id="builtin_range",
            credential_id=None,
            tier="balanced",
            instruction="审计降级清理挂起缓冲",
        )
        ctx.state_store.update_task(t_esc, status="RUNNING")
        cb_esc = mgr._build_event_callback(
            tenant_id=u_row.tenant_id,
            task_id=t_esc,
            credential_id=None,
            user_id=u_row.user_id,
        )
        await cb_esc({"event_type": "takeover_required", "task_id": t_esc, "takeover_id": "tk_stale"})
        res_esc = await mgr._escalate_on_audit_failure(
            task_id=t_esc,
            tenant_id=u_row.tenant_id,
            reason="disk error",
        )
        assert res_esc.status == "ESCALATED_TO_HUMAN"
        assert t_esc not in mgr._deferred_suspend_sse_by_task
        esc_types = [e.event_type for e in ctx.sse_bus.history_since(t_esc, tenant_id=u_row.tenant_id)]
        assert "takeover_required" not in esc_types
        assert esc_types == ["task_failed", "task_status"]

    asyncio.run(_run())


def test_w29_3_05_action_executed_audit_records_masked_fields_and_cost_status(tmp_path: Path) -> None:
    app = _create_app(tmp_path)
    ctx = app.state.backend_ctx
    mgr = ctx.task_manager
    u_row, auth_u = _seed_user(app, username="op_w29_3_aud")

    now_dt = datetime(2026, 12, 7, 2, 0, tzinfo=timezone.utc)
    ctx.vault.register_authorization(
        authorization_id="AUTH-W29-3-05",
        grantor_name="安全管理员",
        grantee_role="USER",
        allowlist_profile_id="builtin_range",
        valid_from=now_dt - timedelta(days=1),
        valid_until=now_dt + timedelta(days=30),
        allowed_actions=("login", "submit"),
        max_single_amount_yuan=Decimal("10000.00"),
        now=now_dt,
    )
    cred = ctx.vault.store_credential(
        credential_id="cred_w29_3_aud",
        display_name="w29_3_cred",
        allowlist_profile_id="builtin_range",
        authorization_id="AUTH-W29-3-05",
        login_url_pattern="/login",
        username="vault_user_01",
        password="VaultSecret!Password999",
        allowed_roles=("USER", "ADMIN"),
    )
    tid = "task_w29_3_aud"
    ctx.state_store.create_task(
        task_id=tid,
        tenant_id=u_row.tenant_id,
        initiator_id=u_row.user_id,
        initiator_role=u_row.role,
        profile_id="builtin_range",
        credential_id=cred.credential_id,
        tier="balanced",
        instruction="核对审计载荷字段",
    )

    audit_cb = mgr._build_audit_callback(
        tenant_id=u_row.tenant_id,
        task_id=tid,
        credential_id=cred.credential_id,
        actor_role=auth_u.role,
        actor_id=auth_u.user_id,
    )

    async def _run() -> None:
        # 1) BYOK 已计量 + note 含密码与 Bearer/sk- 秘钥 -> 必须写入并脱敏，不得抛出泄漏阻断
        await audit_cb(
            {
                "event_type": "step_trace",
                "step_index": 1,
                "decision": "ACT",
                "action": "click",
                "target_id": 7,
                "action_level": "L1",
                "execution_status": "SUCCEEDED",
                "model_source": "BYOK",
                "prompt_tokens": 100,
                "vision_tokens": 0,
                "completion_tokens": 30,
                "total_tokens": 130,
                "cost_rmb": "0.0000",
                "tenant_cost_rmb": "0.0123",
                "note": "点击提交密码 VaultSecret!Password999 与 银行卡: 6222021001123456789",
            }
        )
        # 2) BYOK 未配单价 + COMPLETE 步（action=None）
        await audit_cb(
            {
                "event_type": "step_trace",
                "step_index": 2,
                "decision": "COMPLETE",
                "action": None,
                "target_id": None,
                "action_level": "L1",
                "execution_status": "SUCCEEDED",
                "model_source": "BYOK",
                "prompt_tokens": 60,
                "vision_tokens": 0,
                "completion_tokens": 15,
                "total_tokens": 75,
                "cost_rmb": "0.0000",
                "tenant_cost_rmb": None,
                "note": "回执已确认提交成功",
            }
        )
        # 3) CATALOG 步
        await audit_cb(
            {
                "event_type": "step_trace",
                "step_index": 3,
                "decision": "ACT",
                "action": "type",
                "target_id": 12,
                "action_level": "L1",
                "execution_status": "SUCCEEDED",
                "model_source": "CATALOG",
                "prompt_tokens": 40,
                "vision_tokens": 0,
                "completion_tokens": 10,
                "total_tokens": 50,
                "cost_rmb": "0.0008",
                "tenant_cost_rmb": None,
                "note": "填写备注",
            }
        )

    asyncio.run(_run())

    bundle = ctx.audit_gateway.get_tenant_task_audit_bundle(
        tenant_id=u_row.tenant_id,
        task_id=tid,
        frame_store=ctx.frame_store,
    )
    rows = [
        ev for ev in bundle.entries
        if ev.event_kind == AuditEventKind.ACTION_EXECUTED
    ]
    assert len(rows) == 3

    p1 = json.loads(rows[0].payload_json)
    assert p1["decision"] == "ACT"
    assert p1["target_id"] == "7"
    assert p1["model_source"] == "BYOK"
    assert p1["tenant_cost_rmb"] == "0.0123"
    assert p1["tenant_cost_status"] == "MEASURED"
    assert "VaultSecret!Password999" not in p1["note"]
    assert "6222021001123456789" not in p1["note"]
    assert "点击提交密码 ***" in p1["note"]

    p2 = json.loads(rows[1].payload_json)
    assert p2["decision"] == "COMPLETE"
    assert p2["action"] is None
    assert p2["target_id"] is None
    assert p2["model_source"] == "BYOK"
    assert p2["tenant_cost_rmb"] is None
    assert p2["tenant_cost_status"] == "UNMETERED"
    assert p2["note"] == "回执已确认提交成功"

    p3 = json.loads(rows[2].payload_json)
    assert p3["decision"] == "ACT"
    assert p3["target_id"] == "12"
    assert p3["model_source"] == "CATALOG"
    assert p3["tenant_cost_rmb"] is None
    assert p3["tenant_cost_status"] == "UNKNOWN"
