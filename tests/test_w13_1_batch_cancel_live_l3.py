# -*- coding: utf-8 -*-
"""W13.1 · 取消批次连带作废鲜活 L3 审批与会话释放回归测试（单审/双审、SCRIPT_ADMIN、行号>100、竞态锁、兜底与跨租户）。"""
from __future__ import annotations

import asyncio
from datetime import datetime, timezone
from decimal import Decimal
import io
import json
from pathlib import Path
from typing import Any, Callable

from fastapi.testclient import TestClient
from PIL import Image

from backend.app import create_backend_app
from core.audit_models import AuditEventKind
from core.browser_pool import AsyncBrowserPool
from core.executor_models import (
    BrowserAction,
    FieldComparison,
    FieldExpectation,
    GateDecision,
    L3ApprovalPacket,
    ReconciliationReport,
)
from core.perception_models import AXNode, AXSnapshot, BoundingBox, VisionFrame
from core.planner_models import AgentRunState
from core.settings import AppSettings


def _make_settings(tmp_path: Path, **extra_env: str) -> AppSettings:
    env = {
        "MODEL_ENV": "demo",
        "SILICONFLOW_API_KEY": "sf_platform_secret_key_w13_1",
        "PRIVATE_API_KEY": "priv_platform_secret_key_w13_1",
        "BROWSER_POOL_MAX_SESSIONS": "2",
        "BROWSER_HEADLESS": "1",
        "AUDIT_FRAMES_DIR": str(tmp_path / "audit_frames"),
        "AUDIT_DB_PATH": str(tmp_path / "audit" / "audit.db"),
        "AUDIT_MAX_DISK_GB": "1.00",
        "BACKEND_DB_PATH": str(tmp_path / "backend" / "backend.db"),
        "VAULT_DB_PATH": str(tmp_path / "vault" / "vault.db"),
        "DISTILLED_SCRIPTS_DIR": str(tmp_path / "distilled_scripts"),
        "UPLOAD_DIR": str(tmp_path / "uploads"),
        "BATCH_MAX_CONCURRENCY": "1",
        "BATCH_MAX_ROWS": "500",
        "BATCH_ROW_MAX_RETRIES": "2",
        "BATCH_MAX_COST_RMB": "10.0000",
        **extra_env,
    }
    return AppSettings.from_env(env)


def _seed_tenant_users(app: Any, tenant_id: str, prefix: str = "") -> dict[str, tuple[str, str]]:
    """W13.4 两角色模型：op/apr/aud 均为 USER，仅 admin 为 ADMIN（账号按旧角色槽位键返回）。"""
    ctx = app.state.backend_ctx
    out: dict[str, tuple[str, str]] = {}
    for role_key, actual_role, uname in (
        ("OPERATOR", "USER", f"{prefix}op"),
        ("APPROVER", "USER", f"{prefix}apr"),
        ("SCRIPT_ADMIN", "ADMIN", f"{prefix}admin"),
        ("AUDITOR", "USER", f"{prefix}aud"),
    ):
        pw = f"Pass_{uname}_2026!"
        ctx.auth_store.create_user(
            tenant_id=tenant_id,
            username=uname,
            password=pw,
            role=actual_role,
        )
        out[role_key] = (uname, pw)
    return out


def _login(client: TestClient, tenant_id: str, username: str, password: str) -> str:
    r = client.post(
        "/api/v1/auth/login",
        json={"tenant_id": tenant_id, "username": username, "password": password},
    )
    assert r.status_code == 200, r.text
    return r.json()["access_token"]


def _auth_hdr(token: str) -> dict[str, str]:
    return {"Authorization": f"Bearer {token}"}


def _portal_run(client: TestClient, fn: Callable[[], Any]) -> Any:
    assert client.portal is not None
    return client.portal.call(fn)


class _StubPage:
    def __init__(self, url: str = "http://127.0.0.1:18900/declare") -> None:
        self.url = url

    async def screenshot(self, **_kwargs: Any) -> bytes:
        im = Image.new("RGB", (320, 200), (242, 245, 250))
        buf = io.BytesIO()
        im.save(buf, format="PNG")
        return buf.getvalue()

    async def evaluate(self, _script: str, arg: Any = None) -> dict[str, Any]:
        if isinstance(arg, dict) and (arg.get("field_key") == "amount_yuan" or arg.get("label") == "申报金额"):
            return {"found": True, "value": "100.00", "blocked_secret": False}
        return {"found": False, "value": "", "blocked_secret": False}


class _StubSession:
    def __init__(self, task_id: str, profile_id: str, page_url: str = "http://127.0.0.1:18900/declare") -> None:
        self.session_id = f"sess_{task_id}"
        self.task_id = task_id
        self.profile_id = profile_id
        self.current_url = page_url
        self.page = _StubPage(page_url)
        self._alive = True

    def is_alive(self) -> bool:
        return self._alive

    def touch(self) -> None:
        pass


class _StubPool(AsyncBrowserPool):
    def __init__(self, settings: AppSettings, allowlist_guard: Any) -> None:
        super().__init__(settings, allowlist_guard)
        self.active_sessions: dict[str, _StubSession] = {}

    async def acquire(self, task_id: str, profile_id: str) -> Any:
        self.allowlist_guard.get_profile(profile_id)
        sess = _StubSession(task_id, profile_id)
        self.active_sessions[sess.session_id] = sess
        return sess

    async def release(self, session_id: str) -> None:
        sess = self.active_sessions.pop(session_id, None)
        if sess is not None:
            sess._alive = False

    def pool_status(self) -> dict[str, Any]:
        return {
            "max_sessions": self.settings.browser_pool_max_sessions,
            "active_sessions": len(self.active_sessions),
        }


def _make_l3_packet(task_id: str, authority: Any) -> L3ApprovalPacket:
    im = Image.new("RGB", (240, 120), (255, 255, 255))
    buf = io.BytesIO()
    im.save(buf, format="PNG")
    png_bytes = buf.getvalue()
    roi = VisionFrame(
        mode="roi",
        clean_png_bytes=png_bytes,
        som_png_bytes=png_bytes,
        source_size=(1280, 800),
        output_size=(240, 120),
        crop_box=BoundingBox(x=0, y=0, width=240, height=120),
        visible_element_ids=(9,),
        pixel_reduction_ratio=Decimal("0.05"),
    )
    comp = FieldComparison(
        field_key="amount_yuan",
        label="申报金额",
        kind="decimal",
        expected_value="100.00",
        actual_value="100.00",
        matched=True,
        diff_yuan=Decimal("0.00"),
    )
    rec = ReconciliationReport(
        checked_at_iso="2026-11-29T01:00:00+00:00",
        all_matched=True,
        comparisons=(comp,),
        mismatched_fields=(),
        total_diff_yuan=Decimal("0.00"),
        readback_digest="rb_digest_w13_1",
    )
    pending_action = BrowserAction(
        action="click",
        target_id=9,
        expected_fields=(FieldExpectation(field_key="amount_yuan", label="申报金额", expected_value="100.00", kind="decimal"),),
        reason="submit",
    )
    challenge = authority.issue_challenge(
        task_id=task_id,
        profile_id="builtin_range",
        initiator_id="u_op",
        initiator_role="USER",
        action=pending_action,
        target_element_id=9,
        target_label="确认提交",
        page_url="http://127.0.0.1:18900/declare",
        dom_hash="dom_hash_w13_1",
        reconciliation_digest="rb_digest_w13_1",
        ttl_sec=3600,
    )
    decision = GateDecision(
        level="L3",
        requires_approval=True,
        requires_takeover=False,
        matched_rules=("HIGH_RISK_SUBMIT",),
        target_element_id=9,
        target_label="确认提交",
        phase="BUSINESS",
        reason="HIGH_RISK_SUBMIT",
    )
    return L3ApprovalPacket(
        challenge=challenge,
        gate_decision=decision,
        reconciliation=rec,
        roi_frame=roi,
        pending_action=pending_action,
    )


def _make_run_state(
    *,
    task_id: str,
    status: Any,
    instruction: str,
    tenant_id: str,
    credential_id: str | None = None,
    **kwargs: Any,
) -> AgentRunState:
    return AgentRunState(
        task_id=task_id,
        status=status,
        tier="balanced",
        instruction=instruction,
        credential_id=credential_id,
        attachment_paths=(),
        attachments=(),
        plan=None,
        expected_fields=(),
        tenant_id=tenant_id,
        **kwargs,
    )


def _build_app(tmp_path: Path, **extra_env: str) -> tuple[Any, _StubPool]:
    cfg = _make_settings(tmp_path, **extra_env)
    app = create_backend_app(
        settings=cfg,
        jwt_secret="W13_1_Jwt_Secret_Key_32_Bytes_Minimum!!",
        approval_hmac_secret="W13_1_Hmac_Secret_Key_32_Bytes_Min!!",
        vault_master_key="0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
        start_background_reaper=False,
    )
    ctx = app.state.backend_ctx
    pool = _StubPool(cfg, ctx.browser_pool.allowlist_guard)
    ctx.browser_pool = pool
    ctx.task_manager.browser_pool = pool
    return app, pool


def _install_stubs(ctx: Any, resume_counter: dict[str, int]) -> None:
    async def _fake_run(session: Any, **kwargs: Any) -> AgentRunState:
        tid = kwargs["task_id"]
        inst = kwargs["instruction"]
        if "HIT_L3" in inst:
            return _make_run_state(
                task_id=tid,
                status="PENDING_HUMAN_APPROVAL",
                instruction=inst,
                credential_id=kwargs.get("credential_id"),
                pending_l3_packet=_make_l3_packet(tid, ctx.executor.approval_authority),
                tenant_id=kwargs["tenant_id"],
            )
        return _make_run_state(
            task_id=tid,
            status="COMPLETED",
            instruction=inst,
            credential_id=kwargs.get("credential_id"),
            receipt_summary={"ok": "1"},
            tenant_id=kwargs["tenant_id"],
        )

    async def _fake_extract(_page: Any) -> AXSnapshot:
        return AXSnapshot(
            url="http://127.0.0.1:18900/declare",
            title="Declare",
            viewport_width=1280,
            viewport_height=800,
            nodes=(
                AXNode(element_id=9, role="button", name="确认提交", tag_name="button", bbox=BoundingBox(x=10, y=10, width=80, height=30)),
                AXNode(element_id=10, role="textbox", name="申报金额", value="100.00", tag_name="input", bbox=BoundingBox(x=10, y=50, width=120, height=30)),
            ),
            compact_text='[9] button "确认提交"',
            dom_hash="dom_hash_w13_1",
            semantic_vacuum_ids=(),
            has_canvas=False,
            has_captcha_challenge=False,
            captcha_element_ids=(),
            frame_count=1,
            cdp_node_count=1,
        )

    async def _fake_resume_l3(session: Any, state: AgentRunState, sig: Any, **kwargs: Any) -> AgentRunState:
        resume_counter["count"] += 1
        return _make_run_state(
            task_id=state.task_id,
            status="COMPLETED",
            instruction=state.instruction,
            credential_id=state.credential_id,
            receipt_summary={"signed": sig.approval_id},
            tenant_id=state.tenant_id,
        )

    ctx.orchestrator.run_task = _fake_run  # type: ignore[method-assign]
    ctx.executor.axtree_extractor.extract = _fake_extract  # type: ignore[method-assign]
    ctx.orchestrator.resume_after_l3_decision = _fake_resume_l3  # type: ignore[method-assign]


def test_w13_1_01_cancel_revokes_live_l3_single_and_script_admin_and_cross_tenant(tmp_path: Path) -> None:
    app, pool = _build_app(tmp_path)
    ctx = app.state.backend_ctx
    users_a = _seed_tenant_users(app, "tenant_a")
    users_b = _seed_tenant_users(app, "tenant_b", prefix="b_")
    resume_counter = {"count": 0}
    _install_stubs(ctx, resume_counter)

    with TestClient(app) as client:
        tok_op = _login(client, "tenant_a", *users_a["OPERATOR"])
        tok_apr = _login(client, "tenant_a", *users_a["APPROVER"])
        tok_admin = _login(client, "tenant_a", *users_a["SCRIPT_ADMIN"])
        tok_b_op = _login(client, "tenant_b", *users_b["OPERATOR"])

        op_user = ctx.task_manager.auth_store.authenticate_user("tenant_a", *users_a["OPERATOR"])
        assert op_user is not None

        # 批次 A：OPERATOR 创建 -> 行1 停靠 -> 重放生成鲜活 L3 -> 跨租户拦截 -> 创建者取消
        b_a = ctx.batch_manager.create_batch(
            user=op_user,
            filename="a.csv",
            raw_bytes="req\nHIT_L3_A\nPENDING_B\n".encode("utf-8"),
            execution_mode="instruction",
            schedule_mode="immediate",
            profile_id="builtin_range",
            instruction_column_raw="req",
            schedule_background=False,
        )
        _portal_run(client, lambda: ctx.batch_manager.tick(max_dispatches=1))
        _portal_run(client, ctx.batch_manager.drain_active_workers)

        r_rep = client.post(f"/api/v1/batches/{b_a.batch_id}/items/1/replay", headers=_auth_hdr(tok_op))
        assert r_rep.status_code == 200, r_rep.text
        live_tid = r_rep.json()["task_id"]
        assert r_rep.json()["error_code"] == "PENDING_FRESH_L3_APPROVAL"
        assert pool.pool_status()["active_sessions"] == 1

        fresh_aprs = [a for a in client.get("/api/v1/approvals/pending", headers=_auth_hdr(tok_apr)).json() if a["task_id"] == live_tid]
        assert len(fresh_aprs) == 1
        fresh_apr_id = fresh_aprs[0]["approval_id"]

        # 跨租户取消必须 403 且不得作废 tenant_a 的鲜活审批
        assert client.post(f"/api/v1/batches/{b_a.batch_id}/cancel", headers=_auth_hdr(tok_b_op)).status_code == 403
        assert ctx.state_store.get_approval_for_tenant(fresh_apr_id, tenant_id="tenant_a").status == "PENDING"
        assert any(e.event_kind == AuditEventKind.SECURITY_ALERT for e in ctx.chain_store.list_entries(task_id=f"batch:{b_a.batch_id}"))

        # 属主取消批次 -> 级联撤回鲜活审批 + 归还席位 + 行全 CANCELLED
        r_can = client.post(f"/api/v1/batches/{b_a.batch_id}/cancel", headers=_auth_hdr(tok_op))
        assert r_can.status_code == 200, r_can.text
        det = r_can.json()
        assert det["status"] == "CANCELLED"
        assert det["cancelled_rows"] == 2
        assert all(it["status"] == "CANCELLED" for it in det["items"])
        assert pool.pool_status()["active_sessions"] == 0
        assert ctx.state_store.get_approval_for_tenant(fresh_apr_id, tenant_id="tenant_a").status == "EXPIRED_OR_STALE"
        assert ctx.state_store.get_task_for_tenant(live_tid, tenant_id="tenant_a").status == "CANCELLED"

        # 审批官再去签批该鲜活单必须 409 且绝不触发执行点击
        r_dec = client.post(
            f"/api/v1/approvals/{fresh_apr_id}/decision",
            headers=_auth_hdr(tok_apr),
            json={"decision": "APPROVE", "comment": "迟到签批"},
        )
        assert r_dec.status_code == 409, r_dec.text
        assert r_dec.json()["error_code"] == "APPROVAL_ALREADY_RESOLVED"
        assert resume_counter["count"] == 0

        # 审计记录包含撤销信息
        batch_entries = ctx.chain_store.list_entries(task_id=f"batch:{b_a.batch_id}")
        assert any(fresh_apr_id in e.payload_json and live_tid in e.payload_json for e in batch_entries)

        # 批次 B：ADMIN（W13.4 拥有全租户批次管理权）取消含鲜活 L3 行的批次
        b_b = ctx.batch_manager.create_batch(
            user=op_user,
            filename="b.csv",
            raw_bytes="req\nHIT_L3_B\n".encode("utf-8"),
            execution_mode="instruction",
            schedule_mode="immediate",
            profile_id="builtin_range",
            instruction_column_raw="req",
            schedule_background=False,
        )
        _portal_run(client, lambda: ctx.batch_manager.tick(max_dispatches=1))
        _portal_run(client, ctx.batch_manager.drain_active_workers)
        r_rep_b = client.post(f"/api/v1/batches/{b_b.batch_id}/items/1/replay", headers=_auth_hdr(tok_op))
        assert r_rep_b.status_code == 200
        live_tid_b = r_rep_b.json()["task_id"]
        apr_b_id = [a["approval_id"] for a in client.get("/api/v1/approvals/pending", headers=_auth_hdr(tok_apr)).json() if a["task_id"] == live_tid_b][0]

        r_can_admin = client.post(f"/api/v1/batches/{b_b.batch_id}/cancel", headers=_auth_hdr(tok_admin))
        assert r_can_admin.status_code == 200, r_can_admin.text
        assert r_can_admin.json()["status"] == "CANCELLED"
        assert r_can_admin.json()["items"][0]["status"] == "CANCELLED"
        assert pool.pool_status()["active_sessions"] == 0
        assert ctx.state_store.get_approval_for_tenant(apr_b_id, tenant_id="tenant_a").status == "EXPIRED_OR_STALE"
        assert client.post(
            f"/api/v1/approvals/{apr_b_id}/decision",
            headers=_auth_hdr(tok_apr),
            json={"decision": "APPROVE", "comment": "admin取消后签批"},
        ).status_code == 409
        assert resume_counter["count"] == 0


def test_w13_1_02_dual_review_second_stage_and_row_over_100(tmp_path: Path) -> None:
    app, pool = _build_app(tmp_path)
    ctx = app.state.backend_ctx
    users_a = _seed_tenant_users(app, "tenant_a")
    ctx.auth_store.create_user(tenant_id="tenant_a", username="apr2", password="Pass_apr2_2026!", role="USER")
    ctx.auth_store.update_tenant_policy("tenant_a", dual_review_enabled=True)
    resume_counter = {"count": 0}
    _install_stubs(ctx, resume_counter)

    with TestClient(app) as client:
        tok_op = _login(client, "tenant_a", *users_a["OPERATOR"])
        tok_apr1 = _login(client, "tenant_a", *users_a["APPROVER"])
        tok_apr2 = _login(client, "tenant_a", "apr2", "Pass_apr2_2026!")

        # 1) 双人复核进入 AWAITING_SECOND_APPROVER 后取消批次
        op_user = ctx.task_manager.auth_store.authenticate_user("tenant_a", *users_a["OPERATOR"])
        assert op_user is not None
        b_dual = ctx.batch_manager.create_batch(
            user=op_user,
            filename="dual.csv",
            raw_bytes="req\nHIT_L3_DUAL\n".encode("utf-8"),
            execution_mode="instruction",
            schedule_mode="immediate",
            profile_id="builtin_range",
            instruction_column_raw="req",
            schedule_background=False,
        )
        _portal_run(client, lambda: ctx.batch_manager.tick(max_dispatches=1))
        _portal_run(client, ctx.batch_manager.drain_active_workers)
        r_rep = client.post(f"/api/v1/batches/{b_dual.batch_id}/items/1/replay", headers=_auth_hdr(tok_op))
        assert r_rep.status_code == 200
        live_tid = r_rep.json()["task_id"]
        apr_id = [a["approval_id"] for a in client.get("/api/v1/approvals/pending", headers=_auth_hdr(tok_apr1)).json() if a["task_id"] == live_tid][0]

        r_first = client.post(
            f"/api/v1/approvals/{apr_id}/decision",
            headers=_auth_hdr(tok_apr1),
            json={"decision": "APPROVE", "comment": "一审同意"},
        )
        assert r_first.status_code == 200
        assert r_first.json()["approval"]["status"] == "AWAITING_SECOND_APPROVER"

        r_can_dual = client.post(f"/api/v1/batches/{b_dual.batch_id}/cancel", headers=_auth_hdr(tok_op))
        assert r_can_dual.status_code == 200
        assert r_can_dual.json()["status"] == "CANCELLED"
        assert ctx.state_store.get_approval_for_tenant(apr_id, tenant_id="tenant_a").status == "EXPIRED_OR_STALE"
        assert pool.pool_status()["active_sessions"] == 0

        r_second = client.post(
            f"/api/v1/approvals/{apr_id}/decision",
            headers=_auth_hdr(tok_apr2),
            json={"decision": "APPROVE", "comment": "二审迟到"},
        )
        assert r_second.status_code == 409
        assert r_second.json()["error_code"] == "APPROVAL_ALREADY_RESOLVED"
        assert resume_counter["count"] == 0

        # 2) 行号 > 100（105 行，第 105 行为 PENDING_FRESH_L3_APPROVAL）必须被全量扫描撤回
        rows_txt = "\n".join([f"NORMAL_{i}" for i in range(1, 105)] + ["HIT_L3_105"])
        b_105 = ctx.batch_manager.create_batch(
            user=op_user,
            filename="rows105.csv",
            raw_bytes=f"req\n{rows_txt}\n".encode("utf-8"),
            execution_mode="instruction",
            schedule_mode="immediate",
            profile_id="builtin_range",
            instruction_column_raw="req",
            schedule_background=False,
        )
        # 将前 104 行标 COMPLETED，仅留第 105 行走停靠重放
        for idx in range(1, 105):
            it = ctx.state_store.get_batch_item_by_row(b_105.batch_id, idx, tenant_id="tenant_a")
            ctx.state_store.update_batch_item_and_recompute(it.item_id, status="COMPLETED")

        _portal_run(client, lambda: ctx.batch_manager.tick(max_dispatches=1))
        _portal_run(client, ctx.batch_manager.drain_active_workers)
        r_rep_105 = client.post(f"/api/v1/batches/{b_105.batch_id}/items/105/replay", headers=_auth_hdr(tok_op))
        assert r_rep_105.status_code == 200
        tid_105 = r_rep_105.json()["task_id"]
        apr_105 = [a["approval_id"] for a in client.get("/api/v1/approvals/pending", headers=_auth_hdr(tok_apr1)).json() if a["task_id"] == tid_105][0]

        r_can_105 = client.post(f"/api/v1/batches/{b_105.batch_id}/cancel", headers=_auth_hdr(tok_op))
        assert r_can_105.status_code == 200
        assert ctx.state_store.get_approval_for_tenant(apr_105, tenant_id="tenant_a").status == "EXPIRED_OR_STALE"
        assert ctx.state_store.get_batch_item_by_row(b_105.batch_id, 105, tenant_id="tenant_a").status == "CANCELLED"
        assert pool.pool_status()["active_sessions"] == 0


def test_w13_1_03_concurrent_race_fallback_completed_guard_and_running_isolation(tmp_path: Path) -> None:
    app, pool = _build_app(tmp_path)
    ctx = app.state.backend_ctx
    users_a = _seed_tenant_users(app, "tenant_a")
    resume_counter = {"count": 0}
    _install_stubs(ctx, resume_counter)

    with TestClient(app) as client:
        tok_op = _login(client, "tenant_a", *users_a["OPERATOR"])
        tok_apr = _login(client, "tenant_a", *users_a["APPROVER"])
        op_user = ctx.task_manager.auth_store.authenticate_user("tenant_a", *users_a["OPERATOR"])
        apr_user = ctx.task_manager.auth_store.authenticate_user("tenant_a", *users_a["APPROVER"])
        assert op_user is not None and apr_user is not None

        # 1) 并发锁竞争：cancel_batch 与 decide_approval 同轮并发竞争 task_lock
        b_race = ctx.batch_manager.create_batch(
            user=op_user,
            filename="race.csv",
            raw_bytes="req\nHIT_L3_RACE\n".encode("utf-8"),
            execution_mode="instruction",
            schedule_mode="immediate",
            profile_id="builtin_range",
            instruction_column_raw="req",
            schedule_background=False,
        )
        _portal_run(client, lambda: ctx.batch_manager.tick(max_dispatches=1))
        _portal_run(client, ctx.batch_manager.drain_active_workers)
        r_rep = client.post(f"/api/v1/batches/{b_race.batch_id}/items/1/replay", headers=_auth_hdr(tok_op))
        assert r_rep.status_code == 200
        race_tid = r_rep.json()["task_id"]
        race_apr_id = [a["approval_id"] for a in client.get("/api/v1/approvals/pending", headers=_auth_hdr(tok_apr)).json() if a["task_id"] == race_tid][0]

        async def _race() -> tuple[Any, Any]:
            return await asyncio.gather(
                ctx.batch_manager.cancel_batch(b_race.batch_id, user=op_user),
                ctx.task_manager.decide_approval(
                    user=apr_user,
                    approval_id=race_apr_id,
                    decision="APPROVE",
                    comment="并发竞争放行",
                ),
                return_exceptions=True,
            )

        res_cancel, res_decide = _portal_run(client, _race)
        assert not isinstance(res_cancel, Exception)
        apr_final = ctx.state_store.get_approval_for_tenant(race_apr_id, tenant_id="tenant_a")
        item_final = ctx.state_store.get_batch_item_by_row(b_race.batch_id, 1, tenant_id="tenant_a")
        if isinstance(res_decide, Exception):
            # cancel 先获锁：审批作废、decision 冲突、绝无点击、席位释放
            assert apr_final.status == "EXPIRED_OR_STALE"
            assert resume_counter["count"] == 0
            assert item_final.status == "CANCELLED"
        else:
            # decision 先获锁：单次点击完成、行保留 COMPLETED 不被改写
            assert apr_final.status == "EXECUTED"
            assert resume_counter["count"] == 1
            assert item_final.status == "COMPLETED"
        assert pool.pool_status()["active_sessions"] == 0

        # 2) 兜底边界：
        #    (a) task 已 FAILED 且 pending_approval_id 已空但仍遗留 PENDING 审批 -> 审批作废且行收口 CANCELLED
        #    (b) task 已 COMPLETED 且行已 COMPLETED/异常仍挂着 PENDING_FRESH_L3_APPROVAL 但关联 task=COMPLETED -> 只作废遗留审批、绝不改写 COMPLETED 事实
        b_fb = ctx.batch_manager.create_batch(
            user=op_user,
            filename="fallback.csv",
            raw_bytes="req\nNORMAL_1\nNORMAL_2\n".encode("utf-8"),
            execution_mode="instruction",
            schedule_mode="immediate",
            profile_id="builtin_range",
            instruction_column_raw="req",
            schedule_background=False,
        )
        now_dt = datetime.now(timezone.utc)
        for idx, tid_str, apr_str, t_status in (
            (1, "task_fb_failed", "apr_fb_failed", "FAILED"),
            (2, "task_fb_done", "apr_fb_done", "COMPLETED"),
        ):
            ctx.state_store.create_task(
                task_id=tid_str,
                tenant_id="tenant_a",
                initiator_id=op_user.user_id,
                initiator_role="OPERATOR",
                profile_id="builtin_range",
                credential_id=None,
                tier="balanced",
                instruction="fb",
                now=now_dt,
            )
            ctx.state_store.update_task(tid_str, status=t_status, pending_approval_id=None, now=now_dt)
            ctx.state_store.create_approval(
                approval_id=apr_str,
                task_id=tid_str,
                tenant_id="tenant_a",
                profile_id="builtin_range",
                initiator_id=op_user.user_id,
                initiator_role="OPERATOR",
                dual_review_required=False,
                target_label="确认提交",
                page_url="http://127.0.0.1:18900/declare",
                target_semantic={},
                challenge_dict={},
                reconciliation_dict={},
                roi_image_base64="",
                pending_action_dict={},
                expires_at_iso="2099-01-01T00:00:00+00:00",
                now=now_dt,
            )
            it = ctx.state_store.get_batch_item_by_row(b_fb.batch_id, idx, tenant_id="tenant_a")
            ctx.state_store.update_batch_item_and_recompute(
                it.item_id,
                status="SUSPENDED",
                suspended_kind="L3_PARKED",
                task_id=tid_str,
                error_code="PENDING_FRESH_L3_APPROVAL",
                now=now_dt,
            )

        client.post(f"/api/v1/batches/{b_fb.batch_id}/cancel", headers=_auth_hdr(tok_op))
        assert ctx.state_store.get_approval_for_tenant("apr_fb_failed", tenant_id="tenant_a").status == "EXPIRED_OR_STALE"
        assert ctx.state_store.get_batch_item_by_row(b_fb.batch_id, 1, tenant_id="tenant_a").status == "CANCELLED"
        assert ctx.state_store.get_approval_for_tenant("apr_fb_done", tenant_id="tenant_a").status == "EXPIRED_OR_STALE"
        # task=COMPLETED 时绝不被覆盖成 CANCELLED
        assert ctx.state_store.get_batch_item_by_row(b_fb.batch_id, 2, tenant_id="tenant_a").status != "CANCELLED"

        # 3) RUNNING 行不强制中断：设 cancel_requested=True，在途行保住 RUNNING 且可跑完
        b_run = ctx.batch_manager.create_batch(
            user=op_user,
            filename="running.csv",
            raw_bytes="req\nRUN_ROW\nPENDING_ROW\n".encode("utf-8"),
            execution_mode="instruction",
            schedule_mode="immediate",
            profile_id="builtin_range",
            instruction_column_raw="req",
            schedule_background=False,
        )
        claimed = ctx.state_store.claim_next_pending_batch_item(b_run.batch_id)
        assert claimed is not None and claimed.status == "RUNNING"
        r_can_run = client.post(f"/api/v1/batches/{b_run.batch_id}/cancel", headers=_auth_hdr(tok_op))
        assert r_can_run.status_code == 200
        det_run = r_can_run.json()
        assert det_run["cancel_requested"] is True
        assert det_run["items"][0]["status"] == "RUNNING"
        assert det_run["items"][1]["status"] == "CANCELLED"
