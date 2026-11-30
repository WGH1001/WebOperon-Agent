# -*- coding: utf-8 -*-
"""W13.4.1 · 两角色工作台回归缺陷修复与纵深加固专项回归。

覆盖：WS 归属越权审计失败 4503、批量创建人停用/角色漂移拦截、终态审批参与人只读、
双人复核同人二审结构化 403、SafetyGate 签章策略记录清理、审计时间轴显式 task_id 越权告警、
演示种子脚本 --reset 复位角色与启停。
"""
from __future__ import annotations

from datetime import UTC, datetime, timedelta
import json
from pathlib import Path
import secrets
from typing import Any

from fastapi.testclient import TestClient
import pytest
from starlette.websockets import WebSocketDisconnect

from backend.app import create_backend_app
from backend.auth_store import AuthStore
from backend.batch_manager import BatchCreatorInactiveError
from backend.state_store import AuditPersistenceError
from core.audit_models import AuditEventKind
from core.credential_vault import CredentialVault
from core.executor_models import BrowserAction
from core.safety_gate import ApprovalAuthority, InvalidApprovalSignatureError
from core.settings import AppSettings
from scripts import seed_dev_accounts

JWT_SECRET = AuthStore.generate_jwt_secret()  # 运行期生成，源码零密钥字面量
HMAC_SECRET = ApprovalAuthority.generate_hmac_secret()  # 运行期生成，源码零密钥字面量
VAULT_KEY = CredentialVault.generate_master_key()  # 运行期生成，源码零密钥字面量


def _make_settings(tmp_path: Path, **extra_env: str) -> AppSettings:
    env = {
        "MODEL_ENV": "demo",
        "BROWSER_POOL_MAX_SESSIONS": "1",
        "BROWSER_HEADLESS": "1",
        "AUDIT_FRAMES_DIR": str(tmp_path / "audit_frames"),
        "AUDIT_DB_PATH": str(tmp_path / "audit" / "audit.db"),
        "AUDIT_MAX_DISK_GB": "1.00",
        "BACKEND_DB_PATH": str(tmp_path / "backend" / "backend.db"),
        "VAULT_DB_PATH": str(tmp_path / "vault" / "vault.db"),
        "DISTILLED_SCRIPTS_DIR": str(tmp_path / "distilled_scripts"),
        "UPLOAD_DIR": str(tmp_path / "uploads"),
        "SUSPENDED_TASK_MAX_HOLD_SEC": "60",
        **extra_env,
    }
    return AppSettings.from_env(env)


def _build_app(tmp_path: Path, **extra_env: str) -> Any:
    return create_backend_app(
        settings=_make_settings(tmp_path, **extra_env),
        jwt_secret=JWT_SECRET,
        approval_hmac_secret=HMAC_SECRET,
        vault_master_key=VAULT_KEY,
        start_background_reaper=False,
    )


def _seed_users(ctx: Any, tenant_id: str) -> dict[str, tuple[Any, str]]:
    """三个 USER（互为「他人」/审批参与者）+ 一个 ADMIN，口令全部运行期生成。"""
    ctx.auth_store.ensure_tenant(tenant_id)
    out: dict[str, tuple[Any, str]] = {}
    for uname, role in (("u_a", "USER"), ("u_b", "USER"), ("u_c", "USER"), ("u_d", "USER"), ("adm", "ADMIN")):
        pw = secrets.token_urlsafe(12)
        out[uname] = (
            ctx.auth_store.create_user(tenant_id=tenant_id, username=uname, password=pw, role=role),
            pw,
        )
    return out


def _login(client: TestClient, tenant_id: str, username: str, password: str) -> str:
    r = client.post(
        "/api/v1/auth/login",
        json={"tenant_id": tenant_id, "username": username, "password": password},
    )
    assert r.status_code == 200, r.text
    return r.json()["access_token"]


def _hdr(token: str) -> dict[str, str]:
    return {"Authorization": f"Bearer {token}"}


def _make_task(ctx: Any, tenant_id: str, task_id: str, initiator_id: str) -> str:
    ctx.state_store.create_task(
        task_id=task_id,
        tenant_id=tenant_id,
        initiator_id=initiator_id,
        initiator_role="USER",
        profile_id="builtin_range",
        credential_id=None,
        tier="balanced",
        instruction="w1341",
    )
    return task_id


def _seed_approval(
    ctx: Any,
    *,
    tenant_id: str,
    task_id: str,
    approval_id: str,
    initiator_id: str,
    dual: bool = False,
) -> str:
    now = datetime.now(UTC)
    ctx.state_store.create_approval(
        approval_id=approval_id,
        task_id=task_id,
        tenant_id=tenant_id,
        profile_id="builtin_range",
        initiator_id=initiator_id,
        initiator_role="USER",
        dual_review_required=dual,
        target_label="确认提交",
        page_url="http://127.0.0.1:18900/declare",
        target_semantic={"role": "button", "accessible_name": "确认提交"},
        challenge_dict={},
        reconciliation_dict={"all_matched": True},
        roi_image_base64="",
        pending_action_dict={"action": "click", "target_id": 9},
        expires_at_iso=(now + timedelta(minutes=10)).isoformat(),
    )
    return approval_id


def _owner_alerts(ctx: Any) -> list[dict[str, Any]]:
    out: list[dict[str, Any]] = []
    for e in ctx.chain_store.list_entries():
        if e.event_kind != AuditEventKind.SECURITY_ALERT:
            continue
        payload = json.loads(e.payload_json)
        if payload.get("reason") == "OWNER_ISOLATION_VIOLATION":
            out.append(payload)
    return out


def _security_alert_payloads(ctx: Any) -> list[dict[str, Any]]:
    return [
        json.loads(e.payload_json)
        for e in ctx.chain_store.list_entries()
        if e.event_kind == AuditEventKind.SECURITY_ALERT
    ]


def _portal_run(client: TestClient, fn: Any) -> Any:
    assert client.portal is not None
    return client.portal.call(fn)


# ================================================================ 一、WS 4503


def test_w13_4_1_01_ws_handshake_audit_persistence_error_closes_4503(tmp_path: Path) -> None:
    """归属越权审计写链失败时，WS 握手必须以自定义关闭码 4503 优雅关闭，不得异常冒泡。"""
    app = _build_app(tmp_path)
    with TestClient(app) as client:
        ctx = app.state.backend_ctx
        users = _seed_users(ctx, "t_a")
        u_a = users["u_a"][0]
        tok_b = _login(client, "t_a", "u_b", users["u_b"][1])
        _make_task(ctx, "t_a", "tk_ws_4503", u_a.user_id)

        original = ctx.audit_gateway.append_tenant_event

        def _boom(**kwargs: Any) -> None:
            if kwargs.get("event_kind") == AuditEventKind.SECURITY_ALERT:
                raise AuditPersistenceError("audit disk full")
            original(**kwargs)

        ctx.audit_gateway.append_tenant_event = _boom  # type: ignore[method-assign]
        try:
            with pytest.raises(WebSocketDisconnect) as exc_info:
                with client.websocket_connect(
                    "/api/v1/ws/tasks/tk_ws_4503/live",
                    headers=_hdr(tok_b),
                ):
                    pass
            assert exc_info.value.code == 4503
        finally:
            ctx.audit_gateway.append_tenant_event = original  # type: ignore[method-assign]

        # 恢复后同一非属主连接回到 4403 归属拦截，且留下真实 OWNER_ISOLATION_VIOLATION 告警
        with pytest.raises(WebSocketDisconnect) as exc_again:
            with client.websocket_connect(
                "/api/v1/ws/tasks/tk_ws_4503/live",
                headers=_hdr(tok_b),
            ):
                pass
        assert exc_again.value.code == 4403
        assert any(a["resource_id"] == "tk_ws_4503" for a in _owner_alerts(ctx))


# ================================================================ 二、批量创建人状态


def _create_batch(ctx: Any, user: Any, name: str = "rows.csv") -> Any:
    return ctx.batch_manager.create_batch(
        user=user,
        filename=name,
        raw_bytes="req\nROW_1\n".encode("utf-8"),
        execution_mode="instruction",
        schedule_mode="immediate",
        profile_id="builtin_range",
        instruction_column_raw="req",
        schedule_background=False,
    )


def test_w13_4_1_02_disabled_batch_creator_marks_row_nonretryable_and_audits(tmp_path: Path) -> None:
    app = _build_app(tmp_path)
    with TestClient(app) as client:
        ctx = app.state.backend_ctx
        users = _seed_users(ctx, "t_a")
        u_a = users["u_a"][0]
        job = _create_batch(ctx, u_a)

        # 建批后创建人被停用：调度器必须拒绝以其身份执行
        ctx.auth_store.update_user(tenant_id="t_a", user_id=u_a.user_id, active=False)
        start_calls: list[dict[str, Any]] = []

        async def _fail_start(**kwargs: Any) -> Any:
            start_calls.append(kwargs)
            raise AssertionError("start_task 不得为已停用创建人执行")

        ctx.task_manager.start_task = _fail_start  # type: ignore[method-assign]
        _portal_run(client, lambda: ctx.batch_manager.tick(max_dispatches=1))
        _portal_run(client, ctx.batch_manager.drain_active_workers)

        assert start_calls == []
        rows, _ = ctx.state_store.list_batch_items(job.batch_id, tenant_id="t_a", limit=50, offset=0)
        assert len(rows) == 1
        item = rows[0]
        assert item.status == "FAILED"
        assert item.error_code == "BATCH_CREATOR_INACTIVE"
        assert item.error_retryable is False
        # 不可自动重试：再次 tick 不会重新认领该行
        _portal_run(client, lambda: ctx.batch_manager.tick(max_dispatches=1))
        _portal_run(client, ctx.batch_manager.drain_active_workers)
        rows_again, _ = ctx.state_store.list_batch_items(job.batch_id, tenant_id="t_a", limit=50, offset=0)
        assert rows_again[0].error_code == "BATCH_CREATOR_INACTIVE"
        assert start_calls == []

        audit_payloads = [
            json.loads(e.payload_json) for e in ctx.chain_store.list_entries(task_id=f"batch:{job.batch_id}")
        ]
        assert any(
            p.get("batch_event") == "BATCH_CREATOR_INACTIVE" and p.get("created_by") == u_a.user_id
            for p in audit_payloads
        )


def test_w13_4_1_03_batch_user_uses_live_role_and_rejects_missing_creator(tmp_path: Path) -> None:
    app = _build_app(tmp_path)
    with TestClient(app) as client:
        ctx = app.state.backend_ctx
        users = _seed_users(ctx, "t_a")
        u_a = users["u_a"][0]
        job = _create_batch(ctx, u_a)
        job_row = ctx.state_store.get_batch_job_for_tenant(job.batch_id, tenant_id="t_a")
        assert job_row.created_by_role == "USER"

        # 建批后提升为 ADMIN：调度身份必须使用实时最新角色，而非 job.created_by_role 静态快照
        ctx.auth_store.update_user(tenant_id="t_a", user_id=u_a.user_id, role="ADMIN")
        built = ctx.batch_manager._build_batch_user(job_row)
        assert built.user_id == u_a.user_id
        assert built.role == "ADMIN"
        assert built.tenant_id == "t_a"

        # 创建人被停用 -> 结构化异常（调用方转 BATCH_CREATOR_INACTIVE）
        ctx.auth_store.update_user(tenant_id="t_a", user_id=u_a.user_id, active=False)
        with pytest.raises(BatchCreatorInactiveError):
            ctx.batch_manager._build_batch_user(job_row)

        # 创建人被删除 -> 同样拒绝
        ctx.auth_store.update_user(tenant_id="t_a", user_id=u_a.user_id, active=True)
        with ctx.auth_store._session_factory() as db:
            from backend.auth_store import UserModel

            row = db.get(UserModel, u_a.user_id)
            assert row is not None
            db.delete(row)
            db.commit()
        with pytest.raises(BatchCreatorInactiveError):
            ctx.batch_manager._build_batch_user(job_row)


# ================================================================ 三、终态审批参与人只读


def test_w13_4_1_04_terminal_approval_participants_can_read_without_security_alert(tmp_path: Path) -> None:
    """他人审批完结后，发起人与一审/二审审批人刷新详情必须 200 且不写虚假 SECURITY_ALERT。"""
    app = _build_app(tmp_path)
    with TestClient(app) as client:
        ctx = app.state.backend_ctx
        users = _seed_users(ctx, "t_a")
        u_a, u_b, u_c, u_d = (
            users["u_a"][0],
            users["u_b"][0],
            users["u_c"][0],
            users["u_d"][0],
        )
        tok_a = _login(client, "t_a", "u_a", users["u_a"][1])
        tok_b = _login(client, "t_a", "u_b", users["u_b"][1])
        tok_c = _login(client, "t_a", "u_c", users["u_c"][1])
        tok_d = _login(client, "t_a", "u_d", users["u_d"][1])
        tok_adm = _login(client, "t_a", "adm", users["adm"][1])

        _make_task(ctx, "t_a", "tk_apr_single", u_a.user_id)
        _seed_approval(
            ctx,
            tenant_id="t_a",
            task_id="tk_apr_single",
            approval_id="apr_single_done",
            initiator_id=u_a.user_id,
        )
        ctx.state_store.mark_approval_resolved(
            "apr_single_done",
            status="APPROVED",
            approver_id=u_b.user_id,
            decision="APPROVE",
            expected_statuses=("PENDING",),
            now=datetime.now(UTC),
        )

        _make_task(ctx, "t_a", "tk_apr_dual", u_a.user_id)
        _seed_approval(
            ctx,
            tenant_id="t_a",
            task_id="tk_apr_dual",
            approval_id="apr_dual_done",
            initiator_id=u_a.user_id,
            dual=True,
        )
        ctx.state_store.mark_approval_first_approved(
            "apr_dual_done",
            approver_id=u_b.user_id,
            approver_role="USER",
            comment="一审",
            now=datetime.now(UTC),
        )
        ctx.state_store.mark_approval_resolved(
            "apr_dual_done",
            status="APPROVED",
            approver_id=u_c.user_id,
            decision="APPROVE",
            is_second_stage=True,
            now=datetime.now(UTC),
        )
        row = ctx.state_store.get_approval_for_tenant("apr_dual_done", tenant_id="t_a")
        assert row.first_approver_id == u_b.user_id and row.second_approver_id == u_c.user_id

        alerts_before = len(_owner_alerts(ctx))
        # 发起人 / 一审人 / 二审人 / ADMIN：全部 200 且零归属告警
        assert client.get("/api/v1/approvals/apr_single_done", headers=_hdr(tok_a)).status_code == 200
        assert client.get("/api/v1/approvals/apr_single_done", headers=_hdr(tok_b)).status_code == 200
        assert client.get("/api/v1/approvals/apr_dual_done", headers=_hdr(tok_b)).status_code == 200
        assert client.get("/api/v1/approvals/apr_dual_done", headers=_hdr(tok_c)).status_code == 200
        assert client.get("/api/v1/approvals/apr_dual_done", headers=_hdr(tok_adm)).status_code == 200
        assert len(_owner_alerts(ctx)) == alerts_before

        # 无关第三方：仍 403 且必须写 SECURITY_ALERT (OWNER_ISOLATION_VIOLATION)
        resp = client.get("/api/v1/approvals/apr_single_done", headers=_hdr(tok_d))
        assert resp.status_code == 403
        alerts = _owner_alerts(ctx)
        assert len(alerts) == alerts_before + 1
        assert alerts[-1]["resource_id"] == "apr_single_done"
        assert alerts[-1]["owner_user_id"] == u_a.user_id
        _ = u_c


# ================================================================ 四、双人复核同人二审


def test_w13_4_1_05_dual_review_same_approver_returns_structured_403(tmp_path: Path) -> None:
    """一审人重复二审必须结构化 403 DUAL_REVIEW_SAME_APPROVER，单据不推进、不执行终局点击。"""
    import tests.test_w13_1_batch_cancel_live_l3 as w131

    async def _stub_goto(self: Any, url: str, **_kwargs: Any) -> Any:
        self.current_url = url
        self.page.url = url
        return None

    if not hasattr(w131._StubSession, "goto"):
        w131._StubSession.goto = _stub_goto  # type: ignore[attr-defined]

    app, pool = w131._build_app(tmp_path)
    ctx = app.state.backend_ctx
    resume_counter = {"count": 0}
    w131._install_stubs(ctx, resume_counter)

    with TestClient(app) as client:
        users = w131._seed_tenant_users(app, "tenant_a")
        ctx.auth_store.update_tenant_policy("tenant_a", dual_review_enabled=True)
        tok_op = _login(client, "tenant_a", *users["OPERATOR"])
        tok_apr = _login(client, "tenant_a", *users["APPROVER"])
        tok_aud = _login(client, "tenant_a", *users["AUDITOR"])

        created = client.post(
            "/api/v1/tasks",
            data={
                "instruction": "HIT_L3_DUAL_SAME_APPROVER",
                "profile_id": "builtin_range",
                "start_url": "http://127.0.0.1:18900/declare",
            },
            headers=_hdr(tok_op),
        )
        assert created.status_code == 201, created.text
        task_id = created.json()["task"]["task_id"]
        approval_id = ctx.state_store.get_task_for_tenant(task_id, tenant_id="tenant_a").pending_approval_id
        assert approval_id

        first = client.post(
            f"/api/v1/approvals/{approval_id}/decision",
            json={"decision": "APPROVE", "comment": "一审同意"},
            headers=_hdr(tok_apr),
        )
        assert first.status_code == 200, first.text
        assert first.json()["approval"]["status"] == "AWAITING_SECOND_APPROVER"

        same = client.post(
            f"/api/v1/approvals/{approval_id}/decision",
            json={"decision": "APPROVE", "comment": "一审人重复二审"},
            headers=_hdr(tok_apr),
        )
        assert same.status_code == 403, same.text
        assert same.json()["error_code"] == "DUAL_REVIEW_SAME_APPROVER"
        assert "同一人" in same.json()["detail"]
        # 单据未被推进，终局点击未执行
        assert ctx.state_store.get_approval_for_tenant(approval_id, tenant_id="tenant_a").status == "AWAITING_SECOND_APPROVER"
        assert resume_counter["count"] == 0

        # 另一名用户可正常完成二审并触发一次终局执行
        second = client.post(
            f"/api/v1/approvals/{approval_id}/decision",
            json={"decision": "APPROVE", "comment": "二审放行"},
            headers=_hdr(tok_aud),
        )
        assert second.status_code == 200, second.text
        assert second.json()["task"]["status"] == "COMPLETED"
        assert resume_counter["count"] == 1
        assert pool.pool_status()["active_sessions"] == 0


# ================================================================ 五、SafetyGate 策略记录清理


def test_w13_4_1_06_safety_gate_drops_signed_policy_on_mismatch_branches() -> None:
    """上下文/动作指纹/URL/DOM/对账摘要失配时同步清理 _signed_policies，避免重签内存残留。"""
    authority = ApprovalAuthority(HMAC_SECRET, allowed_approver_roles=("USER", "ADMIN"))
    action = BrowserAction(action="click", target_id=9, expected_fields=(), reason="submit")
    other_action = BrowserAction(action="click", target_id=10, expected_fields=(), reason="other")
    page_url = "http://127.0.0.1:18900/declare"
    dom_hash = "dom_hash_w1341"
    recon_digest = "rb_w1341"

    def _issue(tag: str) -> Any:
        return authority.issue_challenge(
            task_id=f"tk_{tag}",
            profile_id="builtin_range",
            initiator_id="op_init",
            initiator_role="USER",
            action=action,
            target_element_id=9,
            target_label="确认提交",
            page_url=page_url,
            dom_hash=dom_hash,
            reconciliation_digest=recon_digest,
            ttl_sec=600,
        )

    def _consume(challenge: Any, sig: Any, **overrides: Any) -> Any:
        kwargs: dict[str, Any] = {
            "current_task_id": challenge.task_id,
            "current_profile_id": "builtin_range",
            "current_action": action,
            "current_url": page_url,
            "current_dom_hash": dom_hash,
            "current_reconciliation_digest": recon_digest,
        }
        kwargs.update(overrides)
        return authority.verify_and_consume(challenge, sig, **kwargs)

    mismatches: dict[str, dict[str, Any]] = {
        "context": {"current_task_id": "tk_other"},
        "fingerprint": {"current_action": other_action},
        "url": {"current_url": "http://127.0.0.1:18900/other"},
        "dom": {"current_dom_hash": "dom_changed"},
        "reconciliation": {"current_reconciliation_digest": "rb_changed"},
    }
    for tag, override in mismatches.items():
        challenge = _issue(tag)
        # 发起人 USER、审批人 ADMIN（不同角色），无需放宽同角色限制
        sig = authority.sign_approval(challenge, approver_id="admin_ap", approver_role="ADMIN")
        key = (challenge.approval_id, sig.signature_hex)
        assert key in authority._signed_policies
        with pytest.raises(InvalidApprovalSignatureError):
            _consume(challenge, sig, **override)
        assert key not in authority._signed_policies, f"{tag} 失配分支必须清理签章策略记录"
        # 失配不消费一次性签章：修正上下文后仍可完成核销，随后不可重放
        assert _consume(challenge, sig).approval_id == challenge.approval_id
        with pytest.raises(InvalidApprovalSignatureError, match="already consumed"):
            _consume(challenge, sig)


# ================================================================ 六、审计时间轴显式 task_id


def test_w13_4_1_07_timeline_explicit_task_id_owner_violation_writes_alert(tmp_path: Path) -> None:
    app = _build_app(tmp_path)
    with TestClient(app) as client:
        ctx = app.state.backend_ctx
        users = _seed_users(ctx, "t_a")
        u_a, u_b = users["u_a"][0], users["u_b"][0]
        tok_a = _login(client, "t_a", "u_a", users["u_a"][1])
        tok_b = _login(client, "t_a", "u_b", users["u_b"][1])
        tok_adm = _login(client, "t_a", "adm", users["adm"][1])

        _make_task(ctx, "t_a", "tk_an_a", u_a.user_id)
        _make_task(ctx, "t_a", "tk_an_b", u_b.user_id)
        ctx.audit_gateway.append_tenant_event(
            tenant_id="t_a",
            task_id="tk_an_a",
            actor_role="USER",
            actor_id=u_a.user_id,
            event_kind=AuditEventKind.TASK_STARTED,
        )
        ctx.audit_gateway.append_tenant_event(
            tenant_id="t_a",
            task_id="tk_an_b",
            actor_role="USER",
            actor_id=u_b.user_id,
            event_kind=AuditEventKind.TASK_STARTED,
        )

        alerts_before = len(_owner_alerts(ctx))
        denied = client.get("/api/v1/audit/timeline?task_id=tk_an_a", headers=_hdr(tok_b))
        assert denied.status_code == 403, denied.text
        alerts = _owner_alerts(ctx)
        assert len(alerts) == alerts_before + 1
        assert alerts[-1]["resource_id"] == "tk_an_a"
        assert alerts[-1]["resource_label"] == "任务审计时间轴"
        assert alerts[-1]["owner_user_id"] == u_a.user_id

        # 不存在的 task_id 仍返回空列表（不误报越权）
        missing = client.get("/api/v1/audit/timeline?task_id=tk_missing", headers=_hdr(tok_b))
        assert missing.status_code == 200
        assert missing.json()["entries"] == []

        # 本人与 ADMIN 显式查询同一任务均 200；ADMIN 可读全租户
        own = client.get("/api/v1/audit/timeline?task_id=tk_an_a", headers=_hdr(tok_a))
        assert own.status_code == 200
        assert {e["task_id"] for e in own.json()["entries"]} == {"tk_an_a"}
        adm = client.get("/api/v1/audit/timeline?task_id=tk_an_a", headers=_hdr(tok_adm))
        assert adm.status_code == 200

        # 跨租户显式 task_id：403 + TENANT_ISOLATION_VIOLATION 告警（不同租户任务）
        ctx.auth_store.ensure_tenant("t_b")
        b_user = ctx.auth_store.create_user(
            tenant_id="t_b",
            username="b_user",
            password=secrets.token_urlsafe(12),
            role="USER",
        )
        _make_task(ctx, "t_b", "tk_cross_b", b_user.user_id)
        cross = client.get("/api/v1/audit/timeline?task_id=tk_cross_b", headers=_hdr(tok_a))
        assert cross.status_code == 403
        assert any(
            p.get("reason") == "TENANT_ISOLATION_VIOLATION" and p.get("tenant_id") == "t_a"
            for p in _security_alert_payloads(ctx)
        )


# ================================================================ 七、种子脚本 --reset


def test_w13_4_1_08_seed_reset_restores_demo_roles_and_active(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    demo_pw = secrets.token_urlsafe(12)  # 运行期生成，源码零口令字面量
    signing_key = AuthStore.generate_jwt_secret()
    for key, value in (
        ("MODEL_ENV", "demo"),
        ("BACKEND_DB_PATH", str(tmp_path / "backend" / "backend.db")),
        ("JWT_SECRET_KEY", signing_key),
        ("VAULT_MASTER_KEY", CredentialVault.generate_master_key()),
        ("APPROVAL_HMAC_SECRET", ApprovalAuthority.generate_hmac_secret()),
        ("DEMO_LOGIN_ENABLED", "1"),
        ("DEMO_LOGIN_TENANT_ID", "tenant_a"),
        ("DEMO_LOGIN_PASSWORD", demo_pw),
    ):
        monkeypatch.setenv(key, value)

    assert seed_dev_accounts.main([]) == 0
    capsys.readouterr()

    store = AuthStore(db_path=tmp_path / "backend" / "backend.db", jwt_secret=signing_key)
    # 额外 ADMIN，避免触发「最后一个 ADMIN 不可降级」保护
    store.create_user(
        tenant_id="tenant_a",
        username="admin2",
        password=secrets.token_urlsafe(12),
        role="ADMIN",
    )
    by_name = {u.username: u for u in store.list_users("tenant_a")}
    admin1_id = by_name["admin1"].user_id
    op1_id = by_name["op1"].user_id
    # 人为制造漂移：admin1 被降级、op1 被停用
    store.update_user(tenant_id="tenant_a", user_id=admin1_id, role="USER")
    store.update_user(tenant_id="tenant_a", user_id=op1_id, active=False)
    assert store.get_user(admin1_id).role == "USER"  # type: ignore[union-attr]
    assert store.get_user(op1_id).active is False  # type: ignore[union-attr]

    assert seed_dev_accounts.main(["--reset"]) == 0
    out = capsys.readouterr().out
    assert "reset tenant_a admin1 ADMIN" in out
    assert "reset tenant_a op1 USER" in out
    assert demo_pw not in out

    # 角色与启停均已复位，密码已重置为当前演示口令
    assert store.get_user(admin1_id).role == "ADMIN"  # type: ignore[union-attr]
    assert store.get_user(op1_id).active is True  # type: ignore[union-attr]
    assert store.authenticate_user("tenant_a", "op1", demo_pw).username == "op1"
    assert store.authenticate_user("tenant_a", "admin1", demo_pw).role == "ADMIN"
