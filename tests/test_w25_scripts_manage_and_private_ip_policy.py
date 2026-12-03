# -*- coding: utf-8 -*-
"""W25 · 操作模板重命名/归档、自由访问私网开关与非阻塞手动接管测试（SQLite）。"""
from __future__ import annotations

import asyncio
from dataclasses import replace
from datetime import UTC, datetime
from decimal import Decimal
from pathlib import Path
import secrets
from typing import Any

from fastapi.testclient import TestClient
import pytest

from backend.app import create_backend_app
from backend.auth_store import AuthStore
from backend.models import AuthenticatedUser
from backend.state_store import AuditPersistenceError
from backend.task_manager import TaskConflictError
from core.audit_models import AuditEventKind
from core.credential_vault import CredentialVault
from core.domain_allowlist import FREE_BROWSE_PROFILE_ID
from core.perception_models import AXNode, AXSnapshot
from core.planner_models import AgentRunState, StepTraceRecord
from core.safety_gate import ApprovalAuthority
from core.script_models import (
    DistilledScriptVersion,
    TaskSourceTraceRecord,
)
from core.settings import AppSettings


def _pw(tag: str = "Pw") -> str:
    return f"W25{tag}!{secrets.token_urlsafe(8)}aA1@"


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


def _login_hdr(client: TestClient, tenant_id: str, username: str, password: str) -> dict[str, str]:
    resp = client.post(
        "/api/v1/auth/login",
        json={"tenant_id": tenant_id, "username": username, "password": password},
    )
    assert resp.status_code == 200, resp.text
    return {"Authorization": f"Bearer {resp.json()['access_token']}"}


class _LiveFakeSession:
    def __init__(self, session_id: str = "sess_w25_live") -> None:
        self.session_id = session_id
        self.alive = True
        self.closed = False
        self.current_url = "https://mock.range.local/portal/form"

    def is_alive(self) -> bool:
        return self.alive and not self.closed

    async def capture_snapshot(self, *_args: Any, **_kwargs: Any) -> AXSnapshot:
        return AXSnapshot(
            url=self.current_url,
            title="Mock",
            nodes=(AXNode(element_id=1, role="button", name="提交", value=""),),
            captured_at_iso=datetime.now(UTC).isoformat(),
        )

    async def screenshot_bytes(self, **_kwargs: Any) -> bytes:
        return b"\x89PNG\r\n\x1a\n"

    async def close(self) -> None:
        self.alive = False
        self.closed = True


def _seed_completed_source_trace(ctx: Any, *, tenant_id: str, user_id: str, task_id: str) -> None:
    now_dt = datetime.now(UTC)
    ctx.state_store.create_task(
        task_id=task_id,
        tenant_id=tenant_id,
        initiator_id=user_id,
        initiator_role="USER",
        profile_id="builtin_range",
        credential_id=None,
        tier="balanced",
        instruction="提交一笔测试单据 100 元",
        now=now_dt,
    )
    ctx.state_store.update_task(task_id, status="COMPLETED", now=now_dt)
    trace = TaskSourceTraceRecord(
        task_id=task_id,
        tenant_id=tenant_id,
        profile_id="builtin_range",
        credential_id=None,
        origin_script_id=None,
        origin_script_version=None,
        has_replay_steps=False,
        status="COMPLETED",
        security_reason="",
        amount_columns=(),
        quantity_columns=(),
        expected_fields=(),
        attachments_meta=(),
        trace=(
            StepTraceRecord(
                step_index=1,
                phase="BUSINESS",
                decision="ACT",
                action="fill",
                target_id=1,
                execution_status="SUCCESS",
                action_level="L1",
                url_before="https://mock.range.local/portal",
                url_after="https://mock.range.local/portal",
                dom_hash_before="h0",
                dom_hash_after="h1",
                used_vision=False,
                prompt_tokens=10,
                vision_tokens=0,
                completion_tokens=5,
                cost_rmb=Decimal("0.0001"),
                target_role="textbox",
                target_name="报销金额",
                target_testid="amt_input",
                action_value_template="100",
            ),
            StepTraceRecord(
                step_index=2,
                phase="BUSINESS",
                decision="ACT",
                action="click",
                target_id=2,
                execution_status="SUCCESS",
                action_level="L3",
                url_before="https://mock.range.local/portal",
                url_after="https://mock.range.local/portal/done",
                dom_hash_before="h1",
                dom_hash_after="h2",
                used_vision=False,
                prompt_tokens=10,
                vision_tokens=0,
                completion_tokens=5,
                cost_rmb=Decimal("0.0001"),
                target_role="button",
                target_name="提交审批",
                target_testid="submit_btn",
            ),
        ),
        created_at_iso=now_dt.isoformat(),
    )
    ctx.script_store.save_task_source_trace(trace)


def test_w25_01_script_rename_archive_integrity_rbac_and_reconcile(tmp_path: Path) -> None:
    app = _create_app(tmp_path)
    ctx = app.state.backend_ctx
    op1_pw, op2_pw, adm_pw = _pw("1"), _pw("2"), _pw("A")
    other_pw = _pw("O")
    ctx.auth_store.ensure_tenant("t_a", name="租户A")
    ctx.auth_store.ensure_tenant("t_b", name="租户B")
    op1 = ctx.auth_store.create_user(
        tenant_id="t_a", username="op1", password=op1_pw, role="USER", display_name="操作员1"
    )
    ctx.auth_store.create_user(
        tenant_id="t_a", username="op2", password=op2_pw, role="USER", display_name="操作员2"
    )
    ctx.auth_store.create_user(
        tenant_id="t_a", username="adm", password=adm_pw, role="ADMIN", display_name="管理员"
    )
    ctx.auth_store.create_user(
        tenant_id="t_b", username="other", password=other_pw, role="ADMIN", display_name="他租户"
    )
    _seed_completed_source_trace(ctx, tenant_id="t_a", user_id=op1.user_id, task_id="tk_src_1")

    with TestClient(app) as client:
        h_op1 = _login_hdr(client, "t_a", "op1", op1_pw)
        h_op2 = _login_hdr(client, "t_a", "op2", op2_pw)
        h_adm = _login_hdr(client, "t_a", "adm", adm_pw)
        h_oth = _login_hdr(client, "t_b", "other", other_pw)

        r_dist = client.post(
            "/api/v1/scripts/distill",
            headers=h_op1,
            json={"task_id": "tk_src_1", "script_id": "tpl_w25_1", "name": "初始报销模板"},
        )
        assert r_dist.status_code == 201, r_dist.text
        r_pub = client.post(
            "/api/v1/scripts/tpl_w25_1/versions/1/approve",
            headers=h_op1,
            json={"comment": "发布 v1"},
        )
        assert r_pub.status_code == 200, r_pub.text

        # 保存重命名前磁盘 JSON 字节与双 SHA-256
        row_before = ctx.script_store._backend.fetch_version_rows("tpl_w25_1", 1)[0]
        json_path = Path(ctx.settings.distilled_scripts_dir) / row_before["file_rel_path"]
        raw_bytes_before = json_path.read_bytes()
        sha_before = (row_before["content_sha256"], row_before["file_sha256"])

        # 非属主同租户 USER 越权 -> 403 + OWNER_ISOLATION_VIOLATION；跨租户 -> 403 + TENANT_ISOLATION_VIOLATION
        assert client.patch("/api/v1/scripts/tpl_w25_1", headers=h_op2, json={"name": "窃取名"}).status_code == 403
        assert client.patch("/api/v1/scripts/tpl_w25_1", headers=h_oth, json={"name": "跨租户"}).status_code == 403
        assert client.delete("/api/v1/scripts/tpl_w25_1", headers=h_op2).status_code == 403
        assert client.delete("/api/v1/scripts/tpl_w25_1", headers=h_oth).status_code == 403
        alerts = [
            e
            for e in ctx.chain_store.list_entries()
            if e.event_kind == AuditEventKind.SECURITY_ALERT
        ]
        assert any("OWNER_ISOLATION_VIOLATION" in e.payload_json for e in alerts)
        assert any("TENANT_ISOLATION_VIOLATION" in e.payload_json for e in alerts)
        # 空白名称 -> 422
        assert client.patch("/api/v1/scripts/tpl_w25_1", headers=h_op1, json={"name": "   "}).status_code == 422

        # 审计 fail-closed 失败 -> 503 且名称不变
        orig_append = ctx.audit_gateway.append_tenant_event

        def _fail_append(*_a: Any, **_kw: Any):
            raise AuditPersistenceError("disk readonly")

        ctx.audit_gateway.append_tenant_event = _fail_append
        try:
            r_503 = client.patch(
                "/api/v1/scripts/tpl_w25_1", headers=h_op1, json={"name": "失败不应落盘"}
            )
            assert r_503.status_code == 503
            assert r_503.json()["error_code"] == "AUDIT_PERSISTENCE_FAILED"
            assert client.get("/api/v1/scripts", headers=h_op1).json()[0]["name"] == "初始报销模板"
        finally:
            ctx.audit_gateway.append_tenant_event = orig_append

        # 属主重命名成功 -> 200，列表与 load_version_verified 均为新名，磁盘 JSON 与双 SHA-256 零变动
        r_ren = client.patch(
            "/api/v1/scripts/tpl_w25_1", headers=h_op1, json={"name": "差旅报销标准模板"}
        )
        assert r_ren.status_code == 200, r_ren.text
        assert r_ren.json()["name"] == "差旅报销标准模板"
        listed = client.get("/api/v1/scripts", headers=h_op1).json()
        assert len(listed) == 1 and listed[0]["name"] == "差旅报销标准模板"
        verified_v1 = ctx.script_store.load_version_verified("t_a", "tpl_w25_1", 1)
        assert verified_v1.name == "差旅报销标准模板"

        row_after = ctx.script_store._backend.fetch_version_rows("tpl_w25_1", 1)[0]
        assert json_path.read_bytes() == raw_bytes_before
        assert (row_after["content_sha256"], row_after["file_sha256"]) == sha_before

        # 添加一个 PROPOSAL_PENDING v2 用于验证归档后驳回被拒
        v2_prop = replace(
            verified_v1,
            version=2,
            status="PROPOSAL_PENDING",
            parent_version=1,
            occurrence_count=1,
            created_at_iso=datetime.now(UTC).isoformat(),
            updated_at_iso=datetime.now(UTC).isoformat(),
        )
        ctx.script_store.save_or_deduplicate_proposal(v2_prop)

        # 审计 fail-closed 失败时 DELETE 返 503 且未归档
        ctx.audit_gateway.append_tenant_event = _fail_append
        try:
            r_del_503 = client.delete("/api/v1/scripts/tpl_w25_1", headers=h_op1)
            assert r_del_503.status_code == 503
            assert ctx.script_store.is_script_archived("t_a", "tpl_w25_1") is False
        finally:
            ctx.audit_gateway.append_tenant_event = orig_append

        # ADMIN 亦可归档 -> 200；从默认列表/发布查询消失，但历史版本与 SHA-256 核验仍可追溯
        r_del = client.delete("/api/v1/scripts/tpl_w25_1", headers=h_adm)
        assert r_del.status_code == 200
        assert r_del.json() == {"status": "archived", "script_id": "tpl_w25_1"}
        assert client.get("/api/v1/scripts", headers=h_op1).json() == []
        assert ctx.script_store.get_published_version_verified("t_a", "tpl_w25_1") is None
        assert ctx.script_store.get_active_published_meta("t_a", "tpl_w25_1") is None
        assert ctx.script_store.load_version_verified("t_a", "tpl_w25_1", 1).status == "PUBLISHED"
        assert len(client.get("/api/v1/scripts/tpl_w25_1", headers=h_op1).json()) == 2

        # 已归档禁用矩阵：重命名 / 驳回 / 回滚 / 再蒸馏均 409；单任务与批量任务触发均 409 SCRIPT_NOT_PUBLISHED
        assert client.patch("/api/v1/scripts/tpl_w25_1", headers=h_op1, json={"name": "复活"}).status_code == 409
        assert client.post("/api/v1/scripts/tpl_w25_1/versions/2/reject", headers=h_op1, json={}).status_code == 409
        assert client.post("/api/v1/scripts/tpl_w25_1/rollback", headers=h_op1, json={"to_version": 1}).status_code == 409
        assert client.post(
            "/api/v1/scripts/distill",
            headers=h_op1,
            json={"task_id": "tk_src_1", "script_id": "tpl_w25_1", "name": "再蒸馏"},
        ).status_code == 409

        r_run = client.post(
            "/api/v1/tasks",
            headers=h_op1,
            data={"instruction": "回放已归档模板", "profile_id": "builtin_range", "script_id": "tpl_w25_1"},
        )
        assert r_run.status_code == 409
        assert r_run.json()["error_code"] == "SCRIPT_NOT_PUBLISHED"

        r_batch = client.post(
            "/api/v1/batches",
            headers=h_op1,
            data={"profile_id": "builtin_range", "script_id": "tpl_w25_1", "execution_mode": "script"},
            files={"file": ("b.csv", "vendor\n测试行1\n".encode("utf-8"), "text/csv")},
        )
        assert r_batch.status_code == 409, r_batch.text
        assert r_batch.json()["error_code"] == "SCRIPT_NOT_PUBLISHED"

        # 构造投影漂移后由 reconcile_script_states_from_audit 从 audit.db 恢复 name 与 archived
        with ctx.script_store._backend.lock:
            ctx.script_store._backend.conn.execute(
                "UPDATE script_versions SET name = 'DRIFTED', archived = 0 WHERE script_id = 'tpl_w25_1'"
            )
            ctx.script_store._backend.conn.commit()
        fixed = ctx.script_store.reconcile_script_states_from_audit(ctx.chain_store)
        assert fixed >= 2
        assert ctx.script_store.is_script_archived("t_a", "tpl_w25_1") is True
        assert ctx.script_store.load_version_verified("t_a", "tpl_w25_1", 1).name == "差旅报销标准模板"
        assert ctx.script_store.reconcile_script_states_from_audit(ctx.chain_store) == 0


def test_w25_02_tenant_free_browse_private_ip_inheritance_and_guard(tmp_path: Path) -> None:
    app = _create_app(tmp_path, FREE_BROWSE_ALLOW_PRIVATE_IP="true")
    ctx = app.state.backend_ctx
    adm_pw, op_pw = _pw("Adm"), _pw("Op")
    ctx.auth_store.ensure_tenant("t_priv", name="私网开关租户")
    ctx.auth_store.create_user(
        tenant_id="t_priv", username="adm", password=adm_pw, role="ADMIN", display_name="管理员"
    )
    ctx.auth_store.create_user(
        tenant_id="t_priv", username="op1", password=op_pw, role="USER", display_name="操作员"
    )

    with TestClient(app) as client:
        h_adm = _login_hdr(client, "t_priv", "adm", adm_pw)
        h_op = _login_hdr(client, "t_priv", "op1", op_pw)

        # 默认 None 继承环境变量 (true)
        pol0 = client.get("/api/v1/tenant/policy", headers=h_adm).json()
        assert pol0["free_browse_allow_private_ip"] is None
        assert pol0["effective_free_browse_allow_private_ip"] is True

        # 非 ADMIN 切换策略 403
        assert client.patch(
            "/api/v1/tenant/policy", headers=h_op, json={"free_browse_allow_private_ip": False}
        ).status_code == 403

        # 开启自由访问后切为 False（仅允许公网）
        r_mode = client.patch(
            "/api/v1/tenant/policy",
            headers=h_adm,
            json={"strict_allowlist_mode": False, "free_browse_allow_private_ip": False},
        )
        assert r_mode.status_code == 200
        assert r_mode.json()["free_browse_allow_private_ip"] is False
        assert r_mode.json()["effective_free_browse_allow_private_ip"] is False

        # 仅允许公网：私网/环回被拦截，公网允许
        chk_lan = client.post(
            "/api/v1/allowlist/check",
            headers=h_adm,
            json={"profile_id": FREE_BROWSE_PROFILE_ID, "url": "http://192.168.1.25/login"},
        ).json()
        chk_loop = client.post(
            "/api/v1/allowlist/check",
            headers=h_adm,
            json={"profile_id": FREE_BROWSE_PROFILE_ID, "url": "http://127.0.0.1:9000/home"},
        ).json()
        chk_pub = client.post(
            "/api/v1/allowlist/check",
            headers=h_adm,
            json={"profile_id": FREE_BROWSE_PROFILE_ID, "url": "https://example.org/app"},
        ).json()
        assert chk_lan["allowed"] is False and chk_loop["allowed"] is False
        assert chk_pub["allowed"] is True

        r_task_priv = client.post(
            "/api/v1/tasks",
            headers=h_op,
            data={
                "instruction": "打开局域网后台",
                "profile_id": FREE_BROWSE_PROFILE_ID,
                "start_url": "http://192.168.1.25/login",
            },
        )
        assert r_task_priv.status_code == 403

        # 审计 fail-closed 失败 -> 503 且回滚
        orig_append = ctx.audit_gateway.append_tenant_event

        def _fail_audit(*_a: Any, **_kw: Any):
            raise AuditPersistenceError("audit down")

        ctx.audit_gateway.append_tenant_event = _fail_audit
        try:
            r_503 = client.patch(
                "/api/v1/tenant/policy", headers=h_adm, json={"free_browse_allow_private_ip": True}
            )
            assert r_503.status_code == 503 and r_503.json()["error_code"] == "AUDIT_PERSISTENCE_FAILED"
            assert client.get("/api/v1/tenant/policy", headers=h_adm).json()["free_browse_allow_private_ip"] is False
        finally:
            ctx.audit_gateway.append_tenant_event = orig_append

        # 切为 True：放行内网地址，但云元数据与非 http 协议始终拦截
        r_on = client.patch(
            "/api/v1/tenant/policy", headers=h_adm, json={"free_browse_allow_private_ip": True}
        )
        assert r_on.status_code == 200 and r_on.json()["effective_free_browse_allow_private_ip"] is True
        assert client.post(
            "/api/v1/allowlist/check",
            headers=h_adm,
            json={"profile_id": FREE_BROWSE_PROFILE_ID, "url": "http://192.168.1.25/login"},
        ).json()["allowed"] is True
        for blocked in (
            "http://169.254.169.254/latest/meta-data",
            "http://100.100.100.200/latest/meta-data",
            "file:///etc/passwd",
        ):
            assert client.post(
                "/api/v1/allowlist/check",
                headers=h_adm,
                json={"profile_id": FREE_BROWSE_PROFILE_ID, "url": blocked},
            ).json()["allowed"] is False

        # 通知校验
        notifs = client.get("/api/v1/notifications", headers=h_op).json()["items"]
        assert any("内网/局域网" in n["content"] for n in notifs)


def test_w25_03_nonblocking_takeover_during_clarify_resume_and_audit_failure(tmp_path: Path) -> None:
    app = _create_app(tmp_path)
    ctx = app.state.backend_ctx
    op_pw = _pw("Tk")
    ctx.auth_store.ensure_tenant("t_tk", name="接管租户")
    u1 = ctx.auth_store.create_user(
        tenant_id="t_tk", username="op1", password=op_pw, role="USER", display_name="op1"
    )
    auth_u1 = AuthenticatedUser(
        user_id=u1.user_id, username="op1", tenant_id="t_tk", role="USER", display_name="op1", jti="j_tk"
    )

    with TestClient(app):
        # 1) 澄清处理期间主锁被持有（submit_clarification 长流程执行中），request_takeover 立即返回 200 并置标记
        tid_cl = "tk_clarify_running"
        ctx.state_store.create_task(
            task_id=tid_cl,
            tenant_id="t_tk",
            initiator_id=u1.user_id,
            initiator_role="USER",
            profile_id="builtin_range",
            credential_id=None,
            tier="balanced",
            instruction="测试澄清期间主动接管",
        )
        ctx.state_store.update_task(tid_cl, status="RUNNING")

        async def _clarify_and_terminal_cleanup() -> None:
            lk = ctx.task_manager.get_task_lock(tid_cl)
            await lk.acquire()
            try:
                res = await asyncio.wait_for(
                    ctx.task_manager.request_takeover(user=auth_u1, task_id=tid_cl),
                    timeout=0.5,
                )
                assert res.status == "RUNNING"
                assert ctx.orchestrator._consume_manual_takeover(tid_cl) is True
                # 模拟澄清过程中再度请求，并校验随后进入终态后无残留
                await ctx.task_manager.request_takeover(user=auth_u1, task_id=tid_cl)
                ctx.task_manager._update_task_and_sync_takeover(tid_cl, status="COMPLETED")
            finally:
                lk.release()
            assert ctx.orchestrator._consume_manual_takeover(tid_cl) is False
            with pytest.raises(TaskConflictError) as exc_done:
                await ctx.task_manager.request_takeover(user=auth_u1, task_id=tid_cl)
            assert exc_done.value.status_code == 409
            assert exc_done.value.error_code == "INVALID_TASK_STATE"
            assert ctx.orchestrator._consume_manual_takeover(tid_cl) is False

        asyncio.run(_clarify_and_terminal_cleanup())

        # 2) 交回续跑（complete_takeover）：
        #    (a) takeover_resumed 审计失败 -> 503 且保持 WAITING_HUMAN_TAKEOVER，不得提前切 RUNNING；
        #    (b) takeover_resumed 审计成功后立即切 RUNNING 并清 suspended_since_iso，续跑期间可再次主动接管！
        tid_res = "tk_resume_live"
        ctx.state_store.create_task(
            task_id=tid_res,
            tenant_id="t_tk",
            initiator_id=u1.user_id,
            initiator_role="USER",
            profile_id="builtin_range",
            credential_id=None,
            tier="balanced",
            instruction="测试交回续跑状态同步与再次接管",
        )
        ctx.state_store.update_task(
            tid_res,
            status="WAITING_HUMAN_TAKEOVER",
            suspended_since_iso=datetime.now(UTC).isoformat(),
        )
        sess = _LiveFakeSession()
        run_state = AgentRunState(
            task_id=tid_res,
            status="WAITING_HUMAN_TAKEOVER",
            tier="balanced",
            instruction="测试交回续跑状态同步与再次接管",
            credential_id=None,
            attachment_paths=(),
            attachments=(),
            plan=None,
            expected_fields=(),
            steps_used=2,
        )
        ctx.task_manager._sessions_by_task[tid_res] = sess
        ctx.task_manager._run_states_by_task[tid_res] = run_state

        orig_resume = ctx.orchestrator.resume_after_takeover
        orig_append = ctx.audit_gateway.append_tenant_event

        async def _fake_resume_with_audit(session: Any, state: Any, **kwargs: Any) -> AgentRunState:
            on_audit = kwargs.get("on_audit")
            if on_audit is not None:
                res = on_audit(
                    {
                        "event_type": "takeover_resumed",
                        "step_index": state.steps_used,
                        "actor_role": "USER",
                        "actor_id": u1.user_id,
                        "target_url": session.current_url,
                    }
                )
                if asyncio.iscoroutine(res):
                    await res
            # 此刻仍在 complete_takeover 主锁内：确认 DB 已切为 RUNNING 且 suspended_since_iso 清空
            mid_row = ctx.state_store.get_task_for_tenant(tid_res, tenant_id="t_tk")
            assert mid_row.status == "RUNNING"
            assert mid_row.suspended_since_iso is None
            # 且续跑期间并发点击「手动接管」立即返回 200 并真实置标记（不再误命中 WAITING_HUMAN_TAKEOVER 早退）
            mid_req = await asyncio.wait_for(
                ctx.task_manager.request_takeover(user=auth_u1, task_id=tid_res),
                timeout=0.5,
            )
            assert mid_req.status == "RUNNING"
            assert ctx.orchestrator._consume_manual_takeover(tid_res) is True
            return AgentRunState(
                task_id=tid_res,
                status="COMPLETED",
                tier="balanced",
                instruction="测试交回续跑状态同步与再次接管",
                credential_id=None,
                attachment_paths=(),
                attachments=(),
                plan=None,
                expected_fields=(),
                steps_used=3,
            )

        ctx.orchestrator.resume_after_takeover = _fake_resume_with_audit  # type: ignore[method-assign]
        try:
            # (a) 审计失败分支
            def _fail_audit(*_a: Any, **_kw: Any):
                raise AuditPersistenceError("audit chain locked")

            ctx.audit_gateway.append_tenant_event = _fail_audit
            with pytest.raises(TaskConflictError) as exc_503:
                asyncio.run(ctx.task_manager.complete_takeover(user=auth_u1, task_id=tid_res))
            assert exc_503.value.status_code == 503
            assert exc_503.value.error_code == "AUDIT_PERSISTENCE_FAILED"
            still_tk = ctx.state_store.get_task_for_tenant(tid_res, tenant_id="t_tk")
            assert still_tk.status == "WAITING_HUMAN_TAKEOVER"

            # 幂等等待接管期间：请求接管返回 200 且不污染 _manual_takeover_requested
            ctx.audit_gateway.append_tenant_event = orig_append
            idem = asyncio.run(ctx.task_manager.request_takeover(user=auth_u1, task_id=tid_res))
            assert idem.status == "WAITING_HUMAN_TAKEOVER"
            assert ctx.orchestrator._consume_manual_takeover(tid_res) is False

            # (b) 审计正常恢复后完整续跑至终态，且终态自动清理残留接管标记
            done = asyncio.run(ctx.task_manager.complete_takeover(user=auth_u1, task_id=tid_res))
            assert done.status == "COMPLETED"
            assert ctx.orchestrator._consume_manual_takeover(tid_res) is False
        finally:
            ctx.orchestrator.resume_after_takeover = orig_resume  # type: ignore[method-assign]
            ctx.audit_gateway.append_tenant_event = orig_append
