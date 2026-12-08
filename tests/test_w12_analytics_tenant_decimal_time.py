# -*- coding: utf-8 -*-
"""W12 · 后端只读成本审计聚合、租户隔离、Decimal 精度、created_at_ts 时区与 Vault 摘要 SQLite 验收测试。"""
from __future__ import annotations

from datetime import UTC, datetime, timedelta, timezone
from decimal import Decimal
import json
import logging
from pathlib import Path
from urllib.parse import quote

from fastapi.testclient import TestClient
from sqlalchemy import text

from backend.app import BackendContext, create_backend_app
from core.audit_chain_store import compute_entry_hash
from core.audit_models import AuditEventKind
from core.credential_vault import CredentialVault
from core.script_models import (
    DistilledScriptVersion,
    DistilledStep,
    ScriptDiffSummary,
    SemanticLocator,
    TaskSourceTraceRecord,
    compute_script_content_sha256,
)
from core.settings import AppSettings
from core.tier_controller import TierPolicyStore

ROOT = Path(__file__).resolve().parents[1]


def _build_test_settings(tmp_path: Path, **env_overrides: str) -> AppSettings:
    base_env = {
        "MODEL_ENV": "demo",
        "BROWSER_POOL_MAX_SESSIONS": "1",
        "BROWSER_HEADLESS": "1",
        "VAULT_DB_PATH": str(tmp_path / "vault.db"),
        "AUDIT_DB_PATH": str(tmp_path / "audit.db"),
        "AUDIT_FRAMES_DIR": str(tmp_path / "audit_frames"),
        "BACKEND_DB_PATH": str(tmp_path / "backend.db"),
        "UPLOAD_DIR": str(tmp_path / "uploads"),
        "DISTILLED_SCRIPTS_DIR": str(tmp_path / "distilled_scripts"),
        "STREAM_TICKET_TTL_SEC": "60",
        "LIVE_STREAM_INTERVAL_MS": "300",
        "SUSPENDED_TASK_MAX_HOLD_SEC": "10",
    }
    base_env.update(env_overrides)
    return AppSettings.from_env(base_env)


def _create_app(tmp_path: Path):
    settings = _build_test_settings(tmp_path)
    app = create_backend_app(
        settings=settings,
        jwt_secret="w12-test-jwt-secret-key-32-bytes-minimum!",
        approval_hmac_secret="w12-test-hmac-secret-key-32-bytes-minimum!",
        vault_master_key=CredentialVault.generate_master_key(),
        start_background_reaper=False,
    )
    return app, settings


def _seed_tenant_users(ctx: BackendContext, tenant_id: str, prefix: str = "") -> dict[str, tuple[str, str]]:
    """W13.4 两角色模型：保留旧角色名作为「逻辑槽位」键，实际落库为 USER/ADMIN。

    原审计员槽位（AUDITOR）改为 ADMIN——新矩阵下全租户审计/台账只读由 ADMIN 承担。
    """
    ctx.auth_store.ensure_tenant(tenant_id, name=f"租户-{tenant_id}")
    creds: dict[str, tuple[str, str]] = {}
    for role_key, actual_role, uname in (
        ("OPERATOR", "USER", f"{prefix}op"),
        ("APPROVER", "USER", f"{prefix}apr"),
        ("SCRIPT_ADMIN", "ADMIN", f"{prefix}admin"),
        ("AUDITOR", "ADMIN", f"{prefix}aud"),
    ):
        pw = f"Pass_{uname}_2026!"
        ctx.auth_store.create_user(
            tenant_id=tenant_id,
            username=uname,
            password=pw,
            role=actual_role,
        )
        creds[role_key] = (uname, pw)
    return creds


def _login(client: TestClient, tenant_id: str, username: str, password: str) -> str:
    resp = client.post(
        "/api/v1/auth/login",
        json={"tenant_id": tenant_id, "username": username, "password": password},
    )
    assert resp.status_code == 200, resp.text
    return resp.json()["access_token"]


def _auth_header(token: str) -> dict[str, str]:
    return {"Authorization": f"Bearer {token}"}


def _make_script(
    tenant_id: str,
    script_id: str,
    *,
    version: int,
    status: str,
    source_task_id: str,
    parent_version: int | None = None,
) -> DistilledScriptVersion:
    steps = (
        DistilledStep(
            step_index=1,
            action="click",
            locator=SemanticLocator(role="button", accessible_name="提交"),
            wait_timeout_ms=3000,
        ),
    )
    sha = compute_script_content_sha256(
        profile_id="range_local",
        required_params=(),
        amount_columns=(),
        quantity_columns=(),
        allow_business_vault_fields=False,
        steps=steps,
        expected_field_templates=(),
    )
    now_iso = datetime(2026, 11, 20, 10, 0, 0, tzinfo=UTC).isoformat()
    return DistilledScriptVersion(
        script_id=script_id,
        tenant_id=tenant_id,
        name=f"Script {script_id}",
        profile_id="range_local",
        version=version,
        status=status,  # type: ignore[arg-type]
        parent_version=parent_version,
        source_task_id=source_task_id,
        last_seen_task_id=source_task_id,
        occurrence_count=1,
        required_params=(),
        amount_columns=(),
        quantity_columns=(),
        allow_business_vault_fields=False,
        steps=steps,
        expected_field_templates=(),
        diff_summary=ScriptDiffSummary(parent_version=parent_version),
        content_sha256=sha,
        created_at_iso=now_iso,
        updated_at_iso=now_iso,
    )


def _save_source_trace(
    ctx: BackendContext,
    *,
    task_id: str,
    tenant_id: str,
    created_at: datetime,
    origin_script_id: str | None,
) -> None:
    rec = TaskSourceTraceRecord(
        task_id=task_id,
        tenant_id=tenant_id,
        profile_id="range_local",
        credential_id=None,
        origin_script_id=origin_script_id,
        origin_script_version=1 if origin_script_id else None,
        has_replay_steps=origin_script_id is not None,
        status="COMPLETED",
        security_reason="",
        amount_columns=(),
        quantity_columns=(),
        expected_fields=(),
        attachments_meta=(),
        trace=(),
        created_at_iso=created_at.isoformat(),
    )
    ctx.script_store.save_task_source_trace(rec)


def assert_cost_point_shape(
    point: dict[str, object],
    *,
    bucket_start: str,
    task_count: int,
    cost_rmb: str,
    platform_cost_rmb: str | None = None,
    tenant_cost_rmb: str | None = None,
    tenant_cost_status: str = "UNKNOWN",
    tenant_cost_unmetered_count: int = 0,
    tenant_cost_unknown_count: int | None = None,
    tenant_cost_source: str | None = None,
    tenant_cost_measured_rmb: str | None = None,
    tenant_cost_measured_count: int = 0,
) -> None:
    eff_platform = cost_rmb if platform_cost_rmb is None else platform_cost_rmb
    assert cost_rmb == eff_platform, "cost_rmb 必须与 platform_cost_rmb 恒等"
    eff_unknown = (
        task_count
        if (tenant_cost_unknown_count is None and tenant_cost_status == "UNKNOWN")
        else (0 if tenant_cost_unknown_count is None else tenant_cost_unknown_count)
    )
    expected = {
        "bucket_start": bucket_start,
        "task_count": task_count,
        "cost_rmb": cost_rmb,
        "platform_cost_rmb": eff_platform,
        "tenant_cost_rmb": tenant_cost_rmb,
        "tenant_cost_status": tenant_cost_status,
        "tenant_cost_unmetered_count": tenant_cost_unmetered_count,
        "tenant_cost_unknown_count": eff_unknown,
        "tenant_cost_source": tenant_cost_source,
        "tenant_cost_measured_rmb": tenant_cost_measured_rmb,
        "tenant_cost_measured_count": tenant_cost_measured_count,
    }
    assert point == expected


def test_w12_tenant_isolation_chain_projection_and_pagination(tmp_path: Path, caplog) -> None:
    app, _ = _create_app(tmp_path)
    ctx: BackendContext = app.state.backend_ctx
    users_a = _seed_tenant_users(ctx, "tenant_a", prefix="a_")
    users_b = _seed_tenant_users(ctx, "tenant_b", prefix="b_")

    t_in = datetime(2026, 11, 20, 8, 0, 0, tzinfo=UTC)
    t_to = datetime(2026, 11, 21, 0, 0, 0, tzinfo=UTC)
    t_out = datetime(2026, 11, 22, 1, 0, 0, tzinfo=UTC)

    # 创建两租户任务
    ctx.state_store.create_task(
        task_id="task_a1",
        tenant_id="tenant_a",
        initiator_id="u_a",
        initiator_role="OPERATOR",
        profile_id="range_local",
        credential_id=None,
        tier="balanced",
        instruction="A task 1",
        now=t_in,
    )
    ctx.state_store.update_task(
        "task_a1",
        status="COMPLETED",
        steps_used=10,
        vision_calls_used=2,
        total_cost_rmb=Decimal("0.0123"),
        now=t_in,
    )
    ctx.state_store.create_task(
        task_id="task_b1",
        tenant_id="tenant_b",
        initiator_id="u_b",
        initiator_role="OPERATOR",
        profile_id="range_local",
        credential_id=None,
        tier="precision",
        instruction="B task 1",
        now=t_in + timedelta(minutes=5),
    )
    ctx.state_store.update_task(
        "task_b1",
        status="FAILED",
        steps_used=20,
        vision_calls_used=5,
        total_cost_rmb=Decimal("0.5000"),
        now=t_in + timedelta(minutes=5),
    )

    # A/B 审计链条目 + FRAME_RECLAIMED 豁免绑定
    ctx.audit_gateway.append_tenant_event(
        tenant_id="tenant_a",
        task_id="task_a1",
        event_kind=AuditEventKind.TASK_STARTED,
        payload={"step": "start"},
        created_at=t_in,
    )
    ctx.audit_gateway.append_tenant_event(
        tenant_id="tenant_b",
        task_id="task_b1",
        event_kind=AuditEventKind.TASK_STARTED,
        payload={"step": "start_b"},
        created_at=t_in + timedelta(minutes=1),
    )
    ctx.audit_gateway.append_tenant_event(
        tenant_id="tenant_a",
        task_id="task_a1",
        event_kind=AuditEventKind.FRAME_CAPTURED,
        frame_id="frame_a1",
        frame_rel_path="2026/11/20/task_a1_1.webp",
        frame_sha256="a" * 64,
        payload={},
        created_at=t_in + timedelta(minutes=2),
    )
    ctx.audit_gateway.append_tenant_event(
        tenant_id="tenant_b",
        task_id="task_b1",
        event_kind=AuditEventKind.FRAME_CAPTURED,
        frame_id="frame_b1",
        frame_rel_path="2026/11/20/task_b1_1.webp",
        frame_sha256="b" * 64,
        payload={},
        created_at=t_in + timedelta(minutes=3),
    )
    # 模拟回收事件（FRAME_RECLAIMED payload 中不含 tenant_id，仅靠 frame_task_bindings 反查）
    ctx.chain_store.append_event(
        task_id="task_a1",
        actor_role="SYSTEM",
        actor_id="reaper",
        event_kind=AuditEventKind.FRAME_RECLAIMED,
        frame_id="frame_a1",
        payload={"reason": "TTL"},
        created_at=t_in + timedelta(minutes=4),
    )
    ctx.chain_store.append_event(
        task_id="task_b1",
        actor_role="SYSTEM",
        actor_id="reaper",
        event_kind=AuditEventKind.FRAME_RECLAIMED,
        frame_id="frame_b1",
        payload={"reason": "TTL"},
        created_at=t_in + timedelta(minutes=5),
    )
    ctx.audit_gateway.append_tenant_event(
        tenant_id="tenant_a",
        task_id="task_a1",
        event_kind=AuditEventKind.TASK_COMPLETED,
        payload={"ok": True},
        created_at=t_in + timedelta(minutes=6),
    )

    # replay_task_count 边界：仅统计 tenant_a、origin_script_id 非空、[from, to) 左闭右开
    _save_source_trace(ctx, task_id="tr_a_exact_from", tenant_id="tenant_a", created_at=t_in, origin_script_id="sc_a")
    _save_source_trace(ctx, task_id="tr_a_in", tenant_id="tenant_a", created_at=t_in + timedelta(hours=1), origin_script_id="sc_a")
    _save_source_trace(ctx, task_id="tr_a_no_origin", tenant_id="tenant_a", created_at=t_in + timedelta(hours=2), origin_script_id=None)
    _save_source_trace(ctx, task_id="tr_a_exact_to", tenant_id="tenant_a", created_at=t_to, origin_script_id="sc_a")
    _save_source_trace(ctx, task_id="tr_a_after", tenant_id="tenant_a", created_at=t_out, origin_script_id="sc_a")
    _save_source_trace(ctx, task_id="tr_b_replay", tenant_id="tenant_b", created_at=t_in + timedelta(hours=1), origin_script_id="sc_b")

    with TestClient(app) as client:
        tok_a = _login(client, "tenant_a", *users_a["AUDITOR"])
        tok_b = _login(client, "tenant_b", *users_b["AUDITOR"])

        # A 分页拉取时间轴：应只见 A 的 4 条（含 frame_a1 FRAME_RECLAIMED），绝不见 B 的任何条目
        p1 = client.get("/api/v1/audit/timeline?limit=2&scope=all", headers=_auth_header(tok_a))
        assert p1.status_code == 200, p1.text
        d1 = p1.json()
        assert set(d1["chain_verification"].keys()) == {"valid"}
        assert d1["chain_verification"]["valid"] is True
        for forbidden_key in ("total_entries", "first_broken_seq", "tip_hash", "reason"):
            assert forbidden_key not in d1["chain_verification"]
        assert len(d1["entries"]) == 2
        assert d1["next_before_seq"] == d1["entries"][-1]["seq"]

        p2 = client.get(
            f"/api/v1/audit/timeline?limit=2&before_seq={d1['next_before_seq']}&scope=all",
            headers=_auth_header(tok_a),
        )
        assert p2.status_code == 200, p2.text
        d2 = p2.json()
        assert len(d2["entries"]) == 2
        assert d2["next_before_seq"] is None

        all_a_entries = d1["entries"] + d2["entries"]
        assert [e["seq"] for e in all_a_entries] == sorted([e["seq"] for e in all_a_entries], reverse=True)
        assert all(e["task_id"] == "task_a1" for e in all_a_entries)
        assert any(e["event_kind"] == "FRAME_RECLAIMED" and e["frame_id"] == "frame_a1" for e in all_a_entries)
        assert not any(e["frame_id"] == "frame_b1" for e in all_a_entries)

        # 跨租户按 task_id 查询 B 任务 -> 必须为空（fail-closed）、不写 SECURITY_ALERT、只写无标识 warning
        with caplog.at_level(logging.WARNING):
            cross = client.get("/api/v1/audit/timeline?task_id=task_b1&scope=all", headers=_auth_header(tok_a))
        assert cross.status_code == 200
        assert cross.json()["entries"] == []
        assert not any(e.event_kind == AuditEventKind.SECURITY_ALERT for e in ctx.chain_store.list_entries())
        warn_msgs = [
            rec.getMessage()
            for rec in caplog.records
            if rec.levelno == logging.WARNING and "timeline cross-tenant frame suppressed" in rec.getMessage()
        ]
        assert len(warn_msgs) >= 1
        for msg in warn_msgs:
            for leaked_id in ("frame_b1", "task_b1", "tenant_b", "tenant_a"):
                assert leaked_id not in msg

        # 单帧取证跨租户定向探测：返回 404 且链上新增 1 条 SECURITY_ALERT
        ctx.chain_store.append_event(
            task_id="task_a1",
            actor_role="SYSTEM",
            actor_id="tamper-probe",
            event_kind=AuditEventKind.FRAME_RECLAIMED,
            frame_id="frame_b1",
            payload={"reason": "TTL"},
            created_at=t_in + timedelta(minutes=7),
        )
        alerts_before = sum(
            1 for e in ctx.chain_store.list_entries() if e.event_kind == AuditEventKind.SECURITY_ALERT
        )
        frame_probe = client.get(
            "/api/v1/audit/tasks/task_a1/frames/frame_b1",
            headers=_auth_header(tok_a),
        )
        assert frame_probe.status_code == 404
        alerts_after = [
            e for e in ctx.chain_store.list_entries() if e.event_kind == AuditEventKind.SECURITY_ALERT
        ]
        assert len(alerts_after) == alerts_before + 1
        assert "TENANT_ISOLATION_VIOLATION" in alerts_after[-1].payload_json

        # B 只见 B 的 3 条
        resp_b = client.get("/api/v1/audit/timeline?scope=all", headers=_auth_header(tok_b))
        assert resp_b.status_code == 200
        entries_b = resp_b.json()["entries"]
        assert len(entries_b) == 3
        assert all(e["task_id"] == "task_b1" for e in entries_b)

        # analytics/summary 租户隔离 + replay_task_count 精确口径
        q_from = quote(t_in.isoformat())
        q_to = quote(t_to.isoformat())
        sum_a = client.get(f"/api/v1/analytics/summary?from={q_from}&to={q_to}&scope=all", headers=_auth_header(tok_a))
        assert sum_a.status_code == 200, sum_a.text
        sa = sum_a.json()
        assert sa["total_tasks"] == 1
        assert sa["total_cost_rmb"] == "0.0123"
        assert sa["ax_tree_steps"] == 8
        assert sa["vision_calls"] == 2
        assert sa["replay_task_count"] == 2  # tr_a_exact_from + tr_a_in

        sum_b = client.get(f"/api/v1/analytics/summary?from={q_from}&to={q_to}&scope=all", headers=_auth_header(tok_b))
        assert sum_b.status_code == 200
        sb = sum_b.json()
        assert sb["total_tasks"] == 1
        assert sb["total_cost_rmb"] == "0.5000"
        assert sb["replay_task_count"] == 1

    # 断链场景也只允许返回 {"valid": false}，不得泄露全局元数据
    app2, _ = _create_app(tmp_path / "broken")
    ctx2: BackendContext = app2.state.backend_ctx
    users2 = _seed_tenant_users(ctx2, "tenant_a", prefix="t2_")
    ctx2.audit_gateway.append_tenant_event(
        tenant_id="tenant_a",
        task_id="t_broken",
        event_kind=AuditEventKind.TASK_STARTED,
        payload={"step": 1},
        created_at=t_in,
    )
    with ctx2.chain_store.engine.begin() as conn:
        conn.execute(text("DROP TRIGGER IF EXISTS trg_audit_chain_no_update"))
        conn.execute(text("UPDATE audit_chain_entries SET entry_hash = :bad WHERE seq = 1"), {"bad": "f" * 64})
    with TestClient(app2) as client2:
        tok2 = _login(client2, "tenant_a", *users2["AUDITOR"])
        broken_resp = client2.get("/api/v1/audit/timeline?scope=all", headers=_auth_header(tok2))
        assert broken_resp.status_code == 200
        cv = broken_resp.json()["chain_verification"]
        assert cv == {"valid": False}
        assert set(cv.keys()) == {"valid"}


def test_w12_decimal_1000_tasks_ax_tree_and_script_inventory(tmp_path: Path) -> None:
    app, _ = _create_app(tmp_path)
    ctx: BackendContext = app.state.backend_ctx
    users_a = _seed_tenant_users(ctx, "tenant_a")
    _seed_tenant_users(ctx, "tenant_b", prefix="b_")

    day1 = datetime(2026, 11, 20, 10, 0, 0, tzinfo=UTC)
    day2 = datetime(2026, 11, 21, 10, 0, 0, tzinfo=UTC)

    # 1000 条 0.0001 任务，其中前 600 条在 day1（含 1 条 vision_calls_used > steps_used 边界保护），后 400 条在 day2
    for idx in range(1000):
        tid = f"dec_task_{idx:04d}"
        ts = day1 if idx < 600 else day2
        ctx.state_store.create_task(
            task_id=tid,
            tenant_id="tenant_a",
            initiator_id="u_a",
            initiator_role="OPERATOR",
            profile_id="range_local",
            credential_id=None,
            tier="fast" if idx < 600 else "balanced",
            instruction="dec test",
            now=ts,
        )
        steps_used = 2 if idx == 0 else 5
        vision_calls = 5 if idx == 0 else 1  # idx=0 时 max(0, 2-5)=0
        ctx.state_store.update_task(
            tid,
            status="COMPLETED",
            steps_used=steps_used,
            vision_calls_used=vision_calls,
            total_cost_rmb=Decimal("0.0001"),
            now=ts,
        )

    # 剧本与提案属于当前租户存量（应不受时间窗影响，且不计入 tenant_b）
    d1 = ctx.script_store.save_draft(_make_script("tenant_a", "sc_a1", version=1, status="DRAFT", source_task_id="t1"))
    ctx.script_store.apply_publish_transition("tenant_a", "sc_a1", d1.version)
    ctx.script_store.save_or_deduplicate_proposal(
        _make_script("tenant_a", "sc_a1", version=2, status="PROPOSAL_PENDING", source_task_id="t2", parent_version=1)
    )
    ctx.script_store.save_draft(_make_script("tenant_a", "sc_a2", version=1, status="DRAFT", source_task_id="t3"))
    ctx.script_store.save_draft(_make_script("tenant_b", "sc_b1", version=1, status="DRAFT", source_task_id="tb"))

    with TestClient(app) as client:
        tok = _login(client, "tenant_a", *users_a["AUDITOR"])
        q_from = quote(datetime(2026, 11, 20, 0, 0, 0, tzinfo=UTC).isoformat())
        q_to = quote(datetime(2026, 11, 22, 0, 0, 0, tzinfo=UTC).isoformat())

        resp = client.get(f"/api/v1/analytics/summary?from={q_from}&to={q_to}&scope=all", headers=_auth_header(tok))
        assert resp.status_code == 200, resp.text
        data = resp.json()
        assert data["timezone"] == "UTC"
        assert data["total_tasks"] == 1000
        assert isinstance(data["total_cost_rmb"], str)
        assert data["total_cost_rmb"] == "0.1000"
        assert data["steps_total"] == 1 * 2 + 999 * 5
        assert data["vision_calls"] == 1 * 5 + 999 * 1
        assert data["ax_tree_steps"] == 0 + 999 * 4
        assert data["script_count"] == 2
        assert data["proposal_count"] == 1

        # W13.4 数据归属隔离：USER 默认 scope=own 只统计本人发起任务（本用例任务均属 u_a）
        tok_user = _login(client, "tenant_a", *users_a["OPERATOR"])
        own_resp = client.get(f"/api/v1/analytics/summary?from={q_from}&to={q_to}", headers=_auth_header(tok_user))
        assert own_resp.status_code == 200
        assert own_resp.json()["total_tasks"] == 0
        # USER 显式请求全租户视图 -> 403
        all_denied = client.get(f"/api/v1/analytics/summary?from={q_from}&to={q_to}&scope=all", headers=_auth_header(tok_user))
        assert all_denied.status_code == 403

        # 空未来时间窗：任务数为 0，script_count/proposal_count 仍为当前存量
        fut_from = quote(datetime(2027, 1, 1, 0, 0, 0, tzinfo=UTC).isoformat())
        fut_to = quote(datetime(2027, 1, 2, 0, 0, 0, tzinfo=UTC).isoformat())
        empty_resp = client.get(f"/api/v1/analytics/summary?from={fut_from}&to={fut_to}&scope=all", headers=_auth_header(tok))
        assert empty_resp.status_code == 200
        ed = empty_resp.json()
        assert ed["total_tasks"] == 0
        assert ed["total_cost_rmb"] == "0.0000"
        assert ed["script_count"] == 2
        assert ed["proposal_count"] == 1

        # 按天成本序列
        series_resp = client.get(
            f"/api/v1/analytics/cost-series?from={q_from}&to={q_to}&granularity=day&scope=all",
            headers=_auth_header(tok),
        )
        assert series_resp.status_code == 200, series_resp.text
        sd = series_resp.json()
        assert sd["granularity"] == "day"
        assert sd["timezone"] == "UTC"
        assert len(sd["points"]) == 2
        assert sd["points"][0]["bucket_start"] == "2026-11-20T00:00:00+00:00"
        assert sd["points"][0]["task_count"] == 600
        assert sd["points"][0]["cost_rmb"] == "0.0600"
        assert sd["points"][1]["bucket_start"] == "2026-11-21T00:00:00+00:00"
        assert sd["points"][1]["task_count"] == 400
        assert sd["points"][1]["cost_rmb"] == "0.0400"
        assert sum(Decimal(p["cost_rmb"]) for p in sd["points"]) == Decimal("0.1000")

        bad_gran = client.get(
            f"/api/v1/analytics/cost-series?from={q_from}&to={q_to}&granularity=hour&scope=all",
            headers=_auth_header(tok),
        )
        assert bad_gran.status_code == 400


def test_w12_created_at_ts_timezone_bucketing_and_null_history(tmp_path: Path) -> None:
    app, _ = _create_app(tmp_path)
    ctx: BackendContext = app.state.backend_ctx
    users_a = _seed_tenant_users(ctx, "tenant_a")

    tz_plus8 = timezone(timedelta(hours=8))
    # 2026-11-21 01:30:00+08:00 == 2026-11-20 17:30:00+00:00（UTC 归属 11-20）
    local_cross_day = datetime(2026, 11, 21, 1, 30, 0, tzinfo=tz_plus8)
    # 2026-11-21 10:00:00+08:00 == 2026-11-21 02:00:00+00:00（UTC 归属 11-21）
    local_same_utc_day = datetime(2026, 11, 21, 10, 0, 0, tzinfo=tz_plus8)

    ctx.state_store.create_task(
        task_id="tz_t1",
        tenant_id="tenant_a",
        initiator_id="u_a",
        initiator_role="OPERATOR",
        profile_id="range_local",
        credential_id=None,
        tier="balanced",
        instruction="tz 1",
        now=local_cross_day,
    )
    ctx.state_store.update_task("tz_t1", total_cost_rmb=Decimal("0.0100"), now=local_cross_day)
    ctx.state_store.create_task(
        task_id="tz_t2",
        tenant_id="tenant_a",
        initiator_id="u_a",
        initiator_role="OPERATOR",
        profile_id="range_local",
        credential_id=None,
        tier="balanced",
        instruction="tz 2",
        now=local_same_utc_day,
    )
    ctx.state_store.update_task("tz_t2", total_cost_rmb=Decimal("0.0200"), now=local_same_utc_day)

    # 先写入一条历史无 created_at_ts 记录（seq=1），保持合法哈希链与非 UTC created_at 字符串
    hist_created_at = "2026-11-21T01:00:00+08:00"
    hist_payload = json.dumps({"tenant_id": "tenant_a", "hist": True}, sort_keys=True, separators=(",", ":"))
    hist_hash = compute_entry_hash(
        seq=1,
        event_id="evt_hist_1",
        task_id="tz_hist",
        step_index=0,
        actor_role="SYSTEM",
        actor_id="legacy",
        event_kind=AuditEventKind.TASK_STARTED.value,
        target_url="",
        payload_json=hist_payload,
        frame_id=None,
        frame_rel_path=None,
        frame_sha256=None,
        prev_hash="0" * 64,
        created_at=hist_created_at,
    )
    with ctx.chain_store.engine.begin() as conn:
        conn.execute(
            text(
                """
                INSERT INTO audit_chain_entries (
                    seq, event_id, task_id, step_index, actor_role, actor_id,
                    event_kind, target_url, payload_json,
                    frame_id, frame_rel_path, frame_sha256,
                    prev_hash, entry_hash, created_at, created_at_ts
                ) VALUES (
                    :seq, :event_id, :task_id, :step_index, :actor_role, :actor_id,
                    :event_kind, :target_url, :payload_json,
                    NULL, NULL, NULL,
                    :prev_hash, :entry_hash, :created_at, NULL
                )
                """
            ),
            {
                "seq": 1,
                "event_id": "evt_hist_1",
                "task_id": "tz_hist",
                "step_index": 0,
                "actor_role": "SYSTEM",
                "actor_id": "legacy",
                "event_kind": AuditEventKind.TASK_STARTED.value,
                "target_url": "",
                "payload_json": hist_payload,
                "prev_hash": "0" * 64,
                "entry_hash": hist_hash,
                "created_at": hist_created_at,
            },
        )

    # 追加两笔跨时区条目（append_event 会把 created_at 与 created_at_ts 转为 UTC）
    e2 = ctx.audit_gateway.append_tenant_event(
        tenant_id="tenant_a",
        task_id="tz_t1",
        event_kind=AuditEventKind.TASK_STARTED,
        payload={"tz": "+08:00"},
        created_at=local_cross_day,
    )
    e3 = ctx.audit_gateway.append_tenant_event(
        tenant_id="tenant_a",
        task_id="tz_t2",
        event_kind=AuditEventKind.TASK_COMPLETED,
        payload={"tz": "+08:00"},
        created_at=local_same_utc_day,
    )
    assert e2.created_at_ts == datetime(2026, 11, 20, 17, 30, 0, tzinfo=UTC)
    assert e3.created_at_ts == datetime(2026, 11, 21, 2, 0, 0, tzinfo=UTC)
    assert ctx.chain_store.verify_chain().valid is True

    with TestClient(app) as client:
        tok = _login(client, "tenant_a", *users_a["AUDITOR"])

        # 无时间过滤：历史 NULL 记录也应返回，且 created_at 字符串原样保留、created_at_ts 为 None
        no_filter = client.get("/api/v1/audit/timeline?scope=all", headers=_auth_header(tok))
        assert no_filter.status_code == 200
        nf_entries = no_filter.json()["entries"]
        assert [e["seq"] for e in nf_entries] == [3, 2, 1]
        assert nf_entries[2]["created_at"] == hist_created_at
        assert nf_entries[2]["created_at_ts"] is None

        # 传时间窗（2026-11-20 UTC 全天）：仅命中 seq=2（17:30Z），历史 NULL（即使 created_at 含 +08:00 跨日）被排除
        q_from = quote("2026-11-20T00:00:00+00:00")
        q_to = quote("2026-11-21T00:00:00+00:00")
        win = client.get(f"/api/v1/audit/timeline?from={q_from}&to={q_to}&scope=all", headers=_auth_header(tok))
        assert win.status_code == 200
        win_entries = win.json()["entries"]
        assert [e["seq"] for e in win_entries] == [2]
        assert win_entries[0]["created_at_ts"] == "2026-11-20T17:30:00+00:00"

        # 按 UTC 天分桶验证跨时区任务成本分桶
        s_from = quote("2026-11-20T00:00:00+00:00")
        s_to = quote("2026-11-22T00:00:00+00:00")
        series = client.get(
            f"/api/v1/analytics/cost-series?from={s_from}&to={s_to}&granularity=day&scope=all",
            headers=_auth_header(tok),
        )
        assert series.status_code == 200
        pts = series.json()["points"]
        assert len(pts) == 2
        assert_cost_point_shape(
            pts[0],
            bucket_start="2026-11-20T00:00:00+00:00",
            task_count=1,
            cost_rmb="0.0100",
            tenant_cost_status="UNKNOWN",
            tenant_cost_unknown_count=1,
        )
        assert_cost_point_shape(
            pts[1],
            bucket_start="2026-11-21T00:00:00+00:00",
            task_count=1,
            cost_rmb="0.0200",
            tenant_cost_status="UNKNOWN",
            tenant_cost_unknown_count=1,
        )

        # 补充有 ledger 的 MEASURED 与 UNMETERED 桶，验证三态全键精确等值
        day_measured = datetime(2026, 11, 22, 6, 0, 0, tzinfo=UTC)
        day_unmetered = datetime(2026, 11, 23, 6, 0, 0, tzinfo=UTC)
        ctx.state_store.create_task(
            task_id="tz_t3_measured",
            tenant_id="tenant_a",
            initiator_id="u_a",
            initiator_role="OPERATOR",
            profile_id="range_local",
            credential_id=None,
            tier="balanced",
            instruction="tz 3 measured",
            now=day_measured,
        )
        ctx.state_store.update_task("tz_t3_measured", total_cost_rmb=Decimal("0.0000"), now=day_measured)
        ctx.state_store.upsert_task_cost_ledger(
            task_id="tz_t3_measured",
            tenant_id="tenant_a",
            model_source="BYOK",
            has_byok_usage=True,
            tenant_cost_rmb=Decimal("0.0880"),
            tenant_cost_status="MEASURED",
            vision_route_sources=["BYOK"],
            now=day_measured,
        )
        ctx.state_store.create_task(
            task_id="tz_t4_unmetered",
            tenant_id="tenant_a",
            initiator_id="u_a",
            initiator_role="OPERATOR",
            profile_id="range_local",
            credential_id=None,
            tier="balanced",
            instruction="tz 4 unmetered",
            now=day_unmetered,
        )
        ctx.state_store.update_task("tz_t4_unmetered", total_cost_rmb=Decimal("0.0000"), now=day_unmetered)
        ctx.state_store.upsert_task_cost_ledger(
            task_id="tz_t4_unmetered",
            tenant_id="tenant_a",
            model_source="BYOK",
            has_byok_usage=True,
            tenant_cost_rmb=None,
            tenant_cost_status="UNMETERED",
            vision_route_sources=["NONE"],
            now=day_unmetered,
        )

        s_to_all = quote("2026-11-24T00:00:00+00:00")
        series_all = client.get(
            f"/api/v1/analytics/cost-series?from={s_from}&to={s_to_all}&granularity=day&scope=all",
            headers=_auth_header(tok),
        )
        assert series_all.status_code == 200
        pts_all = series_all.json()["points"]
        assert len(pts_all) == 4
        assert_cost_point_shape(
            pts_all[0],
            bucket_start="2026-11-20T00:00:00+00:00",
            task_count=1,
            cost_rmb="0.0100",
            tenant_cost_status="UNKNOWN",
            tenant_cost_unknown_count=1,
        )
        assert_cost_point_shape(
            pts_all[1],
            bucket_start="2026-11-21T00:00:00+00:00",
            task_count=1,
            cost_rmb="0.0200",
            tenant_cost_status="UNKNOWN",
            tenant_cost_unknown_count=1,
        )
        assert_cost_point_shape(
            pts_all[2],
            bucket_start="2026-11-22T00:00:00+00:00",
            task_count=1,
            cost_rmb="0.0000",
            tenant_cost_rmb="0.0880",
            tenant_cost_status="MEASURED",
            tenant_cost_unmetered_count=0,
            tenant_cost_unknown_count=0,
            tenant_cost_source="SELF_REPORTED",
            tenant_cost_measured_rmb="0.0880",
            tenant_cost_measured_count=1,
        )
        assert_cost_point_shape(
            pts_all[3],
            bucket_start="2026-11-23T00:00:00+00:00",
            task_count=1,
            cost_rmb="0.0000",
            tenant_cost_rmb=None,
            tenant_cost_status="UNMETERED",
            tenant_cost_unmetered_count=1,
            tenant_cost_unknown_count=0,
            tenant_cost_source=None,
            tenant_cost_measured_rmb=None,
            tenant_cost_measured_count=0,
        )


def test_w12_rbac_vault_summary_tier_policy_and_static_boundaries(tmp_path: Path) -> None:
    app, settings = _create_app(tmp_path)
    ctx: BackendContext = app.state.backend_ctx
    users_a = _seed_tenant_users(ctx, "tenant_a")
    _seed_tenant_users(ctx, "tenant_b", prefix="b_")
    now_dt = datetime.now(UTC)

    # 1) 构造 4 种授权状态（ACTIVE / REVOKED / EXPIRED / NOT_YET_VALID）归属 tenant_a
    ctx.task_manager.register_tenant_authorization(
        tenant_id="tenant_a",
        authorization_id="auth_active",
        grantor_name="CFO",
        grantee_role="OPERATOR",
        allowlist_profile_id="range_local",
        allowed_actions=("login",),
        valid_from=now_dt - timedelta(days=1),
        valid_until=now_dt + timedelta(days=7),
    )
    ctx.task_manager.register_tenant_credential(
        tenant_id="tenant_a",
        credential_id="cred_active",
        display_name="活跃凭证",
        allowlist_profile_id="range_local",
        authorization_id="auth_active",
        login_url_pattern="http://127.0.0.1/login",
        username="secret_user_active",
        password="SuperSecretPassword!1",
        allowed_roles=("OPERATOR",),
    )

    ctx.task_manager.register_tenant_authorization(
        tenant_id="tenant_a",
        authorization_id="auth_revoked",
        grantor_name="CFO",
        grantee_role="OPERATOR",
        allowlist_profile_id="range_local",
        allowed_actions=("login",),
        valid_from=now_dt - timedelta(days=1),
        valid_until=now_dt + timedelta(days=7),
    )
    ctx.task_manager.register_tenant_credential(
        tenant_id="tenant_a",
        credential_id="cred_revoked",
        display_name="已吊销凭证",
        allowlist_profile_id="range_local",
        authorization_id="auth_revoked",
        login_url_pattern="http://127.0.0.1/login",
        username="secret_user_revoked",
        password="SuperSecretPassword!2",
        allowed_roles=("OPERATOR",),
    )
    ctx.state_store.mark_authorization_revoked("auth_revoked", tenant_id="tenant_a")
    ctx.vault.revoke_authorization("auth_revoked", actor_role="SCRIPT_ADMIN")

    # 直接注册 EXPIRED 与 NOT_YET_VALID（绕过 1 分钟未来校验测试时间窗口分支）
    spec_expired = ctx.vault.register_authorization(
        authorization_id="auth_expired",
        grantor_name="CFO",
        grantee_role="OPERATOR",
        allowlist_profile_id="range_local",
        valid_from=now_dt - timedelta(days=10),
        valid_until=now_dt - timedelta(days=1),
    )
    ctx.state_store.bind_vault_resource(resource_type="authorization", resource_id="auth_expired", tenant_id="tenant_a")
    ctx.state_store.save_authorization_projection("tenant_a", spec_expired)
    ctx.task_manager.register_tenant_credential(
        tenant_id="tenant_a",
        credential_id="cred_expired",
        display_name="已过期凭证",
        allowlist_profile_id="range_local",
        authorization_id="auth_expired",
        login_url_pattern="http://127.0.0.1/login",
        username="secret_user_expired",
        password="SuperSecretPassword!3",
        allowed_roles=("OPERATOR",),
    )

    spec_future = ctx.vault.register_authorization(
        authorization_id="auth_future",
        grantor_name="CFO",
        grantee_role="OPERATOR",
        allowlist_profile_id="range_local",
        valid_from=now_dt + timedelta(days=2),
        valid_until=now_dt + timedelta(days=10),
    )
    ctx.state_store.bind_vault_resource(resource_type="authorization", resource_id="auth_future", tenant_id="tenant_a")
    ctx.state_store.save_authorization_projection("tenant_a", spec_future)
    ctx.task_manager.register_tenant_credential(
        tenant_id="tenant_a",
        credential_id="cred_future",
        display_name="未生效凭证",
        allowlist_profile_id="range_local",
        authorization_id="auth_future",
        login_url_pattern="http://127.0.0.1/login",
        username="secret_user_future",
        password="SuperSecretPassword!4",
        allowed_roles=("OPERATOR",),
    )

    # 2) 反例：tenant_b 凭证 + 未绑定租户的孤儿凭证 + 凭证归属 A 但授权未绑定 A（default-deny 全拦截）
    ctx.task_manager.register_tenant_authorization(
        tenant_id="tenant_b",
        authorization_id="auth_b",
        grantor_name="B-CFO",
        grantee_role="OPERATOR",
        allowlist_profile_id="range_local",
        allowed_actions=("login",),
        valid_from=now_dt - timedelta(days=1),
        valid_until=now_dt + timedelta(days=7),
    )
    ctx.task_manager.register_tenant_credential(
        tenant_id="tenant_b",
        credential_id="cred_b_only",
        display_name="B租户凭证",
        allowlist_profile_id="range_local",
        authorization_id="auth_b",
        login_url_pattern="http://127.0.0.1/login",
        username="b_user",
        password="B_Password_999!",
        allowed_roles=("OPERATOR",),
    )
    ctx.vault.store_credential(
        credential_id="cred_unbound",
        display_name="未绑定凭证",
        allowlist_profile_id="range_local",
        authorization_id="auth_b",
        login_url_pattern="http://127.0.0.1/login",
        username="unbound_user",
        password="Unbound_Password_999!",
    )
    ctx.vault.store_credential(
        credential_id="cred_a_unbound_auth",
        display_name="授权未绑定A",
        allowlist_profile_id="range_local",
        authorization_id="auth_b",
        login_url_pattern="http://127.0.0.1/login",
        username="leak_user",
        password="Leak_Password_999!",
    )
    ctx.state_store.bind_vault_resource(
        resource_type="credential",
        resource_id="cred_a_unbound_auth",
        tenant_id="tenant_a",
    )

    w12_paths = (
        "/api/v1/analytics/summary",
        "/api/v1/analytics/cost-series",
        "/api/v1/analytics/tier-policy",
        "/api/v1/audit/timeline",
        "/api/v1/vault/summary",
    )

    with TestClient(app) as client:
        # 未登录 401
        for p in w12_paths:
            assert client.get(p).status_code == 401

        # W13.4 两角色矩阵：USER 与 ADMIN 均持有 audit:read/task:read，5 个只读端点对已登录账号一律 200
        for role in ("OPERATOR", "APPROVER", "SCRIPT_ADMIN", "AUDITOR"):
            tok = _login(client, "tenant_a", *users_a[role])
            for p in w12_paths:
                assert client.get(p, headers=_auth_header(tok)).status_code == 200, f"role={role} path={p}"

        # vault:manage 仍仅 ADMIN：USER（原 OPERATOR/APPROVER 槽位）访问 /vault/credentials 403
        for role in ("OPERATOR", "APPROVER"):
            tok_user = _login(client, "tenant_a", *users_a[role])
            assert client.get("/api/v1/vault/credentials", headers=_auth_header(tok_user)).status_code == 403

        # ADMIN（原 AUDITOR 槽位）可读全部 5 个端点且拥有 vault:manage
        tok_aud = _login(client, "tenant_a", *users_a["AUDITOR"])
        assert client.get("/api/v1/vault/credentials", headers=_auth_header(tok_aud)).status_code == 200
        for p in w12_paths:
            assert client.get(p, headers=_auth_header(tok_aud)).status_code == 200

        # Vault 只读摘要核对：default-deny + 4 种状态 + 零密文/明文
        vs = client.get("/api/v1/vault/summary", headers=_auth_header(tok_aud))
        assert vs.status_code == 200
        raw_text = vs.text
        for secret_frag in (
            "SuperSecretPassword",
            "secret_user_",
            "B_Password_999",
            "Unbound_Password_999",
            "Leak_Password_999",
            "ciphertext",
            "nonce",
            "secret_fields",
        ):
            assert secret_frag not in raw_text

        vs_json = vs.json()
        assert vs_json["tenant_id"] == "tenant_a"
        assert vs_json["total_count"] == 4
        by_id = {c["credential_id"]: c for c in vs_json["credentials"]}
        assert set(by_id.keys()) == {"cred_active", "cred_revoked", "cred_expired", "cred_future"}
        assert by_id["cred_active"]["authorization_status"] == "ACTIVE"
        assert by_id["cred_revoked"]["authorization_status"] == "REVOKED"
        assert by_id["cred_expired"]["authorization_status"] == "EXPIRED"
        assert by_id["cred_future"]["authorization_status"] == "NOT_YET_VALID"
        expected_fields = {
            "credential_id",
            "display_name",
            "allowlist_profile_id",
            "authorization_id",
            "login_url_pattern",
            "allowed_roles",
            "authorization_status",
        }
        for item in vs_json["credentials"]:
            assert set(item.keys()) == expected_fields

        # 三档策略与 TierPolicyStore 完全一致
        tp = client.get("/api/v1/analytics/tier-policy", headers=_auth_header(tok_aud))
        assert tp.status_code == 200
        tp_json = tp.json()
        assert tp_json["default_tier"] == settings.default_tier
        policy_store = TierPolicyStore(settings.tier_budgets_path)
        assert [t["tier"] for t in tp_json["tiers"]] == ["fast", "balanced", "precision"]
        for item in tp_json["tiers"]:
            spec = policy_store.get_spec(item["tier"])
            assert item["max_steps"] == spec.max_steps
            assert item["max_vision_calls"] == spec.max_vision_calls
            assert item["max_consecutive_heals"] == spec.max_consecutive_heals
            assert item["max_total_tokens"] == spec.max_total_tokens
            assert item["max_cost_rmb"] == f"{spec.max_cost_rmb:.4f}"
            assert item["step_timeout_sec"] == spec.step_timeout_sec
            assert item["stagnation_threshold"] == spec.stagnation_threshold
            assert item["allow_proactive_vision"] == spec.allow_proactive_vision
            assert item["vision_mode"] == spec.vision_mode

    # 路由级 GET-only 边界校验
    route_methods = {
        getattr(route, "path", ""): set(getattr(route, "methods", set()) or set())
        for route in app.routes
    }
    for p in w12_paths:
        assert p in route_methods
        assert route_methods[p] == {"GET"}

    # 静态检查 backend/analytics.py 禁含直查底层表、私有 _specs、YAML 重解析或非 GET 装饰器
    analytics_src = (ROOT / "backend" / "analytics.py").read_text(encoding="utf-8")
    lower_src = analytics_src.lower()
    for forbidden_token in (
        "audit_chain_entries",
        "from audit",
        "task_source_traces",
        "script_versions",
        "_specs",
        "_lock",
        "_session_factory",
        "authorizationrecordmodel",
        "yaml",
        "print(",
        "@app.post",
        "@app.put",
        "@app.patch",
        "@app.delete",
    ):
        assert forbidden_token not in lower_src, f"Forbidden token {forbidden_token!r} found in backend/analytics.py"
