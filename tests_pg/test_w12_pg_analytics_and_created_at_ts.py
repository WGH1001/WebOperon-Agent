# -*- coding: utf-8 -*-
"""W12 · PostgreSQL 16 双轨专项验收：Decimal(NUMERIC)、created_at_ts(TIMESTAMPTZ)、租户隔离、Vault 摘要与 replay_task_count。"""
from __future__ import annotations

from datetime import UTC, datetime, timedelta, timezone
from decimal import Decimal
import json
from pathlib import Path
from urllib.parse import quote

from fastapi.testclient import TestClient
from sqlalchemy import text

from backend.app import BackendContext, create_backend_app
from backend.state_store import BackendTaskModel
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


def _build_pg_settings(pg_test_url: str, tmp_path: Path) -> AppSettings:
    return AppSettings.from_env(
        {
            "MODEL_ENV": "demo",
            "DATABASE_URL": pg_test_url,
            "BROWSER_POOL_MAX_SESSIONS": "1",
            "BROWSER_HEADLESS": "1",
            "AUDIT_FRAMES_DIR": str(tmp_path / "audit_frames"),
            "UPLOAD_DIR": str(tmp_path / "uploads"),
            "DISTILLED_SCRIPTS_DIR": str(tmp_path / "distilled_scripts"),
            "STREAM_TICKET_TTL_SEC": "60",
            "LIVE_STREAM_INTERVAL_MS": "300",
            "SUSPENDED_TASK_MAX_HOLD_SEC": "10",
        }
    )


def _create_pg_app(pg_test_url: str, tmp_path: Path):
    settings = _build_pg_settings(pg_test_url, tmp_path)
    app = create_backend_app(
        settings=settings,
        jwt_secret="w12-pg-jwt-secret-key-at-least-32-bytes!",
        approval_hmac_secret="w12-pg-hmac-secret-key-at-least-32-bytes!",
        vault_master_key=CredentialVault.generate_master_key(),
        start_background_reaper=False,
    )
    return app, settings


def _seed_tenant_users(ctx: BackendContext, tenant_id: str, prefix: str = "") -> dict[str, tuple[str, str]]:
    ctx.auth_store.ensure_tenant(tenant_id, name=f"PG租户-{tenant_id}")
    creds: dict[str, tuple[str, str]] = {}
    for role, uname in (
        ("OPERATOR", f"{prefix}op"),
        ("APPROVER", f"{prefix}apr"),
        ("SCRIPT_ADMIN", f"{prefix}admin"),
        ("AUDITOR", f"{prefix}aud"),
    ):
        pw = f"PgPass_{uname}_2026!"
        ctx.auth_store.create_user(
            tenant_id=tenant_id,
            username=uname,
            password=pw,
            role=role,  # type: ignore[arg-type]
        )
        creds[role] = (uname, pw)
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
        name=f"PG Script {script_id}",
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


def _save_trace(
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


def test_w12_pg_decimal_1000_tasks_and_replay_task_count(pg_test_url: str, tmp_path: Path) -> None:
    app, _ = _create_pg_app(pg_test_url, tmp_path)
    ctx: BackendContext = app.state.backend_ctx
    users_a = _seed_tenant_users(ctx, "tenant_a")
    _seed_tenant_users(ctx, "tenant_b", prefix="b_")

    day1 = datetime(2026, 11, 20, 10, 0, 0, tzinfo=UTC)
    day2 = datetime(2026, 11, 21, 10, 0, 0, tzinfo=UTC)
    win_from = datetime(2026, 11, 20, 0, 0, 0, tzinfo=UTC)
    win_to = datetime(2026, 11, 22, 0, 0, 0, tzinfo=UTC)

    # 批量写入 1000 条 0.0001 任务到 PG backend.backend_tasks（NUMERIC(18,4) + TIMESTAMPTZ）
    batch_rows: list[BackendTaskModel] = []
    for idx in range(1000):
        ts_iso = (day1 if idx < 600 else day2).isoformat()
        batch_rows.append(
            BackendTaskModel(
                task_id=f"pg_dec_{idx:04d}",
                tenant_id="tenant_a",
                initiator_id="u_a",
                initiator_role="OPERATOR",
                profile_id="range_local",
                credential_id=None,
                tier="fast" if idx < 600 else "balanced",
                instruction="pg decimal",
                status="COMPLETED",
                circuit_break_reason="NONE",
                steps_used=2 if idx == 0 else 5,
                vision_calls_used=5 if idx == 0 else 1,
                total_cost_rmb="0.0001",
                created_at_iso=ts_iso,
                updated_at_iso=ts_iso,
            )
        )
    with ctx.state_store._session_factory() as db:
        db.add_all(batch_rows)
        db.commit()

    # 跨租户源轨迹与回放统计边界
    _save_trace(ctx, task_id="pg_tr_from", tenant_id="tenant_a", created_at=win_from, origin_script_id="sc_pg_1")
    _save_trace(ctx, task_id="pg_tr_in", tenant_id="tenant_a", created_at=day1, origin_script_id="sc_pg_1")
    _save_trace(ctx, task_id="pg_tr_no_orig", tenant_id="tenant_a", created_at=day1, origin_script_id=None)
    _save_trace(ctx, task_id="pg_tr_to", tenant_id="tenant_a", created_at=win_to, origin_script_id="sc_pg_1")
    _save_trace(ctx, task_id="pg_tr_b", tenant_id="tenant_b", created_at=day1, origin_script_id="sc_pg_b")

    d1 = ctx.script_store.save_draft(_make_script("tenant_a", "sc_pg_1", version=1, status="DRAFT", source_task_id="t1"))
    ctx.script_store.apply_publish_transition("tenant_a", "sc_pg_1", d1.version)
    ctx.script_store.save_or_deduplicate_proposal(
        _make_script("tenant_a", "sc_pg_1", version=2, status="PROPOSAL_PENDING", source_task_id="t2", parent_version=1)
    )
    ctx.script_store.save_draft(_make_script("tenant_b", "sc_pg_b", version=1, status="DRAFT", source_task_id="tb"))

    with TestClient(app) as client:
        # W13.4：全租户统计/时间轴由 ADMIN + scope=all 读取（USER 默认 own 且无全量权限）
        tok = _login(client, "tenant_a", *users_a["SCRIPT_ADMIN"])
        q_from = quote(win_from.isoformat())
        q_to = quote(win_to.isoformat())

        resp = client.get(f"/api/v1/analytics/summary?from={q_from}&to={q_to}&scope=all", headers=_auth_header(tok))
        assert resp.status_code == 200, resp.text
        data = resp.json()
        assert data["total_tasks"] == 1000
        assert isinstance(data["total_cost_rmb"], str)
        assert data["total_cost_rmb"] == "0.1000"
        assert data["ax_tree_steps"] == 0 + 999 * 4
        assert data["vision_calls"] == 5 + 999 * 1
        assert data["replay_task_count"] == 2
        assert data["script_count"] == 1
        assert data["proposal_count"] == 1

        series = client.get(
            f"/api/v1/analytics/cost-series?from={q_from}&to={q_to}&granularity=day&scope=all",
            headers=_auth_header(tok),
        )
        assert series.status_code == 200
        pts = series.json()["points"]
        assert len(pts) == 2
        assert_cost_point_shape(
            pts[0],
            bucket_start="2026-11-20T00:00:00+00:00",
            task_count=600,
            cost_rmb="0.0600",
            tenant_cost_status="UNKNOWN",
            tenant_cost_unknown_count=600,
        )
        assert_cost_point_shape(
            pts[1],
            bucket_start="2026-11-21T00:00:00+00:00",
            task_count=400,
            cost_rmb="0.0400",
            tenant_cost_status="UNKNOWN",
            tenant_cost_unknown_count=400,
        )
        assert sum(Decimal(p["cost_rmb"]) for p in pts) == Decimal("0.1000")

        # 补充有 ledger 的 MEASURED / UNMETERED PG 任务覆盖三态全键精确等值
        day_m = datetime(2026, 11, 22, 8, 0, 0, tzinfo=UTC)
        day_u = datetime(2026, 11, 23, 8, 0, 0, tzinfo=UTC)
        for tid, dt in (("pg_dec_measured", day_m), ("pg_dec_unmetered", day_u)):
            ctx.state_store.create_task(
                task_id=tid,
                tenant_id="tenant_a",
                initiator_id="u_a",
                initiator_role="OPERATOR",
                profile_id="range_local",
                credential_id=None,
                tier="balanced",
                instruction=tid,
                now=dt,
            )
            ctx.state_store.update_task(tid, status="COMPLETED", total_cost_rmb=Decimal("0.0000"), now=dt)
        ctx.state_store.upsert_task_cost_ledger(
            task_id="pg_dec_measured",
            tenant_id="tenant_a",
            model_source="BYOK",
            has_byok_usage=True,
            tenant_cost_rmb=Decimal("0.1234"),
            tenant_cost_status="MEASURED",
            vision_route_sources=["BYOK"],
            now=day_m,
        )
        ctx.state_store.upsert_task_cost_ledger(
            task_id="pg_dec_unmetered",
            tenant_id="tenant_a",
            model_source="BYOK",
            has_byok_usage=True,
            tenant_cost_rmb=None,
            tenant_cost_status="UNMETERED",
            vision_route_sources=["NONE"],
            now=day_u,
        )
        q_to_all = quote(datetime(2026, 11, 24, 0, 0, 0, tzinfo=UTC).isoformat())
        series_all = client.get(
            f"/api/v1/analytics/cost-series?from={q_from}&to={q_to_all}&granularity=day&scope=all",
            headers=_auth_header(tok),
        )
        assert series_all.status_code == 200
        pts_all = series_all.json()["points"]
        assert len(pts_all) == 4
        assert_cost_point_shape(
            pts_all[0],
            bucket_start="2026-11-20T00:00:00+00:00",
            task_count=600,
            cost_rmb="0.0600",
            tenant_cost_status="UNKNOWN",
            tenant_cost_unknown_count=600,
        )
        assert_cost_point_shape(
            pts_all[1],
            bucket_start="2026-11-21T00:00:00+00:00",
            task_count=400,
            cost_rmb="0.0400",
            tenant_cost_status="UNKNOWN",
            tenant_cost_unknown_count=400,
        )
        assert_cost_point_shape(
            pts_all[2],
            bucket_start="2026-11-22T00:00:00+00:00",
            task_count=1,
            cost_rmb="0.0000",
            tenant_cost_rmb="0.1234",
            tenant_cost_status="MEASURED",
            tenant_cost_unmetered_count=0,
            tenant_cost_unknown_count=0,
            tenant_cost_source="SELF_REPORTED",
            tenant_cost_measured_rmb="0.1234",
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


def test_w12_pg_created_at_ts_timezone_and_null_history(pg_test_url: str, tmp_path: Path) -> None:
    app, _ = _create_pg_app(pg_test_url, tmp_path)
    ctx: BackendContext = app.state.backend_ctx
    users_a = _seed_tenant_users(ctx, "tenant_a")

    tz_plus8 = timezone(timedelta(hours=8))
    cross_day = datetime(2026, 11, 21, 1, 30, 0, tzinfo=tz_plus8)  # UTC 2026-11-20 17:30
    same_day = datetime(2026, 11, 21, 10, 0, 0, tzinfo=tz_plus8)  # UTC 2026-11-21 02:00

    ctx.state_store.create_task(
        task_id="pg_tz_1",
        tenant_id="tenant_a",
        initiator_id="u_a",
        initiator_role="OPERATOR",
        profile_id="range_local",
        credential_id=None,
        tier="balanced",
        instruction="pg tz 1",
        now=cross_day,
    )
    ctx.state_store.update_task("pg_tz_1", total_cost_rmb=Decimal("0.0150"), now=cross_day)
    ctx.state_store.create_task(
        task_id="pg_tz_2",
        tenant_id="tenant_a",
        initiator_id="u_a",
        initiator_role="OPERATOR",
        profile_id="range_local",
        credential_id=None,
        tier="balanced",
        instruction="pg tz 2",
        now=same_day,
    )
    ctx.state_store.update_task("pg_tz_2", total_cost_rmb=Decimal("0.0250"), now=same_day)

    hist_created_at = "2026-11-21T01:00:00+08:00"
    hist_payload = json.dumps({"tenant_id": "tenant_a", "legacy": True}, sort_keys=True, separators=(",", ":"))
    hist_hash = compute_entry_hash(
        seq=1,
        event_id="evt_pg_hist_1",
        task_id="pg_hist",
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
                INSERT INTO audit.audit_chain_entries (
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
                "event_id": "evt_pg_hist_1",
                "task_id": "pg_hist",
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

    e2 = ctx.audit_gateway.append_tenant_event(
        tenant_id="tenant_a",
        task_id="pg_tz_1",
        event_kind=AuditEventKind.TASK_STARTED,
        payload={"tz": "+08:00"},
        created_at=cross_day,
    )
    ctx.audit_gateway.append_tenant_event(
        tenant_id="tenant_a",
        task_id="pg_tz_2",
        event_kind=AuditEventKind.TASK_COMPLETED,
        payload={"tz": "+08:00"},
        created_at=same_day,
    )
    assert e2.created_at_ts == datetime(2026, 11, 20, 17, 30, 0, tzinfo=UTC)
    assert ctx.chain_store.verify_chain().valid is True

    with TestClient(app) as client:
        # W13.4：全租户统计/时间轴由 ADMIN + scope=all 读取（USER 默认 own 且无全量权限）
        tok = _login(client, "tenant_a", *users_a["SCRIPT_ADMIN"])

        no_filter = client.get("/api/v1/audit/timeline?scope=all", headers=_auth_header(tok))
        assert no_filter.status_code == 200
        entries_nf = no_filter.json()["entries"]
        assert [e["seq"] for e in entries_nf] == [3, 2, 1]
        assert entries_nf[2]["created_at"] == hist_created_at
        assert entries_nf[2]["created_at_ts"] is None

        q_from = quote("2026-11-20T00:00:00+00:00")
        q_to = quote("2026-11-21T00:00:00+00:00")
        win = client.get(f"/api/v1/audit/timeline?from={q_from}&to={q_to}&scope=all", headers=_auth_header(tok))
        assert win.status_code == 200
        assert [e["seq"] for e in win.json()["entries"]] == [2]

        s_to = quote("2026-11-22T00:00:00+00:00")
        series = client.get(
            f"/api/v1/analytics/cost-series?from={q_from}&to={s_to}&granularity=day&scope=all",
            headers=_auth_header(tok),
        )
        assert series.status_code == 200
        pts = series.json()["points"]
        assert len(pts) == 2
        assert_cost_point_shape(
            pts[0],
            bucket_start="2026-11-20T00:00:00+00:00",
            task_count=1,
            cost_rmb="0.0150",
            tenant_cost_status="UNKNOWN",
            tenant_cost_unknown_count=1,
        )
        assert_cost_point_shape(
            pts[1],
            bucket_start="2026-11-21T00:00:00+00:00",
            task_count=1,
            cost_rmb="0.0250",
            tenant_cost_status="UNKNOWN",
            tenant_cost_unknown_count=1,
        )

        day_m = datetime(2026, 11, 22, 5, 0, 0, tzinfo=UTC)
        day_u = datetime(2026, 11, 23, 5, 0, 0, tzinfo=UTC)
        for tid, dt in (("pg_tz_3_measured", day_m), ("pg_tz_4_unmetered", day_u)):
            ctx.state_store.create_task(
                task_id=tid,
                tenant_id="tenant_a",
                initiator_id="u_a",
                initiator_role="OPERATOR",
                profile_id="range_local",
                credential_id=None,
                tier="balanced",
                instruction=tid,
                now=dt,
            )
            ctx.state_store.update_task(tid, total_cost_rmb=Decimal("0.0000"), now=dt)
        ctx.state_store.upsert_task_cost_ledger(
            task_id="pg_tz_3_measured",
            tenant_id="tenant_a",
            model_source="BYOK",
            has_byok_usage=True,
            tenant_cost_rmb=Decimal("0.0550"),
            tenant_cost_status="MEASURED",
            vision_route_sources=["BYOK"],
            now=day_m,
        )
        ctx.state_store.upsert_task_cost_ledger(
            task_id="pg_tz_4_unmetered",
            tenant_id="tenant_a",
            model_source="BYOK",
            has_byok_usage=True,
            tenant_cost_rmb=None,
            tenant_cost_status="UNMETERED",
            vision_route_sources=["NONE"],
            now=day_u,
        )
        s_to_all = quote("2026-11-24T00:00:00+00:00")
        series_all = client.get(
            f"/api/v1/analytics/cost-series?from={q_from}&to={s_to_all}&granularity=day&scope=all",
            headers=_auth_header(tok),
        )
        assert series_all.status_code == 200
        pts_all = series_all.json()["points"]
        assert len(pts_all) == 4
        assert_cost_point_shape(
            pts_all[0],
            bucket_start="2026-11-20T00:00:00+00:00",
            task_count=1,
            cost_rmb="0.0150",
            tenant_cost_status="UNKNOWN",
            tenant_cost_unknown_count=1,
        )
        assert_cost_point_shape(
            pts_all[1],
            bucket_start="2026-11-21T00:00:00+00:00",
            task_count=1,
            cost_rmb="0.0250",
            tenant_cost_status="UNKNOWN",
            tenant_cost_unknown_count=1,
        )
        assert_cost_point_shape(
            pts_all[2],
            bucket_start="2026-11-22T00:00:00+00:00",
            task_count=1,
            cost_rmb="0.0000",
            tenant_cost_rmb="0.0550",
            tenant_cost_status="MEASURED",
            tenant_cost_unmetered_count=0,
            tenant_cost_unknown_count=0,
            tenant_cost_source="SELF_REPORTED",
            tenant_cost_measured_rmb="0.0550",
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


def test_w12_pg_tenant_isolation_vault_summary_and_read_side_effects(
    pg_test_url: str,
    tmp_path: Path,
) -> None:
    app, _ = _create_pg_app(pg_test_url, tmp_path)
    ctx: BackendContext = app.state.backend_ctx
    users_a = _seed_tenant_users(ctx, "tenant_a")
    _seed_tenant_users(ctx, "tenant_b", prefix="b_")
    now_dt = datetime.now(UTC)

    ctx.state_store.create_task(
        task_id="pg_task_a",
        tenant_id="tenant_a",
        initiator_id="u_a",
        initiator_role="OPERATOR",
        profile_id="range_local",
        credential_id=None,
        tier="balanced",
        instruction="pg A",
        now=now_dt,
    )
    ctx.state_store.create_task(
        task_id="pg_task_b",
        tenant_id="tenant_b",
        initiator_id="u_b",
        initiator_role="OPERATOR",
        profile_id="range_local",
        credential_id=None,
        tier="balanced",
        instruction="pg B",
        now=now_dt,
    )
    ctx.audit_gateway.append_tenant_event(
        tenant_id="tenant_a",
        task_id="pg_task_a",
        event_kind=AuditEventKind.FRAME_CAPTURED,
        frame_id="pg_frame_a",
        frame_rel_path="2026/11/27/a.webp",
        frame_sha256="a" * 64,
        payload={},
        created_at=now_dt,
    )
    ctx.audit_gateway.append_tenant_event(
        tenant_id="tenant_b",
        task_id="pg_task_b",
        event_kind=AuditEventKind.FRAME_CAPTURED,
        frame_id="pg_frame_b",
        frame_rel_path="2026/11/27/b.webp",
        frame_sha256="b" * 64,
        payload={},
        created_at=now_dt,
    )
    ctx.chain_store.append_event(
        task_id="pg_task_a",
        actor_role="SYSTEM",
        actor_id="reaper",
        event_kind=AuditEventKind.FRAME_RECLAIMED,
        frame_id="pg_frame_a",
        payload={"reason": "TTL"},
        created_at=now_dt,
    )
    ctx.chain_store.append_event(
        task_id="pg_task_b",
        actor_role="SYSTEM",
        actor_id="reaper",
        event_kind=AuditEventKind.FRAME_RECLAIMED,
        frame_id="pg_frame_b",
        payload={"reason": "TTL"},
        created_at=now_dt,
    )

    # Vault 4 种状态 + 跨租户隔离
    for auth_id, cred_id, vf, vu, do_revoke in (
        ("pg_auth_active", "pg_cred_active", now_dt - timedelta(days=1), now_dt + timedelta(days=5), False),
        ("pg_auth_revoked", "pg_cred_revoked", now_dt - timedelta(days=1), now_dt + timedelta(days=5), True),
        ("pg_auth_expired", "pg_cred_expired", now_dt - timedelta(days=10), now_dt - timedelta(days=1), False),
        ("pg_auth_future", "pg_cred_future", now_dt + timedelta(days=2), now_dt + timedelta(days=10), False),
    ):
        if vf <= now_dt and vu >= now_dt:
            ctx.task_manager.register_tenant_authorization(
                tenant_id="tenant_a",
                authorization_id=auth_id,
                grantor_name="CFO",
                grantee_role="OPERATOR",
                allowlist_profile_id="range_local",
                valid_from=vf,
                valid_until=vu,
            )
        else:
            spec = ctx.vault.register_authorization(
                authorization_id=auth_id,
                grantor_name="CFO",
                grantee_role="OPERATOR",
                allowlist_profile_id="range_local",
                valid_from=vf,
                valid_until=vu,
            )
            ctx.state_store.bind_vault_resource(resource_type="authorization", resource_id=auth_id, tenant_id="tenant_a")
            ctx.state_store.save_authorization_projection("tenant_a", spec)

        ctx.task_manager.register_tenant_credential(
            tenant_id="tenant_a",
            credential_id=cred_id,
            display_name=cred_id,
            allowlist_profile_id="range_local",
            authorization_id=auth_id,
            login_url_pattern="http://127.0.0.1/login",
            username=f"u_{cred_id}",
            password=f"PgSecret_{cred_id}_!",
            allowed_roles=("OPERATOR",),
        )
        if do_revoke:
            ctx.state_store.mark_authorization_revoked(auth_id, tenant_id="tenant_a")
            ctx.vault.revoke_authorization(auth_id, actor_role="SCRIPT_ADMIN")

    ctx.task_manager.register_tenant_authorization(
        tenant_id="tenant_b",
        authorization_id="pg_auth_b",
        grantor_name="B-CFO",
        grantee_role="OPERATOR",
        allowlist_profile_id="range_local",
        valid_from=now_dt - timedelta(days=1),
        valid_until=now_dt + timedelta(days=5),
    )
    ctx.task_manager.register_tenant_credential(
        tenant_id="tenant_b",
        credential_id="pg_cred_b",
        display_name="B凭证",
        allowlist_profile_id="range_local",
        authorization_id="pg_auth_b",
        login_url_pattern="http://127.0.0.1/login",
        username="u_b",
        password="PgSecret_B_Only!",
        allowed_roles=("OPERATOR",),
    )

    with TestClient(app) as client:
        # W13.4：本用例验证的是「租户隔离 + Vault 摘要 default-deny」，读取者用 ADMIN，
        # 以免先被同租户归属隔离（USER own 模式）截住而偏离原语义；归属隔离由 W13.4 专项测试覆盖
        tok_a = _login(client, "tenant_a", *users_a["SCRIPT_ADMIN"])

        # 时间轴只见 A，chain_verification 仅 {valid: bool}
        tl = client.get("/api/v1/audit/timeline", headers=_auth_header(tok_a))
        assert tl.status_code == 200
        tl_json = tl.json()
        assert tl_json["chain_verification"] == {"valid": True}
        assert all(e["task_id"] == "pg_task_a" for e in tl_json["entries"])
        assert not any(e["frame_id"] == "pg_frame_b" for e in tl_json["entries"])

        # 时间轴跨租户显式 task_id 探测 -> 403 且新增 1 条 TENANT_ISOLATION_VIOLATION SECURITY_ALERT
        # （W13.4.1：与其它按 ID 只读入口统一走 _handle_tenant_violation）
        alerts_before_cross = sum(
            1 for e in ctx.chain_store.list_entries() if e.event_kind == AuditEventKind.SECURITY_ALERT
        )
        cross = client.get("/api/v1/audit/timeline?task_id=pg_task_b", headers=_auth_header(tok_a))
        assert cross.status_code == 403
        cross_alerts = [
            e for e in ctx.chain_store.list_entries() if e.event_kind == AuditEventKind.SECURITY_ALERT
        ]
        assert len(cross_alerts) == alerts_before_cross + 1
        assert json.loads(cross_alerts[-1].payload_json).get("reason") == "TENANT_ISOLATION_VIOLATION"

        # 单帧取证跨租户探测 -> 404 且新增 1 条 SECURITY_ALERT
        ctx.chain_store.append_event(
            task_id="pg_task_a",
            actor_role="SYSTEM",
            actor_id="tamper-probe",
            event_kind=AuditEventKind.FRAME_RECLAIMED,
            frame_id="pg_frame_b",
            payload={"reason": "TTL"},
            created_at=now_dt,
        )
        alerts_before = sum(1 for e in ctx.chain_store.list_entries() if e.event_kind == AuditEventKind.SECURITY_ALERT)
        fp = client.get("/api/v1/audit/tasks/pg_task_a/frames/pg_frame_b", headers=_auth_header(tok_a))
        assert fp.status_code == 404
        alerts_after = sum(1 for e in ctx.chain_store.list_entries() if e.event_kind == AuditEventKind.SECURITY_ALERT)
        assert alerts_after == alerts_before + 1

        # Vault summary default-deny + 4 状态 + 零明文
        vs = client.get("/api/v1/vault/summary", headers=_auth_header(tok_a))
        assert vs.status_code == 200
        assert "PgSecret_" not in vs.text
        vs_json = vs.json()
        assert vs_json["total_count"] == 4
        by_id = {c["credential_id"]: c for c in vs_json["credentials"]}
        assert by_id["pg_cred_active"]["authorization_status"] == "ACTIVE"
        assert by_id["pg_cred_revoked"]["authorization_status"] == "REVOKED"
        assert by_id["pg_cred_expired"]["authorization_status"] == "EXPIRED"
        assert by_id["pg_cred_future"]["authorization_status"] == "NOT_YET_VALID"
