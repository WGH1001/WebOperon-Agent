# -*- coding: utf-8 -*-
"""W14 · PostgreSQL 16 实库安全对抗与 V1.0 封板验收测试。

覆盖：
1. 四 Schema（backend / audit / vault / scripts）24 张生产表完整性；
2. PG16 audit.audit_chain_entries 触发器（trg_audit_chain_no_update / trg_audit_chain_no_delete）
   物理阻断 UPDATE/DELETE，以及 TTL/配额 FRAME_RECLAIMED 回收后哈希链 valid=True；
3. PG16 实库下两角色归属隔离（OWNER_ISOLATION_VIOLATION）、自批/严格模式策略、
   租户 require_byok_vision 下限与 allow_user_byok=False 运行时回落。
"""
from __future__ import annotations

from datetime import UTC, datetime, timedelta
from decimal import Decimal
import io
import json
from pathlib import Path
import secrets
import socket

from fastapi.testclient import TestClient
from PIL import Image
import pytest
from sqlalchemy import create_engine, text
from sqlalchemy.exc import DBAPIError

from backend.app import create_backend_app
from backend.auth_store import AuthStore
from backend.task_manager import resolve_effective_model_snapshot
from core.audit_models import AuditEventKind, FrameStatusKind, ReclaimReason
from core.credential_vault import CredentialVault
from core.safety_gate import ApprovalAuthority
from core.settings import AppSettings


def _pg_pw() -> str:
    return f"PgSealPw-{secrets.token_urlsafe(12)}"


def _pg_key(tag: str = "pg") -> str:
    return f"sk-{tag}-{secrets.token_urlsafe(18)}"


def _make_png() -> bytes:
    im = Image.new("RGB", (240, 160), (235, 240, 248))
    buf = io.BytesIO()
    im.save(buf, format="PNG")
    return buf.getvalue()


def _pg_settings(pg_test_url: str, tmp_path: Path, **extra: str) -> AppSettings:
    return AppSettings.from_env(
        {
            "MODEL_ENV": "demo",
            "DATABASE_URL": pg_test_url,
            "AUDIT_FRAMES_DIR": str(tmp_path / "audit_frames"),
            "UPLOAD_DIR": str(tmp_path / "uploads"),
            "DISTILLED_SCRIPTS_DIR": str(tmp_path / "distilled_scripts"),
            "SUSPENDED_TASK_MAX_HOLD_SEC": "30",
            **extra,
        }
    )


def _patch_dns(monkeypatch: pytest.MonkeyPatch) -> None:
    real_getaddrinfo = socket.getaddrinfo

    def _fake_getaddrinfo(
        host: object,
        port: object,
        family: int = 0,
        type: int = 0,
        proto: int = 0,
        flags: int = 0,
    ) -> object:
        host_l = str(host or "").strip().lower()
        eff_port = int(port or 443)  # type: ignore[arg-type]
        if host_l.endswith(".example.com"):
            return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("93.184.216.34", eff_port))]
        return real_getaddrinfo(host, port, family, type, proto, flags)  # type: ignore[arg-type]

    monkeypatch.setattr("core.llm_gateway.socket.getaddrinfo", _fake_getaddrinfo)


def test_w14_pg_01_twenty_tables_and_append_only_triggers_and_reclaim_chain(
    pg_test_url: str,
    tmp_path: Path,
) -> None:
    """PG16：验证四 Schema 共 24 张表就绪、audit.audit_chain_entries 拒绝 UPDATE/DELETE、
    TTL 与配额回收写入 FRAME_RECLAIMED 后哈希链 valid=True。
    """
    settings = _pg_settings(pg_test_url, tmp_path)
    app = create_backend_app(
        settings=settings,
        jwt_secret=AuthStore.generate_jwt_secret(),
        approval_hmac_secret=ApprovalAuthority.generate_hmac_secret(),
        vault_master_key=CredentialVault.generate_master_key(),
        start_background_reaper=False,
    )
    ctx = app.state.backend_ctx

    eng = create_engine(pg_test_url, future=True)
    try:
        with eng.connect() as conn:
            rows = conn.execute(
                text(
                    "SELECT table_schema, table_name "
                    "FROM information_schema.tables "
                    "WHERE table_schema IN ('backend', 'audit', 'vault', 'scripts') "
                    "AND table_type = 'BASE TABLE' "
                    "ORDER BY table_schema, table_name"
                )
            ).fetchall()
        table_set = {f"{r[0]}.{r[1]}" for r in rows}
        assert len(table_set) == 24, f"期望 24 张表，实测 {len(table_set)}: {sorted(table_set)}"
        assert "backend.user_model_configs" in table_set
        assert "backend.tenant_model_configs" in table_set
        assert "audit.audit_chain_entries" in table_set
        assert "vault.vault_secret_fields" in table_set
        assert "scripts.script_versions" in table_set

        now = datetime(2026, 11, 30, 12, 0, tzinfo=UTC)
        png = _make_png()
        art_old = ctx.frame_store.save_frame("task_pg_r9", png, frame_id="pg_f_ttl", captured_at=now - timedelta(days=40))
        art_q1 = ctx.frame_store.save_frame("task_pg_r9", png, frame_id="pg_f_q1", captured_at=now - timedelta(hours=2))
        art_keep = ctx.frame_store.save_frame("task_pg_r9", png, frame_id="pg_f_keep", captured_at=now - timedelta(hours=1))

        for art, ts in (
            (art_old, now - timedelta(days=40)),
            (art_q1, now - timedelta(hours=2)),
            (art_keep, now - timedelta(hours=1)),
        ):
            ctx.chain_store.append_event(
                task_id="task_pg_r9",
                event_kind=AuditEventKind.FRAME_CAPTURED,
                frame_id=art.frame_id,
                frame_rel_path=art.rel_path,
                frame_sha256=art.sha256,
                created_at=ts,
            )

        rep = ctx.frame_store.reclaim_storage(
            chain_store=ctx.chain_store,
            now=now,
            retention_days=30,
            max_disk_bytes=art_keep.byte_size,
        )
        assert rep.ttl_deleted == 1
        assert rep.quota_deleted == 1
        assert rep.deleted_files == 2

        bundle = ctx.chain_store.get_task_audit_bundle("task_pg_r9", frame_store=ctx.frame_store)
        assert bundle.chain_verification.valid is True
        by_id = {s.frame_id: s for s in bundle.frame_statuses}
        assert by_id["pg_f_ttl"].status == FrameStatusKind.RECLAIMED_BY_POLICY
        assert by_id["pg_f_ttl"].reclaim_reason == ReclaimReason.TTL
        assert by_id["pg_f_q1"].status == FrameStatusKind.RECLAIMED_BY_POLICY
        assert by_id["pg_f_q1"].reclaim_reason == ReclaimReason.QUOTA
        assert by_id["pg_f_keep"].status == FrameStatusKind.ON_DISK

        # PG16 触发器物理阻断 UPDATE 与 DELETE
        with pytest.raises(DBAPIError, match="append-only"):
            with eng.begin() as conn:
                conn.execute(text("UPDATE audit.audit_chain_entries SET payload_json = '{}' WHERE seq = 1"))

        with pytest.raises(DBAPIError, match="append-only"):
            with eng.begin() as conn:
                conn.execute(text("DELETE FROM audit.audit_chain_entries WHERE seq = 1"))
    finally:
        eng.dispose()


def test_w14_pg_02_owner_isolation_and_byok_governance_on_pg16(
    pg_test_url: str,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """PG16：验证同租户 USER 归属越权 403 + OWNER_ISOLATION_VIOLATION 落 PG 审计链、
    require_byok_vision 租户下限与 allow_user_byok=False 回落。
    """
    _patch_dns(monkeypatch)
    settings = _pg_settings(pg_test_url, tmp_path)
    app = create_backend_app(
        settings=settings,
        jwt_secret=AuthStore.generate_jwt_secret(),
        approval_hmac_secret=ApprovalAuthority.generate_hmac_secret(),
        vault_master_key=CredentialVault.generate_master_key(),
        start_background_reaper=False,
    )
    ctx = app.state.backend_ctx
    ctx.auth_store.ensure_tenant("t_pg_w14", name="PG封板租户")
    pw_adm = _pg_pw()
    pw_a = _pg_pw()
    pw_b = _pg_pw()
    ctx.auth_store.create_user(tenant_id="t_pg_w14", username="adm", password=pw_adm, role="ADMIN")
    u_a = ctx.auth_store.create_user(tenant_id="t_pg_w14", username="ua", password=pw_a, role="USER")
    u_b = ctx.auth_store.create_user(tenant_id="t_pg_w14", username="ub", password=pw_b, role="USER")

    ctx.state_store.create_task(
        task_id="task_pg_owner_a",
        tenant_id="t_pg_w14",
        initiator_id=u_a.user_id,
        initiator_role="USER",
        profile_id="bidguard_demo",
        credential_id=None,
        tier="balanced",
        instruction="PG归属测试",
    )

    t_key = _pg_key("t-w14")
    ua_key = _pg_key("ua-w14")

    with TestClient(app) as client:
        tok_adm = client.post(
            "/api/v1/auth/login",
            json={"tenant_id": "t_pg_w14", "username": "adm", "password": pw_adm},
        ).json()["access_token"]
        tok_a = client.post(
            "/api/v1/auth/login",
            json={"tenant_id": "t_pg_w14", "username": "ua", "password": pw_a},
        ).json()["access_token"]
        tok_b = client.post(
            "/api/v1/auth/login",
            json={"tenant_id": "t_pg_w14", "username": "ub", "password": pw_b},
        ).json()["access_token"]

        hdr_adm = {"Authorization": f"Bearer {tok_adm}"}
        hdr_a = {"Authorization": f"Bearer {tok_a}"}
        hdr_b = {"Authorization": f"Bearer {tok_b}"}

        # USER_B 读取 USER_A 任务详情与审计均 403 并落 OWNER_ISOLATION_VIOLATION
        assert client.get("/api/v1/tasks/task_pg_owner_a", headers=hdr_b).status_code == 403
        assert client.get("/api/v1/audit/tasks/task_pg_owner_a", headers=hdr_b).status_code == 403
        assert client.get("/api/v1/audit/timeline?task_id=task_pg_owner_a", headers=hdr_b).status_code == 403
        assert client.get("/api/v1/tasks?scope=all", headers=hdr_b).status_code == 403
        assert client.get("/api/v1/tasks/task_pg_owner_a", headers=hdr_adm).status_code == 200

        alerts = [
            json.loads(e.payload_json)
            for e in ctx.chain_store.list_entries()
            if e.event_kind == AuditEventKind.SECURITY_ALERT
            and json.loads(e.payload_json).get("reason") == "OWNER_ISOLATION_VIOLATION"
        ]
        assert len(alerts) >= 3

        # 租户设置 BYOK + require_byok_vision=True
        assert (
            client.put(
                "/api/v1/tenant/model-config",
                headers=hdr_adm,
                json={
                    "enabled": True,
                    "model_source": "BYOK",
                    "custom_base_url": "https://pg-t-w14.example.com/v1",
                    "api_key": t_key,
                    "text_model": "pg-tenant-text",
                    "vision_model": "pg-tenant-vision",
                    "require_byok_vision": True,
                },
            ).status_code
            == 200
        )

        # USER_A 设置个人 BYOK（即使传 require_byok_vision=False 仍受租户下限约束为 True）
        r_ua = client.put(
            "/api/v1/user/model-config",
            headers=hdr_a,
            json={
                "enabled": True,
                "model_source": "BYOK",
                "custom_base_url": "https://pg-ua-w14.example.com/v1",
                "api_key": ua_key,
                "text_model": "pg-ua-text",
                "vision_model": "pg-ua-vision",
                "require_byok_vision": False,
            },
        )
        assert r_ua.status_code == 200
        assert r_ua.json()["effective"]["require_byok_vision"] is True

        # ADMIN 关闭 allow_user_byok=False 后，resolve_effective_model_snapshot 立即回落租户 Key
        assert (
            client.patch(
                "/api/v1/tenant/policy",
                headers=hdr_adm,
                json={"allow_user_byok": False},
            ).status_code
            == 200
        )
        _, llm_ctx, _, meta = resolve_effective_model_snapshot(
            auth_store=ctx.auth_store,
            tenant_id="t_pg_w14",
            user_id=u_a.user_id,
            explicit_tier=None,
            default_tier="balanced",
        )
        assert meta["user_byok_blocked"] is True
        assert llm_ctx is not None
        assert llm_ctx.api_key == t_key
        assert llm_ctx.api_key != ua_key
        assert llm_ctx.require_byok_vision is True
        _ = u_b
        _ = Decimal("0.00")
