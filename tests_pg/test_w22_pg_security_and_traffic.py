# -*- coding: utf-8 -*-
"""W22 · PostgreSQL 16 实库验收：24 表架构（W23 同步）、tenants 7 列幂等迁移、自助改密审计与流量日志隔离。"""
from __future__ import annotations

from pathlib import Path
import secrets

from fastapi.testclient import TestClient
from sqlalchemy import create_engine, text

from backend.app import create_backend_app
from backend.auth_store import AuthStore
from core.audit_models import AuditEventKind
from core.credential_vault import CredentialVault
from core.safety_gate import ApprovalAuthority
from core.settings import AppSettings
from scripts.migrate_sqlite_to_pg import migrate_sqlite_to_pg


def _pg_pw(tag: str) -> str:
    return f"W22Pg!{tag}{secrets.token_urlsafe(8)}a1@"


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


def test_w22_pg_01_22_tables_security_policy_change_pw_and_traffic_logs(
    pg_test_url: str,
    tmp_path: Path,
) -> None:
    app = create_backend_app(
        settings=_pg_settings(pg_test_url, tmp_path),
        jwt_secret=AuthStore.generate_jwt_secret(),
        approval_hmac_secret=ApprovalAuthority.generate_hmac_secret(),
        vault_master_key=CredentialVault.generate_master_key(),
        start_background_reaper=False,
    )
    ctx = app.state.backend_ctx
    ctx.auth_store.ensure_tenant("t_pg_w22", name="PG W22")
    pw_adm = _pg_pw("Adm")
    pw_usr = _pg_pw("Usr")
    pw_usr_next = _pg_pw("UsrNext")
    ctx.auth_store.create_user(tenant_id="t_pg_w22", username="adm", password=pw_adm, role="ADMIN")
    ctx.auth_store.create_user(tenant_id="t_pg_w22", username="op1", password=pw_usr, role="USER")

    eng = create_engine(pg_test_url, future=True)
    try:
        with eng.connect() as conn:
            tables = {
                r[0]
                for r in conn.execute(
                    text(
                        "SELECT table_schema || '.' || table_name "
                        "FROM information_schema.tables "
                        "WHERE table_schema IN ('backend', 'audit', 'vault', 'scripts') "
                        "AND table_type = 'BASE TABLE'"
                    )
                ).fetchall()
            }
            assert len(tables) == 24
            assert "backend.http_traffic_logs" in tables

            tenant_cols = {
                r[0]
                for r in conn.execute(
                    text(
                        "SELECT column_name FROM information_schema.columns "
                        "WHERE table_schema = 'backend' AND table_name = 'tenants'"
                    )
                ).fetchall()
            }
            assert {
                "login_captcha_required",
                "login_agreement_required",
                "password_min_length",
                "password_require_upper",
                "password_require_lower",
                "password_require_digit",
                "password_require_special",
            }.issubset(tenant_cols)

        with TestClient(app) as client:
            tok_adm = client.post(
                "/api/v1/auth/login",
                json={"tenant_id": "t_pg_w22", "username": "adm", "password": pw_adm},
            ).json()["access_token"]
            hdr_adm = {"Authorization": f"Bearer {tok_adm}"}

            pol_r = client.patch(
                "/api/v1/tenant/policy",
                json={
                    "login_captcha_required": True,
                    "login_agreement_required": True,
                    "password_min_length": 10,
                    "password_require_upper": True,
                    "password_require_digit": True,
                },
                headers=hdr_adm,
            )
            assert pol_r.status_code == 200
            assert pol_r.json()["effective_login_captcha_required"] is True

            # 通过图形验证码 + 协议登录 op1 并自助改密
            cap = client.get("/api/v1/auth/captcha").json()
            cap_code, _ = ctx.captcha_store._challenges[cap["captcha_id"]]
            tok_u = client.post(
                "/api/v1/auth/login",
                json={
                    "tenant_id": "t_pg_w22",
                    "username": "op1",
                    "password": pw_usr,
                    "captcha_id": cap["captcha_id"],
                    "captcha_code": cap_code,
                    "agreement_accepted": True,
                },
            ).json()["access_token"]
            hdr_u = {"Authorization": f"Bearer {tok_u}"}

            cp = client.post(
                "/api/v1/auth/change-password",
                json={"current_password": pw_usr, "new_password": pw_usr_next},
                headers=hdr_u,
            )
            assert cp.status_code == 200

            # PG16 审计链与流量日志验证
            assert ctx.chain_store.verify_chain().valid is True
            kinds = {e.event_kind for e in ctx.chain_store.list_entries_desc(limit=20)}
            assert {AuditEventKind.TENANT_POLICY_UPDATED, AuditEventKind.USER_PASSWORD_CHANGED}.issubset(kinds)

            assert client.get("/api/v1/audit/traffic-logs", headers=hdr_u).status_code == 403
            tlogs = client.get("/api/v1/audit/traffic-logs", headers=hdr_adm).json()
            assert tlogs["total"] >= 3
            assert all(item["tenant_id"] == "t_pg_w22" for item in tlogs["items"])
    finally:
        eng.dispose()


def test_w22_pg_02_sqlite_to_pg_migration_preserves_tenants_security_and_traffic_logs(
    pg_test_url: str,
    tmp_path: Path,
) -> None:
    sqlite_dir = tmp_path / "sqlite_src"
    sqlite_settings = AppSettings.from_env(
        {
            "MODEL_ENV": "demo",
            "BACKEND_DB_PATH": str(sqlite_dir / "backend" / "backend.db"),
            "AUDIT_DB_PATH": str(sqlite_dir / "audit" / "audit.db"),
            "VAULT_DB_PATH": str(sqlite_dir / "vault" / "vault.db"),
            "AUDIT_FRAMES_DIR": str(tmp_path / "src_frames"),
            "UPLOAD_DIR": str(tmp_path / "src_uploads"),
            "DISTILLED_SCRIPTS_DIR": str(sqlite_dir / "distilled_scripts"),
        }
    )
    src_app = create_backend_app(
        settings=sqlite_settings,
        jwt_secret=AuthStore.generate_jwt_secret(),
        approval_hmac_secret=ApprovalAuthority.generate_hmac_secret(),
        vault_master_key=CredentialVault.generate_master_key(),
        start_background_reaper=False,
    )
    src_ctx = src_app.state.backend_ctx
    src_ctx.auth_store.ensure_tenant("t_mig_w22", name="Mig W22")
    src_ctx.auth_store.update_tenant_policy(
        "t_mig_w22",
        login_captcha_required=True,
        login_agreement_required=True,
        password_min_length=12,
        password_require_special=True,
    )
    src_ctx.state_store.record_http_traffic_log(
        tenant_id="t_mig_w22",
        user_id="usr_1",
        actor_role="ADMIN",
        method="GET",
        path="/api/v1/system/status",
        query_redacted="token=***",
        status_code=200,
        latency_ms=14,
        client_ip="10.0.0.5",
        request_bytes=0,
        response_bytes=512,
    )
    src_ctx.auth_store.close()
    src_ctx.state_store.close()
    src_ctx.chain_store.close()
    src_ctx.vault.close()
    src_ctx.script_store.close()

    report = migrate_sqlite_to_pg(
        sqlite_dir=sqlite_dir,
        database_url=pg_test_url,
        truncate_existing=True,
    )
    assert any(s.table == "http_traffic_logs" and s.pg_rows_after == 1 for s in report.table_stats)

    pg_auth = AuthStore(jwt_secret=AuthStore.generate_jwt_secret(), database_url=pg_test_url)
    pg_state = src_ctx.state_store.__class__(engine=pg_auth.engine)
    try:
        pol = pg_auth.get_tenant_policy("t_mig_w22")
        assert pol.login_captcha_required is True
        assert pol.login_agreement_required is True
        assert pol.password_min_length == 12
        assert pol.password_require_special is True

        res = pg_state.query_http_traffic_logs(tenant_id="t_mig_w22")
        assert res["total"] == 1
        assert res["items"][0]["query_redacted"] == "token=***"
    finally:
        pg_state.close()
        pg_auth.close()
