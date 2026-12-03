# -*- coding: utf-8 -*-
"""W24 · PostgreSQL 16 strict_allowlist_mode 持久化、自由访问模式开关与 24 表架构测试。"""
from __future__ import annotations

import json
from pathlib import Path
import secrets

from fastapi.testclient import TestClient
from sqlalchemy import create_engine, text

from backend.app import create_backend_app
from backend.auth_store import AuthStore
from backend.state_store import AuditPersistenceError, BackendStateStore
from core.audit_chain_store import AuditChainStore
from core.audit_models import AuditEventKind
from core.credential_vault import CredentialVault
from core.domain_allowlist import FREE_BROWSE_PROFILE_ID
from core.safety_gate import ApprovalAuthority
from core.script_store import DistilledScriptStore
from core.settings import AppSettings
from scripts.migrate_sqlite_to_pg import migrate_sqlite_to_pg


def _ephemeral_pw() -> str:
    return f"W24Pg!{secrets.token_urlsafe(8)}aA1@"


def test_w24_pg_strict_allowlist_mode_24_tables_and_migration(pg_test_url: str, tmp_path: Path) -> None:
    app = create_backend_app(
        settings=AppSettings.from_env(
            {
                "MODEL_ENV": "demo",
                "DATABASE_URL": pg_test_url,
                "AUDIT_FRAMES_DIR": str(tmp_path / "pg_frames"),
                "UPLOAD_DIR": str(tmp_path / "pg_uploads"),
                "DISTILLED_SCRIPTS_DIR": str(tmp_path / "pg_scripts"),
            }
        ),
        jwt_secret=AuthStore.generate_jwt_secret(),
        approval_hmac_secret=ApprovalAuthority.generate_hmac_secret(),
        vault_master_key=CredentialVault.generate_master_key(),
        start_background_reaper=False,
    )
    ctx = app.state.backend_ctx
    adm_pw = _ephemeral_pw()
    op_pw = _ephemeral_pw()
    tid = f"t_w24_pg_{secrets.token_hex(4)}"
    ctx.auth_store.ensure_tenant(tid, name="PG自由访问测试")
    ctx.auth_store.create_user(tenant_id=tid, username="adm_pg", password=adm_pw, role="ADMIN")
    ctx.auth_store.create_user(tenant_id=tid, username="op_pg", password=op_pw, role="USER")

    with TestClient(app) as client:
        adm_hdr = {
            "Authorization": "Bearer "
            + client.post(
                "/api/v1/auth/login",
                json={"tenant_id": tid, "username": "adm_pg", "password": adm_pw},
            ).json()["access_token"]
        }
        op_hdr = {
            "Authorization": "Bearer "
            + client.post(
                "/api/v1/auth/login",
                json={"tenant_id": tid, "username": "op_pg", "password": op_pw},
            ).json()["access_token"]
        }

        pol = client.get("/api/v1/tenant/policy", headers=op_hdr)
        assert pol.status_code == 200 and pol.json()["strict_allowlist_mode"] is True

        blocked = client.post(
            "/api/v1/allowlist/check",
            headers=adm_hdr,
            json={"profile_id": FREE_BROWSE_PROFILE_ID, "url": "https://example.com/", "context": "navigation"},
        )
        assert blocked.status_code == 403 and blocked.json()["error_code"] == "FREE_BROWSE_DISABLED"

        # 审计故障回滚不改 PG strict_allowlist_mode
        orig_append = ctx.audit_gateway.append_tenant_event

        def _fail(*_a: object, **_kw: object) -> None:
            raise AuditPersistenceError("pg audit blocked")

        ctx.audit_gateway.append_tenant_event = _fail  # type: ignore[method-assign]
        try:
            r_err = client.patch("/api/v1/tenant/policy", headers=adm_hdr, json={"strict_allowlist_mode": False})
            assert r_err.status_code == 503
        finally:
            ctx.audit_gateway.append_tenant_event = orig_append  # type: ignore[method-assign]
        assert client.get("/api/v1/tenant/policy", headers=adm_hdr).json()["strict_allowlist_mode"] is True

        # 正常开启自由访问并在 PG 持久化
        r_ok = client.patch("/api/v1/tenant/policy", headers=adm_hdr, json={"strict_allowlist_mode": False})
        assert r_ok.status_code == 200 and r_ok.json()["strict_allowlist_mode"] is False
        chk = client.post(
            "/api/v1/allowlist/check",
            headers=adm_hdr,
            json={"profile_id": FREE_BROWSE_PROFILE_ID, "url": "https://example.com/ok", "context": "navigation"},
        )
        assert chk.status_code == 200 and chk.json()["allowed"] is True

        sec_events = [
            ev
            for ev in ctx.chain_store.list_entries()
            if ev.event_kind == AuditEventKind.SECURITY_ALERT
            and json.loads(ev.payload_json).get("reason") == "FREE_BROWSE_DISABLED"
        ]
        assert len(sec_events) >= 1

    # 保持 PG16 为精准 24 张业务表与 strict_allowlist_mode 列存在
    eng = create_engine(pg_test_url, future=True)
    try:
        with eng.connect() as conn:
            tables = {
                f"{r[0]}.{r[1]}"
                for r in conn.execute(
                    text(
                        "SELECT table_schema, table_name "
                        "FROM information_schema.tables "
                        "WHERE table_schema IN ('backend', 'audit', 'vault', 'scripts') "
                        "AND table_type = 'BASE TABLE'"
                    )
                ).fetchall()
            }
            assert len(tables) == 24
            cols = {
                str(r[0])
                for r in conn.execute(
                    text(
                        "SELECT column_name FROM information_schema.columns "
                        "WHERE table_schema = 'backend' AND table_name = 'tenants'"
                    )
                ).fetchall()
            }
            assert "strict_allowlist_mode" in cols
    finally:
        eng.dispose()

    # 验证 SQLite -> PG 迁移保留 strict_allowlist_mode
    src_dir = tmp_path / "src_sqlite"
    src_dir.mkdir(parents=True, exist_ok=True)
    src_mkey = CredentialVault.generate_master_key()
    sqlite_auth = AuthStore(db_path=src_dir / "backend.db", jwt_secret=AuthStore.generate_jwt_secret())
    sqlite_state = BackendStateStore(db_path=src_dir / "backend.db")
    sqlite_audit = AuditChainStore(db_path=src_dir / "audit.db")
    sqlite_vault = CredentialVault(db_path=src_dir / "vault.db", master_key=src_mkey)
    sqlite_scripts = DistilledScriptStore(base_dir=src_dir / "scripts")
    mig_tid = f"t_mig_free_{secrets.token_hex(4)}"
    sqlite_auth.ensure_tenant(mig_tid, name="迁移自由", strict_allowlist_mode=False)
    sqlite_audit.close()
    sqlite_vault.close()
    sqlite_scripts.close()
    _ = sqlite_state

    migrate_sqlite_to_pg(
        sqlite_dir=src_dir,
        database_url=pg_test_url,
        vault_master_key=src_mkey,
        scripts_base_dir=src_dir / "scripts",
    )
    auth_reopen = AuthStore(database_url=pg_test_url, jwt_secret=AuthStore.generate_jwt_secret())
    mig_row = auth_reopen.get_tenant_or_none(mig_tid)
    assert mig_row is not None and mig_row.strict_allowlist_mode is False
