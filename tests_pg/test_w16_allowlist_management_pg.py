# -*- coding: utf-8 -*-
"""W16 · PostgreSQL 16 实库验收：租户白名单模板建表、CRUD、审计与授权投影。"""
from __future__ import annotations

import json
from pathlib import Path
import secrets
from typing import Any

from fastapi.testclient import TestClient
from sqlalchemy import create_engine, text
import pytest

from backend.app import create_backend_app
from backend.auth_store import AuthStore
from core.audit_models import AuditEventKind
from core.credential_vault import CredentialVault
from core.safety_gate import ApprovalAuthority
from core.settings import AppSettings


def _pw() -> str:
    return f"W16Pg-{secrets.token_urlsafe(12)}"


def _settings(pg_test_url: str, tmp_path: Path) -> AppSettings:
    return AppSettings.from_env(
        {
            "MODEL_ENV": "demo",
            "DATABASE_URL": pg_test_url,
            "AUDIT_FRAMES_DIR": str(tmp_path / "audit_frames"),
            "UPLOAD_DIR": str(tmp_path / "uploads"),
            "DISTILLED_SCRIPTS_DIR": str(tmp_path / "distilled_scripts"),
            "SUSPENDED_TASK_MAX_HOLD_SEC": "30",
        }
    )


def _payload(password: str, profile_id: str = "pg_lan") -> dict[str, Any]:
    return {
        "current_password": password,
        "profile_id": profile_id,
        "name": "PG 局域网白名单",
        "track": "live_demo",
        "valid_days": 30,
        "allowed_hosts": [{"pattern": "127.0.0.1", "ports": [18900], "schemes": ["http"]}],
        "auth_redirect_hosts": [{"pattern": "127.0.0.1", "ports": [18900], "schemes": ["http"]}],
        "path_prefixes": ["/"],
        "grantee_role": "ADMIN",
    }


def test_w16_pg_01_allowlist_profile_crud_and_authorization_projection(
    pg_test_url: str,
    tmp_path: Path,
) -> None:
    settings = _settings(pg_test_url, tmp_path)
    app = create_backend_app(
        settings=settings,
        jwt_secret=AuthStore.generate_jwt_secret(),
        approval_hmac_secret=ApprovalAuthority.generate_hmac_secret(),
        vault_master_key=CredentialVault.generate_master_key(),
        start_background_reaper=False,
    )
    ctx = app.state.backend_ctx
    ctx.auth_store.ensure_tenant("t_pg_w16", name="PG W16")
    pw = _pw()
    ctx.auth_store.create_user(tenant_id="t_pg_w16", username="adm", password=pw, role="ADMIN")
    other_pw = _pw()
    ctx.auth_store.create_user(tenant_id="t_pg_w16", username="usr", password=other_pw, role="USER")

    eng = create_engine(pg_test_url, future=True)
    try:
        with TestClient(app) as client:
            tok = client.post(
                "/api/v1/auth/login",
                json={"tenant_id": "t_pg_w16", "username": "adm", "password": pw},
            ).json()["access_token"]
            hdr = {"Authorization": f"Bearer {tok}"}
            r = client.post("/api/v1/tenant/allowlist/profiles", json=_payload(pw), headers=hdr)
            assert r.status_code == 201, r.text
            created = r.json()
            assert created["source"] == "tenant" and created["tenant_id"] == "t_pg_w16"
            assert created["allowed_hosts"][0]["ports"] == [18900]

            with eng.connect() as conn:
                rows = conn.execute(
                    text(
                        "SELECT tenant_id, profile_id, name, track, enabled, authorization_id, "
                        "valid_until, allowed_hosts_json, auth_redirect_hosts_json, path_prefixes_json "
                        "FROM backend.backend_allowlist_profiles WHERE tenant_id = 't_pg_w16'"
                    )
                ).fetchall()
            assert len(rows) == 1
            assert rows[0][1] == "pg_lan"
            assert rows[0][4] is True
            assert json.loads(rows[0][7])[0]["pattern"] == "127.0.0.1"
            assert json.loads(rows[0][9]) == ["/"]

            # 授权必须经 register_tenant_authorization 同时落 Vault/绑定/投影，可直接注册凭证
            auth = ctx.state_store.get_authorization_for_tenant(created["authorization_id"], tenant_id="t_pg_w16")
            assert auth is not None and auth.allowlist_profile_id == "pg_lan"
            ctx.task_manager.register_tenant_credential(
                tenant_id="t_pg_w16",
                credential_id=f"cred_{secrets.token_hex(6)}",
                display_name="PG W16 凭证",
                allowlist_profile_id="pg_lan",
                authorization_id=created["authorization_id"],
                login_url_pattern="http://127.0.0.1:18900/login",
                username="u",
                password=_pw(),
            )

            events = ctx.chain_store.list_entries()
            created_events = [e for e in events if e.event_kind == AuditEventKind.ALLOWLIST_PROFILE_CREATED]
            assert created_events and created_events[0].task_id == "admin-allowlist:t_pg_w16:pg_lan"

            r_disable = client.post(
                "/api/v1/tenant/allowlist/profiles/pg_lan/disable",
                json={"current_password": pw},
                headers=hdr,
            )
            assert r_disable.status_code == 200
            with eng.connect() as conn:
                enabled = conn.execute(
                    text(
                        "SELECT enabled FROM backend.backend_allowlist_profiles "
                        "WHERE tenant_id = 't_pg_w16' AND profile_id = 'pg_lan'"
                    )
                ).scalar_one()
            assert enabled is False

            # PG 实库下跨租户检查 403
            tok_usr = client.post(
                "/api/v1/auth/login",
                json={"tenant_id": "t_pg_w16", "username": "usr", "password": other_pw},
            ).json()["access_token"]
            assert client.post(
                "/api/v1/allowlist/check",
                json={"profile_id": "pg_lan", "url": "http://127.0.0.1:18900/"},
                headers={"Authorization": f"Bearer {tok_usr}"},
            ).status_code == 403
    finally:
        eng.dispose()
