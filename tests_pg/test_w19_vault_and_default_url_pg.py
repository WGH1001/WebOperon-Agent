# -*- coding: utf-8 -*-
"""W19 · PostgreSQL 16 实库验收：托管账号只写管理、allowlist default_start_url 与 21 表不变性。"""
from __future__ import annotations

from pathlib import Path
import secrets

from fastapi.testclient import TestClient
from sqlalchemy import create_engine, text

from backend.app import create_backend_app
from backend.auth_store import AuthStore
from core.credential_vault import CredentialVault
from core.safety_gate import ApprovalAuthority
from core.settings import AppSettings


def _ephemeral_secret(tag: str) -> str:
    return f"W19Pg-{tag}-{secrets.token_urlsafe(12)}"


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


def test_w19_pg_01_vault_crud_default_start_url_and_21_table_invariant(
    pg_test_url: str,
    tmp_path: Path,
) -> None:
    settings = _settings(pg_test_url, tmp_path)
    jwt_secret = AuthStore.generate_jwt_secret()
    hmac_secret = ApprovalAuthority.generate_hmac_secret()
    vault_key = CredentialVault.generate_master_key()

    app = create_backend_app(
        settings=settings,
        jwt_secret=jwt_secret,
        approval_hmac_secret=hmac_secret,
        vault_master_key=vault_key,
        start_background_reaper=False,
    )
    ctx = app.state.backend_ctx
    ctx.auth_store.ensure_tenant("t_pg_w19", name="PG W19")
    adm_pw = _ephemeral_secret("Adm")
    ctx.auth_store.create_user(tenant_id="t_pg_w19", username="adm", password=adm_pw, role="ADMIN")

    target_u = _ephemeral_secret("TargetU")
    target_p = _ephemeral_secret("TargetP")
    target_p_rot = _ephemeral_secret("TargetPRot")

    eng = create_engine(pg_test_url, future=True)
    try:
        # 1) Keep 24 PG tables invariant + verify new columns exist
        with eng.connect() as conn:
            tables = conn.execute(
                text(
                    "SELECT table_schema || '.' || table_name "
                    "FROM information_schema.tables "
                    "WHERE table_schema IN ('backend', 'audit', 'vault', 'scripts') "
                    "AND table_type = 'BASE TABLE'"
                )
            ).fetchall()
            assert len({r[0] for r in tables}) == 24
            cols = {
                (r[0], r[1], r[2])
                for r in conn.execute(
                    text(
                        "SELECT table_schema, table_name, column_name "
                        "FROM information_schema.columns "
                        "WHERE (table_schema='backend' AND table_name='backend_allowlist_profiles' AND column_name='default_start_url') "
                        "   OR (table_schema='vault' AND table_name='vault_credentials' AND column_name='revoked')"
                    )
                ).fetchall()
            }
            assert ("backend", "backend_allowlist_profiles", "default_start_url") in cols
            assert ("vault", "vault_credentials", "revoked") in cols

        # 2) Exercise create profile with default_start_url + create/rotate/revoke credential in PG16
        with TestClient(app) as client:
            tok = client.post(
                "/api/v1/auth/login",
                json={"tenant_id": "t_pg_w19", "username": "adm", "password": adm_pw},
            ).json()["access_token"]
            hdr = {"Authorization": f"Bearer {tok}"}

            r_prof = client.post(
                "/api/v1/tenant/allowlist/profiles",
                json={
                    "current_password": adm_pw,
                    "profile_id": "pg_site",
                    "name": "PG 站",
                    "track": "live_demo",
                    "valid_days": 30,
                    "allowed_hosts": [{"pattern": "127.0.0.1", "ports": [18900], "schemes": ["http"]}],
                    "auth_redirect_hosts": [],
                    "path_prefixes": ["/"],
                    "default_start_url": "http://127.0.0.1:18900/pg-entry",
                    "grantee_role": "ADMIN",
                },
                headers=hdr,
            )
            assert r_prof.status_code == 201, r_prof.text
            assert r_prof.json()["default_start_url"] == "http://127.0.0.1:18900/pg-entry"

            r_cred = client.post(
                "/api/v1/tenant/vault/credentials",
                json={
                    "current_password": adm_pw,
                    "credential_id": "cred_pg_site",
                    "display_name": "PG 业务账号",
                    "allowlist_profile_id": "pg_site",
                    "login_url_pattern": "/pg-entry",
                    "username": target_u,
                    "password": target_p,
                },
                headers=hdr,
            )
            assert r_cred.status_code == 201, r_cred.text

            r_rot = client.post(
                "/api/v1/tenant/vault/credentials/cred_pg_site/rotate",
                json={"current_password": adm_pw, "password": target_p_rot},
                headers=hdr,
            )
            assert r_rot.status_code == 200, r_rot.text

            r_rev = client.post(
                "/api/v1/tenant/vault/credentials/cred_pg_site/revoke",
                json={"current_password": adm_pw},
                headers=hdr,
            )
            assert r_rev.status_code == 200 and r_rev.json()["revoked"] is True

        # 3) Legacy ALTER idempotency + state survives fresh app restart
        with eng.begin() as conn:
            conn.execute(text("ALTER TABLE backend.backend_allowlist_profiles DROP COLUMN default_start_url"))
            conn.execute(text("ALTER TABLE vault.vault_credentials DROP COLUMN revoked"))

        app2 = create_backend_app(
            settings=settings,
            jwt_secret=jwt_secret,
            approval_hmac_secret=hmac_secret,
            vault_master_key=vault_key,
            start_background_reaper=False,
        )
        with TestClient(app2) as client2:
            tok2 = client2.post(
                "/api/v1/auth/login",
                json={"tenant_id": "t_pg_w19", "username": "adm", "password": adm_pw},
            ).json()["access_token"]
            hdr2 = {"Authorization": f"Bearer {tok2}"}
            profs = client2.get("/api/v1/allowlist/profiles", headers=hdr2).json()
            assert any(p["profile_id"] == "pg_site" and p["default_start_url"] == "" for p in profs)
            creds = client2.get("/api/v1/vault/summary", headers=hdr2).json()["credentials"]
            assert any(c["credential_id"] == "cred_pg_site" and c["authorization_status"] == "ACTIVE" for c in creds)
    finally:
        eng.dispose()
