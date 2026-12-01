# -*- coding: utf-8 -*-
"""W13.5 · PostgreSQL 16 实库验收：21 表、allow_user_byok 幂等补列、个人配置隔离与 SQLite->PG 迁移。"""
from __future__ import annotations

from datetime import UTC, datetime
from decimal import Decimal
from pathlib import Path
import secrets
import socket

from fastapi.testclient import TestClient
import pytest
from sqlalchemy import create_engine, text

from backend.app import create_backend_app
from backend.auth_store import AuthStore
from backend.state_store import BackendStateStore
from core.credential_vault import CredentialVault, VaultIntegrityError
from core.settings import AppSettings
from scripts.migrate_sqlite_to_pg import migrate_sqlite_to_pg


def _rand_pw() -> str:
    return f"PgPw-{secrets.token_urlsafe(12)}"


def _rand_key() -> str:
    return f"sk-pg-{secrets.token_urlsafe(18)}"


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


def test_01_pg_idempotent_add_column_allow_user_byok_and_user_model_configs(pg_test_url: str) -> None:
    """PG16：已有 backend.tenants 删除 allow_user_byok 列后，重连 AuthStore 通过 ADD COLUMN IF NOT EXISTS 幂等补列默认 TRUE 且不丢旧数据。"""
    jwt_secret = AuthStore.generate_jwt_secret()
    master_key = CredentialVault.generate_master_key()

    a1 = AuthStore(database_url=pg_test_url, jwt_secret=jwt_secret, vault_master_key=master_key)
    a1.ensure_tenant("t_pg_old", name="PG旧租户", strict_admin_approval=True)
    a1.close()

    eng = create_engine(pg_test_url, future=True)
    try:
        with eng.begin() as conn:
            conn.execute(text("ALTER TABLE backend.tenants DROP COLUMN IF EXISTS allow_user_byok"))
    finally:
        eng.dispose()

    a2 = AuthStore(database_url=pg_test_url, jwt_secret=jwt_secret, vault_master_key=master_key)
    try:
        pol = a2.get_tenant_policy("t_pg_old")
        assert pol.strict_admin_approval is True
        assert pol.allow_user_byok is True
        a2.update_tenant_policy("t_pg_old", allow_user_byok=False)
        assert a2.get_tenant_policy("t_pg_old").allow_user_byok is False
    finally:
        a2.close()


def test_02_pg_user_model_config_crud_aad_isolation_and_allow_user_byok(
    pg_test_url: str,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """PG16 实库端到端：个人配置 CRUD、独立 AAD 防跨用户替换、管理员跨租户 404、凭据原子组 400 与 allow_user_byok 开关。"""
    _patch_dns(monkeypatch)
    settings = _pg_settings(pg_test_url, tmp_path)
    app = create_backend_app(
        settings=settings,
        jwt_secret=AuthStore.generate_jwt_secret(),
        approval_hmac_secret=AuthStore.generate_jwt_secret(),
        vault_master_key=CredentialVault.generate_master_key(),
        start_background_reaper=False,
    )
    ctx = app.state.backend_ctx
    ctx.auth_store.ensure_tenant("t_pg_1", name="PG租户1")
    ctx.auth_store.ensure_tenant("t_pg_2", name="PG租户2")
    pw_adm = _rand_pw()
    pw_u1 = _rand_pw()
    pw_u2 = _rand_pw()
    pw_b1 = _rand_pw()
    ctx.auth_store.create_user(tenant_id="t_pg_1", username="adm1", password=pw_adm, role="ADMIN")
    u1 = ctx.auth_store.create_user(tenant_id="t_pg_1", username="u1", password=pw_u1, role="USER")
    u2 = ctx.auth_store.create_user(tenant_id="t_pg_1", username="u2", password=pw_u2, role="USER")
    ub = ctx.auth_store.create_user(tenant_id="t_pg_2", username="ub", password=pw_b1, role="USER")

    t_key = _rand_key()
    u1_key = _rand_key()
    u2_key = _rand_key()

    with TestClient(app) as client:
        tok_adm = client.post(
            "/api/v1/auth/login",
            json={"tenant_id": "t_pg_1", "username": "adm1", "password": pw_adm},
        ).json()["access_token"]
        tok_u1 = client.post(
            "/api/v1/auth/login",
            json={"tenant_id": "t_pg_1", "username": "u1", "password": pw_u1},
        ).json()["access_token"]
        tok_u2 = client.post(
            "/api/v1/auth/login",
            json={"tenant_id": "t_pg_1", "username": "u2", "password": pw_u2},
        ).json()["access_token"]

        hdr_adm = {"Authorization": f"Bearer {tok_adm}"}
        hdr_u1 = {"Authorization": f"Bearer {tok_u1}"}
        hdr_u2 = {"Authorization": f"Bearer {tok_u2}"}

        # 租户全局 BYOK
        assert (
            client.put(
                "/api/v1/tenant/model-config",
                headers=hdr_adm,
                json={
                    "enabled": True,
                    "model_source": "BYOK",
                    "custom_base_url": "https://pg-tenant.example.com/v1",
                    "api_key": t_key,
                    "text_model": "pg-tenant-llm",
                },
            ).status_code
            == 200
        )

        # 凭据原子组：用户填 URL 不填 Key -> 400
        assert (
            client.put(
                "/api/v1/user/model-config",
                headers=hdr_u1,
                json={
                    "enabled": True,
                    "model_source": "BYOK",
                    "custom_base_url": "https://pg-u1.example.com/v1",
                    "text_model": "pg-u1-llm",
                },
            ).status_code
            == 400
        )

        # u1 与 u2 保存各自个人 BYOK
        r1 = client.put(
            "/api/v1/user/model-config",
            headers=hdr_u1,
            json={
                "enabled": True,
                "model_source": "BYOK",
                "custom_base_url": "https://pg-u1.example.com/v1",
                "api_key": u1_key,
                "text_model": "pg-u1-llm",
            },
        )
        assert r1.status_code == 200
        assert u1_key not in r1.text

        r2 = client.put(
            "/api/v1/user/model-config",
            headers=hdr_u2,
            json={
                "enabled": True,
                "model_source": "BYOK",
                "custom_base_url": "https://pg-u2.example.com/v1",
                "api_key": u2_key,
                "text_model": "pg-u2-llm",
            },
        )
        assert r2.status_code == 200

        # 管理员跨租户 user_id -> 404
        assert client.get(f"/api/v1/tenant/user-model-configs/{ub.user_id}", headers=hdr_adm).status_code == 404

        # PG 实库跨用户密文替换 -> AAD 校验抛 VaultIntegrityError
        eng = create_engine(pg_test_url, future=True)
        try:
            with eng.begin() as conn:
                conn.execute(
                    text(
                        """
                        UPDATE backend.user_model_configs AS dst
                        SET api_key_ciphertext = src.api_key_ciphertext, api_key_nonce = src.api_key_nonce
                        FROM backend.user_model_configs AS src
                        WHERE src.tenant_id = 't_pg_1' AND src.user_id = :src_uid
                          AND dst.tenant_id = 't_pg_1' AND dst.user_id = :dst_uid
                        """
                    ),
                    {"src_uid": u1.user_id, "dst_uid": u2.user_id},
                )
        finally:
            eng.dispose()
        with pytest.raises(VaultIntegrityError):
            ctx.auth_store.decrypt_user_model_api_key("t_pg_1", u2.user_id)

        # 关闭 allow_user_byok -> u1 写 403、读回落租户默认、删 200
        assert client.patch("/api/v1/tenant/policy", headers=hdr_adm, json={"allow_user_byok": False}).status_code == 200
        assert (
            client.put(
                "/api/v1/user/model-config",
                headers=hdr_u1,
                json={"enabled": True, "model_source": "CATALOG"},
            ).status_code
            == 403
        )
        g1 = client.get("/api/v1/user/model-config", headers=hdr_u1).json()
        assert g1["user_byok_blocked"] is True
        assert g1["effective"]["text_model"] == "pg-tenant-llm"
        assert client.delete("/api/v1/user/model-config", headers=hdr_u1).status_code == 200
        assert ctx.auth_store.get_user_model_config("t_pg_1", u1.user_id) is None


def test_03_pg_sqlite_migration_with_user_model_configs_and_allow_user_byok_idempotent(
    pg_test_url: str,
    tmp_path: Path,
) -> None:
    """SQLite -> PG16 迁移：tenants.allow_user_byok 与 backend.user_model_configs（含独立 AAD 密文）无损迁移且重跑幂等。"""
    sqlite_root = tmp_path / "sqlite_w13_5"
    master_key = CredentialVault.generate_master_key()
    jwt_secret = AuthStore.generate_jwt_secret()
    u_key = _rand_key()
    now = datetime(2026, 11, 30, 6, 0, 0, tzinfo=UTC)

    auth = AuthStore(
        db_path=sqlite_root / "backend" / "backend.db",
        jwt_secret=jwt_secret,
        vault_master_key=master_key,
    )
    state = BackendStateStore(engine=auth.engine)
    try:
        auth.ensure_tenant("t_mig135", name="W13.5迁移租户", allow_user_byok=False, now=now)
        u = auth.create_user(
            tenant_id="t_mig135",
            username="mig_u1",
            password=_rand_pw(),
            role="USER",
            now=now,
        )
        auth.upsert_user_model_config(
            tenant_id="t_mig135",
            user_id=u.user_id,
            enabled=True,
            model_source="BYOK",
            custom_base_url="https://mig-user.example.com/v1",
            text_model="mig-user-llm",
            vision_model="mig-user-vlm",
            require_byok_vision=True,
            api_key=u_key,
            api_key_action="set",
            tenant_price_in_per_1k=Decimal("0.0025"),
            tenant_price_out_per_1k=Decimal("0.0075"),
            updated_by="adm_mig",
            now=now,
        )
        mig_uid = u.user_id
    finally:
        state.close()
        auth.close()

    rep1 = migrate_sqlite_to_pg(
        sqlite_dir=sqlite_root,
        database_url=pg_test_url,
        truncate_existing=True,
    )
    stat_umc = next(s for s in rep1.table_stats if s.table == "user_model_configs")
    assert stat_umc.inserted_or_planned == 1
    assert stat_umc.pg_rows_after == 1

    # 幂等重跑
    rep2 = migrate_sqlite_to_pg(
        sqlite_dir=sqlite_root,
        database_url=pg_test_url,
        truncate_existing=False,
    )
    stat_umc2 = next(s for s in rep2.table_stats if s.table == "user_model_configs")
    assert stat_umc2.inserted_or_planned == 0
    assert stat_umc2.pg_rows_after == 1

    # 验证迁移到 PG16 后 allow_user_byok=False 保留，且个人密文可用原 tenant_id + user_id AAD 正确解密
    pg_auth = AuthStore(
        database_url=pg_test_url,
        jwt_secret=jwt_secret,
        vault_master_key=master_key,
    )
    try:
        assert pg_auth.get_tenant_policy("t_mig135").allow_user_byok is False
        assert pg_auth.decrypt_user_model_api_key("t_mig135", mig_uid) == u_key
        row = pg_auth.get_user_model_config("t_mig135", mig_uid)
        assert row is not None
        assert row.text_model == "mig-user-llm"
        assert row.tenant_price_in_per_1k == "0.0025"
    finally:
        pg_auth.close()
