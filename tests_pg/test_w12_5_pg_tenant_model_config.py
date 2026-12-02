# -*- coding: utf-8 -*-
"""W12.5 · PostgreSQL 16 双轨实库专项验收：双 Base 独立建表（17表）、AES 加解密、审计链、三态成本与迁移脚本。"""
from __future__ import annotations

from datetime import UTC, datetime, timedelta
from decimal import Decimal
import json
from pathlib import Path
import socket

from fastapi.testclient import TestClient
import pytest
from sqlalchemy import create_engine, text

from backend.app import create_backend_app
from backend.auth_store import AuthStore
from backend.state_store import BackendStateStore
from core.audit_chain_store import AuditChainStore
from core.audit_models import AuditEventKind
from core.credential_vault import CredentialVault, VaultIntegrityError
from core.settings import AppSettings
from scripts.migrate_sqlite_to_pg import migrate_sqlite_to_pg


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


def test_01_pg_dual_base_independent_creation_and_17_tables(pg_test_url: str) -> None:
    # 1) BackendStateStore 单独先初始化，必须独立建出 task_cost_ledgers（不依赖 AuthStore）
    state = BackendStateStore(database_url=pg_test_url)
    try:
        with state._engine.connect() as conn:
            t_state = {
                r[0]
                for r in conn.execute(
                    text("SELECT table_name FROM information_schema.tables WHERE table_schema = 'backend'")
                ).fetchall()
            }
        assert "task_cost_ledgers" in t_state
        assert "tenant_model_configs" not in t_state
        assert "user_model_configs" not in t_state
    finally:
        state.close()

    # 2) AuthStore 单独初始化，建出 tenant_model_configs 与 user_model_configs
    auth = AuthStore(
        jwt_secret=AuthStore.generate_jwt_secret(),
        database_url=pg_test_url,
        vault_master_key=CredentialVault.generate_master_key(),
    )
    try:
        with auth.engine.connect() as conn:
            t_all = {
                r[0]
                for r in conn.execute(
                    text("SELECT table_name FROM information_schema.tables WHERE table_schema = 'backend'")
                ).fetchall()
            }
        assert {
            "tenants",
            "users",
            "stream_tickets",
            "tenant_model_configs",
            "user_model_configs",
            "task_cost_ledgers",
        }.issubset(t_all)
    finally:
        auth.close()


def test_02_pg_model_config_crud_aes_audit_and_three_state_analytics(
    pg_test_url: str,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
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
        if host_l == "rebind-198.example.com":
            return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("198.18.1.160", eff_port))]
        if host_l.endswith(".example.com"):
            return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("93.184.216.34", eff_port))]
        return real_getaddrinfo(host, port, family, type, proto, flags)  # type: ignore[arg-type]

    monkeypatch.setattr("core.llm_gateway.socket.getaddrinfo", _fake_getaddrinfo)
    settings = _pg_settings(pg_test_url, tmp_path)
    master_key = CredentialVault.generate_master_key()
    app = create_backend_app(
        settings=settings,
        jwt_secret="w12-5-pg-jwt-secret-key-at-least-32-bytes!",
        approval_hmac_secret="w12-5-pg-hmac-secret-key-at-least-32-bytes!",
        vault_master_key=master_key,
        start_background_reaper=False,
    )
    ctx = app.state.backend_ctx
    ctx.auth_store.ensure_tenant("t_pg_a", name="PG租户A")
    ctx.auth_store.create_user(tenant_id="t_pg_a", username="pg_adm", password="Password123!", role="SCRIPT_ADMIN")
    ctx.auth_store.create_user(tenant_id="t_pg_a", username="pg_aud", password="Password123!", role="AUDITOR")
    secret_key = "sk-pg-byok-secret-8765"

    with TestClient(app) as client:
        adm_tok = client.post(
            "/api/v1/auth/login",
            json={"tenant_id": "t_pg_a", "username": "pg_adm", "password": "Password123!"},
        ).json()["access_token"]
        aud_tok = client.post(
            "/api/v1/auth/login",
            json={"tenant_id": "t_pg_a", "username": "pg_aud", "password": "Password123!"},
        ).json()["access_token"]

        # SSRF 私有段 / 回环 / DNS 重绑定 -> 422
        for ssrf_url in (
            "http://198.18.1.160/v1",
            "http://127.0.0.1/v1",
            "https://rebind-198.example.com/v1",
        ):
            r_ssrf = client.put(
                "/api/v1/tenant/model-config",
                headers={"Authorization": f"Bearer {adm_tok}"},
                json={
                    "model_source": "BYOK",
                    "custom_base_url": ssrf_url,
                    "text_model": "pg-llm",
                    "api_key": secret_key,
                },
            )
            assert r_ssrf.status_code == 422, (ssrf_url, r_ssrf.text)

        # 缺 vision_model 开 require_byok_vision -> 422 VISION_BYOK_REQUIRED
        r_bad = client.put(
            "/api/v1/tenant/model-config",
            headers={"Authorization": f"Bearer {adm_tok}"},
            json={
                "model_source": "BYOK",
                "custom_base_url": "https://pg-byok.example.com/v1",
                "text_model": "pg-llm",
                "api_key": secret_key,
                "require_byok_vision": True,
            },
        )
        assert r_bad.status_code == 422
        assert r_bad.json()["error_code"] == "VISION_BYOK_REQUIRED"

        # 完整 BYOK 视觉保存成功
        r_ok = client.put(
            "/api/v1/tenant/model-config",
            headers={"Authorization": f"Bearer {adm_tok}"},
            json={
                "model_source": "BYOK",
                "custom_base_url": "https://pg-byok.example.com/v1",
                "text_model": "pg-llm",
                "vision_model": "pg-vlm",
                "api_key": secret_key,
                "require_byok_vision": True,
                "tenant_price_in_per_1k": "0.0030",
                "tenant_price_out_per_1k": "0.0090",
            },
        )
        assert r_ok.status_code == 200
        assert r_ok.json()["stored"]["api_key_masked"] == "****8765"
        assert ctx.auth_store.decrypt_tenant_model_api_key("t_pg_a") == secret_key

        # 跨租户 AAD 防替换验证
        ctx.auth_store.upsert_tenant_model_config(
            tenant_id="t_pg_b",
            model_source="BYOK",
            custom_base_url="https://pg-byok.example.com/v1",
            api_key="sk-pg-b-0000",
            api_key_action="set",
        )
        eng = create_engine(pg_test_url, future=True)
        try:
            with eng.begin() as conn:
                conn.execute(
                    text(
                        """
                        UPDATE backend.tenant_model_configs AS b
                        SET api_key_ciphertext = a.api_key_ciphertext, api_key_nonce = a.api_key_nonce
                        FROM backend.tenant_model_configs AS a
                        WHERE a.tenant_id = 't_pg_a' AND b.tenant_id = 't_pg_b'
                        """
                    )
                )
        finally:
            eng.dispose()
        with pytest.raises(VaultIntegrityError):
            ctx.auth_store.decrypt_tenant_model_api_key("t_pg_b")

        # 写入 MEASURED / UNMETERED / 无 ledger 三态任务并验证 PG 聚合
        now = datetime(2026, 11, 27, 8, 0, 0, tzinfo=UTC)
        d_m = now - timedelta(days=2)
        d_u = now - timedelta(days=1)
        d_k = now
        for tid, dt, cost in (
            ("pg-t-measured", d_m, Decimal("0.0000")),
            ("pg-t-unmetered", d_u, Decimal("0.0000")),
            ("pg-t-unknown", d_k, Decimal("0.1500")),
        ):
            ctx.state_store.create_task(
                task_id=tid,
                tenant_id="t_pg_a",
                initiator_id="pg_adm",
                initiator_role="SCRIPT_ADMIN",
                profile_id="builtin_range",
                credential_id=None,
                tier="balanced",
                instruction=tid,
                now=dt,
            )
            ctx.state_store.update_task(tid, status="COMPLETED", total_cost_rmb=cost, now=dt)

        ctx.state_store.upsert_task_cost_ledger(
            task_id="pg-t-measured",
            tenant_id="t_pg_a",
            model_source="BYOK",
            has_byok_usage=True,
            tenant_cost_rmb=Decimal("0.3210"),
            tenant_cost_status="MEASURED",
            vision_route_sources=["BYOK"],
            now=d_m,
        )
        ctx.state_store.upsert_task_cost_ledger(
            task_id="pg-t-unmetered",
            tenant_id="t_pg_a",
            model_source="BYOK",
            has_byok_usage=True,
            tenant_cost_rmb=None,
            tenant_cost_status="UNMETERED",
            vision_route_sources=["NONE"],
            now=d_u,
        )

        sum_res = client.get(
            "/api/v1/analytics/summary",
            # W13.4：全租户三态成本由 ADMIN + scope=all 读取；USER 默认 own（见下方负向断言）
            headers={"Authorization": f"Bearer {adm_tok}"},
            params={
                "scope": "all",
                "from": (d_m - timedelta(hours=1)).isoformat(),
                "to": (d_k + timedelta(hours=1)).isoformat(),
            },
        )
        assert sum_res.status_code == 200
        sj = sum_res.json()
        assert sj["platform_cost_rmb"] == "0.1500"
        assert sj["tenant_cost_rmb"] is None
        assert sj["tenant_cost_status"] == "UNKNOWN"
        assert sj["tenant_cost_unmetered_count"] == 1
        assert sj["tenant_cost_unknown_count"] == 1
        assert sj["tenant_cost_source"] is None

        # 审计链有效且可按时间轴查出配置变更事件
        tl = client.get(
            "/api/v1/audit/timeline",
            headers={"Authorization": f"Bearer {adm_tok}"},
            params={"task_id": "model_config:t_pg_a", "scope": "all"},
        )
        assert tl.status_code == 200
        assert tl.json()["chain_verification"]["valid"] is True
        assert len(tl.json()["entries"]) >= 1
        assert secret_key not in tl.text


def test_03_pg_migrate_sqlite_with_w12_5_tables_idempotent(pg_test_url: str, tmp_path: Path) -> None:
    sqlite_root = tmp_path / "sqlite_w12_5"
    master_key = CredentialVault.generate_master_key()
    jwt_secret = AuthStore.generate_jwt_secret()
    now = datetime(2026, 11, 27, 6, 0, 0, tzinfo=UTC)

    auth = AuthStore(
        db_path=sqlite_root / "backend" / "backend.db",
        jwt_secret=jwt_secret,
        vault_master_key=master_key,
    )
    state = BackendStateStore(engine=auth.engine)
    auth.ensure_tenant("t_mig125", name="W12.5迁移租户", now=now)
    auth.upsert_tenant_model_config(
        tenant_id="t_mig125",
        enabled=True,
        model_source="BYOK",
        require_byok_vision=True,
        custom_base_url="https://mig.example.com/v1",
        text_model="mig-text",
        vision_model="mig-vision",
        api_key="sk-mig-secret-4567",
        api_key_action="set",
        default_max_total_tokens=450_000,
        tenant_price_in_per_1k=Decimal("0.0020"),
        tenant_price_out_per_1k=Decimal("0.0050"),
        updated_by="admin1",
        now=now,
    )
    state.create_task(
        task_id="t-mig-125",
        tenant_id="t_mig125",
        initiator_id="u1",
        initiator_role="OPERATOR",
        profile_id="builtin_range",
        credential_id=None,
        tier="balanced",
        instruction="迁移台账",
        now=now,
    )
    state.update_task("t-mig-125", total_tokens=12345, now=now)
    state.upsert_task_cost_ledger(
        task_id="t-mig-125",
        tenant_id="t_mig125",
        model_source="BYOK",
        has_byok_usage=True,
        tenant_cost_rmb=Decimal("0.0420"),
        tenant_cost_status="MEASURED",
        vision_route_sources=["BYOK"],
        now=now,
    )
    state.close()
    auth.close()

    audit = AuditChainStore(db_path=sqlite_root / "audit" / "audit.db")
    audit.append_event(
        task_id="t-mig-125",
        event_kind=AuditEventKind.TASK_STARTED,
        payload={"tenant_id": "t_mig125"},
        created_at=now,
    )
    audit.close()

    rep1 = migrate_sqlite_to_pg(
        sqlite_dir=sqlite_root,
        database_url=pg_test_url,
        dry_run=False,
        vault_master_key=master_key,
    )
    stats_map = {(s.schema, s.table): s for s in rep1.table_stats}
    assert stats_map[("backend", "tenant_model_configs")].pg_rows_after == 1
    assert stats_map[("backend", "task_cost_ledgers")].pg_rows_after == 1

    rep2 = migrate_sqlite_to_pg(
        sqlite_dir=sqlite_root,
        database_url=pg_test_url,
        dry_run=False,
        vault_master_key=master_key,
    )
    assert all(s.inserted_or_planned == 0 for s in rep2.table_stats)

    # 迁移后 PG 端可正常解密保留的 BYOK Key、读取 require_byok_vision 与 W21 新列
    pg_auth = AuthStore(
        jwt_secret=jwt_secret,
        database_url=pg_test_url,
        vault_master_key=master_key,
    )
    pg_state = BackendStateStore(engine=pg_auth.engine)
    try:
        cfg_pg = pg_auth.get_tenant_model_config("t_mig125")
        assert cfg_pg is not None
        assert cfg_pg.require_byok_vision is True
        assert cfg_pg.default_max_total_tokens == 450_000
        assert cfg_pg.api_key_masked == "****4567"
        assert pg_auth.decrypt_tenant_model_api_key("t_mig125") == "sk-mig-secret-4567"
        migrated_task = pg_state.get_task("t-mig-125")
        assert migrated_task is not None
        assert migrated_task.total_tokens == 12345

        from sqlalchemy import text as _text

        with pg_auth.engine.connect() as conn:
            tbl_cnt = int(
                conn.execute(
                    _text(
                        "SELECT COUNT(*) FROM information_schema.tables "
                        "WHERE table_schema IN ('backend', 'audit', 'vault', 'scripts')"
                    )
                ).scalar_one()
            )
        assert tbl_cnt == 22
    finally:
        pg_state.close()
        pg_auth.close()
