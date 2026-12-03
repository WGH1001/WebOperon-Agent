# -*- coding: utf-8 -*-
"""W25 · PostgreSQL 16 回归：操作模板重命名/归档、自由访问私网开关列与迁移校验。"""
from __future__ import annotations

from datetime import UTC, datetime
from decimal import Decimal
from pathlib import Path
import secrets

from fastapi.testclient import TestClient
from sqlalchemy import create_engine, text

from backend.app import create_backend_app
from backend.auth_store import AuthStore
from core.credential_vault import CredentialVault
from core.domain_allowlist import FREE_BROWSE_PROFILE_ID
from core.planner_models import StepTraceRecord
from core.safety_gate import ApprovalAuthority
from core.script_models import TaskSourceTraceRecord
from core.settings import AppSettings
from scripts.migrate_sqlite_to_pg import migrate_sqlite_to_pg


def _pw(tag: str = "Pg") -> str:
    return f"W25{tag}!{secrets.token_urlsafe(8)}aA1@"


def _pg_settings(tmp_path: Path, pg_url: str, **extra: str) -> AppSettings:
    return AppSettings.from_env(
        {
            "MODEL_ENV": "demo",
            "DATABASE_URL": pg_url,
            "AUDIT_FRAMES_DIR": str(tmp_path / "frames"),
            "UPLOAD_DIR": str(tmp_path / "uploads"),
            "DISTILLED_SCRIPTS_DIR": str(tmp_path / "distilled_scripts"),
            **extra,
        }
    )


def _sqlite_settings(tmp_path: Path, **extra: str) -> AppSettings:
    return AppSettings.from_env(
        {
            "MODEL_ENV": "demo",
            "BACKEND_DB_PATH": str(tmp_path / "backend.db"),
            "AUDIT_DB_PATH": str(tmp_path / "audit.db"),
            "VAULT_DB_PATH": str(tmp_path / "vault.db"),
            "AUDIT_FRAMES_DIR": str(tmp_path / "frames"),
            "UPLOAD_DIR": str(tmp_path / "uploads"),
            "DISTILLED_SCRIPTS_DIR": str(tmp_path / "distilled_scripts"),
            **extra,
        }
    )


def _login_hdr(client: TestClient, tenant_id: str, username: str, password: str) -> dict[str, str]:
    resp = client.post(
        "/api/v1/auth/login",
        json={"tenant_id": tenant_id, "username": username, "password": password},
    )
    assert resp.status_code == 200, resp.text
    return {"Authorization": f"Bearer {resp.json()['access_token']}"}


def _seed_trace(ctx, *, tenant_id: str, user_id: str, task_id: str) -> None:
    now_dt = datetime.now(UTC)
    ctx.state_store.create_task(
        task_id=task_id,
        tenant_id=tenant_id,
        initiator_id=user_id,
        initiator_role="USER",
        profile_id="builtin_range",
        credential_id=None,
        tier="balanced",
        instruction="PG 测试模板任务",
        now=now_dt,
    )
    ctx.state_store.update_task(task_id, status="COMPLETED", now=now_dt)
    ctx.script_store.save_task_source_trace(
        TaskSourceTraceRecord(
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
                    action="click",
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
                    target_role="button",
                    target_name="查询",
                    target_testid="query_btn",
                ),
            ),
            created_at_iso=now_dt.isoformat(),
        )
    )


def test_w25_pg_01_script_archive_rename_and_private_ip_policy(pg_test_url: str, tmp_path: Path) -> None:
    app = create_backend_app(
        settings=_pg_settings(tmp_path, pg_test_url, FREE_BROWSE_ALLOW_PRIVATE_IP="true"),
        jwt_secret=AuthStore.generate_jwt_secret(),
        approval_hmac_secret=ApprovalAuthority.generate_hmac_secret(),
        vault_master_key=CredentialVault.generate_master_key(),
        start_background_reaper=False,
    )
    ctx = app.state.backend_ctx

    # 仅校关键列子集，不硬编码总表数
    eng = create_engine(pg_test_url, future=True)
    try:
        with eng.connect() as conn:
            script_cols = {
                r[0]
                for r in conn.execute(
                    text(
                        "SELECT column_name FROM information_schema.columns "
                        "WHERE table_schema = 'scripts' AND table_name = 'script_versions'"
                    )
                )
            }
            tenant_cols = {
                r[0]
                for r in conn.execute(
                    text(
                        "SELECT column_name FROM information_schema.columns "
                        "WHERE table_schema = 'backend' AND table_name = 'tenants'"
                    )
                )
            }
        assert {"archived"}.issubset(script_cols)
        assert {"free_browse_allow_private_ip"}.issubset(tenant_cols)
    finally:
        eng.dispose()

    adm_pw, op_pw = _pw("Adm"), _pw("Op")
    ctx.auth_store.ensure_tenant("t_pg25", name="PG25 租户")
    ctx.auth_store.create_user(
        tenant_id="t_pg25", username="adm", password=adm_pw, role="ADMIN", display_name="管理员"
    )
    op = ctx.auth_store.create_user(
        tenant_id="t_pg25", username="op1", password=op_pw, role="USER", display_name="操作员"
    )
    _seed_trace(ctx, tenant_id="t_pg25", user_id=op.user_id, task_id="tk_pg25")

    with TestClient(app) as client:
        h_adm = _login_hdr(client, "t_pg25", "adm", adm_pw)
        h_op = _login_hdr(client, "t_pg25", "op1", op_pw)

        assert client.post(
            "/api/v1/scripts/distill",
            headers=h_op,
            json={"task_id": "tk_pg25", "script_id": "tpl_pg25", "name": "PG 初始名"},
        ).status_code == 201
        assert client.post(
            "/api/v1/scripts/tpl_pg25/versions/1/approve",
            headers=h_op,
            json={},
        ).status_code == 200

        r_ren = client.patch(
            "/api/v1/scripts/tpl_pg25", headers=h_op, json={"name": "PG 已重命名模板"}
        )
        assert r_ren.status_code == 200 and r_ren.json()["name"] == "PG 已重命名模板"
        assert ctx.script_store.load_version_verified("t_pg25", "tpl_pg25", 1).name == "PG 已重命名模板"

        r_del = client.delete("/api/v1/scripts/tpl_pg25", headers=h_op)
        assert r_del.status_code == 200 and r_del.json()["status"] == "archived"
        assert client.get("/api/v1/scripts", headers=h_op).json() == []
        assert ctx.script_store.get_published_version_verified("t_pg25", "tpl_pg25") is None
        assert ctx.script_store.load_version_verified("t_pg25", "tpl_pg25", 1).status == "PUBLISHED"

        r_run = client.post(
            "/api/v1/tasks",
            headers=h_op,
            data={"instruction": "触发已归档", "profile_id": "builtin_range", "script_id": "tpl_pg25"},
        )
        assert r_run.status_code == 409 and r_run.json()["error_code"] == "SCRIPT_NOT_PUBLISHED"

        # 对账：破坏 PG 投影后由 audit 恢复
        with ctx.script_store._backend.engine.begin() as conn:
            conn.execute(
                text("UPDATE scripts.script_versions SET name = 'BAD', archived = FALSE WHERE script_id = 'tpl_pg25'")
            )
        fixed = ctx.script_store.reconcile_script_states_from_audit(ctx.chain_store)
        assert fixed >= 2
        assert ctx.script_store.is_script_archived("t_pg25", "tpl_pg25") is True
        assert ctx.script_store.load_version_verified("t_pg25", "tpl_pg25", 1).name == "PG 已重命名模板"

        # 自由访问私网三态切换
        pol0 = client.get("/api/v1/tenant/policy", headers=h_adm).json()
        assert pol0["free_browse_allow_private_ip"] is None
        assert pol0["effective_free_browse_allow_private_ip"] is True

        r_off = client.patch(
            "/api/v1/tenant/policy",
            headers=h_adm,
            json={"strict_allowlist_mode": False, "free_browse_allow_private_ip": False},
        )
        assert r_off.status_code == 200 and r_off.json()["effective_free_browse_allow_private_ip"] is False
        assert client.post(
            "/api/v1/allowlist/check",
            headers=h_adm,
            json={"profile_id": FREE_BROWSE_PROFILE_ID, "url": "http://192.168.10.2/admin"},
        ).json()["allowed"] is False


def test_w25_pg_02_sqlite_to_pg_migration_preserves_archive_and_private_ip(
    pg_test_url: str, tmp_path: Path
) -> None:
    sqlite_dir = tmp_path / "sqlite_src"
    sqlite_dir.mkdir(parents=True, exist_ok=True)
    master_key = CredentialVault.generate_master_key()
    src_app = create_backend_app(
        settings=_sqlite_settings(sqlite_dir),
        jwt_secret=AuthStore.generate_jwt_secret(),
        approval_hmac_secret=ApprovalAuthority.generate_hmac_secret(),
        vault_master_key=master_key,
        start_background_reaper=False,
    )
    src_ctx = src_app.state.backend_ctx
    adm_pw = _pw("Mig")
    src_ctx.auth_store.ensure_tenant("t_mig", name="迁移租户")
    adm = src_ctx.auth_store.create_user(
        tenant_id="t_mig", username="adm", password=adm_pw, role="ADMIN", display_name="管理员"
    )
    _seed_trace(src_ctx, tenant_id="t_mig", user_id=adm.user_id, task_id="tk_mig_1")

    with TestClient(src_app) as c_src:
        h = _login_hdr(c_src, "t_mig", "adm", adm_pw)
        assert c_src.post(
            "/api/v1/scripts/distill",
            headers=h,
            json={"task_id": "tk_mig_1", "script_id": "tpl_mig", "name": "迁移前名称"},
        ).status_code == 201
        assert c_src.post("/api/v1/scripts/tpl_mig/versions/1/approve", headers=h, json={}).status_code == 200
        assert c_src.patch("/api/v1/scripts/tpl_mig", headers=h, json={"name": "迁移后名称"}).status_code == 200
        assert c_src.delete("/api/v1/scripts/tpl_mig", headers=h).status_code == 200
        assert c_src.patch(
            "/api/v1/tenant/policy",
            headers=h,
            json={"strict_allowlist_mode": False, "free_browse_allow_private_ip": False},
        ).status_code == 200

    # 释放 SQLite 连接后迁移至 PG16
    src_ctx.script_store.close()
    src_ctx.chain_store.close()
    src_ctx.state_store.close()
    src_ctx.auth_store.close()
    src_ctx.vault.close()

    report = migrate_sqlite_to_pg(
        sqlite_dir=sqlite_dir,
        database_url=pg_test_url,
        vault_master_key=master_key,
        scripts_base_dir=sqlite_dir / "distilled_scripts",
    )
    assert report.scripts_verified >= 1

    dst_app = create_backend_app(
        settings=AppSettings.from_env(
            {
                "MODEL_ENV": "demo",
                "DATABASE_URL": pg_test_url,
                "AUDIT_FRAMES_DIR": str(sqlite_dir / "frames"),
                "UPLOAD_DIR": str(sqlite_dir / "uploads"),
                "DISTILLED_SCRIPTS_DIR": str(sqlite_dir / "distilled_scripts"),
            }
        ),
        jwt_secret=AuthStore.generate_jwt_secret(),
        approval_hmac_secret=ApprovalAuthority.generate_hmac_secret(),
        vault_master_key=master_key,
        start_background_reaper=False,
    )
    dst_ctx = dst_app.state.backend_ctx
    assert dst_ctx.script_store.is_script_archived("t_mig", "tpl_mig") is True
    assert dst_ctx.script_store.get_published_version_verified("t_mig", "tpl_mig") is None
    assert dst_ctx.script_store.load_version_verified("t_mig", "tpl_mig", 1).name == "迁移后名称"
    pol = dst_ctx.auth_store.get_tenant_policy("t_mig")
    assert pol.free_browse_allow_private_ip is False
