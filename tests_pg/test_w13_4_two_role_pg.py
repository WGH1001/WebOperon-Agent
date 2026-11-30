# -*- coding: utf-8 -*-
"""W13.4 · PostgreSQL 16 实库两角色迁移专项回归。

覆盖卡 §6.1/§7.2 在 PG 上的要求：四角色 -> USER/ADMIN 迁移、tenants.strict_admin_approval 幂等加列、
scripts.script_versions.created_by_user_id 加列与回填、旧角色 claim JWT 兼容、业务表角色列迁移（审计链不回写）。
"""
from __future__ import annotations

import base64
from datetime import UTC, datetime, timedelta
import secrets
import hashlib
import hmac
import json
from sqlalchemy import create_engine, inspect, text

from backend.auth_store import AuthStore
from backend.models import normalize_role
from backend.state_store import BackendStateStore
from core.credential_vault import CredentialVault
from core.settings import AppSettings
from core.script_store import DistilledScriptStore

PG_JWT_SECRET = AuthStore.generate_jwt_secret()  # 32 字节，运行期生成，源码零密钥字面量
PG_MASTER_KEY = CredentialVault.generate_master_key()  # 运行期生成，源码零密钥字面量
PG_USER_PW = secrets.token_urlsafe(18)  # 运行期生成的一次性测试口令


def _auth(pg_test_url: str) -> AuthStore:
    return AuthStore(database_url=pg_test_url, jwt_secret=PG_JWT_SECRET, vault_master_key=PG_MASTER_KEY)


def _script_store(pg_test_url: str) -> DistilledScriptStore:
    cfg = AppSettings.from_env({"DATABASE_URL": pg_test_url})
    return DistilledScriptStore(settings=cfg)


def _login(client, tenant_id: str, username: str, password: str) -> str:
    resp = client.post(
        "/api/v1/auth/login",
        json={"tenant_id": tenant_id, "username": username, "password": password},
    )
    assert resp.status_code == 200, resp.text
    return resp.json()["access_token"]


def test_w13_4_pg_01_strict_admin_approval_column_added_idempotently(pg_test_url: str) -> None:
    """既有 tenants 表缺列时，启动迁移用 ADD COLUMN IF NOT EXISTS 幂等补列，且重复启动不报错。"""
    auth = _auth(pg_test_url)
    eng = create_engine(pg_test_url, future=True)
    try:
        auth.ensure_tenant("t_pg_col")
        # 人为删列，模拟 W13.4 之前建的库
        with eng.begin() as conn:
            conn.execute(text("ALTER TABLE backend.tenants DROP COLUMN strict_admin_approval"))
        insp = inspect(eng)
        assert "strict_admin_approval" not in {c["name"] for c in insp.get_columns("tenants", schema="backend")}

        # 两次启动均幂等补列
        for _ in range(2):
            again = _auth(pg_test_url)
            again.close()
        insp = inspect(eng)
        assert "strict_admin_approval" in {c["name"] for c in insp.get_columns("tenants", schema="backend")}
        with eng.connect() as conn:
            row = conn.execute(
                text("SELECT strict_admin_approval FROM backend.tenants WHERE tenant_id = 't_pg_col'")
            ).scalar()
        assert row is False
        # 默认关闭严格模式；ADMIN 可开启并持久化
        assert auth.get_tenant_policy("t_pg_col").strict_admin_approval is False
        auth.update_tenant_policy("t_pg_col", strict_admin_approval=True)
        assert auth.get_tenant_policy("t_pg_col").strict_admin_approval is True
        reopened = _auth(pg_test_url)
        try:
            assert reopened.get_tenant_policy("t_pg_col").strict_admin_approval is True  # 重启后不丢
        finally:
            reopened.close()
    finally:
        eng.dispose()
        auth.close()


def test_w13_4_pg_02_legacy_user_roles_migrate_on_startup(pg_test_url: str) -> None:
    auth = _auth(pg_test_url)
    try:
        for uname, role in (("lo", "OPERATOR"), ("la", "APPROVER"), ("lu", "AUDITOR"), ("ls", "SCRIPT_ADMIN")):
            auth.create_user(tenant_id="t_pg_role", username=uname, password=PG_USER_PW, role=role)
        # 写回旧角色，模拟旧库
        eng = create_engine(pg_test_url, future=True)
        try:
            with eng.begin() as conn:
                conn.execute(
                    text(
                        """
                        UPDATE backend.users SET role = CASE username
                            WHEN 'lo' THEN 'OPERATOR' WHEN 'la' THEN 'APPROVER'
                            WHEN 'lu' THEN 'AUDITOR' WHEN 'ls' THEN 'SCRIPT_ADMIN' END
                        WHERE tenant_id = 't_pg_role'
                        """
                    )
                )
            # BackendStateStore 启动时同样迁移业务表角色列
            BackendStateStore(database_url=pg_test_url).close()
            again = _auth(pg_test_url)
            try:
                rows = {u.username: u.role for u in again.list_users("t_pg_role")}
            finally:
                again.close()
            assert rows == {"lo": "USER", "la": "USER", "lu": "USER", "ls": "ADMIN"}
            with eng.connect() as conn:
                # 角色列长度与约束未被破坏
                assert conn.execute(text("SELECT COUNT(*) FROM backend.users WHERE tenant_id = 't_pg_role'")).scalar() == 4
        finally:
            eng.dispose()
    finally:
        auth.close()


def test_w13_4_pg_03_script_versions_owner_column_and_backfill(pg_test_url: str) -> None:
    """scripts.script_versions 增加 created_by_user_id；按 source_task_id -> initiator_id 回填。"""
    state = BackendStateStore(database_url=pg_test_url)
    scripts = _script_store(pg_test_url)
    eng = create_engine(pg_test_url, future=True)
    try:
        state.create_task(
            task_id="tk_pg_src",
            tenant_id="t_pg_script",
            initiator_id="usr_owner_pg",
            initiator_role="USER",
            profile_id="builtin_range",
            credential_id=None,
            tier="balanced",
            instruction="pg script backfill",
        )
        # 直接在 PG 里插入一条无归属的历史剧本行，模拟 W13.4 之前的库
        with eng.begin() as conn:
            conn.execute(
                text(
                    """
                    INSERT INTO scripts.script_versions
                        (tenant_id, script_id, name, profile_id, version, status, parent_version,
                         source_task_id, last_seen_task_id, occurrence_count, allow_business_vault_fields,
                         content_sha256, file_sha256, file_rel_path, created_at_iso, updated_at_iso)
                    VALUES
                        ('t_pg_script', 'sc_pg_legacy', '历史剧本', 'builtin_range', 1, 'DRAFT', NULL,
                         'tk_pg_src', 'tk_pg_src', 1, FALSE,
                         :content_sha, 'file_sha_pg', 'distilled/x.json', NOW(), NOW())
                    """
                ),
                {"content_sha": "a" * 64},
            )
        insp = inspect(eng)
        cols = {c["name"] for c in insp.get_columns("script_versions", schema="scripts")}
        assert "created_by_user_id" in cols  # create_all / ADD COLUMN IF NOT EXISTS 已补列

        assert scripts.get_script_owner("t_pg_script", "sc_pg_legacy") is None  # 回填前无归属

        # 回填：source_task_id -> initiator_id
        fixed = scripts.backfill_script_owners_from_tasks({"tk_pg_src": "usr_owner_pg"})
        assert fixed == 1
        assert scripts.get_script_owner("t_pg_script", "sc_pg_legacy") == "usr_owner_pg"
        # 幂等
        assert scripts.backfill_script_owners_from_tasks({"tk_pg_src": "usr_owner_pg"}) == 0
    finally:
        eng.dispose()
        scripts.close()
        state.close()


def test_w13_4_pg_04_state_table_role_columns_migrate_and_chain_not_rewritten(pg_test_url: str) -> None:
    """backend_tasks / backend_approvals / batch_jobs / backend_authorizations 的角色列在启动时迁移；审计链不回写。"""
    auth = _auth(pg_test_url)
    state = BackendStateStore(engine=auth.engine)
    try:
        state.create_task(
            task_id="tk_pg_roles",
            tenant_id="t_pg_roles",
            initiator_id="usr_r",
            initiator_role="OPERATOR",  # 直写旧角色（state_store.create_task 不规范化）
            profile_id="builtin_range",
            credential_id=None,
            tier="balanced",
            instruction="roles",
        )
        eng = create_engine(pg_test_url, future=True)
        try:
            with eng.begin() as conn:
                conn.execute(
                    text("UPDATE backend.backend_tasks SET initiator_role = 'APPROVER' WHERE task_id = 'tk_pg_roles'")
                )
            state._migrate_legacy_roles()
            with eng.connect() as conn:
                got = conn.execute(
                    text("SELECT initiator_role FROM backend.backend_tasks WHERE task_id = 'tk_pg_roles'")
                ).scalar()
            assert got == "USER"

            # 审计链 append-only：旧版本写入的历史事件 actor_role 保留原值，迁移不回写，链仍有效
            from core.audit_chain_store import AuditChainStore
            from core.audit_models import AuditEventKind

            chain = AuditChainStore(database_url=pg_test_url)
            try:
                chain.append_event(
                    task_id="tk_pg_roles",
                    step_index=0,
                    actor_role="OPERATOR",  # 旧版本服务写入的历史事件
                    actor_id="usr_r",
                    event_kind=AuditEventKind.ACTION_EXECUTED,
                    payload={"tenant_id": "t_pg_roles", "action": "click"},
                )
                state._migrate_legacy_roles()  # 再次迁移不得触碰审计链
                assert chain.verify_chain().valid is True
                with eng.connect() as conn:
                    stored_role = conn.execute(
                        text("SELECT actor_role FROM audit.audit_chain_entries WHERE task_id = 'tk_pg_roles' ORDER BY seq LIMIT 1")
                    ).scalar()
                assert stored_role == "OPERATOR"
            finally:
                chain.close()
        finally:
            eng.dispose()
    finally:
        state.close()
        auth.close()


def test_w13_4_pg_05_old_role_jwt_claim_accepted_and_new_tokens_two_role(pg_test_url: str) -> None:
    from fastapi.testclient import TestClient

    from backend.app import create_backend_app
    from core.credential_vault import CredentialVault

    cfg = AppSettings.from_env(
        {
            "DATABASE_URL": pg_test_url,
            "MODEL_ENV": "demo",
            "BROWSER_POOL_MAX_SESSIONS": "1",
            "BROWSER_HEADLESS": "1",
        }
    )
    app = create_backend_app(
        settings=cfg,
        jwt_secret=PG_JWT_SECRET,
        approval_hmac_secret=CredentialVault.generate_master_key(),
        vault_master_key=PG_MASTER_KEY,
        start_background_reaper=False,
    )
    with TestClient(app) as client:
        ctx = app.state.backend_ctx
        u = ctx.auth_store.create_user(tenant_id="t_pg_jwt", username="pg_u", password=PG_USER_PW, role="USER")
        real_tok, _ = ctx.auth_store.issue_access_token(u)
        header_b64 = real_tok.split(".")[0]

        def _b64(raw: bytes) -> str:
            return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")

        now_dt = datetime.now(UTC)
        payload = {
            "sub": u.user_id,
            "username": u.username,
            "tenant_id": "t_pg_jwt",
            "role": "OPERATOR",
            "iat": int(now_dt.timestamp()),
            "exp": int((now_dt + timedelta(hours=1)).timestamp()),
            "jti": "jti_pg_legacy_role",
        }
        signing_input = f"{header_b64}.{_b64(json.dumps(payload, separators=(',', ':'), ensure_ascii=False).encode('utf-8'))}"
        sig = hmac.new(ctx.auth_store._jwt_key, signing_input.encode("ascii"), hashlib.sha256).digest()
        legacy_tok = f"{signing_input}.{_b64(sig)}"

        me = client.get("/api/v1/auth/me", headers={"Authorization": f"Bearer {legacy_tok}"})
        assert me.status_code == 200 and me.json()["role"] == "USER"
        fresh = _login(client, "t_pg_jwt", "pg_u", PG_USER_PW)
        fresh_payload = json.loads(base64.urlsafe_b64decode(fresh.split(".")[1] + "==").decode("utf-8"))
        assert fresh_payload["role"] == "USER"
        assert normalize_role(fresh_payload["role"]) == "USER"
