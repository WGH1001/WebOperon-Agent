# -*- coding: utf-8 -*-
"""W09 后端增量端点契约与离线自动化测试：GET /api/v1/tasks/credential-options。"""
from __future__ import annotations

from datetime import UTC, datetime, timedelta
from pathlib import Path
import secrets

from fastapi.testclient import TestClient

from backend.app import BackendContext, create_backend_app
from core.settings import AppSettings


def _make_settings(tmp_path: Path) -> AppSettings:
    return AppSettings.from_env(
        {
            "MODEL_ENV": "demo",
            "BROWSER_POOL_MAX_SESSIONS": "1",
            "BROWSER_HEADLESS": "1",
            "VAULT_DB_PATH": str(tmp_path / "vault.db"),
            "AUDIT_DB_PATH": str(tmp_path / "audit.db"),
            "AUDIT_FRAMES_DIR": str(tmp_path / "audit_frames"),
            "BACKEND_DB_PATH": str(tmp_path / "backend.db"),
            "UPLOAD_DIR": str(tmp_path / "uploads"),
            "STREAM_TICKET_TTL_SEC": "60",
            "LIVE_STREAM_INTERVAL_MS": "500",
            "SUSPENDED_TASK_MAX_HOLD_SEC": "30",
        }
    )


def _seed_users(ctx: BackendContext, tenant_id: str, prefix: str = "") -> dict[str, str]:
    """W13.4 两角色模型下建四个账号（op/apr/aud 均为 USER，admin 为 ADMIN），密码按用户名键返回。"""
    ctx.auth_store.ensure_tenant(tenant_id, name=f"租户-{tenant_id}")
    passwords: dict[str, str] = {}
    for role, uname in (
        ("USER", f"{prefix}op1"),
        ("USER", f"{prefix}apr1"),
        ("ADMIN", f"{prefix}admin"),
        ("USER", f"{prefix}aud"),
    ):
        pw = f"Pass_{uname}_2026!"
        ctx.auth_store.create_user(
            tenant_id=tenant_id,
            username=uname,
            password=pw,
            role=role,
            display_name=f"{tenant_id}-{role}",
        )
        passwords[uname] = pw
    return passwords


def _login(client: TestClient, tenant_id: str, username: str, password: str) -> str:
    resp = client.post(
        "/api/v1/auth/login",
        json={"tenant_id": tenant_id, "username": username, "password": password},
    )
    assert resp.status_code == 200, resp.text
    return resp.json()["access_token"]


def _build_test_app(tmp_path: Path):
    cfg = _make_settings(tmp_path)
    app = create_backend_app(
        settings=cfg,
        jwt_secret="w09-jwt-secret-" + secrets.token_hex(24),
        approval_hmac_secret="w09-hmac-secret-" + secrets.token_hex(24),
        vault_master_key=secrets.token_bytes(32),
        start_background_reaper=False,
    )
    return app


def test_credential_options_returns_strict_minimal_fields_without_secrets(tmp_path: Path) -> None:
    app = _build_test_app(tmp_path)
    with TestClient(app) as client:
        ctx: BackendContext = app.state.backend_ctx
        pw_a = _seed_users(ctx, "tenant_a")
        now = datetime.now(UTC)

        ctx.task_manager.register_tenant_authorization(
            tenant_id="tenant_a",
            authorization_id="auth_a_active",
            grantor_name="财务总监",
            grantee_role="OPERATOR",
            allowlist_profile_id="builtin_range",
            allowed_actions=["login", "declare"],
            valid_from=now - timedelta(hours=1),
            valid_until=now + timedelta(days=30),
            now=now,
        )
        ctx.task_manager.register_tenant_credential(
            tenant_id="tenant_a",
            credential_id="cred_a_range",
            display_name="内置靶场操作账号A",
            allowlist_profile_id="builtin_range",
            authorization_id="auth_a_active",
            login_url_pattern="http://127.0.0.1/*",
            username="secret_op_user_plaintext",
            password="Secret_Op_Password_999!",
            extra_fields={"pin": "889900"},
            allowed_roles=["OPERATOR"],
            actor_role="SCRIPT_ADMIN",
        )
        ctx.task_manager.register_tenant_credential(
            tenant_id="tenant_a",
            credential_id="cred_a_admin_only",
            display_name="仅管理员维护凭证",
            allowlist_profile_id="builtin_range",
            authorization_id="auth_a_active",
            login_url_pattern="http://127.0.0.1/*",
            username="admin_only_plaintext",
            password="Admin_Only_Password!",
            allowed_roles=["SCRIPT_ADMIN"],
            actor_role="SCRIPT_ADMIN",
        )

        token_op = _login(client, "tenant_a", "op1", pw_a["op1"])
        resp = client.get(
            "/api/v1/tasks/credential-options",
            headers={"Authorization": f"Bearer {token_op}"},
        )
        assert resp.status_code == 200, resp.text
        body = resp.json()
        assert len(body) == 1
        item = body[0]
        assert set(item.keys()) == {"credential_id", "display_name", "allowlist_profile_id", "status"}
        assert item == {
            "credential_id": "cred_a_range",
            "display_name": "内置靶场操作账号A",
            "allowlist_profile_id": "builtin_range",
            "status": "active",
        }
        raw_text = resp.text
        assert "secret_op_user_plaintext" not in raw_text
        assert "Secret_Op_Password_999!" not in raw_text
        assert "{{vault." not in raw_text
        assert "placeholders" not in raw_text
        assert "field_names" not in raw_text


def test_credential_options_cross_tenant_isolation(tmp_path: Path) -> None:
    app = _build_test_app(tmp_path)
    with TestClient(app) as client:
        ctx: BackendContext = app.state.backend_ctx
        pw_a = _seed_users(ctx, "tenant_a", prefix="a_")
        pw_b = _seed_users(ctx, "tenant_b", prefix="b_")
        now = datetime.now(UTC)

        for tid, aid, cid, cname in (
            ("tenant_a", "auth_a_01", "cred_a_01", "租户A凭证"),
            ("tenant_b", "auth_b_01", "cred_b_01", "租户B机密凭证"),
        ):
            ctx.task_manager.register_tenant_authorization(
                tenant_id=tid,
                authorization_id=aid,
                grantor_name="授权人",
                grantee_role="OPERATOR",
                allowlist_profile_id="builtin_range",
                valid_from=now - timedelta(hours=1),
                valid_until=now + timedelta(days=10),
                now=now,
            )
            ctx.task_manager.register_tenant_credential(
                tenant_id=tid,
                credential_id=cid,
                display_name=cname,
                allowlist_profile_id="builtin_range",
                authorization_id=aid,
                login_url_pattern="http://127.0.0.1/*",
                username=f"u_{tid}",
                password=f"P_{tid}_123456",
                allowed_roles=["OPERATOR"],
                actor_role="SCRIPT_ADMIN",
            )

        tok_a = _login(client, "tenant_a", "a_op1", pw_a["a_op1"])
        tok_b = _login(client, "tenant_b", "b_op1", pw_b["b_op1"])

        res_a = client.get("/api/v1/tasks/credential-options", headers={"Authorization": f"Bearer {tok_a}"})
        res_b = client.get("/api/v1/tasks/credential-options", headers={"Authorization": f"Bearer {tok_b}"})
        assert res_a.status_code == 200
        assert res_b.status_code == 200
        assert [x["credential_id"] for x in res_a.json()] == ["cred_a_01"]
        assert [x["credential_id"] for x in res_b.json()] == ["cred_b_01"]


def test_credential_options_excludes_revoked_and_expired_authorizations(tmp_path: Path) -> None:
    app = _build_test_app(tmp_path)
    with TestClient(app) as client:
        ctx: BackendContext = app.state.backend_ctx
        pw_a = _seed_users(ctx, "tenant_a")
        now = datetime.now(UTC)

        ctx.task_manager.register_tenant_authorization(
            tenant_id="tenant_a",
            authorization_id="auth_valid",
            grantor_name="有效授权人",
            grantee_role="OPERATOR",
            allowlist_profile_id="builtin_range",
            valid_from=now - timedelta(hours=2),
            valid_until=now + timedelta(days=5),
            now=now,
        )
        ctx.task_manager.register_tenant_authorization(
            tenant_id="tenant_a",
            authorization_id="auth_revoked",
            grantor_name="吊销授权人",
            grantee_role="OPERATOR",
            allowlist_profile_id="builtin_range",
            valid_from=now - timedelta(hours=2),
            valid_until=now + timedelta(days=5),
            now=now,
        )
        ctx.task_manager.register_tenant_authorization(
            tenant_id="tenant_a",
            authorization_id="auth_expired",
            grantor_name="过期授权人",
            grantee_role="OPERATOR",
            allowlist_profile_id="builtin_range",
            valid_from=now - timedelta(days=10),
            valid_until=now - timedelta(minutes=5),
            now=now,
        )

        for cid, aid in (
            ("cred_valid", "auth_valid"),
            ("cred_revoked", "auth_revoked"),
            ("cred_expired", "auth_expired"),
        ):
            ctx.task_manager.register_tenant_credential(
                tenant_id="tenant_a",
                credential_id=cid,
                display_name=cid,
                allowlist_profile_id="builtin_range",
                authorization_id=aid,
                login_url_pattern="http://127.0.0.1/*",
                username="user_" + cid,
                password="Pass_" + cid + "_123!",
                allowed_roles=["OPERATOR"],
                actor_role="SCRIPT_ADMIN",
            )

        ctx.state_store.mark_authorization_revoked("auth_revoked", tenant_id="tenant_a")
        ctx.vault.revoke_authorization("auth_revoked", actor_role="SCRIPT_ADMIN")

        tok_op = _login(client, "tenant_a", "op1", pw_a["op1"])
        resp = client.get("/api/v1/tasks/credential-options", headers={"Authorization": f"Bearer {tok_op}"})
        assert resp.status_code == 200
        assert [x["credential_id"] for x in resp.json()] == ["cred_valid"]


def test_credential_options_rbac_gating_and_unauthenticated(tmp_path: Path) -> None:
    app = _build_test_app(tmp_path)
    with TestClient(app) as client:
        ctx: BackendContext = app.state.backend_ctx
        pw_a = _seed_users(ctx, "tenant_a")
        now = datetime.now(UTC)

        unauth = client.get("/api/v1/tasks/credential-options")
        assert unauth.status_code == 401

        # W13.4 两角色矩阵：USER 与 ADMIN 均持有 task:create，端点本身对同租户已登录账号一律 200；
        # 真正的角色闸门下沉到凭证 allowed_roles 过滤（见下）。
        ctx.task_manager.register_tenant_authorization(
            tenant_id="tenant_a",
            authorization_id="auth_legacy_op",
            grantor_name="历史授权人",
            grantee_role="OPERATOR",
            allowlist_profile_id="builtin_range",
            valid_from=now - timedelta(hours=1),
            valid_until=now + timedelta(days=5),
            now=now,
        )
        # 历史 OPERATOR 凭证：W13.4 兼容承诺——对 USER 执行者仍可见
        ctx.task_manager.register_tenant_credential(
            tenant_id="tenant_a",
            credential_id="cred_legacy_operator",
            display_name="历史OPERATOR凭证",
            allowlist_profile_id="builtin_range",
            authorization_id="auth_legacy_op",
            login_url_pattern="http://127.0.0.1/*",
            username="legacy_op_user",
            password="Legacy_Op_Pass_123!",
            allowed_roles=["OPERATOR"],
            actor_role="SCRIPT_ADMIN",
        )
        # 仅管理员凭证：USER 不可见，ADMIN 可见（历史 SCRIPT_ADMIN 授权对 ADMIN 等价放行）
        ctx.task_manager.register_tenant_credential(
            tenant_id="tenant_a",
            credential_id="cred_admin_only",
            display_name="仅ADMIN可见凭证",
            allowlist_profile_id="builtin_range",
            authorization_id="auth_legacy_op",
            login_url_pattern="http://127.0.0.1/*",
            username="admin_only_user",
            password="Admin_Only_Pass_123!",
            allowed_roles=["SCRIPT_ADMIN"],
            actor_role="SCRIPT_ADMIN",
        )

        for uname in ("apr1", "aud"):
            tok = _login(client, "tenant_a", uname, pw_a[uname])
            res = client.get("/api/v1/tasks/credential-options", headers={"Authorization": f"Bearer {tok}"})
            assert res.status_code == 200, f"user={uname} expected 200, got {res.status_code}"
            assert [x["credential_id"] for x in res.json()] == ["cred_legacy_operator"], uname

        tok_op = _login(client, "tenant_a", "op1", pw_a["op1"])
        res_op = client.get("/api/v1/tasks/credential-options", headers={"Authorization": f"Bearer {tok_op}"})
        assert res_op.status_code == 200
        assert [x["credential_id"] for x in res_op.json()] == ["cred_legacy_operator"]

        # 历史映射是单向的：ADMIN 等价于历史 SCRIPT_ADMIN，不自动继承 OPERATOR 凭证
        tok_admin = _login(client, "tenant_a", "admin", pw_a["admin"])
        res_admin = client.get("/api/v1/tasks/credential-options", headers={"Authorization": f"Bearer {tok_admin}"})
        assert res_admin.status_code == 200
        assert [x["credential_id"] for x in res_admin.json()] == ["cred_admin_only"]


def test_credential_options_profile_filter_and_route_precedence(tmp_path: Path) -> None:
    app = _build_test_app(tmp_path)
    with TestClient(app) as client:
        ctx: BackendContext = app.state.backend_ctx
        pw_a = _seed_users(ctx, "tenant_a")
        now = datetime.now(UTC)

        for aid, pid, cid in (
            ("auth_rng", "builtin_range", "cred_rng"),
            ("auth_bid", "bidguard_demo", "cred_bid"),
        ):
            ctx.task_manager.register_tenant_authorization(
                tenant_id="tenant_a",
                authorization_id=aid,
                grantor_name="授权人",
                grantee_role="OPERATOR",
                allowlist_profile_id=pid,
                valid_from=now - timedelta(hours=1),
                valid_until=now + timedelta(days=5),
                now=now,
            )
            ctx.task_manager.register_tenant_credential(
                tenant_id="tenant_a",
                credential_id=cid,
                display_name=f"凭证-{pid}",
                allowlist_profile_id=pid,
                authorization_id=aid,
                login_url_pattern="http://127.0.0.1/*",
                username="u_" + cid,
                password="P_" + cid + "_123!",
                allowed_roles=["OPERATOR"],
                actor_role="SCRIPT_ADMIN",
            )

        tok_op = _login(client, "tenant_a", "op1", pw_a["op1"])
        res_all = client.get("/api/v1/tasks/credential-options", headers={"Authorization": f"Bearer {tok_op}"})
        assert res_all.status_code == 200
        assert {x["credential_id"] for x in res_all.json()} == {"cred_rng", "cred_bid"}

        res_bid = client.get(
            "/api/v1/tasks/credential-options?profile_id=bidguard_demo",
            headers={"Authorization": f"Bearer {tok_op}"},
        )
        assert res_bid.status_code == 200
        assert [x["credential_id"] for x in res_bid.json()] == ["cred_bid"]

        # 确认未被 /api/v1/tasks/{task_id} 路由抢占成 404
        res_missing_task = client.get("/api/v1/tasks/nonexistent_task_id", headers={"Authorization": f"Bearer {tok_op}"})
        assert res_missing_task.status_code == 404


def test_w09_frontend_onboarding_to_ticket_contract_smoke(tmp_path: Path) -> None:
    app = _build_test_app(tmp_path)
    with TestClient(app) as client:
        ctx: BackendContext = app.state.backend_ctx
        pw_a = _seed_users(ctx, "tenant_a")
        now = datetime.now(UTC)

        async def _fake_start_task(**kwargs):
            row = ctx.state_store.create_task(
                task_id="task_w09_smoke_01",
                tenant_id="tenant_a",
                initiator_id=kwargs["user"].user_id,
                initiator_role=kwargs["user"].role,
                profile_id=kwargs["profile_id"],
                credential_id=kwargs["credential_id"],
                tier=kwargs["tier"] or "balanced",
                instruction=kwargs["instruction"],
            )
            from backend.task_manager import to_task_summary

            return to_task_summary(row)

        ctx.task_manager.start_task = _fake_start_task  # type: ignore[method-assign]

        ctx.task_manager.register_tenant_authorization(
            tenant_id="tenant_a",
            authorization_id="auth_smoke",
            grantor_name="负责人",
            grantee_role="OPERATOR",
            allowlist_profile_id="builtin_range",
            valid_from=now - timedelta(hours=1),
            valid_until=now + timedelta(days=5),
            now=now,
        )
        ctx.task_manager.register_tenant_credential(
            tenant_id="tenant_a",
            credential_id="cred_smoke",
            display_name="演示凭证",
            allowlist_profile_id="builtin_range",
            authorization_id="auth_smoke",
            login_url_pattern="http://127.0.0.1/*",
            username="smoke_user",
            password="Smoke_Password_123!",
            allowed_roles=["OPERATOR"],
            actor_role="SCRIPT_ADMIN",
        )

        login_resp = client.post(
            "/api/v1/auth/login",
            json={"tenant_id": "tenant_a", "username": "op1", "password": pw_a["op1"]},
        )
        assert login_resp.status_code == 200
        tok = login_resp.json()["access_token"]
        headers = {"Authorization": f"Bearer {tok}"}

        me_resp = client.get("/api/v1/auth/me", headers=headers)
        assert me_resp.status_code == 200
        assert me_resp.json()["role"] == "USER"

        opts_resp = client.get("/api/v1/tasks/credential-options", headers=headers)
        assert opts_resp.status_code == 200
        assert opts_resp.json()[0]["credential_id"] == "cred_smoke"

        profs_resp = client.get("/api/v1/allowlist/profiles", headers=headers)
        assert profs_resp.status_code == 200
        assert any(p["profile_id"] == "builtin_range" for p in profs_resp.json())

        create_resp = client.post(
            "/api/v1/tasks",
            headers=headers,
            data={
                "instruction": "登录靶场完成费用申报",
                "profile_id": "builtin_range",
                "credential_id": "cred_smoke",
                "tier": "balanced",
                "start_url": "http://127.0.0.1:18900/",
            },
        )
        assert create_resp.status_code == 201, create_resp.text
        created_task = create_resp.json()["task"]
        assert created_task["task_id"] == "task_w09_smoke_01"
        assert created_task["tier"] == "balanced"

        for ch in ("sse", "ws"):
            tkt_resp = client.post(
                "/api/v1/auth/stream-ticket",
                headers=headers,
                json={"task_id": created_task["task_id"], "channel": ch},
            )
            assert tkt_resp.status_code == 200, tkt_resp.text
            tkt_data = tkt_resp.json()
            assert tkt_data["channel"] == ch
            assert tkt_data["ttl_sec"] == 60
            assert tkt_data["ticket"]
