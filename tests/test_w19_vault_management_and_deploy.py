# -*- coding: utf-8 -*-
"""W19 · 托管登录账号只写管理界面、默认起始网址与容器部署对齐验收测试。"""
from __future__ import annotations

from datetime import UTC, datetime, timedelta
import json
from pathlib import Path
import secrets
import sqlite3
from typing import Any

from fastapi.testclient import TestClient
import pytest
import yaml

from backend.app import create_backend_app
from backend.auth_store import AuthStore
from backend.state_store import AuditPersistenceError, BackendStateStore
from core.audit_models import AuditEventKind
from core.credential_vault import CredentialVault, VaultAuthorizationError
from core.domain_allowlist import DomainAllowlistGuard
from core.safety_gate import ApprovalAuthority
from core.settings import AppSettings


def _ephemeral_secret(prefix: str = "W19") -> str:
    return f"{prefix}-{secrets.token_urlsafe(12)}"


def _settings(tmp_path: Path) -> AppSettings:
    return AppSettings.from_env(
        {
            "MODEL_ENV": "demo",
            "BACKEND_DB_PATH": str(tmp_path / "backend" / "backend.db"),
            "VAULT_DB_PATH": str(tmp_path / "vault" / "vault.db"),
            "AUDIT_DB_PATH": str(tmp_path / "audit" / "audit.db"),
            "AUDIT_FRAMES_DIR": str(tmp_path / "audit_frames"),
            "DISTILLED_SCRIPTS_DIR": str(tmp_path / "distilled_scripts"),
            "UPLOAD_DIR": str(tmp_path / "uploads"),
            "SUSPENDED_TASK_MAX_HOLD_SEC": "30",
        }
    )


def _build_app(tmp_path: Path) -> Any:
    return create_backend_app(
        settings=_settings(tmp_path),
        jwt_secret=AuthStore.generate_jwt_secret(),
        approval_hmac_secret=ApprovalAuthority.generate_hmac_secret(),
        vault_master_key=CredentialVault.generate_master_key(),
        start_background_reaper=False,
    )


def _seed_tenants(ctx: Any) -> dict[str, tuple[Any, str]]:
    out: dict[str, tuple[Any, str]] = {}
    for tid in ("t_a", "t_b"):
        ctx.auth_store.ensure_tenant(tid, name=f"租户-{tid}")
        for uname, role in (("adm", "ADMIN"), ("usr", "USER")):
            pw = _ephemeral_secret(f"{tid}_{uname}")
            user = ctx.auth_store.create_user(
                tenant_id=tid,
                username=uname,
                password=pw,
                role=role,
                display_name=f"{tid}-{uname}",
            )
            out[f"{tid}_{uname}"] = (user, pw)
    return out


def _login(client: TestClient, tenant_id: str, username: str, password: str) -> str:
    resp = client.post(
        "/api/v1/auth/login",
        json={"tenant_id": tenant_id, "username": username, "password": password},
    )
    assert resp.status_code == 200, resp.text
    return resp.json()["access_token"]


def _hdr(token: str) -> dict[str, str]:
    return {"Authorization": f"Bearer {token}"}


def _allowlist_payload(password: str, *, profile_id: str = "site_demo", default_start_url: str = "") -> dict[str, Any]:
    return {
        "current_password": password,
        "profile_id": profile_id,
        "name": "局域网业务站点",
        "track": "live_demo",
        "valid_days": 30,
        "allowed_hosts": [{"pattern": "127.0.0.1", "ports": [18900], "schemes": ["http"]}],
        "auth_redirect_hosts": [],
        "path_prefixes": ["/"],
        "default_start_url": default_start_url,
        "grantee_role": "ADMIN",
    }


def test_w19_01_admin_vault_create_rotate_revoke_and_blind_injection(tmp_path: Path) -> None:
    app = _build_app(tmp_path)
    ctx = app.state.backend_ctx
    users = _seed_tenants(ctx)
    _, adm_pw = users["t_a_adm"]
    _, usr_pw = users["t_a_usr"]
    _, other_adm_pw = users["t_b_adm"]

    secret_user = _ephemeral_secret("TargetUser")
    secret_pw = _ephemeral_secret("TargetPass")
    rotated_pw = _ephemeral_secret("RotatedPass")

    with TestClient(app) as client:
        adm_hdr = _hdr(_login(client, "t_a", "adm", adm_pw))
        usr_hdr = _hdr(_login(client, "t_a", "usr", usr_pw))
        other_adm_hdr = _hdr(_login(client, "t_b", "adm", other_adm_pw))

        # 1) Create tenant allowlist profile with default_start_url
        r_prof = client.post(
            "/api/v1/tenant/allowlist/profiles",
            json=_allowlist_payload(adm_pw, default_start_url="http://127.0.0.1:18900/login"),
            headers=adm_hdr,
        )
        assert r_prof.status_code == 201, r_prof.text
        linked_auth_id = r_prof.json()["authorization_id"]

        # 2) USER gets 403 on write endpoints
        assert client.post(
            "/api/v1/tenant/vault/credentials",
            json={
                "current_password": usr_pw,
                "credential_id": "cred_denied_user",
                "display_name": "无权录入",
                "allowlist_profile_id": "site_demo",
                "login_url_pattern": "/login",
                "username": secret_user,
                "password": secret_pw,
            },
            headers=usr_hdr,
        ).status_code == 403

        # 3) ADMIN wrong re-auth password -> 401 + audit REAUTH_FAILED
        wrong_pw = _ephemeral_secret("Wrong")
        r_bad_pw = client.post(
            "/api/v1/tenant/vault/credentials",
            json={
                "current_password": wrong_pw,
                "credential_id": "cred_site_demo",
                "display_name": "标书商务账号",
                "allowlist_profile_id": "site_demo",
                "login_url_pattern": "/login",
                "username": secret_user,
                "password": secret_pw,
            },
            headers=adm_hdr,
        )
        assert r_bad_pw.status_code == 401
        reauth_events = [
            e
            for e in ctx.chain_store.list_entries()
            if e.task_id == "admin-vault:t_a:cred_site_demo"
            and e.event_kind == AuditEventKind.VAULT_CREDENTIAL_REAUTH_FAILED
        ]
        assert len(reauth_events) == 1

        # 4) ADMIN creates credential omitting authorization_id -> auto-links profile authorization
        r_create = client.post(
            "/api/v1/tenant/vault/credentials",
            json={
                "current_password": adm_pw,
                "credential_id": "cred_site_demo",
                "display_name": "标书商务账号",
                "allowlist_profile_id": "site_demo",
                "login_url_pattern": "/login",
                "username": secret_user,
                "password": secret_pw,
                "allowed_roles": ["USER", "ADMIN"],
            },
            headers=adm_hdr,
        )
        assert r_create.status_code == 201, r_create.text
        created = r_create.json()
        assert created["credential_id"] == "cred_site_demo"
        assert created["authorization_id"] == linked_auth_id
        assert created["placeholders"] == {
            "username": "{{vault.cred_site_demo.username}}",
            "password": "{{vault.cred_site_demo.password}}",
        }

        # Zero plaintext anywhere in create response, summary, timeline, or vault audit
        assert secret_user not in json.dumps(created, ensure_ascii=False)
        assert secret_pw not in json.dumps(created, ensure_ascii=False)

        r_sum = client.get("/api/v1/vault/summary", headers=adm_hdr)
        assert r_sum.status_code == 200
        sum_dump = json.dumps(r_sum.json(), ensure_ascii=False)
        assert "cred_site_demo" in sum_dump
        assert secret_user not in sum_dump and secret_pw not in sum_dump

        r_tl = client.get("/api/v1/audit/timeline?scope=all", headers=adm_hdr)
        assert r_tl.status_code == 200
        tl_dump = json.dumps(r_tl.json(), ensure_ascii=False)
        assert "VAULT_CREDENTIAL_CREATED" in tl_dump
        assert secret_user not in tl_dump and secret_pw not in tl_dump

        vault_logs_dump = json.dumps([l.action + ":" + l.reason for l in ctx.vault.list_audit_logs()], ensure_ascii=False)
        assert secret_user not in vault_logs_dump and secret_pw not in vault_logs_dump

        # 5) Create credential on builtin_range without pre-existing authorization -> auto-issues one
        r_builtin = client.post(
            "/api/v1/tenant/vault/credentials",
            json={
                "current_password": adm_pw,
                "credential_id": "cred_builtin_auto",
                "display_name": "测试网站自动授权账号",
                "allowlist_profile_id": "builtin_range",
                "login_url_pattern": "/login",
                "username": _ephemeral_secret("RangeU"),
                "password": _ephemeral_secret("RangeP"),
                "allowed_roles": ["USER"],
                "valid_days": 60,
            },
            headers=adm_hdr,
        )
        assert r_builtin.status_code == 201, r_builtin.text
        assert r_builtin.json()["authorization_id"].startswith("AUTH-VLT-")

        # 6) USER sees active credential in task dropdown, and executor blind injection decrypts both fields
        r_opts = client.get("/api/v1/tasks/credential-options?profile_id=site_demo", headers=usr_hdr)
        assert r_opts.status_code == 200
        assert any(o["credential_id"] == "cred_site_demo" for o in r_opts.json())

        guard = ctx.task_manager.resolve_allowlist_guard("t_a", "site_demo")
        pt_u, auth_resolved = ctx.vault.resolve_secret_for_injection(
            "cred_site_demo",
            field_name="username",
            target_url="http://127.0.0.1:18900/login",
            actor_role="USER",
            task_id="task_w19_blind",
            allowlist_guard=guard,
        )
        pt_p, _ = ctx.vault.resolve_secret_for_injection(
            "cred_site_demo",
            field_name="password",
            target_url="http://127.0.0.1:18900/login",
            actor_role="USER",
            task_id="task_w19_blind",
            allowlist_guard=guard,
        )
        assert auth_resolved == linked_auth_id
        assert pt_u == secret_user
        assert pt_p == secret_pw

        # 7) Cross-tenant ADMIN gets 403 on rotate/revoke
        assert (
            client.post(
                "/api/v1/tenant/vault/credentials/cred_site_demo/rotate",
                json={"current_password": other_adm_pw, "password": rotated_pw},
                headers=other_adm_hdr,
            ).status_code
            == 403
        )
        assert (
            client.post(
                "/api/v1/tenant/vault/credentials/cred_site_demo/revoke",
                json={"current_password": other_adm_pw},
                headers=other_adm_hdr,
            ).status_code
            == 403
        )

        # 8) ADMIN rotates password -> plaintext stays absent, new secret injected cleanly
        r_rot = client.post(
            "/api/v1/tenant/vault/credentials/cred_site_demo/rotate",
            json={"current_password": adm_pw, "password": rotated_pw},
            headers=adm_hdr,
        )
        assert r_rot.status_code == 200, r_rot.text
        assert rotated_pw not in json.dumps(r_rot.json(), ensure_ascii=False)
        pt_p_new, _ = ctx.vault.resolve_secret_for_injection(
            "cred_site_demo",
            field_name="password",
            target_url="http://127.0.0.1:18900/login",
            actor_role="USER",
            task_id="task_w19_blind_rot",
            allowlist_guard=guard,
        )
        assert pt_p_new == rotated_pw

        # 9) ADMIN revokes credential -> excluded from task options, status REVOKED, blind injection rejected
        r_rev = client.post(
            "/api/v1/tenant/vault/credentials/cred_site_demo/revoke",
            json={"current_password": adm_pw},
            headers=adm_hdr,
        )
        assert r_rev.status_code == 200, r_rev.text
        assert r_rev.json() == {"credential_id": "cred_site_demo", "revoked": True}

        r_opts_after = client.get("/api/v1/tasks/credential-options?profile_id=site_demo", headers=usr_hdr)
        assert all(o["credential_id"] != "cred_site_demo" for o in r_opts_after.json())

        sum_after = client.get("/api/v1/vault/summary", headers=adm_hdr).json()
        cred_row = next(c for c in sum_after["credentials"] if c["credential_id"] == "cred_site_demo")
        assert cred_row["authorization_status"] == "REVOKED"

        with pytest.raises(VaultAuthorizationError):
            ctx.vault.resolve_secret_for_injection(
                "cred_site_demo",
                field_name="password",
                target_url="http://127.0.0.1:18900/login",
                actor_role="USER",
                task_id="task_w19_after_revoke",
                allowlist_guard=guard,
            )


def test_w19_02_vault_rate_limit_and_audit_rollback(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    app = _build_app(tmp_path)
    ctx = app.state.backend_ctx
    users = _seed_tenants(ctx)
    _, adm_pw = users["t_a_adm"]
    init_u = _ephemeral_secret("InitU")
    init_p = _ephemeral_secret("InitP")
    alt_p = _ephemeral_secret("AltP")

    with TestClient(app) as client:
        adm_hdr = _hdr(_login(client, "t_a", "adm", adm_pw))

        # 1) Create base credential for rotate/revoke rollback checks
        assert (
            client.post(
                "/api/v1/tenant/vault/credentials",
                json={
                    "current_password": adm_pw,
                    "credential_id": "cred_rb_target",
                    "display_name": "回滚测试账号",
                    "allowlist_profile_id": "builtin_range",
                    "login_url_pattern": "/login",
                    "username": init_u,
                    "password": init_p,
                },
                headers=adm_hdr,
            ).status_code
            == 201
        )

        # 2) Audit persistence failure on create -> 503 + full rollback (credential & auto-auth removed)
        monkeypatch.setattr(
            ctx.task_manager,
            "_append_audit_strict",
            lambda **kwargs: (_ for _ in ()).throw(AuditPersistenceError("disk full")),
        )
        r_fail_create = client.post(
            "/api/v1/tenant/vault/credentials",
            json={
                "current_password": adm_pw,
                "credential_id": "cred_rb_fail",
                "display_name": "失败回滚",
                "allowlist_profile_id": "builtin_range",
                "login_url_pattern": "/login",
                "username": _ephemeral_secret("FailU"),
                "password": _ephemeral_secret("FailP"),
            },
            headers=adm_hdr,
        )
        assert r_fail_create.status_code == 503
        with pytest.raises(KeyError):
            ctx.vault.get_credential_summary("cred_rb_fail")
        assert ctx.state_store.get_resource_tenant("credential", "cred_rb_fail") is None

        # 3) Audit persistence failure on rotate -> 503 + restores original encrypted password
        r_fail_rot = client.post(
            "/api/v1/tenant/vault/credentials/cred_rb_target/rotate",
            json={"current_password": adm_pw, "password": alt_p},
            headers=adm_hdr,
        )
        assert r_fail_rot.status_code == 503
        pt_after_fail_rot, _ = ctx.vault.resolve_secret_for_injection(
            "cred_rb_target",
            field_name="password",
            target_url="http://127.0.0.1:18900/login",
            actor_role="ADMIN",
            task_id="task_check_rb_rot",
            allowlist_guard=ctx.browser_pool.allowlist_guard,
        )
        assert pt_after_fail_rot == init_p

        # 4) Audit persistence failure on revoke -> 503 + restores revoked=False
        r_fail_rev = client.post(
            "/api/v1/tenant/vault/credentials/cred_rb_target/revoke",
            json={"current_password": adm_pw},
            headers=adm_hdr,
        )
        assert r_fail_rev.status_code == 503
        assert ctx.vault.get_credential_summary("cred_rb_target").revoked is False

    # 5) 60s rate limit after 5 re-auth failures -> 6th returns 429
    monkeypatch.undo()
    with TestClient(app) as client:
        adm_hdr = _hdr(_login(client, "t_a", "adm", adm_pw))
        bad_pw = _ephemeral_secret("BadPw")
        for _ in range(5):
            r = client.post(
                "/api/v1/tenant/vault/credentials/cred_rb_target/revoke",
                json={"current_password": bad_pw},
                headers=adm_hdr,
            )
            assert r.status_code == 401
        r_429 = client.post(
            "/api/v1/tenant/vault/credentials/cred_rb_target/revoke",
            json={"current_password": adm_pw},
            headers=adm_hdr,
        )
        assert r_429.status_code == 429


def test_w19_03_default_start_url_validation_and_sqlite_legacy_migration(tmp_path: Path) -> None:
    # 1) Simulate legacy SQLite DB missing default_start_url & revoked columns
    backend_db = tmp_path / "legacy_backend.db"
    vault_db = tmp_path / "legacy_vault.db"

    with sqlite3.connect(backend_db) as conn:
        conn.execute(
            """
            CREATE TABLE backend_allowlist_profiles (
                tenant_id VARCHAR(64) NOT NULL,
                profile_id VARCHAR(64) NOT NULL,
                name VARCHAR(128) NOT NULL,
                track VARCHAR(32) NOT NULL,
                enabled BOOLEAN NOT NULL DEFAULT 1,
                authorization_id VARCHAR(64) NOT NULL,
                valid_until VARCHAR(64) NOT NULL,
                allowed_hosts_json TEXT NOT NULL,
                auth_redirect_hosts_json TEXT NOT NULL,
                path_prefixes_json TEXT NOT NULL,
                created_by VARCHAR(64) NOT NULL,
                updated_by VARCHAR(64) NOT NULL,
                created_at_iso VARCHAR(64) NOT NULL,
                updated_at_iso VARCHAR(64) NOT NULL,
                PRIMARY KEY (tenant_id, profile_id)
            )
            """
        )
        conn.execute(
            """
            INSERT INTO backend_allowlist_profiles (
                tenant_id, profile_id, name, track, enabled, authorization_id,
                valid_until, allowed_hosts_json, auth_redirect_hosts_json,
                path_prefixes_json, created_by, updated_by, created_at_iso, updated_at_iso
            ) VALUES (
                't_leg', 'leg_prof', '旧规则', 'live_demo', 1, 'AUTH-LEG',
                '2099-01-01T00:00:00+00:00', '[]', '[]', '["/"]', 'u', 'u',
                '2026-01-01T00:00:00+00:00', '2026-01-01T00:00:00+00:00'
            )
            """
        )
        conn.commit()

    with sqlite3.connect(vault_db) as conn:
        conn.execute(
            """
            CREATE TABLE authorization_records (
                authorization_id VARCHAR(64) PRIMARY KEY,
                grantor_name VARCHAR(128) NOT NULL,
                grantee_role VARCHAR(64) NOT NULL,
                allowlist_profile_id VARCHAR(64) NOT NULL,
                allowed_actions_json TEXT NOT NULL,
                max_single_amount_yuan VARCHAR(32),
                valid_from_iso VARCHAR(64) NOT NULL,
                valid_until_iso VARCHAR(64) NOT NULL,
                revoked BOOLEAN NOT NULL,
                created_at_iso VARCHAR(64) NOT NULL
            )
            """
        )
        conn.execute(
            """
            CREATE TABLE vault_credentials (
                credential_id VARCHAR(64) PRIMARY KEY,
                display_name VARCHAR(128) NOT NULL,
                allowlist_profile_id VARCHAR(64) NOT NULL,
                authorization_id VARCHAR(64) NOT NULL,
                login_url_pattern VARCHAR(256) NOT NULL,
                allowed_roles_json TEXT NOT NULL,
                created_at_iso VARCHAR(64) NOT NULL,
                updated_at_iso VARCHAR(64) NOT NULL
            )
            """
        )
        conn.commit()

    state_store = BackendStateStore(db_path=backend_db)
    vault = CredentialVault(vault_db, master_key=CredentialVault.generate_master_key())
    try:
        rows = state_store.list_allowlist_profiles("t_leg")
        assert len(rows) == 1
        assert rows[0].default_start_url == ""
        assert vault.list_credentials() == []
    finally:
        vault.close()
        state_store.close()

    # 2) API validates default_start_url against profile host/path rules
    app = _build_app(tmp_path)
    ctx = app.state.backend_ctx
    users = _seed_tenants(ctx)
    _, adm_pw = users["t_a_adm"]
    with TestClient(app) as client:
        adm_hdr = _hdr(_login(client, "t_a", "adm", adm_pw))
        r_bad = client.post(
            "/api/v1/tenant/allowlist/profiles",
            json=_allowlist_payload(adm_pw, profile_id="bad_url_prof", default_start_url="https://evil.example.org/login"),
            headers=adm_hdr,
        )
        assert r_bad.status_code == 422

        r_ok = client.post(
            "/api/v1/tenant/allowlist/profiles",
            json=_allowlist_payload(adm_pw, profile_id="good_url_prof", default_start_url="http://127.0.0.1:18900/app"),
            headers=adm_hdr,
        )
        assert r_ok.status_code == 201
        assert r_ok.json()["default_start_url"] == "http://127.0.0.1:18900/app"

        r_list = client.get("/api/v1/allowlist/profiles", headers=adm_hdr)
        matched = next(p for p in r_list.json() if p["profile_id"] == "good_url_prof")
        assert matched["default_start_url"] == "http://127.0.0.1:18900/app"


def test_w19_04_container_names_tz_dockerfile_and_ctl_alignment() -> None:
    repo_root = Path(__file__).resolve().parent.parent

    # 1) Unified root Dockerfile
    root_df = repo_root / "Dockerfile"
    assert root_df.is_file()
    df_text = root_df.read_text(encoding="utf-8")
    for required in (
        "FROM node:24.15.0-alpine AS frontend-builder",
        "FROM python:3.12.0-slim-bookworm AS browser-farm",
        "FROM python:3.12.0-slim-bookworm AS app",
        "FROM nginx:1.27.5-alpine AS nginx",
        "TZ=Asia/Shanghai",
        "tzdata",
        "playwright==1.65.2",
        "10001",
    ):
        assert required in df_text

    # 2) Both compose files declare all 5 explicit short container_names, TZ, and root Dockerfile targets
    expected_containers = {
        "postgres": "weboperon-postgres",
        "redis": "weboperon-redis",
        "browser-farm": "weboperon-browser-farm",
        "app": "weboperon-app",
        "nginx": "weboperon-nginx",
    }
    for compose_name in ("docker-compose.yml", "docker-compose.prod.yml"):
        data = yaml.safe_load((repo_root / compose_name).read_text(encoding="utf-8"))
        services = data["services"]
        for svc, cname in expected_containers.items():
            assert services[svc]["container_name"] == cname
            env = services[svc]["environment"]
            if isinstance(env, dict):
                assert env.get("TZ") == "${TZ:-Asia/Shanghai}"
            else:
                assert "TZ=${TZ:-Asia/Shanghai}" in env
        for built_svc in ("browser-farm", "app", "nginx"):
            assert services[built_svc]["build"]["dockerfile"] == "Dockerfile"
            assert services[built_svc]["build"]["target"] == built_svc

    # 3) Env templates include TZ=Asia/Shanghai
    for tpl in (".env.example", "deploy/.env.docker.dev.example", "deploy/.env.docker.example"):
        assert "TZ=Asia/Shanghai" in (repo_root / tpl).read_text(encoding="utf-8")

    # 4) deploy/ctl.sh LF & subcommands
    ctl_path = repo_root / "deploy" / "ctl.sh"
    ctl_raw = ctl_path.read_bytes()
    assert b"\r" not in ctl_raw
    ctl_text = ctl_raw.decode("utf-8")
    for cmd in ("status)", "logs)", "restart)", "up)", "down)", "backup)", "health)"):
        assert cmd in ctl_text

    # 5) Offline bundle scripts remain compatible with docker-compose.prod.yml & 7 targets
    sh_bundle = (repo_root / "deploy" / "scripts" / "build_offline_bundle.sh").read_text(encoding="utf-8")
    ps_bundle = (repo_root / "deploy" / "scripts" / "build_offline_bundle.ps1").read_text(encoding="utf-8")
    for item in (
        "docker-compose.prod.yml",
        "weboperon-app.tar",
        "weboperon-browser-farm.tar",
        "weboperon-infra.tar",
        "deploy/nginx/nginx.conf",
        "deploy/.env.docker.example",
        "deploy/scripts/install_offline.sh",
    ):
        assert item in sh_bundle
        assert item in ps_bundle
