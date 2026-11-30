# -*- coding: utf-8 -*-
"""W13.4 · 两角色统一工作台与个人数据隔离专项回归。

覆盖卡 §七：角色迁移（旧库/旧 JWT/业务表角色列/审计链不回写）、归属隔离与越权审计、
L3 自批策略（默认自批留痕 / 严格模式 / 双人复核）、SafetyGate 默认严格、用户管理与最后一个 ADMIN 保护、
Vault 历史角色兼容、审计 fail-closed。
"""
from __future__ import annotations

import base64
from datetime import UTC, datetime, timedelta
import hashlib
import hmac
import json
import secrets
from pathlib import Path
from typing import Any

from fastapi import HTTPException
from fastapi.testclient import TestClient
import pytest
from sqlalchemy import select, text

from backend.app import create_backend_app
from backend.auth_store import AuthStore, UserModel
from backend.models import ALL_ROLES, LEGACY_ROLE_MAP, normalize_role
from backend.rbac import (
    PERM_APPROVAL_DECIDE,
    PERM_AUDIT_READ,
    PERM_TASK_CREATE,
    PERM_TENANT_MANAGE,
    PERM_VAULT_MANAGE,
    assert_owner_or_admin,
    has_permission,
    resolve_query_scope,
    set_owner_violation_auditor,
)
from backend.state_store import AuditPersistenceError, BackendStateStore
from backend.task_manager import TaskConflictError
from core.audit_models import AuditEventKind
from core.credential_vault import CredentialVault, is_vault_role_allowed
from core.executor_models import BrowserAction
from core.safety_gate import ApprovalAuthority, InvalidApprovalSignatureError
from core.settings import AppSettings

JWT_SECRET = AuthStore.generate_jwt_secret()  # 32 字节，运行期生成，源码零密钥字面量
HMAC_SECRET = ApprovalAuthority.generate_hmac_secret()  # 32 字节，运行期生成，源码零密钥字面量
VAULT_KEY = CredentialVault.generate_master_key()  # 运行期生成，源码零密钥字面量
PW_NEW = secrets.token_urlsafe(12)  # 16 字符，满足 >= 8 位口令规则；运行期生成
PW_ROTATED = secrets.token_urlsafe(12)  # 16 字符，满足 >= 8 位口令规则；运行期生成
# AuditPersistenceError 定义在 state_store；此处 import 兼做「与 rbac 抛出的是同一个类」的编译期断言


def _make_settings(tmp_path: Path, **extra_env: str) -> AppSettings:
    env = {
        "MODEL_ENV": "demo",
        "BROWSER_POOL_MAX_SESSIONS": "1",
        "BROWSER_HEADLESS": "1",
        "AUDIT_FRAMES_DIR": str(tmp_path / "audit_frames"),
        "AUDIT_DB_PATH": str(tmp_path / "audit" / "audit.db"),
        "AUDIT_MAX_DISK_GB": "1.00",
        "BACKEND_DB_PATH": str(tmp_path / "backend" / "backend.db"),
        "VAULT_DB_PATH": str(tmp_path / "vault" / "vault.db"),
        "DISTILLED_SCRIPTS_DIR": str(tmp_path / "distilled_scripts"),
        "UPLOAD_DIR": str(tmp_path / "uploads"),
        "SUSPENDED_TASK_MAX_HOLD_SEC": "60",
        **extra_env,
    }
    return AppSettings.from_env(env)


def _build_app(tmp_path: Path, **extra_env: str) -> Any:
    return create_backend_app(
        settings=_make_settings(tmp_path, **extra_env),
        jwt_secret=JWT_SECRET,
        approval_hmac_secret=HMAC_SECRET,
        vault_master_key=VAULT_KEY,
        start_background_reaper=False,
    )


def _login(client: TestClient, tenant_id: str, username: str, password: str) -> str:
    r = client.post(
        "/api/v1/auth/login",
        json={"tenant_id": tenant_id, "username": username, "password": password},
    )
    assert r.status_code == 200, r.text
    return r.json()["access_token"]


def _hdr(token: str) -> dict[str, str]:
    return {"Authorization": f"Bearer {token}"}


def _seed_users(ctx: Any, tenant_id: str) -> dict[str, tuple[Any, str]]:
    """两个 USER（互为「他人」）+ 一个 ADMIN。"""
    ctx.auth_store.ensure_tenant(tenant_id)
    out: dict[str, tuple[Any, str]] = {}
    for uname, role in (("u_a", "USER"), ("u_b", "USER"), ("adm", "ADMIN")):
        pw = f"Pass_{uname}_W134!"
        out[uname] = (ctx.auth_store.create_user(tenant_id=tenant_id, username=uname, password=pw, role=role), pw)
    return out


def _make_task(ctx: Any, tenant_id: str, task_id: str, initiator_id: str) -> str:
    ctx.state_store.create_task(
        task_id=task_id,
        tenant_id=tenant_id,
        initiator_id=initiator_id,
        initiator_role="USER",
        profile_id="builtin_range",
        credential_id=None,
        tier="balanced",
        instruction="w134",
    )
    return task_id


async def _stub_session_goto(self: Any, url: str, **_kwargs: Any) -> Any:
    """给 W13.1 桩会话补 goto：单任务建任务后会先导航到 start_url（批次路径不导航，故原桩未实现）。

    仅更新 current_url，不做真实导航；DOM 复核由桩 axtree_extractor 保证与 challenge 一致。
    """
    self.current_url = url
    self.page.url = url
    return None


def _patch_w131_stub_session() -> None:
    # 仅在本模块对桩类打补丁（幂等），不修改 test_w13_1 源文件
    import tests.test_w13_1_batch_cancel_live_l3 as w131

    if not hasattr(w131._StubSession, "goto"):
        w131._StubSession.goto = _stub_session_goto  # type: ignore[attr-defined]


def _owner_violation_alerts(ctx: Any) -> list[dict[str, Any]]:
    out: list[dict[str, Any]] = []
    for e in ctx.chain_store.list_entries():
        if e.event_kind == AuditEventKind.SECURITY_ALERT:
            pay = json.loads(e.payload_json)
            if pay.get("reason") == "OWNER_ISOLATION_VIOLATION":
                out.append(pay)
    return out


# ================================================================ 一、角色模型与迁移


def test_w13_4_01_role_model_and_permission_matrix() -> None:
    assert ALL_ROLES == ("USER", "ADMIN")
    assert LEGACY_ROLE_MAP == {"OPERATOR": "USER", "APPROVER": "USER", "AUDITOR": "USER", "SCRIPT_ADMIN": "ADMIN"}
    for raw in ("OPERATOR", "APPROVER", "AUDITOR", "USER"):
        assert normalize_role(raw) == "USER"
    assert normalize_role("SCRIPT_ADMIN") == "ADMIN"
    assert normalize_role("ADMIN") == "ADMIN"
    with pytest.raises(ValueError):
        normalize_role("SUPERROOT")

    # USER：任务全生命周期 + 审批可读可签 + 只读审计/模型
    for perm in (PERM_TASK_CREATE, PERM_APPROVAL_DECIDE, PERM_AUDIT_READ):
        assert has_permission("USER", perm)
        assert has_permission("ADMIN", perm)
    # ADMIN 是 USER 的超集，并额外拥有租户 / Vault 管理权
    for perm in (PERM_TENANT_MANAGE, PERM_VAULT_MANAGE):
        assert not has_permission("USER", perm)
        assert has_permission("ADMIN", perm)


def test_w13_4_02_legacy_user_roles_migrate_idempotently_on_existing_db(tmp_path: Path) -> None:
    """既有库里的四角色账号在启动时被幂等迁移为两角色，且不丢账号。"""
    legacy_db = tmp_path / "legacy_backend.db"
    legacy = AuthStore(db_path=legacy_db, jwt_secret=JWT_SECRET)
    for uname, role in (("lo", "OPERATOR"), ("la", "APPROVER"), ("lu", "AUDITOR"), ("ls", "SCRIPT_ADMIN")):
        legacy.create_user(tenant_id="t_legacy", username=uname, password=PW_NEW, role=role)
    # 人为把账号改回旧角色，模拟「旧版本数据库」
    with legacy._session_factory() as db:
        for uname, role in (("lo", "OPERATOR"), ("la", "APPROVER"), ("lu", "AUDITOR"), ("ls", "SCRIPT_ADMIN")):
            db.scalar(select(UserModel).where(UserModel.username == uname)).role = role  # type: ignore[union-attr]
        db.commit()
    legacy.close()

    for _ in range(2):  # 两次启动均幂等
        store = AuthStore(db_path=legacy_db, jwt_secret=JWT_SECRET)
        with store._session_factory() as db:
            rows = {u.username: u.role for u in db.scalars(select(UserModel)).all()}
        store.close()
        assert rows == {"lo": "USER", "la": "USER", "lu": "USER", "ls": "ADMIN"}

def test_w13_4_02b_sqlite_existing_tenants_table_gets_strict_column_idempotently(tmp_path: Path) -> None:
    """SQLite 旧库（tenants 表无 strict_admin_approval 列）：启动迁移用 PRAGMA + ADD COLUMN 幂等补列，默认 False，重启不丢已设值。"""
    import sqlite3

    legacy_db = tmp_path / "legacy_col.db"
    legacy = AuthStore(db_path=legacy_db, jwt_secret=JWT_SECRET)
    legacy.ensure_tenant("t_legacy_col")
    legacy.close()

    # 人为删列，模拟 W13.4 之前建的库
    con = sqlite3.connect(legacy_db)
    con.execute("ALTER TABLE tenants DROP COLUMN strict_admin_approval")
    con.commit()
    assert "strict_admin_approval" not in {r[1] for r in con.execute("PRAGMA table_info(tenants)").fetchall()}
    con.close()

    # 启动迁移补列；默认关闭；两次启动幂等；已开启的值重启后不丢
    store = AuthStore(db_path=legacy_db, jwt_secret=JWT_SECRET)
    try:
        assert store.get_tenant_policy("t_legacy_col").strict_admin_approval is False
        store.update_tenant_policy("t_legacy_col", strict_admin_approval=True)
    finally:
        store.close()
    for _ in range(2):
        again = AuthStore(db_path=legacy_db, jwt_secret=JWT_SECRET)
        try:
            assert again.get_tenant_policy("t_legacy_col").strict_admin_approval is True
        finally:
            again.close()


def test_w13_4_02c_sqlite_existing_scripts_db_gets_owner_column_and_backfills(tmp_path: Path) -> None:
    """SQLite 旧 scripts.db（script_versions 无 created_by_user_id 列）：启动幂等补列；无归属历史行仅 ADMIN 可见，回填后归属生效。"""
    import sqlite3

    from core.script_store import DistilledScriptStore

    base_dir = tmp_path / "legacy_scripts"
    settings = _make_settings(tmp_path, DISTILLED_SCRIPTS_DIR=str(base_dir))
    scripts = DistilledScriptStore(settings=settings)
    scripts.close()
    scripts_db = (base_dir / "scripts.db").resolve()
    assert scripts_db.is_file()

    # 人为删列，模拟 W13.4 之前建的 scripts.db
    con = sqlite3.connect(scripts_db)
    con.execute("ALTER TABLE script_versions DROP COLUMN created_by_user_id")
    con.commit()
    assert "created_by_user_id" not in {r[1] for r in con.execute("PRAGMA table_info(script_versions)").fetchall()}
    con.close()

    # 启动迁移幂等补列（两次）
    for _ in range(2):
        reopened = DistilledScriptStore(settings=settings)
        reopened.close()
    con = sqlite3.connect(scripts_db)
    assert "created_by_user_id" in {r[1] for r in con.execute("PRAGMA table_info(script_versions)").fetchall()}
    con.close()

    app = _build_app(tmp_path, DISTILLED_SCRIPTS_DIR=str(base_dir))
    with TestClient(app) as client:
        ctx = app.state.backend_ctx
        users = _seed_users(ctx, "t_a")
        u_a, adm = users["u_a"][0], users["adm"][0]
        tok_a = _login(client, "t_a", "u_a", users["u_a"][1])
        tok_adm = _login(client, "t_a", "adm", users["adm"][1])
        _make_task(ctx, "t_a", "tk_src_legacy", u_a.user_id)

        # 直接写入一条无归属的历史剧本行（模拟旧版本数据）
        from core.script_models import DistilledStep, DistilledScriptVersion, ScriptDiffSummary, SemanticLocator, compute_script_content_sha256

        steps = (DistilledStep(step_index=1, action="click", locator=SemanticLocator(role="button", accessible_name="提交"), recorded_action_level="L1"),)
        now_iso = "2026-11-01T00:00:00+00:00"
        legacy_draft = DistilledScriptVersion(
            script_id="sc_legacy", tenant_id="t_a", name="历史剧本", profile_id="builtin_range", created_by_user_id=None,
            version=1, status="DRAFT", parent_version=None, source_task_id="tk_src_legacy", last_seen_task_id="tk_src_legacy",
            occurrence_count=1, required_params=(), amount_columns=(), quantity_columns=(), allow_business_vault_fields=False,
            steps=steps, expected_field_templates=(), diff_summary=ScriptDiffSummary(parent_version=None),
            content_sha256=compute_script_content_sha256(
                profile_id="builtin_range", allow_business_vault_fields=False, required_params=(), amount_columns=(),
                quantity_columns=(), steps=steps, expected_field_templates=(),
            ),
            created_at_iso=now_iso, updated_at_iso=now_iso,
        )
        ctx.script_store.save_draft(legacy_draft)
        assert ctx.script_store.get_script_owner("t_a", "sc_legacy") is None
        # 无归属历史剧本：USER 默认（own）列表不可见，仅 ADMIN 全量可见
        assert client.get("/api/v1/scripts", headers=_hdr(tok_a)).json() == []
        assert any(s["script_id"] == "sc_legacy" for s in client.get("/api/v1/scripts?scope=all", headers=_hdr(tok_adm)).json())

        # 应用装配时的启动回填：source_task_id -> initiator_id
        fixed = ctx.script_store.backfill_script_owners_from_tasks({"tk_src_legacy": u_a.user_id})
        assert fixed == 1
        assert ctx.script_store.get_script_owner("t_a", "sc_legacy") == u_a.user_id
        assert [s["script_id"] for s in client.get("/api/v1/scripts", headers=_hdr(tok_a)).json()] == ["sc_legacy"]


def test_w13_4_03_old_role_jwt_claim_is_accepted_until_expiry_and_disabled_user_is_401(tmp_path: Path) -> None:
    app = _build_app(tmp_path)
    with TestClient(app) as client:
        ctx = app.state.backend_ctx
        users = _seed_users(ctx, "t_a")
        u_a, pw_a = users["u_a"]

        # 构造一个 claim 里仍写旧角色 OPERATOR 的 JWT（旧版本服务签发的存量 token）
        real_tok, _ = ctx.auth_store.issue_access_token(u_a)
        header_b64, _, _ = real_tok.split(".")
        now_dt = datetime.now(UTC)
        payload = {
            "sub": u_a.user_id,
            "username": u_a.username,
            "tenant_id": "t_a",
            "role": "OPERATOR",
            "iat": int(now_dt.timestamp()),
            "exp": int((now_dt + timedelta(hours=1)).timestamp()),
            "jti": "jti_legacy_role_claim",
        }
        enc = lambda raw: base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")  # noqa: E731
        signing_input = f"{header_b64}.{enc(json.dumps(payload, separators=(',', ':'), ensure_ascii=False).encode('utf-8'))}"
        sig = hmac.new(ctx.auth_store._jwt_key, signing_input.encode("ascii"), hashlib.sha256).digest()
        legacy_tok = f"{signing_input}.{enc(sig)}"

        me = client.get("/api/v1/auth/me", headers=_hdr(legacy_tok))
        assert me.status_code == 200, me.text
        assert me.json()["role"] == "USER"

        # 新签发 token 只写两角色
        fresh_tok = _login(client, "t_a", "u_a", pw_a)
        fresh_payload = json.loads(base64.urlsafe_b64decode(fresh_tok.split(".")[1] + "==").decode("utf-8"))
        assert fresh_payload["role"] == "USER"

        # 停用用户：无论新旧 token、是否过期，一律 401；密码登录同样 401
        with ctx.auth_store._session_factory() as db:
            row = db.get(UserModel, u_a.user_id)
            assert row is not None
            row.active = False
            db.commit()
        assert client.get("/api/v1/auth/me", headers=_hdr(legacy_tok)).status_code == 401
        assert client.get("/api/v1/auth/me", headers=_hdr(fresh_tok)).status_code == 401
        assert (
            client.post("/api/v1/auth/login", json={"tenant_id": "t_a", "username": "u_a", "password": pw_a}).status_code
            == 401
        )


def test_w13_4_04_state_table_role_columns_migrate_but_audit_chain_history_is_not_rewritten(tmp_path: Path) -> None:
    app = _build_app(tmp_path)
    with TestClient(app) as client:
        ctx = app.state.backend_ctx
        users = _seed_users(ctx, "t_a")
        u_a = users["u_a"][0]
        tok_a = _login(client, "t_a", "u_a", users["u_a"][1])

        # 一条真实审计事件：actor_role 由当前服务写成 USER（新事件写两角色）
        ctx.audit_gateway.append_tenant_event(
            tenant_id="t_a", task_id="tk_hist", actor_role="USER", actor_id=u_a.user_id,
            event_kind=AuditEventKind.TASK_STARTED,
        )
        # 人为在审计链里放入一条「旧版本写入」的历史事件（actor_role 为旧角色）
        ctx.chain_store.append_event(
            task_id="tk_hist", step_index=0, actor_role="OPERATOR", actor_id=u_a.user_id,
            event_kind=AuditEventKind.ACTION_EXECUTED, payload={"tenant_id": "t_a", "action": "click"},
        )

        # 业务表写回旧角色值，模拟重启触发迁移
        _make_task(ctx, "t_a", "tk_legacy_role", u_a.user_id)
        with ctx.state_store._session_factory() as db:
            db.execute(text("UPDATE backend_tasks SET initiator_role = 'OPERATOR' WHERE task_id = 'tk_legacy_role'"))
            db.commit()
        BackendStateStore(engine=ctx.auth_store.engine)._migrate_legacy_roles()

        with ctx.state_store._session_factory() as db:
            assert db.scalar(
                select(text("initiator_role")).where(text("task_id = 'tk_legacy_role'")).select_from(text("backend_tasks"))
            ) == "USER"
        # 审计链 append-only：历史 actor_role 原样保留，链仍然有效
        hist = [e for e in ctx.chain_store.list_entries(task_id="tk_hist")]
        roles = sorted(json.loads(e.payload_json).get("actor_role", e.actor_role) for e in hist)
        assert "OPERATOR" in roles and "USER" in roles
        assert ctx.chain_store.verify_chain().valid is True
        _ = tok_a


# ================================================================ 二、归属隔离与越权审计


def test_w13_4_10_task_scope_own_by_default_admin_sees_all_and_scope_all_is_admin_only(tmp_path: Path) -> None:
    app = _build_app(tmp_path)
    with TestClient(app) as client:
        ctx = app.state.backend_ctx
        users = _seed_users(ctx, "t_a")
        u_a, u_b, adm = users["u_a"][0], users["u_b"][0], users["adm"][0]
        tok_a = _login(client, "t_a", "u_a", users["u_a"][1])
        tok_adm = _login(client, "t_a", "adm", users["adm"][1])

        _make_task(ctx, "t_a", "tk_a1", u_a.user_id)
        _make_task(ctx, "t_a", "tk_a2", u_a.user_id)
        _make_task(ctx, "t_a", "tk_b1", u_b.user_id)

        # 默认 scope=own：只看到自己发起的任务
        own = client.get("/api/v1/tasks", headers=_hdr(tok_a)).json()
        assert sorted(t["task_id"] for t in own) == ["tk_a1", "tk_a2"]

        # USER 请求全量被 403；非法 scope 400
        assert client.get("/api/v1/tasks?scope=all", headers=_hdr(tok_a)).status_code == 403
        assert client.get("/api/v1/tasks?scope=bogus", headers=_hdr(tok_a)).status_code == 400
        assert client.get("/api/v1/tasks?scope=bogus", headers=_hdr(tok_adm)).status_code == 400

        # ADMIN 默认也是 own，显式 all 才看全租户
        assert client.get("/api/v1/tasks", headers=_hdr(tok_adm)).json() == []
        all_tasks = client.get("/api/v1/tasks?scope=all", headers=_hdr(tok_adm)).json()
        assert sorted(t["task_id"] for t in all_tasks) == ["tk_a1", "tk_a2", "tk_b1"]

        with pytest.raises(HTTPException) as exc:
            resolve_query_scope(u_a, "all")
        assert exc.value.status_code == 403
        assert resolve_query_scope(adm, None) == "own" and resolve_query_scope(adm, "all") == "all"


def test_w13_4_11_by_id_endpoints_enforce_owner_and_write_security_alert(tmp_path: Path) -> None:
    """按 ID 读取/操作/流票据/审计 的所有入口都过归属校验，且越权写 SECURITY_ALERT（含被请求资源 ID）。"""
    app = _build_app(tmp_path)
    with TestClient(app) as client:
        ctx = app.state.backend_ctx
        users = _seed_users(ctx, "t_a")
        u_a, u_b = users["u_a"][0], users["u_b"][0]
        tok_a = _login(client, "t_a", "u_a", users["u_a"][1])
        tok_b = _login(client, "t_a", "u_b", users["u_b"][1])

        _make_task(ctx, "t_a", "tk_a1", u_a.user_id)
        before = len(_owner_violation_alerts(ctx))

        checks = [
            ("GET", "/api/v1/tasks/tk_a1", None),
            ("POST", "/api/v1/tasks/tk_a1/clarify", {"answers": "ok"}),
            ("POST", "/api/v1/tasks/tk_a1/cancel", {"reason": "x"}),
            ("POST", "/api/v1/tasks/tk_a1/takeover/complete", {}),
            ("POST", "/api/v1/auth/stream-ticket", {"task_id": "tk_a1", "channel": "sse"}),
            ("POST", "/api/v1/auth/stream-ticket", {"task_id": "tk_a1", "channel": "ws"}),
            ("GET", "/api/v1/tasks/tk_a1/events?once=true", None),
            ("GET", "/api/v1/audit/tasks/tk_a1", None),
            ("GET", "/api/v1/audit/tasks/tk_a1/frames/fr_x", None),
            ("GET", "/api/v1/audit/tasks/tk_a1/export?format=html", None),
        ]
        for method, path, body in checks:
            resp = client.request(method, path, json=body, headers=_hdr(tok_b))
            assert resp.status_code == 403, f"{method} {path} -> {resp.status_code} {resp.text[:120]}"

        alerts = _owner_violation_alerts(ctx)
        assert len(alerts) >= len(checks) - 1  # 帧反查路径走独立的 404 + SECURITY_ALERT 口径
        assert all(a["tenant_id"] == "t_a" and a["owner_user_id"] == u_a.user_id for a in alerts)
        assert any(a["resource_id"] == "tk_a1" and a["resource_label"] == "任务" for a in alerts)
        assert any(a["resource_label"] == "任务审计记录" for a in alerts)
        # 越权者身份入链，payload 不含任何凭据/令牌
        assert all("token" not in json.dumps(a).lower() and "password" not in json.dumps(a).lower() for a in alerts)
        _ = before, tok_a


def test_w13_4_12_pending_approval_visible_to_peer_but_completed_approval_owner_only(tmp_path: Path) -> None:
    app = _build_app(tmp_path)
    with TestClient(app) as client:
        ctx = app.state.backend_ctx
        users = _seed_users(ctx, "t_a")
        u_a, u_b, adm = users["u_a"][0], users["u_b"][0], users["adm"][0]
        tok_b = _login(client, "t_a", "u_b", users["u_b"][1])
        tok_adm = _login(client, "t_a", "adm", users["adm"][1])
        now = datetime.now(UTC)

        _make_task(ctx, "t_a", "tk_apr", u_a.user_id)
        for apr_id, status in (("apr_pending", "PENDING"), ("apr_done", "APPROVED")):
            ctx.state_store.create_approval(
                approval_id=apr_id, task_id="tk_apr", tenant_id="t_a", profile_id="builtin_range",
                initiator_id=u_a.user_id, initiator_role="USER", dual_review_required=False,
                target_label="提交", page_url="http://127.0.0.1/submit", target_semantic={},
                challenge_dict={}, reconciliation_dict={}, roi_image_base64="", pending_action_dict={},
                expires_at_iso=(now + timedelta(minutes=10)).isoformat(),
            )
            ctx.state_store.mark_approval_resolved(apr_id, status=status, expected_statuses=("PENDING",))

        # 待批单：同租户任何登录用户可读（用于审批）
        assert client.get("/api/v1/approvals/apr_pending", headers=_hdr(tok_b)).status_code == 200
        assert client.get("/api/v1/approvals/pending", headers=_hdr(tok_b)).status_code == 200
        # 已完结审批单：仅发起人或 ADMIN
        assert client.get("/api/v1/approvals/apr_done", headers=_hdr(tok_b)).status_code == 403
        assert client.get("/api/v1/approvals/apr_done", headers=_hdr(tok_adm)).status_code == 200


def test_w13_4_13_scripts_batches_and_exports_are_owner_scoped(tmp_path: Path) -> None:
    app = _build_app(tmp_path)
    with TestClient(app) as client:
        ctx = app.state.backend_ctx
        users = _seed_users(ctx, "t_a")
        u_a, u_b, adm = users["u_a"][0], users["u_b"][0], users["adm"][0]
        tok_a = _login(client, "t_a", "u_a", users["u_a"][1])
        tok_b = _login(client, "t_a", "u_b", users["u_b"][1])
        tok_adm = _login(client, "t_a", "adm", users["adm"][1])

        # --- 剧本归属 ---
        _make_task(ctx, "t_a", "tk_src_a", u_a.user_id)

        # 通过公开 API 落一份带归属的 DRAFT 剧本（created_by_user_id = 来源任务发起人）
        from core.script_models import (
            DistilledStep,
            DistilledScriptVersion,
            ScriptDiffSummary,
            SemanticLocator,
            compute_script_content_sha256,
        )

        steps = (
            DistilledStep(
                step_index=1,
                action="click",
                locator=SemanticLocator(role="button", accessible_name="提交", expected_phase="BUSINESS"),
                recorded_action_level="L1",
            ),
        )
        now_iso = "2026-11-30T00:00:00+00:00"
        draft = DistilledScriptVersion(
            script_id="sc_a",
            tenant_id="t_a",
            name="剧本A",
            profile_id="builtin_range",
            created_by_user_id=u_a.user_id,
            version=1,
            status="DRAFT",
            parent_version=None,
            source_task_id="tk_src_a",
            last_seen_task_id="tk_src_a",
            occurrence_count=1,
            required_params=(),
            amount_columns=(),
            quantity_columns=(),
            allow_business_vault_fields=False,
            steps=steps,
            expected_field_templates=(),
            diff_summary=ScriptDiffSummary(parent_version=None),
            content_sha256=compute_script_content_sha256(
                profile_id="builtin_range",
                allow_business_vault_fields=False,
                required_params=(),
                amount_columns=(),
                quantity_columns=(),
                steps=steps,
                expected_field_templates=(),
            ),
            created_at_iso=now_iso,
            updated_at_iso=now_iso,
        )
        ctx.script_store.save_draft(draft)

        own = client.get("/api/v1/scripts", headers=_hdr(tok_a)).json()
        assert [s["script_id"] for s in own] == ["sc_a"] and own[0]["created_by_user_id"] == u_a.user_id
        assert client.get("/api/v1/scripts", headers=_hdr(tok_b)).json() == []
        assert client.get("/api/v1/scripts?scope=all", headers=_hdr(tok_b)).status_code == 403
        assert [s["script_id"] for s in client.get("/api/v1/scripts?scope=all", headers=_hdr(tok_adm)).json()] == ["sc_a"]
        # 按 ID 读版本：他人 403，ADMIN 200
        assert client.get("/api/v1/scripts/sc_a", headers=_hdr(tok_b)).status_code == 403
        assert client.get("/api/v1/scripts/sc_a/versions/1", headers=_hdr(tok_b)).status_code == 403
        assert client.get("/api/v1/scripts/sc_a", headers=_hdr(tok_adm)).status_code == 200
        # 用他人剧本建任务：他人 403（剧本须已发布，故发起人自己得到的是非 403 的业务错误而非归属拦截）
        r_task = client.post(
            "/api/v1/tasks",
            data={"instruction": "用剧本", "profile_id": "builtin_range", "script_id": "sc_a"},
            headers=_hdr(tok_b),
        )
        assert r_task.status_code == 403
        r_task_owner = client.post(
            "/api/v1/tasks",
            data={"instruction": "用剧本", "profile_id": "builtin_range", "script_id": "sc_a"},
            headers=_hdr(tok_a),
        )
        assert r_task_owner.status_code != 403, r_task_owner.text
        assert any(a["resource_label"] == "剧本" and a["resource_id"] == "sc_a" for a in _owner_violation_alerts(ctx))

        # --- 批次归属 ---
        job_a = ctx.batch_manager.create_batch(
            user=u_a, filename="a.csv", raw_bytes="req\nROW_A\n".encode("utf-8"), execution_mode="instruction",
            schedule_mode="immediate", profile_id="builtin_range", instruction_column_raw="req", schedule_background=False,
        )
        assert [b["batch_id"] for b in client.get("/api/v1/batches", headers=_hdr(tok_a)).json()["items"]] == [job_a.batch_id]
        assert client.get("/api/v1/batches", headers=_hdr(tok_b)).json()["items"] == []
        assert client.get(f"/api/v1/batches/{job_a.batch_id}", headers=_hdr(tok_b)).status_code == 403
        assert client.post(f"/api/v1/batches/{job_a.batch_id}/cancel", headers=_hdr(tok_b)).status_code == 403
        assert client.get(f"/api/v1/batches/{job_a.batch_id}/export?format=html", headers=_hdr(tok_b)).status_code == 403
        assert client.get(f"/api/v1/batches/{job_a.batch_id}", headers=_hdr(tok_adm)).status_code == 200
        assert [b["batch_id"] for b in client.get("/api/v1/batches?scope=all", headers=_hdr(tok_adm)).json()["items"]] == [job_a.batch_id]
        assert client.get("/api/v1/batches?scope=all", headers=_hdr(tok_b)).status_code == 403
        # 批次越权同样写归属告警（含批次 ID）
        assert any(a["resource_label"] == "批量任务" and a["resource_id"] == job_a.batch_id for a in _owner_violation_alerts(ctx))


def test_w13_4_14_analytics_timeline_default_own_and_hide_others(tmp_path: Path) -> None:
    app = _build_app(tmp_path)
    with TestClient(app) as client:
        ctx = app.state.backend_ctx
        users = _seed_users(ctx, "t_a")
        u_a, u_b, adm = users["u_a"][0], users["u_b"][0], users["adm"][0]
        tok_a = _login(client, "t_a", "u_a", users["u_a"][1])
        tok_adm = _login(client, "t_a", "adm", users["adm"][1])

        _make_task(ctx, "t_a", "tk_an_a", u_a.user_id)
        _make_task(ctx, "t_a", "tk_an_b", u_b.user_id)
        ctx.audit_gateway.append_tenant_event(tenant_id="t_a", task_id="tk_an_a", actor_role="USER", actor_id=u_a.user_id, event_kind=AuditEventKind.TASK_STARTED)
        ctx.audit_gateway.append_tenant_event(tenant_id="t_a", task_id="tk_an_b", actor_role="USER", actor_id=u_b.user_id, event_kind=AuditEventKind.TASK_STARTED)
        ctx.audit_gateway.append_tenant_event(
            tenant_id="t_a", task_id="tk_an_a", actor_role="SYSTEM", actor_id="backend",
            event_kind=AuditEventKind.SECURITY_ALERT, payload={"reason": "WS_CONTROL_REJECTED"},
        )

        own_q = "from=2000-01-01T00:00:00Z&to=2100-01-01T00:00:00Z"
        own_sum = client.get(f"/api/v1/analytics/summary?{own_q}", headers=_hdr(tok_a)).json()
        all_sum = client.get(f"/api/v1/analytics/summary?{own_q}&scope=all", headers=_hdr(tok_adm)).json()
        # own 只统计本人发起的任务，必然是全量的真子集；USER 请求全量 403
        assert 0 < int(own_sum["total_tasks"]) < int(all_sum["total_tasks"])
        assert client.get(f"/api/v1/analytics/summary?{own_q}&scope=all", headers=_hdr(tok_a)).status_code == 403
        assert client.get(f"/api/v1/analytics/cost-series?{own_q}&granularity=day", headers=_hdr(tok_a)).status_code == 200

        # 时间轴 own：只见本人任务、不含 SECURITY_ALERT；ADMIN all：全量含他人任务与告警
        own_tl = client.get("/api/v1/audit/timeline", headers=_hdr(tok_a)).json()
        assert {e["task_id"] for e in own_tl["entries"]} == {"tk_an_a"}
        assert all(e["event_kind"] != "SECURITY_ALERT" for e in own_tl["entries"])
        all_tl = client.get("/api/v1/audit/timeline?scope=all", headers=_hdr(tok_adm)).json()
        assert {e["task_id"] for e in all_tl["entries"]} == {"tk_an_a", "tk_an_b"}
        assert any(e["event_kind"] == "SECURITY_ALERT" for e in all_tl["entries"])

        # 单任务审计：发起人本人可读到自己任务的 SECURITY_ALERT（可解释性），含完整事件列表
        own_bundle = client.get("/api/v1/audit/tasks/tk_an_a", headers=_hdr(tok_a)).json()
        assert any(e["event_kind"] == "SECURITY_ALERT" for e in own_bundle["entries"])
        assert set(own_bundle["chain_verification"].keys()) == {"valid"}
        adm_bundle = client.get("/api/v1/audit/tasks/tk_an_a", headers=_hdr(tok_adm)).json()
        assert set(adm_bundle["chain_verification"].keys()) == {"valid", "first_broken_seq", "reason"}

        # 全量链校验 / Vault 审计仅 ADMIN
        assert client.get("/api/v1/audit/chain/verify", headers=_hdr(tok_a)).status_code == 403
        assert client.get("/api/v1/audit/vault", headers=_hdr(tok_a)).status_code == 403
        assert client.get("/api/v1/audit/chain/verify", headers=_hdr(tok_adm)).status_code == 200
        assert client.get("/api/v1/audit/vault", headers=_hdr(tok_adm)).status_code == 200
        _ = adm


def test_w13_4_15_owner_violation_audit_failure_is_fail_closed(tmp_path: Path) -> None:
    """归属越权审计写链失败时必须拒绝服务（503），绝不静默放行或静默吞掉。"""
    app = _build_app(tmp_path)
    with TestClient(app) as client:
        ctx = app.state.backend_ctx
        users = _seed_users(ctx, "t_a")
        u_a, u_b = users["u_a"][0], users["u_b"][0]
        tok_b = _login(client, "t_a", "u_b", users["u_b"][1])
        tok_owner = _login(client, "t_a", "u_a", users["u_a"][1])
        _make_task(ctx, "t_a", "tk_fc", u_a.user_id)

        original = ctx.audit_gateway.append_tenant_event

        def _boom(**kwargs: Any) -> None:
            if kwargs.get("event_kind") == AuditEventKind.SECURITY_ALERT and (kwargs.get("payload") or {}).get("reason") == "OWNER_ISOLATION_VIOLATION":
                raise RuntimeError("audit disk full")
            original(**kwargs)

        ctx.audit_gateway.append_tenant_event = _boom  # type: ignore[method-assign]
        try:
            resp = client.get("/api/v1/tasks/tk_fc", headers=_hdr(tok_b))
            # 审计写链失败 -> 503 AUDIT_PERSISTENCE_FAILED（既不是放行 200，也不是静默 403）
            assert resp.status_code == 503, resp.text
            assert resp.json()["error_code"] == "AUDIT_PERSISTENCE_FAILED"
            # 合法访问者（发起人本人）不受影响：审计回调对其不触发
            assert client.get("/api/v1/tasks/tk_fc", headers=_hdr(tok_owner)).status_code == 200
        finally:
            ctx.audit_gateway.append_tenant_event = original  # type: ignore[method-assign]
        # 审计恢复后，同一越权请求回到正常的 403 归属拦截并留下告警
        assert client.get("/api/v1/tasks/tk_fc", headers=_hdr(tok_b)).status_code == 403
        assert [a["resource_id"] for a in _owner_violation_alerts(ctx)] == ["tk_fc"]


def test_w13_4_16_assert_owner_or_admin_unit_matrix() -> None:
    from backend.models import AuthenticatedUser

    def _u(uid: str, role: str) -> AuthenticatedUser:
        return AuthenticatedUser(user_id=uid, username=uid, tenant_id="t", role=role, display_name="", jti="j", active=True)  # type: ignore[arg-type]

    calls: list[tuple[str, str | None, str | None]] = []
    set_owner_violation_auditor(lambda actor, label, owner, rid: calls.append((actor.user_id, owner, rid)))
    try:
        assert_owner_or_admin(_u("adm", "ADMIN"), "someone_else", resource_label="任务")  # ADMIN 放行且不写告警
        assert_owner_or_admin(_u("u1", "USER"), "u1", resource_label="任务")
        for owner in ("u2", None, ""):
            with pytest.raises(HTTPException) as exc:
                assert_owner_or_admin(_u("u1", "USER"), owner, resource_label="任务", resource_id="tk_x")
            assert exc.value.status_code == 403
        # 无归属历史资源仅 ADMIN 可见；越权告警记录（谁、哪类资源、归属、资源 ID）
        assert calls == [("u1", "u2", "tk_x"), ("u1", None, "tk_x"), ("u1", None, "tk_x")]
        # 未注册审计回调（如独立单测环境）时仍拒绝访问，只是不写告警
        set_owner_violation_auditor(None)
        with pytest.raises(HTTPException) as exc:
            assert_owner_or_admin(_u("u1", "USER"), "u2")
        assert exc.value.status_code == 403
        # 审计回调失败 -> 统一包装为 AuditPersistenceError（由应用层映射 503），不静默放行
        set_owner_violation_auditor(lambda *_a: (_ for _ in ()).throw(RuntimeError("disk full")))
        with pytest.raises(AuditPersistenceError):
            assert_owner_or_admin(_u("u1", "USER"), "u2")
    finally:
        set_owner_violation_auditor(None)


# ================================================================ 三、L3 自批策略与 SafetyGate


def _png_b64() -> str:
    import io

    from PIL import Image

    buf = io.BytesIO()
    Image.new("RGB", (32, 16), (255, 255, 255)).save(buf, format="PNG")
    return base64.b64encode(buf.getvalue()).decode("ascii")


def _seed_pending_approval(ctx: Any, *, tenant_id: str, initiator: Any, dual: bool) -> tuple[str, str]:
    task_id = f"tk_l3_{initiator.username}"
    ctx.state_store.create_task(
        task_id=task_id, tenant_id=tenant_id, initiator_id=initiator.user_id, initiator_role="USER",
        profile_id="builtin_range", credential_id=None, tier="balanced", instruction="l3",
    )
    authority = ctx.executor.approval_authority
    challenge = authority.issue_challenge(
        task_id=task_id, profile_id="builtin_range", initiator_id=initiator.user_id, initiator_role="USER",
        action=BrowserAction(action="click", target_id=9, expected_fields=(), reason="submit"),
        target_element_id=9, target_label="确认提交", page_url="http://127.0.0.1/declare",
        dom_hash="dom_h_w134", reconciliation_digest="rb_w134", ttl_sec=3600,
    )
    apr_id = f"apr_l3_{initiator.username}_{dual}"
    ctx.state_store.create_approval(
        approval_id=apr_id, task_id=task_id, tenant_id=tenant_id, profile_id="builtin_range",
        initiator_id=initiator.user_id, initiator_role="USER", dual_review_required=dual,
        target_label="确认提交", page_url="http://127.0.0.1/declare",
        target_semantic={"role": "button", "accessible_name": "确认提交"},
        challenge_dict=challenge.__dict__, reconciliation_dict={"all_matched": True}, roi_image_base64=_png_b64(),
        pending_action_dict={"action": "click", "target_id": 9},
        expires_at_iso=challenge.expires_at_iso,
    )
    ctx.state_store.update_task(task_id, status="PENDING_HUMAN_APPROVAL", pending_approval_id=apr_id)
    return task_id, apr_id


def test_w13_4_20_self_approval_policy_default_allowed_with_self_audit(tmp_path: Path) -> None:
    """默认（strict_admin_approval=false）且非双人复核：发起人自批不再被 403 拦截。"""

    # 说明：APPROVE 需要活的浏览器会话才能走到签章与点击；在无会话的离线环境里自批会进入
    # 「会话已释放」的重定位重签分支（409 L3_* 重签），而不是 403 SELF_APPROVAL_FORBIDDEN。
    # 自批真正落 SELF_APPROVAL 审计的离线证据见 test_23（REJECT 分支无需会话即可写链）。
    app = _build_app(tmp_path)
    with TestClient(app) as client:
        ctx = app.state.backend_ctx
        users = _seed_users(ctx, "t_a")
        u_a = users["u_a"][0]
        tok_a = _login(client, "t_a", "u_a", users["u_a"][1])

        assert ctx.auth_store.get_tenant_policy("t_a").strict_admin_approval is False
        task_id, apr_id = _seed_pending_approval(ctx, tenant_id="t_a", initiator=u_a, dual=False)

        # 自批走真实 decide_approval：当前无浏览器会话 -> 触发「会话已释放」的重定位重签分支（409），
        # 说明已越过「发起人 != 审批人」硬拦截；审计链写入 SELF_APPROVAL 的前提（签章）发生在重签之后。
        resp = client.post(f"/api/v1/approvals/{apr_id}/decision", json={"decision": "APPROVE", "comment": "自批"}, headers=_hdr(tok_a))
        assert resp.status_code != 403, resp.text
        assert resp.json().get("error_code") != "SELF_APPROVAL_FORBIDDEN"
        _ = task_id


def test_w13_4_21_strict_mode_blocks_self_approval_with_403(tmp_path: Path) -> None:
    app = _build_app(tmp_path)
    with TestClient(app) as client:
        ctx = app.state.backend_ctx
        users = _seed_users(ctx, "t_a")
        u_a, u_b = users["u_a"][0], users["u_b"][0]
        tok_a = _login(client, "t_a", "u_a", users["u_a"][1])
        tok_b = _login(client, "t_a", "u_b", users["u_b"][1])
        tok_adm = _login(client, "t_a", "adm", users["adm"][1])

        # 仅 ADMIN 可改严格模式；USER 403
        assert client.patch("/api/v1/tenant/policy", json={"strict_admin_approval": True}, headers=_hdr(tok_a)).status_code == 403
        pol = client.patch("/api/v1/tenant/policy", json={"strict_admin_approval": True}, headers=_hdr(tok_adm))
        assert pol.status_code == 200 and pol.json()["strict_admin_approval"] is True
        # USER 可读策略（前端据此渲染自批警告/守卫）
        assert client.get("/api/v1/tenant/policy", headers=_hdr(tok_a)).json()["strict_admin_approval"] is True

        task_id, apr_id = _seed_pending_approval(ctx, tenant_id="t_a", initiator=u_a, dual=False)
        resp = client.post(f"/api/v1/approvals/{apr_id}/decision", json={"decision": "APPROVE"}, headers=_hdr(tok_a))
        assert resp.status_code == 403
        assert resp.json()["error_code"] == "SELF_APPROVAL_FORBIDDEN"
        # 审批单未被污染
        assert ctx.state_store.get_approval_for_tenant(apr_id, tenant_id="t_a").status == "PENDING"
        # 他人（普通 USER）在严格模式下仍可审批
        peer = client.post(f"/api/v1/approvals/{apr_id}/decision", json={"decision": "APPROVE"}, headers=_hdr(tok_b))
        assert peer.status_code != 403, peer.text
        assert peer.json().get("error_code") != "SELF_APPROVAL_FORBIDDEN"
        _ = task_id


def test_w13_4_22_dual_review_blocks_self_approval_even_in_default_mode(tmp_path: Path) -> None:
    app = _build_app(tmp_path)
    with TestClient(app) as client:
        ctx = app.state.backend_ctx
        users = _seed_users(ctx, "t_a")
        u_a = users["u_a"][0]
        tok_a = _login(client, "t_a", "u_a", users["u_a"][1])
        task_id, apr_id = _seed_pending_approval(ctx, tenant_id="t_a", initiator=u_a, dual=True)
        resp = client.post(f"/api/v1/approvals/{apr_id}/decision", json={"decision": "APPROVE"}, headers=_hdr(tok_a))
        assert resp.status_code == 403 and resp.json()["error_code"] == "SELF_APPROVAL_FORBIDDEN"
        assert ctx.state_store.get_approval_for_tenant(apr_id, tenant_id="t_a").status == "PENDING"
        _ = task_id


def test_w13_4_23_self_approval_writes_self_approval_audit_through_real_sign_path(
    tmp_path: Path,
) -> None:
    """默认模式下的自批必须真实走完「签章 -> 执行单次点击 -> 写 SELF_APPROVAL 审计」全链路。

    复用 W13.1 的桩浏览器会话：L3 物理闸门、ApprovalAuthority 一次性签章、DOM/Decimal 复核均为真实代码路径，
    仅浏览器为桩。他人审批写 L3_APPROVAL_DECISION / PEER，自批写 SELF_APPROVAL / SELF，二者不可混用。
    """
    import tests.test_w13_1_batch_cancel_live_l3 as w131

    app, pool = w131._build_app(tmp_path)
    ctx = app.state.backend_ctx
    resume_counter = {"count": 0}
    w131._install_stubs(ctx, resume_counter)
    _patch_w131_stub_session()

    with TestClient(app) as client:
        users = _seed_users(ctx, "tenant_a")
        u_a, u_b = users["u_a"][0], users["u_b"][0]
        tok_a = _login(client, "tenant_a", "u_a", users["u_a"][1])
        tok_b = _login(client, "tenant_a", "u_b", users["u_b"][1])

        # ---- (1) 他人审批：USER(u_b) 审 USER(u_a) 的任务 -> L3_APPROVAL_DECISION / PEER ----
        r1 = client.post(
            "/api/v1/tasks",
            data={"instruction": "HIT_L3_PEER", "profile_id": "builtin_range", "start_url": "http://127.0.0.1:18900/declare"},
            headers=_hdr(tok_a),
        )
        assert r1.status_code == 201, r1.text
        task1 = r1.json()["task"]["task_id"]
        assert r1.json()["task"]["status"] == "PENDING_HUMAN_APPROVAL"  # 创建请求内同步执行至 L3 挂起
        apr1 = ctx.state_store.get_task_for_tenant(task1, tenant_id="tenant_a").pending_approval_id
        assert apr1
        d1 = client.post(f"/api/v1/approvals/{apr1}/decision", json={"decision": "APPROVE", "comment": "他人核对放行"}, headers=_hdr(tok_b))
        assert d1.status_code == 200, d1.text
        assert d1.json()["task"]["status"] == "COMPLETED"
        peer_entries = [
            json.loads(e.payload_json) for e in ctx.chain_store.list_entries(task_id=task1)
            if e.event_kind in (AuditEventKind.L3_APPROVAL_DECISION, AuditEventKind.SELF_APPROVAL)
        ]
        assert peer_entries and all(
            e["self_approval"] is False and e["approval_mode"] == "PEER" and e["approver_id"] == u_b.user_id
            for e in peer_entries
        )
        assert not [e for e in ctx.chain_store.list_entries(task_id=task1) if e.event_kind == AuditEventKind.SELF_APPROVAL]

        # ---- (2) 自批：默认模式（strict_admin_approval=False）且非双人复核 -> 放行并写 SELF_APPROVAL ----
        assert ctx.auth_store.get_tenant_policy("tenant_a").strict_admin_approval is False
        r2 = client.post(
            "/api/v1/tasks",
            data={"instruction": "HIT_L3_SELF", "profile_id": "builtin_range", "start_url": "http://127.0.0.1:18900/declare"},
            headers=_hdr(tok_a),
        )
        assert r2.status_code == 201, r2.text
        task2 = r2.json()["task"]["task_id"]
        assert r2.json()["task"]["status"] == "PENDING_HUMAN_APPROVAL"
        apr2 = ctx.state_store.get_task_for_tenant(task2, tenant_id="tenant_a").pending_approval_id
        assert apr2
        # 审批证据包（ROI + Decimal 对账）对发起人本人可见：自批也必须先核验
        ev = client.get(f"/api/v1/approvals/{apr2}", headers=_hdr(tok_a))
        assert ev.status_code == 200 and ev.json()["reconciliation"]["all_matched"] is True
        self_resp = client.post(f"/api/v1/approvals/{apr2}/decision", json={"decision": "APPROVE", "comment": "本人核对后放行"}, headers=_hdr(tok_a))
        assert self_resp.status_code == 200, self_resp.text
        assert self_resp.json()["task"]["status"] == "COMPLETED"
        self_entries = [
            json.loads(e.payload_json) for e in ctx.chain_store.list_entries(task_id=task2)
            if e.event_kind == AuditEventKind.SELF_APPROVAL
        ]
        assert self_entries, "自批必须写 SELF_APPROVAL 审计事件"
        assert all(
            e["self_approval"] is True and e["approval_mode"] == "SELF"
            and e["approver_id"] == u_a.user_id and e["decision"] == "APPROVE"
            for e in self_entries
        )
        # 纵深防御证据：本桩里审批单 initiator_id 为 u_op（≠ u_a），仅凭审批单会漏判为他人审批；
        # 因 task.initiator_id == u_a，decide_approval 仍判定为自批并按自批留痕（宁严勿松）
        apr2_row = ctx.state_store.get_approval_for_tenant(apr2, tenant_id="tenant_a")
        assert apr2_row.initiator_id != u_a.user_id and ctx.state_store.get_task_for_tenant(task2, tenant_id="tenant_a").initiator_id == u_a.user_id
        # 自批任务上不得出现 PEER 决策事件（事件类型与模式一一对应，便于 W14 按自批检索）
        assert not [
            e for e in ctx.chain_store.list_entries(task_id=task2)
            if e.event_kind == AuditEventKind.L3_APPROVAL_DECISION and json.loads(e.payload_json).get("decision") in ("APPROVE", "REJECT")
        ]
        assert resume_counter["count"] == 2  # 两次放行各执行一次单次点击
        assert pool.pool_status()["active_sessions"] == 0
        assert ctx.chain_store.verify_chain().valid is True

        # ---- (3) 审计时间轴可按 SELF_APPROVAL 检索（ADMIN 全量）----
        tok_adm = _login(client, "tenant_a", "adm", users["adm"][1])
        tl = client.get(f"/api/v1/audit/timeline?event_kind=SELF_APPROVAL&scope=all", headers=_hdr(tok_adm))
        assert tl.status_code == 200
        assert any(e["task_id"] == task2 for e in tl.json()["entries"])
        tl_peer = client.get(f"/api/v1/audit/timeline?event_kind=SELF_APPROVAL&scope=all", headers=_hdr(tok_adm)).json()["entries"]
        assert all(e["task_id"] != task1 for e in tl_peer)

def test_w13_4_24_approval_authority_defaults_stay_strict() -> None:
    """ApprovalAuthority 独立使用时默认严格（W05 行为不变）；显式放行自批/同角色时签发与核销使用同一组策略。"""
    action = BrowserAction(action="click", target_id=9, expected_fields=(), reason="submit")

    def _challenge(auth: ApprovalAuthority, tid: str, initiator_role: str, dom: str) -> Any:
        return auth.issue_challenge(
            task_id=tid, profile_id="builtin_range", initiator_id="op1", initiator_role=initiator_role,
            action=action, target_element_id=9, target_label="提交", page_url="http://x/y",
            dom_hash=dom, reconciliation_digest=f"rb_{tid}", ttl_sec=600,
        )

    def _consume(auth: ApprovalAuthority, ch: Any, sig: Any, **flags: bool) -> ApprovalSignature:
        return auth.verify_and_consume(
            ch, sig, current_task_id=ch.task_id, current_profile_id="builtin_range", current_action=action,
            current_url="http://x/y", current_dom_hash=ch.dom_hash, current_reconciliation_digest=ch.reconciliation_digest,
            **flags,
        )

    # (a) 构造函数默认 allowed_approver_roles 仍为 APPROVER：两角色角色名在默认实例里不可签（W05 单测口径）
    default_auth = ApprovalAuthority(HMAC_SECRET)
    ch_a = _challenge(default_auth, "tk_default", "OPERATOR", "dom_a")
    with pytest.raises(InvalidApprovalSignatureError, match="not authorized"):
        default_auth.sign_approval(ch_a, approver_id="apr1", approver_role="USER")
    # 旧严格行为原样保留：自签被拒、同角色被拒
    sig_peer = default_auth.sign_approval(ch_a, approver_id="apr1", approver_role="APPROVER")
    assert sig_peer.signature_hex and sig_peer.approval_id == ch_a.approval_id
    assert _consume(default_auth, ch_a, sig_peer).approval_id == ch_a.approval_id
    ch_self = _challenge(default_auth, "tk_self", "OPERATOR", "dom_s")
    with pytest.raises(InvalidApprovalSignatureError, match="Self-approval blocked"):
        default_auth.sign_approval(ch_self, approver_id="op1", approver_role="APPROVER")
    ch_same = _challenge(default_auth, "tk_same", "APPROVER", "dom_m")
    with pytest.raises(InvalidApprovalSignatureError, match="must be separated"):
        default_auth.sign_approval(ch_same, approver_id="apr2", approver_role="APPROVER")

    # (b) 两角色实例：默认参数仍拒绝同角色与自批
    two_role = ApprovalAuthority(HMAC_SECRET, allowed_approver_roles=("USER", "ADMIN"))
    ch2 = _challenge(two_role, "tk2", "USER", "dom_2")
    with pytest.raises(InvalidApprovalSignatureError, match="must be separated"):
        two_role.sign_approval(ch2, approver_id="apr1", approver_role="USER")
    with pytest.raises(InvalidApprovalSignatureError, match="Self-approval blocked"):
        two_role.sign_approval(ch2, approver_id="op1", approver_role="USER", allow_same_role=True)

    # (c) 显式放行同角色（他人审批，USER 审 USER）：签发成功，核销沿用签发时的策略
    sig_ok = two_role.sign_approval(ch2, approver_id="apr1", approver_role="USER", allow_same_role=True)
    assert _consume(two_role, ch2, sig_ok).signature_hex == sig_ok.signature_hex
    with pytest.raises(InvalidApprovalSignatureError, match="already consumed"):
        _consume(two_role, ch2, sig_ok)  # 一次性签章不可重放

    # (d) 显式放行自批：签发成功；核销不传参时沿用签发记录的策略 -> 放行
    ch_self2 = _challenge(two_role, "tk_self2", "USER", "dom_self2")
    sig_self = two_role.sign_approval(ch_self2, approver_id="op1", approver_role="USER", allow_self_approval=True, allow_same_role=True)
    assert _consume(two_role, ch_self2, sig_self).approver_id == "op1"

    # (e) 纵深：同一自批签章，核销若显式收紧（allow_self_approval=False）必须被拒——策略不能只在签发处生效
    ch_self3 = _challenge(two_role, "tk_self3", "USER", "dom_self3")
    sig_self3 = two_role.sign_approval(ch_self3, approver_id="op1", approver_role="USER", allow_self_approval=True, allow_same_role=True)
    with pytest.raises(InvalidApprovalSignatureError, match="Self-approval blocked"):
        _consume(two_role, ch_self3, sig_self3, allow_self_approval=False, allow_same_role=True)
    # 被拒的签章未被消费：同一 approval_id 仍可在策略满足时完成核销（一次性语义不被破坏）
    assert _consume(two_role, ch_self3, sig_self3).approver_id == "op1"

    # (f) 安全策略文件已收敛为两角色，且应用装配显式传入
    from core.safety_gate import SafetyPolicyStore

    store = SafetyPolicyStore(Path(__file__).resolve().parents[1] / "config" / "safety_policy.yaml")
    assert set(store.allowed_approver_roles) == {"USER", "ADMIN"}
    assert all(normalize_role(r) in ("USER", "ADMIN") for r in store.allowed_approver_roles)
    # 安全策略文件已收敛为两角色
    from core.safety_gate import SafetyPolicyStore

    store = SafetyPolicyStore(Path(__file__).resolve().parents[1] / "config" / "safety_policy.yaml")
    assert set(store.allowed_approver_roles) == {"USER", "ADMIN"}


# ================================================================ 四、用户管理 / Vault 兼容 / 其他


def test_w13_4_30_user_admin_endpoints_and_last_admin_protection(tmp_path: Path) -> None:
    app = _build_app(tmp_path)
    with TestClient(app) as client:
        ctx = app.state.backend_ctx
        users = _seed_users(ctx, "t_a")
        u_a, adm = users["u_a"][0], users["adm"][0]
        tok_a = _login(client, "t_a", "u_a", users["u_a"][1])
        tok_adm = _login(client, "t_a", "adm", users["adm"][1])

        # USER 无权：列表 / 新建 / 改 / 重置密码 / 建管理员
        assert client.get("/api/v1/tenant/users", headers=_hdr(tok_a)).status_code == 403
        assert client.post("/api/v1/tenant/users", json={"username": "n1", "password": PW_NEW, "role": "USER"}, headers=_hdr(tok_a)).status_code == 403
        assert client.patch(f"/api/v1/tenant/users/{u_a.user_id}", json={"active": False}, headers=_hdr(tok_a)).status_code == 403
        assert client.post(f"/api/v1/tenant/users/{u_a.user_id}/reset-password", json={"new_password": "LegacyPass_123!"}, headers=_hdr(tok_a)).status_code == 403

        # ADMIN 列表 / 新建 USER / 新建 ADMIN
        listing = client.get("/api/v1/tenant/users", headers=_hdr(tok_adm))
        assert listing.status_code == 200 and {u["username"] for u in listing.json()} >= {"u_a", "u_b", "adm"}
        assert "password" not in listing.text and "password_hash" not in listing.text
        created = client.post("/api/v1/tenant/users", json={"username": "n_user", "password": PW_NEW, "role": "USER", "display_name": "新用户"}, headers=_hdr(tok_adm))
        assert created.status_code == 201 and created.json()["role"] == "USER" and created.json()["display_name"] == "新用户"
        created_adm = client.post("/api/v1/tenant/users", json={"username": "n_adm", "password": PW_NEW, "role": "ADMIN"}, headers=_hdr(tok_adm))
        assert created_adm.status_code == 201

        # 旧四角色请求体一律 422
        assert client.post("/api/v1/tenant/users", json={"username": "n_old", "password": PW_NEW, "role": "OPERATOR"}, headers=_hdr(tok_adm)).status_code == 422

        # 最后一个 ADMIN 保护：此刻有两个 ADMIN（adm, n_adm）
        assert client.patch(f"/api/v1/tenant/users/{created_adm.json()['user_id']}", json={"active": False}, headers=_hdr(tok_adm)).status_code == 200
        last = client.patch(f"/api/v1/tenant/users/{adm.user_id}", json={"active": False}, headers=_hdr(tok_adm))
        assert last.status_code == 409
        demote = client.patch(f"/api/v1/tenant/users/{adm.user_id}", json={"role": "USER"}, headers=_hdr(tok_adm))
        assert demote.status_code == 409
        assert ctx.auth_store.get_user(adm.user_id).role == "ADMIN" and ctx.auth_store.get_user(adm.user_id).active is True  # type: ignore[union-attr]

        # 启停：停用后该用户 token 立即 401；重新启用恢复
        n_user = created.json()
        tok_n = _login(client, "t_a", "n_user", PW_NEW)
        assert client.patch(f"/api/v1/tenant/users/{n_user['user_id']}", json={"active": False}, headers=_hdr(tok_adm)).status_code == 200
        assert client.get("/api/v1/auth/me", headers=_hdr(tok_n)).status_code == 401
        assert client.post("/api/v1/auth/login", json={"tenant_id": "t_a", "username": "n_user", "password": "LegacyPass_123!"}).status_code == 401
        assert client.patch(f"/api/v1/tenant/users/{n_user['user_id']}", json={"active": True}, headers=_hdr(tok_adm)).status_code == 200

        # 改角色
        role_resp = client.patch(f"/api/v1/tenant/users/{n_user['user_id']}", json={"role": "USER"}, headers=_hdr(tok_adm))
        assert role_resp.status_code == 200 and role_resp.json()["role"] == "USER"

        # 重置密码：响应不回显；旧密码失效、新密码生效；短密码 422；不存在 404
        reset_body = {"new_password": PW_ROTATED}
        reset = client.post(f"/api/v1/tenant/users/{n_user['user_id']}/reset-password", json=reset_body, headers=_hdr(tok_adm))
        assert reset.status_code == 200 and "password" not in reset.text and "password_hash" not in reset.text
        def _login_n(pw: str):
            return client.post("/api/v1/auth/login", json={"tenant_id": "t_a", "username": "n_user", "password": pw})
        assert _login_n(PW_NEW).status_code == 401  # 旧密码已失效
        assert _login_n(PW_ROTATED).status_code == 200  # 新密码生效
        short_resp = client.post(f"/api/v1/tenant/users/{n_user['user_id']}/reset-password", json={"new_password": "short"}, headers=_hdr(tok_adm))
        assert short_resp.status_code == 422
        miss_resp = client.post("/api/v1/tenant/users/usr_nope/reset-password", json={"new_password": PW_ROTATED}, headers=_hdr(tok_adm))
        assert miss_resp.status_code == 404


def test_w13_4_31_demo_login_accounts_use_two_roles(tmp_path: Path) -> None:
    from backend.app import DEMO_LOGIN_ACCOUNTS

    assert DEMO_LOGIN_ACCOUNTS == (
        ("op1", "USER", "普通用户 · 任务执行"),
        ("apr1", "USER", "普通用户 · 他人复核"),
        ("admin1", "ADMIN", "管理员 · 全局管控"),
        ("aud1", "USER", "普通用户 · 台账核验"),
    )


def test_w13_4_32_vault_legacy_role_compatibility(tmp_path: Path) -> None:
    # 历史 OPERATOR 授权对 USER 等价放行；SCRIPT_ADMIN 对 ADMIN 等价放行；反向与其他组合不放行
    assert is_vault_role_allowed("USER", ["OPERATOR"]) is True
    assert is_vault_role_allowed("ADMIN", ["SCRIPT_ADMIN"]) is True
    assert is_vault_role_allowed("USER", ["USER", "ADMIN"]) is True
    assert is_vault_role_allowed("USER", ["SCRIPT_ADMIN"]) is False
    assert is_vault_role_allowed("ADMIN", ["OPERATOR"]) is False
    assert is_vault_role_allowed("USER", []) is False

    app = _build_app(tmp_path)
    with TestClient(app) as client:
        ctx = app.state.backend_ctx
        users = _seed_users(ctx, "t_a")
        adm, u_a = users["adm"][0], users["u_a"][0]
        tok_a = _login(client, "t_a", "u_a", users["u_a"][1])
        tok_adm = _login(client, "t_a", "adm", users["adm"][1])
        now = datetime.now(UTC)
        # 历史授权：grantee_role 仍为 OPERATOR（模拟旧库数据，经底层注册保留原值）
        ctx.task_manager.register_tenant_authorization(
            tenant_id="t_a", authorization_id="AUTH_LEGACY_W134", grantor_name="G", grantee_role="OPERATOR",
            allowlist_profile_id="builtin_range", valid_from=now - timedelta(days=1), valid_until=now + timedelta(days=5),
        )
        ctx.task_manager.register_tenant_credential(
            tenant_id="t_a", credential_id="cred_legacy_w134", display_name="历史凭证", allowlist_profile_id="builtin_range",
            authorization_id="AUTH_LEGACY_W134", login_url_pattern="http://127.0.0.1:18900/login",
            username="u", password="LegacyPass_123!", allowed_roles=("OPERATOR",),
        )
        # 新建凭证默认写两角色
        ctx.task_manager.register_tenant_credential(
            tenant_id="t_a", credential_id="cred_new_w134", display_name="新凭证", allowlist_profile_id="builtin_range",
            authorization_id="AUTH_LEGACY_W134", login_url_pattern="http://127.0.0.1:18900/login", username="u", password="LegacyPass_123!",
        )
        opts_user = {c["credential_id"] for c in client.get("/api/v1/tasks/credential-options", headers=_hdr(tok_a)).json()}
        opts_adm = {c["credential_id"] for c in client.get("/api/v1/tasks/credential-options", headers=_hdr(tok_adm)).json()}
        assert {"cred_legacy_w134", "cred_new_w134"} <= opts_user
        assert "cred_new_w134" in opts_adm
        # Vault 管理仅 ADMIN
        assert client.get("/api/v1/vault/credentials", headers=_hdr(tok_a)).status_code == 403
        assert client.get("/api/v1/vault/credentials", headers=_hdr(tok_adm)).status_code == 200
        _ = adm


def test_w13_4_33_model_config_read_only_for_user(tmp_path: Path) -> None:
    app = _build_app(tmp_path)
    with TestClient(app) as client:
        ctx = app.state.backend_ctx
        users = _seed_users(ctx, "t_a")
        tok_a = _login(client, "t_a", "u_a", users["u_a"][1])
        tok_adm = _login(client, "t_a", "adm", users["adm"][1])

        # USER 只读：目录与当前配置可读，写 / 探活 / 解绑 403
        assert client.get("/api/v1/tenant/model-catalog", headers=_hdr(tok_a)).status_code == 200
        assert client.get("/api/v1/tenant/model-config", headers=_hdr(tok_a)).status_code == 200
        assert client.get("/api/v1/tenant/model-catalog", headers=_hdr(tok_adm)).status_code == 200
        assert (
            client.put(
                "/api/v1/tenant/model-config",
                json={"enabled": True, "model_source": "CATALOG", "preferred_channel_env": "demo", "text_model": "deepseek-ai/DeepSeek-V4.1-Flash"},
                headers=_hdr(tok_a),
            ).status_code
            == 403
        )
        assert client.delete("/api/v1/tenant/model-config", headers=_hdr(tok_a)).status_code == 403
        assert client.post("/api/v1/tenant/model-config/probe", json={"channel_kind": "text", "model_source": "CATALOG"}, headers=_hdr(tok_a)).status_code == 403
        _ = ctx
