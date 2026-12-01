# -*- coding: utf-8 -*-
"""W16 · 租户级域名白名单管理、ADMIN 界面契约、再验证限流与任务/批次链路离线验收。"""
from __future__ import annotations

from datetime import UTC, datetime, timedelta
import io
import json
from pathlib import Path
import secrets
from typing import Any

from fastapi.testclient import TestClient
from PIL import Image
import pytest

from backend.app import create_backend_app
from backend.auth_store import AuthStore
from backend.batch_manager import BatchValidationError
from backend.models import AuthenticatedUser
from backend.state_store import AuditPersistenceError
from backend.task_manager import TaskConflictError
from core.audit_models import AuditEventKind
from core.credential_vault import CredentialVault
from core.domain_allowlist import DomainNotAllowedError
from core.executor_models import FieldExpectation
from core.planner_models import AgentRunState
from core.safety_gate import ApprovalAuthority
from core.settings import AppSettings


def _pw() -> str:
    return f"W16Pw-{secrets.token_urlsafe(12)}"


def _png() -> bytes:
    im = Image.new("RGB", (160, 120), (238, 242, 248))
    buf = io.BytesIO()
    im.save(buf, format="PNG")
    return buf.getvalue()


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


def _seed(ctx: Any) -> dict[str, tuple[Any, str]]:
    out: dict[str, tuple[Any, str]] = {}
    for tenant in ("t_a", "t_b"):
        ctx.auth_store.ensure_tenant(tenant, name=f"租户-{tenant}")
        for key, role in (("adm", "ADMIN"), ("user", "USER")):
            password = _pw()
            user = ctx.auth_store.create_user(
                tenant_id=tenant,
                username=key,
                password=password,
                role=role,
            )
            out[f"{tenant}_{key}"] = (user, password)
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


def _profile_payload(password: str, profile_id: str = "demo_lan") -> dict[str, Any]:
    return {
        "current_password": password,
        "profile_id": profile_id,
        "name": "标书后台局域网演示",
        "track": "live_demo",
        "valid_days": 30,
        "allowed_hosts": [
            {"pattern": "127.0.0.1", "ports": [18900], "schemes": ["http"]},
        ],
        "auth_redirect_hosts": [
            {"pattern": "127.0.0.1", "ports": [18900], "schemes": ["http"]},
        ],
        "path_prefixes": ["/"],
        "grantee_role": "ADMIN",
    }


def _events(ctx: Any, kind: AuditEventKind) -> list[Any]:
    return [e for e in ctx.chain_store.list_entries() if e.event_kind == kind]


def _audit_payload(entry: Any) -> dict[str, Any]:
    return json.loads(entry.payload_json)


class _StubPage:
    def __init__(self) -> None:
        self.url = ""
        self.frames: list[Any] = []
        self.main_frame = self

    async def screenshot(self, **_kwargs: Any) -> bytes:
        return _png()


class _StubSession:
    def __init__(self, task_id: str, profile_id: str, guard: Any) -> None:
        self.session_id = f"s_{secrets.token_hex(4)}"
        self.task_id = task_id
        self.profile_id = profile_id
        self.allowlist_guard = guard
        self.page = _StubPage()
        self._alive = True

    @property
    def current_url(self) -> str:
        return self.page.url

    def is_alive(self) -> bool:
        return self._alive

    def touch(self) -> None:
        self._alive = True

    async def goto(self, url: str, **_kwargs: Any) -> None:
        self.allowlist_guard.assert_allowed(url, profile_id=self.profile_id, context="navigation")
        self.page.url = url


class _StubPool:
    def __init__(self, global_guard: Any) -> None:
        self.allowlist_guard = global_guard
        self._resolver: Any = None
        self.sessions: dict[str, _StubSession] = {}
        self.last_guard: Any = None

    def set_guard_resolver(self, resolver: Any) -> None:
        self._resolver = resolver

    async def acquire(self, task_id: str, profile_id: str) -> _StubSession:
        guard = self._resolver(task_id, profile_id) if self._resolver else self.allowlist_guard
        guard.get_profile(profile_id)
        self.last_guard = guard
        sess = _StubSession(task_id, profile_id, guard)
        self.sessions[sess.session_id] = sess
        return sess

    async def release(self, session_id: str) -> None:
        sess = self.sessions.pop(session_id, None)
        if sess is not None:
            sess._alive = False

    def pool_status(self) -> dict[str, Any]:
        return {"active_sessions": len(self.sessions)}


def _install_stub_pool(app: Any) -> _StubPool:
    ctx = app.state.backend_ctx
    stub = _StubPool(ctx.browser_pool.allowlist_guard)
    ctx.browser_pool = stub
    ctx.task_manager.browser_pool = stub
    stub.set_guard_resolver(ctx.task_manager._resolve_task_allowlist_guard)
    return stub


def _completed_state(task_id: str) -> AgentRunState:
    return AgentRunState(
        task_id=task_id,
        status="COMPLETED",
        tier="balanced",
        instruction="白名单任务",
        credential_id=None,
        attachment_paths=(),
        attachments=(),
        plan=None,
        expected_fields=(
            FieldExpectation(
                field_key="amount_yuan",
                label="申报金额",
                expected_value="1.00",
                kind="decimal",
            ),
        ),
        tenant_id="t_a",
        receipt_summary={"receipt_no": "W16-OK"},
    )


def test_w16_01_crud_reauth_authorization_audit_and_rate_limit(tmp_path: Path, caplog: pytest.LogCaptureFixture) -> None:
    caplog.set_level("INFO")
    app = _build_app(tmp_path)
    ctx = app.state.backend_ctx
    users = _seed(ctx)
    adm, adm_pw = users["t_a_adm"]
    user, user_pw = users["t_a_user"]
    adm_b, adm_b_pw = users["t_b_adm"]

    with TestClient(app) as client:
        tok = _login(client, "t_a", "adm", adm_pw)
        hdr = _hdr(tok)
        tok_user = _login(client, "t_a", "user", user_pw)
        tok_b = _login(client, "t_b", "adm", adm_b_pw)

        profiles0 = client.get("/api/v1/allowlist/profiles", headers=hdr).json()
        assert {p["profile_id"] for p in profiles0} >= {"builtin_range", "bidguard_demo"}
        assert all(p["source"] == "builtin" and p["editable"] is False for p in profiles0)
        assert all("allowed_hosts" in p and "auth_redirect_hosts" in p for p in profiles0)

        # 错误口令 -> 401 + REAUTH_FAILED 审计，且不创建模板
        bad = _profile_payload("Wrong-"+secrets.token_urlsafe(8))
        r_bad = client.post("/api/v1/tenant/allowlist/profiles", json=bad, headers=hdr)
        assert r_bad.status_code == 401
        assert ctx.state_store.get_allowlist_profile("t_a", "demo_lan") is None
        failed = _events(ctx, AuditEventKind.ALLOWLIST_PROFILE_REAUTH_FAILED)
        assert len(failed) >= 1
        assert _audit_payload(failed[-1])["reason"] == "REAUTH_FAILED"

        # 正确口令新建 -> 201；必须经 register_tenant_authorization 同时落 Vault/绑定/投影
        payload = _profile_payload(adm_pw)
        r_create = client.post("/api/v1/tenant/allowlist/profiles", json=payload, headers=hdr)
        assert r_create.status_code == 201, r_create.text
        created = r_create.json()
        assert created["source"] == "tenant" and created["editable"] is True
        assert created["allowed_hosts"][0]["pattern"] == "127.0.0.1"
        assert created["allowed_hosts"][0]["ports"] == [18900]
        auth_id = created["authorization_id"]
        spec = ctx.state_store.get_authorization_for_tenant(auth_id, tenant_id="t_a")
        assert spec is not None and spec.allowlist_profile_id == "demo_lan"
        # 授权必须已在 Vault 中可绑定凭证（只写投影会 KeyError）
        ctx.task_manager.register_tenant_credential(
            tenant_id="t_a",
            credential_id=f"cred_{secrets.token_hex(6)}",
            display_name="W16 局域网凭证",
            allowlist_profile_id="demo_lan",
            authorization_id=auth_id,
            login_url_pattern="http://127.0.0.1:18900/login",
            username="demo_user",
            password=_pw(),
        )

        list_after = client.get("/api/v1/allowlist/profiles", headers=hdr).json()
        tenant_items = [p for p in list_after if p["source"] == "tenant"]
        assert [p["profile_id"] for p in tenant_items] == ["demo_lan"]
        assert tenant_items[0]["authorization_id"] == auth_id
        created_events = _events(ctx, AuditEventKind.ALLOWLIST_PROFILE_CREATED)
        assert len(created_events) == 1
        assert created_events[0].task_id == "admin-allowlist:t_a:demo_lan"
        assert _audit_payload(created_events[0])["before"] is None
        assert _audit_payload(created_events[0])["after"]["profile_id"] == "demo_lan"

        # 编辑：before/after 审计；口令不出现在响应/审计
        updated_payload = _profile_payload(adm_pw)
        updated_payload["name"] = "更新后的局域网演示"
        updated_payload["allowed_hosts"] = [
            {"pattern": "127.0.0.1", "ports": [18900, 18901], "schemes": ["http"]},
        ]
        r_update = client.put("/api/v1/tenant/allowlist/profiles/demo_lan", json=updated_payload, headers=hdr)
        assert r_update.status_code == 200, r_update.text
        assert r_update.json()["name"] == "更新后的局域网演示"
        updated_events = _events(ctx, AuditEventKind.ALLOWLIST_PROFILE_UPDATED)
        assert len(updated_events) == 1
        upd_payload = _audit_payload(updated_events[0])
        assert upd_payload["before"]["name"] == "标书后台局域网演示"
        assert upd_payload["after"]["name"] == "更新后的局域网演示"
        assert adm_pw not in updated_events[0].payload_json
        assert adm_pw not in r_update.text

        # 停用 -> 200 + DISABLED 审计；列表仍返回但 enabled=false
        r_disable = client.post(
            "/api/v1/tenant/allowlist/profiles/demo_lan/disable",
            json={"current_password": adm_pw},
            headers=hdr,
        )
        assert r_disable.status_code == 200
        assert r_disable.json()["enabled"] is False
        assert len(_events(ctx, AuditEventKind.ALLOWLIST_PROFILE_DISABLED)) == 1
        disabled_row = ctx.state_store.get_allowlist_profile("t_a", "demo_lan")
        assert disabled_row is not None and disabled_row.enabled is False

        # 启用闭环：停用 -> 启用 -> 审计 before/after；仅新会话可用
        r_enable = client.post(
            "/api/v1/tenant/allowlist/profiles/demo_lan/enable",
            json={"current_password": adm_pw},
            headers=hdr,
        )
        assert r_enable.status_code == 200, r_enable.text
        assert r_enable.json()["enabled"] is True
        enabled_events = _events(ctx, AuditEventKind.ALLOWLIST_PROFILE_ENABLED)
        assert len(enabled_events) == 1
        assert enabled_events[0].task_id == "admin-allowlist:t_a:demo_lan"
        enabled_payload = _audit_payload(enabled_events[0])
        assert enabled_payload["before"]["enabled"] is False
        assert enabled_payload["after"]["enabled"] is True
        enabled_row = ctx.state_store.get_allowlist_profile("t_a", "demo_lan")
        assert enabled_row is not None and enabled_row.enabled is True

        # 跨租户/权限：USER 写 403；租户 B 编辑/停用/启用/检查 403；内置 ID 不可覆盖
        assert client.post("/api/v1/tenant/allowlist/profiles", json=_profile_payload(user_pw, "u_lan"), headers=_hdr(tok_user)).status_code == 403
        assert client.put("/api/v1/tenant/allowlist/profiles/demo_lan", json=_profile_payload(adm_b_pw), headers=_hdr(tok_b)).status_code == 403
        assert client.post("/api/v1/tenant/allowlist/profiles/demo_lan/disable", json={"current_password": adm_b_pw}, headers=_hdr(tok_b)).status_code == 403
        assert client.post("/api/v1/tenant/allowlist/profiles/demo_lan/enable", json={"current_password": adm_b_pw}, headers=_hdr(tok_b)).status_code == 403
        assert client.post("/api/v1/tenant/allowlist/profiles/demo_lan/enable", json={"current_password": user_pw}, headers=_hdr(tok_user)).status_code == 403
        assert client.post("/api/v1/allowlist/check", json={"profile_id": "demo_lan", "url": "http://127.0.0.1:18900/"}, headers=_hdr(tok_b)).status_code == 403
        assert client.post("/api/v1/tenant/allowlist/profiles", json=_profile_payload(adm_pw, "builtin_range"), headers=hdr).status_code == 409
        # 跨租户同名创建 409 文案不得泄露其他租户存在性
        r_dup = client.post(
            "/api/v1/tenant/allowlist/profiles",
            json=_profile_payload(adm_b_pw, "demo_lan"),
            headers=_hdr(tok_b),
        )
        assert r_dup.status_code == 409
        assert r_dup.json()["detail"] == "白名单模板 ID 不可用"
        assert "其他租户" not in r_dup.text

        # 再验证失败限流：5 次失败后第 6 次即使口令正确也 429，并写 SECURITY_ALERT
        ctx.allowlist_reauth_limiter._hits.clear()
        for _ in range(5):
            r = client.post(
                "/api/v1/tenant/allowlist/profiles",
                json=_profile_payload("Wrong-"+secrets.token_urlsafe(8), "rate_lan"),
                headers=hdr,
            )
            assert r.status_code == 401
        r_limited = client.post(
            "/api/v1/tenant/allowlist/profiles",
            json=_profile_payload(adm_pw, "rate_lan"),
            headers=hdr,
        )
        assert r_limited.status_code == 429
        rate_alerts = [
            e
            for e in _events(ctx, AuditEventKind.SECURITY_ALERT)
            if _audit_payload(e).get("reason") == "ALLOWLIST_PROFILE_REAUTH_RATE_LIMITED"
        ]
        assert rate_alerts

        # 口令不进入日志/审计 payload
        all_audit_text = "\n".join(e.payload_json for e in ctx.chain_store.list_entries())
        all_log_text = "\n".join(record.getMessage() for record in caplog.records)
        for secret_pw in (adm_pw, user_pw, adm_b_pw):
            assert secret_pw not in all_audit_text
            assert secret_pw not in all_log_text


def test_w16_02_task_guard_snapshot_runtime_block_and_cleanup(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    app = _build_app(tmp_path)
    ctx = app.state.backend_ctx
    users = _seed(ctx)
    adm, adm_pw = users["t_a_adm"]
    user_a, _ = users["t_a_user"]
    user_b, _ = users["t_b_user"]
    stub = _install_stub_pool(app)

    async def _noop_capture(**_kwargs: Any) -> None:
        return None

    monkeypatch.setattr(ctx.task_manager, "_capture_and_log_frame", _noop_capture)

    with TestClient(app) as client:
        tok = _login(client, "t_a", "adm", adm_pw)
        hdr = _hdr(tok)
        r_create = client.post("/api/v1/tenant/allowlist/profiles", json=_profile_payload(adm_pw), headers=hdr)
        assert r_create.status_code == 201, r_create.text
        auth_id = r_create.json()["authorization_id"]
        credential_id = f"cred_{secrets.token_hex(6)}"
        ctx.task_manager.register_tenant_credential(
            tenant_id="t_a",
            credential_id=credential_id,
            display_name="W16 任务凭证",
            allowlist_profile_id="demo_lan",
            authorization_id=auth_id,
            login_url_pattern="http://127.0.0.1:18900/login",
            username="demo_user",
            password=_pw(),
        )

        async def _completed_run(session: Any, **kwargs: Any) -> AgentRunState:
            return _completed_state(kwargs["task_id"])

        monkeypatch.setattr(ctx.orchestrator, "run_task", _completed_run)
        user_obj = AuthenticatedUser(
            user_id=user_a.user_id,
            username=user_a.username,
            tenant_id="t_a",
            role="USER",
            display_name="A",
            jti="jti_a",
        )
        summary = client.portal.call(
            lambda: ctx.task_manager.start_task(
                user=user_obj,
                instruction="局域网白名单任务",
                profile_id="demo_lan",
                start_url="http://127.0.0.1:18900/login",
                credential_id=credential_id,
            )
        )
        assert summary.status == "COMPLETED"
        assert stub.last_guard is not None
        assert stub.last_guard.get_profile("demo_lan").authorization_id == auth_id
        # 任务结束后 guard 缓存必须清理
        assert "task_" not in "".join(ctx.task_manager._allowlist_guards_by_task.keys())

        # 运行期超域：会话 guard 必须记录告警，任务转 TERMINATED_SECURITY 并写本任务 SECURITY_ALERT
        async def _escaped_run(session: Any, **kwargs: Any) -> AgentRunState:
            with pytest.raises(DomainNotAllowedError):
                await session.goto("http://example.com/evil")
            return AgentRunState(
                task_id=kwargs["task_id"],
                status="TERMINATED_SECURITY",
                tier="balanced",
                instruction=kwargs["instruction"],
                credential_id=None,
                attachment_paths=(),
                attachments=(),
                plan=None,
                expected_fields=(),
                tenant_id="t_a",
                security_reason="runtime domain escape",
            )

        monkeypatch.setattr(ctx.orchestrator, "run_task", _escaped_run)
        summary2 = client.portal.call(
            lambda: ctx.task_manager.start_task(
                user=user_obj,
                instruction="运行期逃逸",
                profile_id="demo_lan",
                start_url="http://127.0.0.1:18900/login",
            )
        )
        assert summary2.status == "TERMINATED_SECURITY"
        assert stub.last_guard is not None and stub.last_guard.get_alerts()
        term_alerts = [
            e
            for e in ctx.chain_store.list_entries()
            if e.event_kind == AuditEventKind.SECURITY_ALERT
            and _audit_payload(e).get("reason") == "TERMINATED_SECURITY"
        ]
        assert term_alerts

        # 停用后：直接 start_task 与批量建批均 fail-closed；不占用浏览器席位
        assert client.post(
            "/api/v1/tenant/allowlist/profiles/demo_lan/disable",
            json={"current_password": adm_pw},
            headers=hdr,
        ).status_code == 200
        before_sessions = len(stub.sessions)
        with pytest.raises(TaskConflictError) as exc_info:
            client.portal.call(
                lambda: ctx.task_manager.start_task(
                    user=user_obj,
                    instruction="停用模板任务",
                    profile_id="demo_lan",
                    start_url="http://127.0.0.1:18900/login",
                )
            )
        assert exc_info.value.status_code == 403
        assert exc_info.value.error_code == "ALLOWLIST_PROFILE_UNAVAILABLE"
        assert len(stub.sessions) == before_sessions

        with pytest.raises(BatchValidationError) as batch_exc:
            client.portal.call(
                lambda: ctx.batch_manager.create_batch(
                    user=user_obj,
                    filename="w16.csv",
                    raw_bytes="指令\n局域网任务\n".encode("utf-8"),
                    execution_mode="instruction",
                    profile_id="demo_lan",
                    start_url="http://127.0.0.1:18900/login",
                    instruction_column_raw="指令",
                    schedule_background=False,
                )
            )
        assert batch_exc.value.status_code == 403
        assert batch_exc.value.error_code == "ALLOWLIST_PROFILE_UNAVAILABLE"

        # 启用后任务链路恢复；运行中会话不受追溯影响（本用例只验证新会话）
        assert client.post(
            "/api/v1/tenant/allowlist/profiles/demo_lan/enable",
            json={"current_password": adm_pw},
            headers=hdr,
        ).status_code == 200
        monkeypatch.setattr(ctx.orchestrator, "run_task", _completed_run)
        summary3 = client.portal.call(
            lambda: ctx.task_manager.start_task(
                user=user_obj,
                instruction="启用后任务",
                profile_id="demo_lan",
                start_url="http://127.0.0.1:18900/login",
            )
        )
        assert summary3.status == "COMPLETED"

        # 跨租户：租户 B 使用租户 A 模板启动任务/批量 -> KeyError（app 映射 404）
        user_b_obj = AuthenticatedUser(
            user_id=user_b.user_id,
            username=user_b.username,
            tenant_id="t_b",
            role="USER",
            display_name="B",
            jti="jti_b",
        )
        with pytest.raises(KeyError):
            client.portal.call(
                lambda: ctx.task_manager.start_task(
                    user=user_b_obj,
                    instruction="跨租户",
                    profile_id="demo_lan",
                    start_url="http://127.0.0.1:18900/login",
                )
            )


def test_w16_03_check_endpoint_and_builtin_reserved(tmp_path: Path) -> None:
    app = _build_app(tmp_path)
    ctx = app.state.backend_ctx
    users = _seed(ctx)
    adm, adm_pw = users["t_a_adm"]

    with TestClient(app) as client:
        tok = _login(client, "t_a", "adm", adm_pw)
        hdr = _hdr(tok)
        assert client.post("/api/v1/tenant/allowlist/profiles", json=_profile_payload(adm_pw), headers=hdr).status_code == 201

        ok = client.post(
            "/api/v1/allowlist/check",
            json={"profile_id": "demo_lan", "url": "http://127.0.0.1:18900/login"},
            headers=hdr,
        )
        assert ok.status_code == 200 and ok.json()["allowed"] is True
        bad = client.post(
            "/api/v1/allowlist/check",
            json={"profile_id": "demo_lan", "url": "http://example.com/"},
            headers=hdr,
        )
        assert bad.status_code == 200 and bad.json()["allowed"] is False
        assert client.post(
            "/api/v1/allowlist/check",
            json={"profile_id": "unknown_profile", "url": "http://127.0.0.1:18900/"},
            headers=hdr,
        ).status_code == 404
        assert client.post(
            "/api/v1/allowlist/check",
            json={"profile_id": "demo_lan", "url": "javascript:alert(1)"},
            headers=hdr,
        ).status_code == 200
        assert client.post(
            "/api/v1/allowlist/check",
            json={"profile_id": "demo_lan", "url": "http://127.0.0.1@evil.example.org/"},
            headers=hdr,
        ).json()["allowed"] is False
        assert client.post(
            "/api/v1/tenant/allowlist/profiles",
            json=_profile_payload(adm_pw, "builtin_range"),
            headers=hdr,
        ).status_code == 409
        # 内置模板不可编辑/停用（无租户行 -> 404）
        assert client.put(
            "/api/v1/tenant/allowlist/profiles/builtin_range",
            json=_profile_payload(adm_pw, "builtin_range"),
            headers=hdr,
        ).status_code == 404
        assert client.post(
            "/api/v1/tenant/allowlist/profiles/builtin_range/disable",
            json={"current_password": adm_pw},
            headers=hdr,
        ).status_code == 404


def test_w16_04_audit_persistence_rollback_and_explicit_auth_preserved(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    app = _build_app(tmp_path)
    ctx = app.state.backend_ctx
    users = _seed(ctx)
    adm, adm_pw = users["t_a_adm"]

    with TestClient(app) as client:
        tok = _login(client, "t_a", "adm", adm_pw)
        hdr = _hdr(tok)

        for profile_id in ("rollback_lan", "rollback_enable"):
            resp = client.post(
                "/api/v1/tenant/allowlist/profiles",
                json=_profile_payload(adm_pw, profile_id),
                headers=hdr,
            )
            assert resp.status_code == 201, resp.text
        assert client.post(
            "/api/v1/tenant/allowlist/profiles/rollback_enable/disable",
            json={"current_password": adm_pw},
            headers=hdr,
        ).status_code == 200

        # 显式既有授权：创建审计失败时不得吊销/删除
        explicit_auth_id = f"AUTH-EXPLICIT-{secrets.token_hex(4)}"
        now_dt = datetime.now(UTC)
        ctx.task_manager.register_tenant_authorization(
            tenant_id="t_a",
            authorization_id=explicit_auth_id,
            grantor_name="显式授权",
            grantee_role="ADMIN",
            allowlist_profile_id="explicit_lan",
            allowed_actions=("login",),
            valid_from=now_dt - timedelta(minutes=1),
            valid_until=now_dt + timedelta(days=30),
            now=now_dt,
        )

        def _fail_audit(**_kwargs: Any) -> None:
            raise AuditPersistenceError("injected audit failure")

        monkeypatch.setattr(ctx.task_manager, "_append_audit_strict", _fail_audit)

        update_payload = _profile_payload(adm_pw, "rollback_lan")
        update_payload["name"] = "不应生效的编辑"
        r_update = client.put(
            "/api/v1/tenant/allowlist/profiles/rollback_lan",
            json=update_payload,
            headers=hdr,
        )
        assert r_update.status_code == 503
        assert r_update.json()["error_code"] == "AUDIT_PERSISTENCE_FAILED"
        restored = ctx.state_store.get_allowlist_profile("t_a", "rollback_lan")
        assert restored is not None and restored.name == "标书后台局域网演示"

        r_disable = client.post(
            "/api/v1/tenant/allowlist/profiles/rollback_lan/disable",
            json={"current_password": adm_pw},
            headers=hdr,
        )
        assert r_disable.status_code == 503
        assert r_disable.json()["error_code"] == "AUDIT_PERSISTENCE_FAILED"
        restored = ctx.state_store.get_allowlist_profile("t_a", "rollback_lan")
        assert restored is not None and restored.enabled is True

        r_enable = client.post(
            "/api/v1/tenant/allowlist/profiles/rollback_enable/enable",
            json={"current_password": adm_pw},
            headers=hdr,
        )
        assert r_enable.status_code == 503
        assert r_enable.json()["error_code"] == "AUDIT_PERSISTENCE_FAILED"
        restored = ctx.state_store.get_allowlist_profile("t_a", "rollback_enable")
        assert restored is not None and restored.enabled is False

        auto_ids: list[str] = []
        original_register = ctx.task_manager.register_tenant_authorization

        def _record_register(**kwargs: Any) -> Any:
            spec = original_register(**kwargs)
            auto_ids.append(spec.authorization_id)
            return spec

        monkeypatch.setattr(ctx.task_manager, "register_tenant_authorization", _record_register)
        r_create = client.post(
            "/api/v1/tenant/allowlist/profiles",
            json=_profile_payload(adm_pw, "rollback_create"),
            headers=hdr,
        )
        assert r_create.status_code == 503
        assert r_create.json()["error_code"] == "AUDIT_PERSISTENCE_FAILED"
        assert ctx.state_store.get_allowlist_profile("t_a", "rollback_create") is None
        assert len(auto_ids) == 1
        auto_id = auto_ids[0]
        auto_spec = ctx.state_store.get_authorization_for_tenant(auto_id, tenant_id="t_a")
        assert auto_spec is not None and auto_spec.revoked is True
        assert ctx.state_store.get_resource_tenant("authorization", auto_id) is None
        assert any(
            entry.authorization_id == auto_id and entry.action == "revoke_authorization"
            for entry in ctx.vault.list_audit_logs()
        )

        explicit_payload = _profile_payload(adm_pw, "explicit_lan")
        explicit_payload["authorization_id"] = explicit_auth_id
        r_explicit = client.post(
            "/api/v1/tenant/allowlist/profiles",
            json=explicit_payload,
            headers=hdr,
        )
        assert r_explicit.status_code == 503
        assert r_explicit.json()["error_code"] == "AUDIT_PERSISTENCE_FAILED"
        assert ctx.state_store.get_allowlist_profile("t_a", "explicit_lan") is None
        explicit_spec = ctx.state_store.get_authorization_for_tenant(explicit_auth_id, tenant_id="t_a")
        assert explicit_spec is not None and explicit_spec.revoked is False
        assert ctx.state_store.get_resource_tenant("authorization", explicit_auth_id) == "t_a"
