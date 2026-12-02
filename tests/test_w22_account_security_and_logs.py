# -*- coding: utf-8 -*-
"""W22 · 账户安全增强（图形验证码/用户协议）、密码策略与自助改密、权限审计链及纯 ASGI 流量日志测试。"""
from __future__ import annotations

import asyncio
import base64
from pathlib import Path
import secrets

from fastapi.testclient import TestClient
import pytest

from backend.app import _CaptchaChallengeStore, _HttpTrafficLogASGI, create_backend_app
from backend.auth_store import AuthStore
from backend.state_store import AuditPersistenceError
from core.audit_models import AuditEventKind
from core.credential_vault import CredentialVault
from core.safety_gate import ApprovalAuthority
from core.settings import AppSettings


def _ephemeral_pw(tag: str = "Pw") -> str:
    return f"W22{tag}!{secrets.token_urlsafe(8)}aA1@"


def _make_settings(tmp_path: Path, **extra: str) -> AppSettings:
    return AppSettings.from_env(
        {
            "MODEL_ENV": "demo",
            "BACKEND_DB_PATH": str(tmp_path / "backend.db"),
            "AUDIT_DB_PATH": str(tmp_path / "audit.db"),
            "VAULT_DB_PATH": str(tmp_path / "vault.db"),
            "AUDIT_FRAMES_DIR": str(tmp_path / "frames"),
            "UPLOAD_DIR": str(tmp_path / "uploads"),
            "DISTILLED_SCRIPTS_DIR": str(tmp_path / "scripts"),
            **extra,
        }
    )


def _create_app(tmp_path: Path, **extra: str):
    return create_backend_app(
        settings=_make_settings(tmp_path, **extra),
        jwt_secret=AuthStore.generate_jwt_secret(),
        approval_hmac_secret=ApprovalAuthority.generate_hmac_secret(),
        vault_master_key=CredentialVault.generate_master_key(),
        start_background_reaper=False,
    )


def _login_hdr(client: TestClient, tenant_id: str, username: str, password: str) -> dict[str, str]:
    resp = client.post(
        "/api/v1/auth/login",
        json={"tenant_id": tenant_id, "username": username, "password": password},
    )
    assert resp.status_code == 200, resp.text
    return {"Authorization": f"Bearer {resp.json()['access_token']}"}


def test_w22_01_captcha_png_one_time_consume_and_xff_rate_limit(tmp_path: Path) -> None:
    app = _create_app(tmp_path)
    store: _CaptchaChallengeStore = app.state.backend_ctx.captcha_store

    with TestClient(app) as client:
        resp = client.get("/api/v1/auth/captcha", headers={"X-Forwarded-For": "203.0.113.10, 10.0.0.2"})
        assert resp.status_code == 200, resp.text
        data = resp.json()
        assert data["captcha_id"].startswith("cap_")
        assert data["expires_in_sec"] == 180
        raw_png = base64.b64decode(data["image_base64"])
        assert raw_png.startswith(b"\x89PNG\r\n\x1a\n")

        # 一次性消费与大小写不敏感
        expected_code, _ = store._challenges[data["captcha_id"]]
        assert store.verify_and_consume(data["captcha_id"], expected_code.lower()) is True
        # 重放同一 captcha_id 必败
        assert store.verify_and_consume(data["captcha_id"], expected_code) is False

        # 错误验证码也消耗挑战防暴力重放
        r2 = client.get("/api/v1/auth/captcha", headers={"X-Forwarded-For": "203.0.113.10"})
        assert r2.status_code == 200
        cid2 = r2.json()["captcha_id"]
        code2, _ = store._challenges[cid2]
        assert store.verify_and_consume(cid2, "WRONG") is False
        assert store.verify_and_consume(cid2, code2) is False

        # 同 IP 第 3..30 次成功，第 31 次 429；另一客户端 XFF 仍放行
        for _ in range(28):
            ok = client.get("/api/v1/auth/captcha", headers={"X-Forwarded-For": "203.0.113.10"})
            assert ok.status_code == 200
        limited = client.get("/api/v1/auth/captcha", headers={"X-Forwarded-For": "203.0.113.10"})
        assert limited.status_code == 429
        assert limited.json()["error_code"] == "RATE_LIMITED"

        other_client = client.get("/api/v1/auth/captcha", headers={"X-Forwarded-For": "203.0.113.99"})
        assert other_client.status_code == 200


def test_w22_02_login_captcha_and_agreement_gating_and_env_fallback(tmp_path: Path) -> None:
    app = _create_app(
        tmp_path,
        LOGIN_CAPTCHA_REQUIRED="1",
        LOGIN_AGREEMENT_REQUIRED="1",
    )
    ctx = app.state.backend_ctx
    ctx.auth_store.ensure_tenant("t_sec", name="Security Tenant")
    pw_adm = _ephemeral_pw("Adm")
    ctx.auth_store.create_user(tenant_id="t_sec", username="adm", password=pw_adm, role="ADMIN")

    with TestClient(app) as client:
        # 未知 tenant_id 只读探询，绝不自动建租户行
        opts_unknown = client.get("/api/v1/auth/login-options", params={"tenant_id": "unknown_tid_w22"})
        assert opts_unknown.status_code == 200
        assert opts_unknown.json()["captcha_required"] is True
        assert opts_unknown.json()["agreement_required"] is True
        assert opts_unknown.json()["agreement_version"] == "v1.0"
        assert ctx.auth_store.get_tenant_or_none("unknown_tid_w22") is None

        # 环境默认开启协议与验证码时：未勾选协议 -> 400 AGREEMENT_REQUIRED
        r_no_agree = client.post(
            "/api/v1/auth/login",
            json={"tenant_id": "t_sec", "username": "adm", "password": pw_adm},
        )
        assert r_no_agree.status_code == 400
        assert r_no_agree.json()["error_code"] == "AGREEMENT_REQUIRED"

        # 勾选协议但缺少验证码 -> 400 CAPTCHA_INVALID
        r_no_cap = client.post(
            "/api/v1/auth/login",
            json={
                "tenant_id": "t_sec",
                "username": "adm",
                "password": pw_adm,
                "agreement_accepted": True,
            },
        )
        assert r_no_cap.status_code == 400
        assert r_no_cap.json()["error_code"] == "CAPTCHA_INVALID"

        # 错验证码 -> 400 CAPTCHA_INVALID，且不可复用该 captcha_id
        c1 = client.get("/api/v1/auth/captcha").json()
        real_code1, _ = ctx.captcha_store._challenges[c1["captcha_id"]]
        r_wrong = client.post(
            "/api/v1/auth/login",
            json={
                "tenant_id": "t_sec",
                "username": "adm",
                "password": pw_adm,
                "captcha_id": c1["captcha_id"],
                "captcha_code": "ZZZZ",
                "agreement_accepted": True,
            },
        )
        assert r_wrong.status_code == 400
        assert r_wrong.json()["error_code"] == "CAPTCHA_INVALID"
        r_replay = client.post(
            "/api/v1/auth/login",
            json={
                "tenant_id": "t_sec",
                "username": "adm",
                "password": pw_adm,
                "captcha_id": c1["captcha_id"],
                "captcha_code": real_code1,
                "agreement_accepted": True,
            },
        )
        assert r_replay.status_code == 400
        assert r_replay.json()["error_code"] == "CAPTCHA_INVALID"

        # 正确验证码（小写）+ 同意协议 -> 200
        c2 = client.get("/api/v1/auth/captcha").json()
        real_code2, _ = ctx.captcha_store._challenges[c2["captcha_id"]]
        r_ok = client.post(
            "/api/v1/auth/login",
            json={
                "tenant_id": "t_sec",
                "username": "adm",
                "password": pw_adm,
                "captcha_id": c2["captcha_id"],
                "captcha_code": real_code2.lower(),
                "agreement_accepted": True,
            },
        )
        assert r_ok.status_code == 200, r_ok.text
        tok = r_ok.json()["access_token"]

        # 租户覆盖关闭后，不传验证码/协议也能登录，且 login-options 同步变更
        p_upd = client.patch(
            "/api/v1/tenant/policy",
            json={"login_captcha_required": False, "login_agreement_required": False},
            headers={"Authorization": f"Bearer {tok}"},
        )
        assert p_upd.status_code == 200
        assert p_upd.json()["effective_login_captcha_required"] is False
        assert p_upd.json()["effective_login_agreement_required"] is False

        opts_off = client.get("/api/v1/auth/login-options", params={"tenant_id": "t_sec"}).json()
        assert opts_off["captcha_required"] is False
        assert opts_off["agreement_required"] is False

        r_plain = client.post(
            "/api/v1/auth/login",
            json={"tenant_id": "t_sec", "username": "adm", "password": pw_adm},
        )
        assert r_plain.status_code == 200


def test_w22_03_password_policy_and_self_service_change_password(tmp_path: Path) -> None:
    app = _create_app(tmp_path)
    ctx = app.state.backend_ctx
    ctx.auth_store.ensure_tenant("t_pw", name="PW Tenant")
    pw_adm = _ephemeral_pw("Adm")
    pw_usr = _ephemeral_pw("Usr")
    ctx.auth_store.create_user(tenant_id="t_pw", username="adm", password=pw_adm, role="ADMIN")
    u_row = ctx.auth_store.create_user(tenant_id="t_pw", username="op_w22", password=pw_usr, role="USER")

    with TestClient(app) as client:
        hdr_adm = _login_hdr(client, "t_pw", "adm", pw_adm)
        hdr_usr = _login_hdr(client, "t_pw", "op_w22", pw_usr)

        # 开启强密码复杂度：至少 10 位，大小写+数字+特殊字符
        pol_r = client.patch(
            "/api/v1/tenant/policy",
            json={
                "password_min_length": 10,
                "password_require_upper": True,
                "password_require_lower": True,
                "password_require_digit": True,
                "password_require_special": True,
            },
            headers=hdr_adm,
        )
        assert pol_r.status_code == 200
        assert pol_r.json()["password_min_length"] == 10

        # 1) 建号弱密码 -> 400 PASSWORD_POLICY_VIOLATION（不与重名 409 混淆）
        weak_create = client.post(
            "/api/v1/tenant/users",
            json={"username": "new_weak", "password": "onlylowercase123", "role": "USER"},
            headers=hdr_adm,
        )
        assert weak_create.status_code == 400
        assert weak_create.json()["error_code"] == "PASSWORD_POLICY_VIOLATION"

        strong_pw = _ephemeral_pw("Strong")
        dup_create = client.post(
            "/api/v1/tenant/users",
            json={"username": "op_w22", "password": strong_pw, "role": "USER"},
            headers=hdr_adm,
        )
        assert dup_create.status_code == 409

        # 2) 重置弱密码 -> 400 PASSWORD_POLICY_VIOLATION
        weak_reset = client.post(
            f"/api/v1/tenant/users/{u_row.user_id}/reset-password",
            json={"new_password": "alllowercaseonly"},
            headers=hdr_adm,
        )
        assert weak_reset.status_code == 400
        assert weak_reset.json()["error_code"] == "PASSWORD_POLICY_VIOLATION"

        # 3) 自助改密：新旧相同、弱密码、原密码错误 -> 5 次 401 + 第 6 次 429 & SECURITY_ALERT
        same_cp = client.post(
            "/api/v1/auth/change-password",
            json={"current_password": pw_usr, "new_password": pw_usr},
            headers=hdr_usr,
        )
        assert same_cp.status_code == 400
        assert same_cp.json()["error_code"] == "PASSWORD_POLICY_VIOLATION"

        weak_cp = client.post(
            "/api/v1/auth/change-password",
            json={"current_password": pw_usr, "new_password": "weakpass99"},
            headers=hdr_usr,
        )
        assert weak_cp.status_code == 400
        assert weak_cp.json()["error_code"] == "PASSWORD_POLICY_VIOLATION"

        for _ in range(5):
            bad_cur = client.post(
                "/api/v1/auth/change-password",
                json={"current_password": "WrongCur_123!", "new_password": strong_pw},
                headers=hdr_usr,
            )
            assert bad_cur.status_code == 401
            assert bad_cur.json()["error_code"] == "INVALID_CURRENT_PASSWORD"

        locked_cp = client.post(
            "/api/v1/auth/change-password",
            json={"current_password": pw_usr, "new_password": strong_pw},
            headers=hdr_usr,
        )
        assert locked_cp.status_code == 429
        assert locked_cp.json()["error_code"] == "REAUTH_RATE_LIMITED"

        # 审计链中存在 SECURITY_ALERT，且无口令明文
        entries = ctx.chain_store.list_entries_desc(limit=50)
        assert any(
            e.event_kind == AuditEventKind.SECURITY_ALERT and "CHANGE_PASSWORD_RATE_LIMITED" in e.payload_json
            for e in entries
        )

        # 用未触发限流的另一个普通用户验证自助改密成功 + 旧密码失效
        pw_u2_init = _ephemeral_pw("U2Init")
        pw_u2_next = _ephemeral_pw("U2Next")
        u2_resp = client.post(
            "/api/v1/tenant/users",
            json={"username": "op_w22_b", "password": pw_u2_init, "role": "USER"},
            headers=hdr_adm,
        )
        assert u2_resp.status_code == 201
        hdr_u2 = _login_hdr(client, "t_pw", "op_w22_b", pw_u2_init)

        ok_cp = client.post(
            "/api/v1/auth/change-password",
            json={"current_password": pw_u2_init, "new_password": pw_u2_next},
            headers=hdr_u2,
        )
        assert ok_cp.status_code == 200
        assert pw_u2_init not in ok_cp.text and pw_u2_next not in ok_cp.text

        assert (
            client.post(
                "/api/v1/auth/login",
                json={"tenant_id": "t_pw", "username": "op_w22_b", "password": pw_u2_init},
            ).status_code
            == 401
        )
        assert (
            client.post(
                "/api/v1/auth/login",
                json={"tenant_id": "t_pw", "username": "op_w22_b", "password": pw_u2_next},
            ).status_code
            == 200
        )

        all_payloads = "\n".join(e.payload_json for e in ctx.chain_store.list_entries_desc(limit=100))
        assert pw_u2_init not in all_payloads and pw_u2_next not in all_payloads


def test_w22_04_permission_audit_events_and_fail_closed_rollback(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    app = _create_app(tmp_path)
    ctx = app.state.backend_ctx
    ctx.auth_store.ensure_tenant("t_aud", name="Audit Tenant")
    pw_adm = _ephemeral_pw("Adm")
    pw_op = _ephemeral_pw("Op")
    pw_reset = _ephemeral_pw("Rst")
    ctx.auth_store.create_user(tenant_id="t_aud", username="adm", password=pw_adm, role="ADMIN")

    with TestClient(app) as client:
        hdr = _login_hdr(client, "t_aud", "adm", pw_adm)

        # 正常流程全部入链
        c_resp = client.post(
            "/api/v1/tenant/users",
            json={"username": "aud_u1", "password": pw_op, "role": "USER", "display_name": "初始名称"},
            headers=hdr,
        )
        assert c_resp.status_code == 201
        uid = c_resp.json()["user_id"]

        u_resp = client.patch(
            f"/api/v1/tenant/users/{uid}",
            json={"role": "ADMIN", "display_name": "升级管理员", "active": True},
            headers=hdr,
        )
        assert u_resp.status_code == 200

        r_resp = client.post(
            f"/api/v1/tenant/users/{uid}/reset-password",
            json={"new_password": pw_reset},
            headers=hdr,
        )
        assert r_resp.status_code == 200

        p_resp = client.patch(
            "/api/v1/tenant/policy",
            json={"password_min_length": 12, "allow_user_byok": False},
            headers=hdr,
        )
        assert p_resp.status_code == 200

        hdr_u1 = _login_hdr(client, "t_aud", "aud_u1", pw_reset)
        pw_self = _ephemeral_pw("Self")
        cp_resp = client.post(
            "/api/v1/auth/change-password",
            json={"current_password": pw_reset, "new_password": pw_self},
            headers=hdr_u1,
        )
        assert cp_resp.status_code == 200

        chain_res = ctx.chain_store.verify_chain()
        assert chain_res.valid is True
        recorded = ctx.chain_store.list_entries_desc(limit=50)
        kinds = {e.event_kind for e in recorded}
        assert {
            AuditEventKind.USER_CREATED,
            AuditEventKind.USER_UPDATED,
            AuditEventKind.USER_PASSWORD_RESET,
            AuditEventKind.USER_PASSWORD_CHANGED,
            AuditEventKind.TENANT_POLICY_UPDATED,
        }.issubset(kinds)
        assert all(
            e.task_id.startswith("admin-auth:t_aud:")
            for e in recorded
            if e.event_kind
            in {
                AuditEventKind.USER_CREATED,
                AuditEventKind.USER_UPDATED,
                AuditEventKind.USER_PASSWORD_RESET,
                AuditEventKind.USER_PASSWORD_CHANGED,
                AuditEventKind.TENANT_POLICY_UPDATED,
            }
        )
        joined_payloads = "\n".join(e.payload_json for e in recorded)
        for sec in (pw_op, pw_reset, pw_self, pw_adm):
            assert sec not in joined_payloads

        # 模拟审计链写入失败 -> 全部 503 且业务库严格回滚前值
        def _boom(*_args, **_kwargs):
            raise AuditPersistenceError("模拟审计账本不可写")

        monkeypatch.setattr(ctx.audit_gateway, "append_tenant_event", _boom)

        fail_create = client.post(
            "/api/v1/tenant/users",
            json={"username": "ghost_u2", "password": _ephemeral_pw("Ghost"), "role": "USER"},
            headers=hdr,
        )
        assert fail_create.status_code == 503
        assert fail_create.json()["error_code"] == "AUDIT_PERSISTENCE_FAILED"
        assert all(u.username != "ghost_u2" for u in ctx.auth_store.list_users("t_aud"))

        fail_upd = client.patch(
            f"/api/v1/tenant/users/{uid}",
            json={"role": "USER", "display_name": "不应保留"},
            headers=hdr,
        )
        assert fail_upd.status_code == 503
        row_after_fail_upd = ctx.auth_store.get_user(uid)
        assert row_after_fail_upd is not None
        assert row_after_fail_upd.role == "ADMIN"
        assert row_after_fail_upd.display_name == "升级管理员"

        pw_should_rollback = _ephemeral_pw("Rollback")
        fail_rst = client.post(
            f"/api/v1/tenant/users/{uid}/reset-password",
            json={"new_password": pw_should_rollback},
            headers=hdr,
        )
        assert fail_rst.status_code == 503
        assert (
            client.post(
                "/api/v1/auth/login",
                json={"tenant_id": "t_aud", "username": "aud_u1", "password": pw_self},
            ).status_code
            == 200
        )

        fail_cp = client.post(
            "/api/v1/auth/change-password",
            json={"current_password": pw_self, "new_password": _ephemeral_pw("FailCp")},
            headers=hdr_u1,
        )
        assert fail_cp.status_code == 503
        assert (
            client.post(
                "/api/v1/auth/login",
                json={"tenant_id": "t_aud", "username": "aud_u1", "password": pw_self},
            ).status_code
            == 200
        )

        fail_pol = client.patch(
            "/api/v1/tenant/policy",
            json={"password_min_length": 20, "strict_admin_approval": True},
            headers=hdr,
        )
        assert fail_pol.status_code == 503
        pol_now = ctx.auth_store.get_tenant_policy("t_aud")
        assert pol_now.password_min_length == 12
        assert pol_now.strict_admin_approval is False


def test_w22_05_asgi_traffic_logs_redaction_isolation_sse_skip_and_fifo(tmp_path: Path) -> None:
    app = _create_app(tmp_path, TRAFFIC_LOG_MAX_ROWS="100")
    ctx = app.state.backend_ctx
    ctx.auth_store.ensure_tenant("t_a", name="Tenant A")
    ctx.auth_store.ensure_tenant("t_b", name="Tenant B")
    pw_a = _ephemeral_pw("AdmA")
    pw_u = _ephemeral_pw("UsrA")
    pw_b = _ephemeral_pw("AdmB")
    ctx.auth_store.create_user(tenant_id="t_a", username="adm_a", password=pw_a, role="ADMIN")
    u_a = ctx.auth_store.create_user(tenant_id="t_a", username="usr_a", password=pw_u, role="USER")
    ctx.auth_store.create_user(tenant_id="t_b", username="adm_b", password=pw_b, role="ADMIN")

    task_a = ctx.state_store.create_task(
        task_id="task_sse_w22",
        tenant_id="t_a",
        initiator_id=u_a.user_id,
        initiator_role="USER",
        profile_id="builtin_range",
        credential_id=None,
        tier="balanced",
        instruction="核验 SSE 流量过滤",
    )

    with TestClient(app) as client:
        # 匿名请求与 /health
        assert client.get("/health").status_code == 200
        assert client.get("/api/v1/auth/captcha", headers={"X-Forwarded-For": "198.51.100.7"}).status_code == 200
        assert (
            client.post(
                "/api/v1/auth/login",
                json={"tenant_id": "t_a", "username": "adm_a", "password": "wrong_password_1"},
            ).status_code
            == 401
        )

        hdr_adm_a = _login_hdr(client, "t_a", "adm_a", pw_a)
        hdr_usr_a = _login_hdr(client, "t_a", "usr_a", pw_u)
        hdr_adm_b = _login_hdr(client, "t_b", "adm_b", pw_b)

        # USER 不可访问流量日志 -> 403
        assert client.get("/api/v1/audit/traffic-logs", headers=hdr_usr_a).status_code == 403

        # SSE once=true + ticket 查询串脱敏；不带 once=true 的长连接 SSE 跳过且不报错
        tkt = client.post(
            "/api/v1/auth/stream-ticket",
            json={"task_id": task_a.task_id, "channel": "sse"},
            headers=hdr_usr_a,
        ).json()["ticket"]
        sse_once = client.get(
            f"/api/v1/tasks/{task_a.task_id}/events",
            params={"once": "true", "ticket": tkt, "token": "tok_secret_val", "safe": "ok"},
        )
        assert sse_once.status_code == 200

        # t_b 流量不应泄露给 t_a
        assert client.get("/api/v1/system/status", headers=hdr_adm_b).status_code == 200

        # 首次查询 t_a 流量日志（应只含 t_a，绝不含 "" 匿名行与 t_b 行）
        logs_r = client.get("/api/v1/audit/traffic-logs", params={"limit": 100}, headers=hdr_adm_a)
        assert logs_r.status_code == 200, logs_r.text
        body = logs_r.json()
        assert body["total"] >= 3
        assert all(item["tenant_id"] == "t_a" for item in body["items"])
        assert all("/health" != item["path"] for item in body["items"])
        assert all(item["path"] != "/api/v1/auth/captcha" for item in body["items"])
        assert body["summary"]["total_requests"] == body["total"]

        sse_rows = [item for item in body["items"] if item["path"] == f"/api/v1/tasks/{task_a.task_id}/events"]
        assert len(sse_rows) == 1
        assert "ticket=***" in sse_rows[0]["query_redacted"]
        assert "token=***" in sse_rows[0]["query_redacted"]
        assert "safe=ok" in sse_rows[0]["query_redacted"]
        assert tkt not in sse_rows[0]["query_redacted"]
        assert "tok_secret_val" not in sse_rows[0]["query_redacted"]

        # 确认底层表里匿名行确实存在，只是绝不会跨租户返出
        all_t_b = client.get("/api/v1/audit/traffic-logs", headers=hdr_adm_b).json()
        assert all(item["tenant_id"] == "t_b" for item in all_t_b["items"])

        # 验证 path_prefix / status_code 筛选
        err_filtered = client.get(
            "/api/v1/audit/traffic-logs",
            params={"path_prefix": "/api/v1/audit/traffic-logs", "status_code": 403},
            headers=hdr_adm_a,
        )
        assert err_filtered.status_code == 200
        assert err_filtered.json()["total"] == 1
        assert err_filtered.json()["summary"]["error_requests"] == 1

        # FIFO 裁剪上限（min 100）：发够超过 100 条，验证库内总行数 <= 100
        for _ in range(105):
            assert client.get("/api/v1/system/status", headers=hdr_adm_a).status_code == 200
        after_fifo = ctx.state_store.query_http_traffic_logs(tenant_id="t_a", limit=200)
        assert after_fifo["total"] <= 100

        # 显式验证纯 ASGI 中间件对不带 once=true 的 SSE 长连接与 WebSocket 零写库跳过
        recorded_before = ctx.state_store.query_http_traffic_logs(tenant_id="t_w22_skip_check")
        assert recorded_before["total"] == 0

        async def _verify_sse_and_ws_skipped() -> None:
            async def _dummy_downstream(scope, receive, send):
                _ = (receive, send)
                state = scope.setdefault("state", {})
                state["traffic_tenant_id"] = "t_w22_skip_check"

            async def _noop_receive():
                return {"type": "http.disconnect"}

            async def _noop_send(_msg):
                return None

            mw = _HttpTrafficLogASGI(_dummy_downstream, state_store=ctx.state_store, max_rows=100)
            await mw(
                {
                    "type": "http",
                    "method": "GET",
                    "path": "/api/v1/tasks/t1/events",
                    "query_string": b"ticket=abc",
                    "headers": [],
                },
                _noop_receive,
                _noop_send,
            )
            await mw(
                {
                    "type": "websocket",
                    "path": "/api/v1/tasks/t1/live",
                    "headers": [],
                },
                _noop_receive,
                _noop_send,
            )

        asyncio.run(_verify_sse_and_ws_skipped())
        assert ctx.state_store.query_http_traffic_logs(tenant_id="t_w22_skip_check")["total"] == 0
