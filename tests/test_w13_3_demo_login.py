# -*- coding: utf-8 -*-
"""W13.3 · 本地演示快捷登录、SecretStr 配置校验、固定白名单鉴权与开发种子脚本回归测试。"""
from __future__ import annotations

import logging
from pathlib import Path
from typing import Any

from fastapi.testclient import TestClient
import pytest

from backend.app import create_backend_app
from backend.auth_store import AuthStore
from core.settings import AppSettings
from scripts import seed_dev_accounts


def _make_settings(tmp_path: Path, **extra_env: str) -> AppSettings:
    env = {
        "MODEL_ENV": "demo",
        "SILICONFLOW_API_KEY": "sf_platform_secret_key_w13_3",
        "PRIVATE_API_KEY": "priv_platform_secret_key_w13_3",
        "BROWSER_POOL_MAX_SESSIONS": "1",
        "BROWSER_HEADLESS": "1",
        "AUDIT_FRAMES_DIR": str(tmp_path / "audit_frames"),
        "AUDIT_DB_PATH": str(tmp_path / "audit" / "audit.db"),
        "BACKEND_DB_PATH": str(tmp_path / "backend" / "backend.db"),
        "VAULT_DB_PATH": str(tmp_path / "vault" / "vault.db"),
        "DISTILLED_SCRIPTS_DIR": str(tmp_path / "distilled_scripts"),
        "UPLOAD_DIR": str(tmp_path / "uploads"),
        **extra_env,
    }
    return AppSettings.from_env(env)


def _build_app(cfg: AppSettings) -> Any:
    return create_backend_app(
        settings=cfg,
        jwt_secret="W13_3_Jwt_Secret_Key_32_Bytes_Minimum!!",
        approval_hmac_secret="W13_3_Hmac_Secret_Key_32_Bytes_Min!!",
        vault_master_key="0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
        start_background_reaper=False,
    )


def test_w13_3_01_demo_login_disabled_by_default(tmp_path: Path) -> None:
    cfg = _make_settings(tmp_path)
    assert cfg.demo_login_enabled is False
    app = _build_app(cfg)
    with TestClient(app) as client:
        r_opt = client.get("/api/v1/auth/login-options")
        assert r_opt.status_code == 200
        assert r_opt.json() == {"demo_login_enabled": False, "tenant_id": "", "accounts": []}

        r_login = client.post("/api/v1/auth/demo-login", json={"username": "op1"})
        assert r_login.status_code == 404


def test_w13_3_02_demo_login_enabled_flow_scrypt_whitelist_tenant_pin_and_log_safety(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    caplog: pytest.LogCaptureFixture,
) -> None:
    demo_pw = "DemoQuickPass_W13_3!"
    other_pw = "DifferentTenantB_2026!"
    wrong_pw = "MismatchServerPass_99!"

    cfg = _make_settings(
        tmp_path,
        DEMO_LOGIN_ENABLED="1",
        DEMO_LOGIN_TENANT_ID="tenant_a",
        DEMO_LOGIN_PASSWORD=demo_pw,
    )
    app = _build_app(cfg)
    ctx = app.state.backend_ctx

    with TestClient(app) as client:
        # 1) login-options 公开返回双账号（W15 起默认 2 个），响应无 password/password_hash/user_id
        r_opt = client.get("/api/v1/auth/login-options")
        assert r_opt.status_code == 200
        body = r_opt.json()
        assert body["demo_login_enabled"] is True
        assert body["tenant_id"] == "tenant_a"
        assert [a["username"] for a in body["accounts"]] == ["op1", "admin1"]
        raw_txt = r_opt.text
        for forbidden in ("password", "password_hash", "user_id", demo_pw):
            assert forbidden not in raw_txt

        # 2) 未建号时走真实 scrypt 鉴权 -> 401（绝不免密放行）
        assert client.post("/api/v1/auth/demo-login", json={"username": "op1"}).status_code == 401

        # 3) 非白名单用户名 -> 403；传入额外 tenant_id 字段 -> 422 (extra=forbid)
        assert client.post("/api/v1/auth/demo-login", json={"username": "not_in_whitelist"}).status_code == 403
        assert client.post("/api/v1/auth/demo-login", json={"username": "op1", "tenant_id": "tenant_b"}).status_code == 422

        # 4) 在 tenant_b 同名建 op1（不同密码），确认 demo-login 仅绑定 demo_login_tenant_id
        ctx.auth_store.create_user(tenant_id="tenant_b", username="op1", password=other_pw, role="USER")
        assert client.post("/api/v1/auth/demo-login", json={"username": "op1"}).status_code == 401

        # 5) 使用 seed_dev_accounts 幂等建号
        for k, v in (
            ("MODEL_ENV", "demo"),
            ("BACKEND_DB_PATH", str(tmp_path / "backend" / "backend.db")),
            ("JWT_SECRET_KEY", "W13_3_Jwt_Secret_Key_32_Bytes_Minimum!!"),
            ("VAULT_MASTER_KEY", "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"),
            ("APPROVAL_HMAC_SECRET", "W13_3_Hmac_Secret_Key_32_Bytes_Min!!"),
            ("DEMO_LOGIN_ENABLED", "1"),
            ("DEMO_LOGIN_TENANT_ID", "tenant_a"),
            ("DEMO_LOGIN_PASSWORD", demo_pw),
        ):
            monkeypatch.setenv(k, v)

        rc = seed_dev_accounts.main([])
        assert rc == 0

        # 6) 真实 authenticate_user + scrypt 签发正常 TokenResponse + /auth/me 200 + WARNING 日志无泄漏
        with caplog.at_level(logging.WARNING, logger="backend.app"):
            r_ok = client.post("/api/v1/auth/demo-login", json={"username": "op1"})
        assert r_ok.status_code == 200, r_ok.text
        tok_data = r_ok.json()
        assert tok_data["token_type"] == "bearer"
        assert tok_data["user"]["tenant_id"] == "tenant_a"
        assert tok_data["user"]["username"] == "op1"
        assert demo_pw not in r_ok.text

        r_me = client.get("/api/v1/auth/me", headers={"Authorization": f"Bearer {tok_data['access_token']}"})
        assert r_me.status_code == 200
        assert r_me.json()["tenant_id"] == "tenant_a"
        assert r_me.json()["role"] == "USER"

        demo_logs = [rec.getMessage() for rec in caplog.records if "DEMO_LOGIN" in rec.getMessage()]
        assert len(demo_logs) == 1
        assert "tenant=tenant_a username=op1 client=" in demo_logs[0]
        assert demo_pw not in demo_logs[0]
        assert tok_data["access_token"] not in demo_logs[0]

    # 7) 服务端持错密码启动 -> 401（绝不免密放行）
    cfg_wrong = _make_settings(
        tmp_path,
        DEMO_LOGIN_ENABLED="1",
        DEMO_LOGIN_TENANT_ID="tenant_a",
        DEMO_LOGIN_PASSWORD=wrong_pw,
    )
    app_wrong = _build_app(cfg_wrong)
    with TestClient(app_wrong) as client_wrong:
        assert client_wrong.post("/api/v1/auth/demo-login", json={"username": "op1"}).status_code == 401


def test_w13_3_03_settings_fail_closed_secret_str_and_seed_idempotent_reset(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    pw1 = "InitialDemoSecret_1!"
    pw2 = "RotatedDemoSecret_2!"

    # 1) W31：MODEL_ENV=prod 与 DEMO_LOGIN_ENABLED=1 / SHOW_DEMO_LOGIN=1 已解耦（不再抛错）
    cfg_prod_cards = _make_settings(
        tmp_path,
        MODEL_ENV="prod",
        DEMO_LOGIN_ENABLED="1",
        DEMO_LOGIN_PASSWORD=pw1,
    )
    assert cfg_prod_cards.model_env == "prod"
    assert cfg_prod_cards.demo_login_enabled is True
    assert cfg_prod_cards.demo_login_password.get_secret_value() == pw1

    # 1b) W31：独立 ADMIN_INITIAL_PASSWORD + SHOW_DEMO_LOGIN 开关与 SecretStr 脱敏
    cfg_show_off = _make_settings(
        tmp_path,
        MODEL_ENV="prod",
        SHOW_DEMO_LOGIN="0",
        ADMIN_INITIAL_PASSWORD=pw1,
    )
    assert cfg_show_off.demo_login_enabled is False
    assert cfg_show_off.admin_initial_password.get_secret_value() == pw1
    assert pw1 not in repr(cfg_show_off)
    assert pw1 not in str(cfg_show_off)
    assert pw1 not in repr(cfg_show_off.model_dump())

    cfg_show_on = _make_settings(
        tmp_path,
        MODEL_ENV="prod",
        SHOW_DEMO_LOGIN="1",
        ADMIN_INITIAL_PASSWORD=pw1,
    )
    assert cfg_show_on.demo_login_enabled is True
    assert cfg_show_on.demo_login_password.get_secret_value() == pw1

    # 2) 密码不足 8 位 -> ValueError；空 tenant_id -> ValueError
    with pytest.raises(ValueError, match="at least 8"):
        _make_settings(tmp_path, DEMO_LOGIN_ENABLED="1", DEMO_LOGIN_PASSWORD="short7!")
    with pytest.raises(ValueError, match="DEMO_LOGIN_TENANT_ID"):
        _make_settings(tmp_path, DEMO_LOGIN_ENABLED="1", DEMO_LOGIN_TENANT_ID="", DEMO_LOGIN_PASSWORD=pw1)

    # 3) SecretStr 不在 repr/str/model_dump 出现明文
    cfg = _make_settings(tmp_path, DEMO_LOGIN_ENABLED="1", DEMO_LOGIN_PASSWORD=pw1)
    assert pw1 not in repr(cfg)
    assert pw1 not in str(cfg)
    assert pw1 not in repr(cfg.model_dump())
    assert cfg.demo_login_password.get_secret_value() == pw1

    # 4) 未开启时 seed_dev_accounts 返回 2
    for k, v in (
        ("MODEL_ENV", "demo"),
        ("BACKEND_DB_PATH", str(tmp_path / "backend" / "backend.db")),
        ("JWT_SECRET_KEY", "W13_3_Jwt_Secret_Key_32_Bytes_Minimum!!"),
        ("VAULT_MASTER_KEY", "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"),
        ("APPROVAL_HMAC_SECRET", "W13_3_Hmac_Secret_Key_32_Bytes_Min!!"),
        ("DEMO_LOGIN_ENABLED", "0"),
        ("DEMO_LOGIN_PASSWORD", ""),
    ):
        monkeypatch.setenv(k, v)
    assert seed_dev_accounts.main([]) == 2
    capsys.readouterr()

    # 5) 开启并执行建号 + 幂等重跑 + --reset 密码重置，全输出零明文密码
    monkeypatch.setenv("DEMO_LOGIN_ENABLED", "1")
    monkeypatch.setenv("DEMO_LOGIN_TENANT_ID", "tenant_a")
    monkeypatch.setenv("DEMO_LOGIN_PASSWORD", pw1)
    assert seed_dev_accounts.main([]) == 0
    out1 = capsys.readouterr().out
    assert "created tenant_a op1 USER" in out1
    assert pw1 not in out1

    # 第二次无 --reset：全部 exists，不覆盖原密码
    monkeypatch.setenv("DEMO_LOGIN_PASSWORD", pw2)
    assert seed_dev_accounts.main([]) == 0
    out2 = capsys.readouterr().out
    assert out2.count("exists tenant_a ") == 2
    assert pw1 not in out2 and pw2 not in out2

    store = AuthStore(
        db_path=tmp_path / "backend" / "backend.db",
        jwt_secret="W13_3_Jwt_Secret_Key_32_Bytes_Minimum!!",
    )
    # 仍应匹配 pw1（未被无 --reset 重跑覆盖）
    assert store.authenticate_user("tenant_a", "op1", pw1).username == "op1"

    # --reset 后：旧密码 pw1 失败，新密码 pw2 通过
    assert seed_dev_accounts.main(["--reset"]) == 0
    out3 = capsys.readouterr().out
    assert out3.count("reset tenant_a ") == 2
    assert pw1 not in out3 and pw2 not in out3

    with pytest.raises(Exception):
        store.authenticate_user("tenant_a", "op1", pw1)
    assert store.authenticate_user("tenant_a", "op1", pw2).username == "op1"

    # 6) W31：仅凭 ADMIN_INITIAL_PASSWORD（MODEL_ENV=prod、SHOW_DEMO_LOGIN=0）即可幂等建号与 --reset
    monkeypatch.setenv("MODEL_ENV", "prod")
    monkeypatch.delenv("DEMO_LOGIN_ENABLED", raising=False)
    monkeypatch.delenv("DEMO_LOGIN_PASSWORD", raising=False)
    monkeypatch.setenv("SHOW_DEMO_LOGIN", "0")
    monkeypatch.setenv("ADMIN_INITIAL_PASSWORD", pw1)
    assert seed_dev_accounts.main(["--reset"]) == 0
    out4 = capsys.readouterr().out
    assert out4.count("reset tenant_a ") == 2
    assert pw1 not in out4
    assert store.authenticate_user("tenant_a", "admin1", pw1).role == "ADMIN"

    # reset_user_password 参数与不存在异常边界
    with pytest.raises(ValueError):
        store.reset_user_password(tenant_id="tenant_a", username="op1", password="123")
    with pytest.raises(KeyError):
        store.reset_user_password(tenant_id="tenant_a", username="nobody", password=pw2)
