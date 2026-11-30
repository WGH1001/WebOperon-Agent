# -*- coding: utf-8 -*-
"""W13.5 · 个人模型配置与管理员全局默认卡全量验收测试（SQLite，零硬编码口令字面量）。"""
from __future__ import annotations

from datetime import UTC, datetime
from decimal import Decimal
import json
from pathlib import Path
import secrets
import socket
import sqlite3
from typing import Any

from fastapi.testclient import TestClient
import pytest

from backend.app import create_backend_app
from backend.auth_store import AuthStore, _model_config_aad, _user_model_config_aad
from core.credential_vault import CredentialVault, VaultIntegrityError, decrypt_aes_gcm_text
from core.llm_gateway import LLMGateway, TenantLLMContext, VisionByokRequiredError
from core.settings import AppSettings


def _rand_pw() -> str:
    return f"Pw-{secrets.token_urlsafe(12)}"


def _rand_key() -> str:
    return f"sk-{secrets.token_urlsafe(18)}"


def _hdr(token: str) -> dict[str, str]:
    return {"Authorization": f"Bearer {token}"}


def _patch_public_dns(monkeypatch: pytest.MonkeyPatch) -> None:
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
        if host_l.endswith(".example.com") or host_l.endswith(".example.org"):
            return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("93.184.216.34", eff_port))]
        if host_l == "rebind-private.test":
            return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("198.18.1.160", eff_port))]
        return real_getaddrinfo(host, port, family, type, proto, flags)  # type: ignore[arg-type]

    monkeypatch.setattr("core.llm_gateway.socket.getaddrinfo", _fake_getaddrinfo)


def _make_settings(tmp_path: Path, **extra: str) -> AppSettings:
    return AppSettings.from_env(
        {
            "MODEL_ENV": "demo",
            "BACKEND_DB_PATH": str(tmp_path / "backend.db"),
            "AUDIT_DB_PATH": str(tmp_path / "audit.db"),
            "VAULT_DB_PATH": str(tmp_path / "vault.db"),
            "AUDIT_FRAMES_DIR": str(tmp_path / "audit_frames"),
            "UPLOAD_DIR": str(tmp_path / "uploads"),
            "DISTILLED_SCRIPTS_DIR": str(tmp_path / "distilled_scripts"),
            "SUSPENDED_TASK_MAX_HOLD_SEC": "30",
            **extra,
        }
    )


def _login(client: TestClient, tenant_id: str, username: str, password: str) -> str:
    resp = client.post(
        "/api/v1/auth/login",
        json={"tenant_id": tenant_id, "username": username, "password": password},
    )
    assert resp.status_code == 200, resp.text
    return resp.json()["access_token"]


def _setup_two_tenants(tmp_path: Path, **extra_env: str):
    settings = _make_settings(tmp_path, **extra_env)
    app = create_backend_app(
        settings=settings,
        jwt_secret=AuthStore.generate_jwt_secret(),
        approval_hmac_secret=AuthStore.generate_jwt_secret(),
        vault_master_key=CredentialVault.generate_master_key(),
        start_background_reaper=False,
    )
    ctx = app.state.backend_ctx
    ctx.auth_store.ensure_tenant("t_a", name="租户A")
    ctx.auth_store.ensure_tenant("t_b", name="租户B")
    pws = {
        "adm_a": _rand_pw(),
        "u1": _rand_pw(),
        "u2": _rand_pw(),
        "adm_b": _rand_pw(),
        "ub1": _rand_pw(),
    }
    adm_a = ctx.auth_store.create_user(tenant_id="t_a", username="adm_a", password=pws["adm_a"], role="ADMIN")
    u1 = ctx.auth_store.create_user(tenant_id="t_a", username="u1", password=pws["u1"], role="USER")
    u2 = ctx.auth_store.create_user(tenant_id="t_a", username="u2", password=pws["u2"], role="USER")
    adm_b = ctx.auth_store.create_user(tenant_id="t_b", username="adm_b", password=pws["adm_b"], role="ADMIN")
    ub1 = ctx.auth_store.create_user(tenant_id="t_b", username="ub1", password=pws["ub1"], role="USER")
    users = {"adm_a": adm_a, "u1": u1, "u2": u2, "adm_b": adm_b, "ub1": ub1}
    return app, ctx, users, pws


def test_01_sqlite_legacy_migration_adds_allow_user_byok_and_creates_user_model_configs(tmp_path: Path) -> None:
    """SQLite 旧库无 allow_user_byok 列时自动 PRAGMA + ALTER TABLE 补列（默认 True），修改后重启不丢失，且建出 user_model_configs。"""
    db_path = tmp_path / "legacy_backend.db"
    jwt_secret = AuthStore.generate_jwt_secret()
    master_key = CredentialVault.generate_master_key()

    s1 = AuthStore(db_path=db_path, jwt_secret=jwt_secret, vault_master_key=master_key)
    s1.ensure_tenant("t_old", name="旧租户")
    s1.close()

    # 模拟旧库缺少 allow_user_byok 列与 user_model_configs 表
    con = sqlite3.connect(str(db_path))
    try:
        con.execute("ALTER TABLE tenants DROP COLUMN allow_user_byok")
        con.execute("DROP TABLE user_model_configs")
        con.commit()
        cols = {r[1] for r in con.execute("PRAGMA table_info(tenants)").fetchall()}
        assert "allow_user_byok" not in cols
    finally:
        con.close()

    s2 = AuthStore(db_path=db_path, jwt_secret=jwt_secret, vault_master_key=master_key)
    try:
        assert s2.get_tenant_policy("t_old").allow_user_byok is True
        s2.update_tenant_policy("t_old", allow_user_byok=False)
        assert s2.get_tenant_policy("t_old").allow_user_byok is False
        s2.upsert_user_model_config(
            tenant_id="t_old",
            user_id="usr_legacy_1",
            model_source="CATALOG",
            text_model="zai-org/GLM-5.3-Flash",
            updated_by="usr_legacy_1",
        )
    finally:
        s2.close()

    s3 = AuthStore(db_path=db_path, jwt_secret=jwt_secret, vault_master_key=master_key)
    try:
        assert s3.get_tenant_policy("t_old").allow_user_byok is False
        row = s3.get_user_model_config("t_old", "usr_legacy_1")
        assert row is not None
        assert row.text_model == "zai-org/GLM-5.3-Flash"
    finally:
        s3.close()


def test_02_user_isolation_catalog_read_and_admin_cross_tenant_404(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """两 USER 互相隔离；USER 可读目录与租户默认（零明文 Key）但写/管端点 403；ADMIN 分页管理本租户，他租户 user_id 一律 404。"""
    _patch_public_dns(monkeypatch)
    app, _, users, pws = _setup_two_tenants(tmp_path)
    tenant_key = _rand_key()
    u1_key = _rand_key()
    u2_key = _rand_key()
    ub1_key = _rand_key()

    with TestClient(app) as client:
        tok_adm_a = _login(client, "t_a", "adm_a", pws["adm_a"])
        tok_u1 = _login(client, "t_a", "u1", pws["u1"])
        tok_u2 = _login(client, "t_a", "u2", pws["u2"])
        tok_ub1 = _login(client, "t_b", "ub1", pws["ub1"])

        # ADMIN 配置租户全局 BYOK
        r_t = client.put(
            "/api/v1/tenant/model-config",
            headers=_hdr(tok_adm_a),
            json={
                "enabled": True,
                "model_source": "BYOK",
                "custom_base_url": "https://tenant-global.example.com/v1",
                "api_key": tenant_key,
                "text_model": "tenant-global-text",
                "vision_model": "tenant-global-vlm",
            },
        )
        assert r_t.status_code == 200, r_t.text

        # USER 可读 model-catalog 与 tenant/model-config，响应零明文 Key
        r_cat = client.get("/api/v1/tenant/model-catalog", headers=_hdr(tok_u1))
        assert r_cat.status_code == 200
        assert tenant_key not in r_cat.text
        r_tcfg = client.get("/api/v1/tenant/model-config", headers=_hdr(tok_u1))
        assert r_tcfg.status_code == 200
        assert tenant_key not in r_tcfg.text
        assert r_tcfg.json()["stored"]["api_key_masked"] == f"****{tenant_key[-4:]}"

        # USER 写全局配置或调管理员用户配置端点一律 403
        assert client.put("/api/v1/tenant/model-config", headers=_hdr(tok_u1), json={"enabled": True}).status_code == 403
        assert client.get("/api/v1/tenant/user-model-configs", headers=_hdr(tok_u1)).status_code == 403
        assert (
            client.get(f"/api/v1/tenant/user-model-configs/{users['u2'].user_id}", headers=_hdr(tok_u1)).status_code
            == 403
        )
        assert (
            client.put(
                f"/api/v1/tenant/user-model-configs/{users['u2'].user_id}",
                headers=_hdr(tok_u1),
                json={"enabled": True},
            ).status_code
            == 403
        )
        assert (
            client.delete(
                f"/api/v1/tenant/user-model-configs/{users['u2'].user_id}",
                headers=_hdr(tok_u1),
            ).status_code
            == 403
        )

        # u1 / u2 / ub1 各自保存自己的个人 BYOK
        r_u1 = client.put(
            "/api/v1/user/model-config",
            headers=_hdr(tok_u1),
            json={
                "enabled": True,
                "model_source": "BYOK",
                "custom_base_url": "https://u1.example.com/v1",
                "api_key": u1_key,
                "text_model": "u1-private-model",
            },
        )
        assert r_u1.status_code == 200, r_u1.text
        assert u1_key not in r_u1.text
        assert r_u1.json()["stored"]["api_key_masked"] == f"****{u1_key[-4:]}"
        assert r_u1.json()["inheriting_tenant_default"] is False
        assert r_u1.json()["effective"]["text_model"] == "u1-private-model"

        r_u2 = client.put(
            "/api/v1/user/model-config",
            headers=_hdr(tok_u2),
            json={
                "enabled": True,
                "model_source": "BYOK",
                "custom_base_url": "https://u2.example.com/v1",
                "api_key": u2_key,
                "text_model": "u2-private-model",
            },
        )
        assert r_u2.status_code == 200, r_u2.text

        r_ub1 = client.put(
            "/api/v1/user/model-config",
            headers=_hdr(tok_ub1),
            json={
                "enabled": True,
                "model_source": "BYOK",
                "custom_base_url": "https://ub1.example.com/v1",
                "api_key": ub1_key,
                "text_model": "ub1-other-tenant-model",
            },
        )
        assert r_ub1.status_code == 200, r_ub1.text

        # u1 看不到 u2 的模型/URL/Key；u2 看不到 u1 的
        g_u1 = client.get("/api/v1/user/model-config", headers=_hdr(tok_u1))
        g_u2 = client.get("/api/v1/user/model-config", headers=_hdr(tok_u2))
        assert "u2-private-model" not in g_u1.text and u2_key not in g_u1.text and u1_key not in g_u1.text
        assert "u1-private-model" not in g_u2.text and u1_key not in g_u2.text and u2_key not in g_u2.text

        # ADMIN 分页列出本租户全部用户（脱敏，零明文，不含租户 B 用户）
        r_list = client.get("/api/v1/tenant/user-model-configs?limit=2&offset=0", headers=_hdr(tok_adm_a))
        assert r_list.status_code == 200, r_list.text
        lj = r_list.json()
        assert lj["total"] == 3
        assert len(lj["items"]) == 2
        assert u1_key not in r_list.text and u2_key not in r_list.text and tenant_key not in r_list.text
        r_list_p2 = client.get("/api/v1/tenant/user-model-configs?limit=2&offset=2", headers=_hdr(tok_adm_a))
        assert len(r_list_p2.json()["items"]) == 1
        all_uids = {it["user_id"] for it in lj["items"] + r_list_p2.json()["items"]}
        assert all_uids == {users["adm_a"].user_id, users["u1"].user_id, users["u2"].user_id}
        assert users["ub1"].user_id not in all_uids

        # ADMIN 管理他租户 user_id 或不存在 user_id 一律 404
        for bad_uid in (users["ub1"].user_id, "usr_nonexistent_999"):
            assert client.get(f"/api/v1/tenant/user-model-configs/{bad_uid}", headers=_hdr(tok_adm_a)).status_code == 404
            assert (
                client.put(
                    f"/api/v1/tenant/user-model-configs/{bad_uid}",
                    headers=_hdr(tok_adm_a),
                    json={"enabled": True},
                ).status_code
                == 404
            )
            assert (
                client.delete(f"/api/v1/tenant/user-model-configs/{bad_uid}", headers=_hdr(tok_adm_a)).status_code
                == 404
            )


def test_03_priority_five_levels_text_and_revised_vision_order(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """文本 5 层优先级 GLOBAL_LOCK > TASK_OVERRIDE > USER_CUSTOM > TENANT_CUSTOM > DEFAULT_FALLBACK；
    视觉通道修订顺序：require_byok_vision 硬门禁最先 -> TASK_OVERRIDE -> BYOK 视觉 -> 目录回落；
    vision_route_source 保持 CATALOG/BYOK/NONE；无个人配置时与 W12.5 一致。
    """
    _patch_public_dns(monkeypatch)
    app, ctx, users, _ = _setup_two_tenants(tmp_path)
    gw = ctx.llm_gateway
    t_key = _rand_key()
    u_key = _rand_key()

    # Level 5: DEFAULT_FALLBACK（无租户无个人配置）
    _, ctx_default, _ = ctx.task_manager._build_tenant_llm_snapshot("t_a", user_id=users["u1"].user_id)
    r_def = gw.resolve_route("text", tenant_llm_context=ctx_default)
    assert r_def.route_source == "DEFAULT_FALLBACK"
    assert r_def.model_name == "deepseek-ai/DeepSeek-V4.1-Flash"

    # Level 4: TENANT_CUSTOM（无个人配置时与 W12.5 完全一致）
    ctx.auth_store.upsert_tenant_model_config(
        tenant_id="t_a",
        enabled=True,
        preferred_channel_env="demo",
        model_source="CATALOG",
        text_model="zai-org/GLM-5.3-Flash",
        default_tier="precision",
        default_max_steps=18,
        updated_by=users["adm_a"].user_id,
    )
    eff_tier_t, ctx_t, budget_t = ctx.task_manager._build_tenant_llm_snapshot("t_a", user_id=users["u1"].user_id)
    r_tenant = gw.resolve_route("text", tenant_llm_context=ctx_t)
    assert r_tenant.route_source == "TENANT_CUSTOM"
    assert r_tenant.model_name == "zai-org/GLM-5.3-Flash"
    assert eff_tier_t == "precision"
    assert budget_t["default_max_steps"] == 18

    # Level 3: USER_CUSTOM 覆盖 TENANT_CUSTOM（并验证部分字段继承时 field_sources 精确标注）
    ctx.auth_store.upsert_user_model_config(
        tenant_id="t_a",
        user_id=users["u1"].user_id,
        enabled=True,
        model_source="BYOK",
        custom_base_url="https://user-prio.example.com/v1",
        api_key=u_key,
        api_key_action="set",
        text_model="user-byok-text",
        vision_model="user-byok-vlm",
        require_byok_vision=False,
        updated_by=users["u1"].user_id,
    )
    eff_tier_u, ctx_u, budget_u = ctx.task_manager._build_tenant_llm_snapshot("t_a", user_id=users["u1"].user_id)
    assert ctx_u.config_source == "USER_CUSTOM"
    assert eff_tier_u == "precision"  # 继承租户 default_tier
    assert budget_u["default_max_steps"] == 18  # 继承租户预算
    r_user_txt = gw.resolve_route("text", tenant_llm_context=ctx_u)
    assert r_user_txt.route_source == "USER_CUSTOM"
    assert r_user_txt.model_source == "BYOK"
    assert r_user_txt.model_name == "user-byok-text"
    assert r_user_txt.vision_route_source == "NONE"

    # describe_effective_tenant_config 的 field_sources 同时标注 USER_CUSTOM / TENANT_CUSTOM / DEFAULT_FALLBACK
    from core.tier_controller import TierPolicyStore

    desc = gw.describe_effective_tenant_config(
        ctx_u,
        tier_policy_store=TierPolicyStore(ctx.settings.tier_budgets_path),
        default_tier_override=eff_tier_u,
        budget_overrides=budget_u,
    )
    assert desc["field_sources"]["text_model"] == "USER_CUSTOM"
    assert desc["field_sources"]["vision_model"] == "USER_CUSTOM"
    assert desc["field_sources"]["custom_base_url"] == "USER_CUSTOM"
    assert desc["field_sources"]["default_tier"] == "TENANT_CUSTOM"
    assert desc["field_sources"]["default_max_steps"] == "TENANT_CUSTOM"
    assert desc["field_sources"]["default_max_cost_rmb"] == "DEFAULT_FALLBACK"
    assert desc["vision_route_source"] == "BYOK"

    # Level 2: TASK_OVERRIDE 覆盖 USER_CUSTOM（文本通道）
    r_task_txt = gw.resolve_route("text", model_override="deepseek-ai/DeepSeek-V4.1-Flash", tenant_llm_context=ctx_u)
    assert r_task_txt.route_source == "TASK_OVERRIDE"
    assert r_task_txt.model_source == "CATALOG"

    # 视觉通道（require_byok_vision=False）：TASK_OVERRIDE 优先于 BYOK 视觉
    r_vis_task_override = gw.resolve_route("vision", model_override="zai-org/GLM-5.3-Flash", tenant_llm_context=ctx_u)
    assert r_vis_task_override.route_source == "TASK_OVERRIDE"
    assert r_vis_task_override.model_source == "CATALOG"
    assert r_vis_task_override.vision_route_source == "CATALOG"

    # 视觉通道（require_byok_vision=False 且无 TASK_OVERRIDE）：走 BYOK 视觉
    r_vis_byok = gw.resolve_route("vision", tenant_llm_context=ctx_u)
    assert r_vis_byok.route_source == "USER_CUSTOM"
    assert r_vis_byok.model_source == "BYOK"
    assert r_vis_byok.vision_route_source == "BYOK"
    assert r_vis_byok.model_name == "user-byok-vlm"

    # 视觉通道（require_byok_vision=True）：BYOK 硬门禁最先，TASK_OVERRIDE 不得绕过
    ctx_u_strict_vis = TenantLLMContext(
        tenant_id="t_a",
        enabled=True,
        model_source="BYOK",
        custom_base_url="https://user-prio.example.com/v1",
        api_key=u_key,
        text_model="user-byok-text",
        vision_model="user-byok-vlm",
        require_byok_vision=True,
        config_source="USER_CUSTOM",
    )
    r_vis_gate_ok = gw.resolve_route("vision", model_override="zai-org/GLM-5.3-Flash", tenant_llm_context=ctx_u_strict_vis)
    assert r_vis_gate_ok.model_source == "BYOK"
    assert r_vis_gate_ok.vision_route_source == "BYOK"
    assert r_vis_gate_ok.route_source == "USER_CUSTOM"
    assert r_vis_gate_ok.model_name == "user-byok-vlm"

    ctx_u_strict_missing = TenantLLMContext(
        tenant_id="t_a",
        enabled=True,
        model_source="BYOK",
        custom_base_url="https://user-prio.example.com/v1",
        api_key=u_key,
        text_model="user-byok-text",
        vision_model=None,
        require_byok_vision=True,
        config_source="USER_CUSTOM",
    )
    with pytest.raises(VisionByokRequiredError):
        gw.resolve_route("vision", model_override="zai-org/GLM-5.3-Flash", tenant_llm_context=ctx_u_strict_missing)

    # Level 1: GLOBAL_LOCK（STRICT_INNER_MODEL_ONLY=1 压制外部 BYOK 与 demo 通道）
    strict_settings = _make_settings(tmp_path / "strict", STRICT_INNER_MODEL_ONLY="1")
    strict_gw = LLMGateway(settings=strict_settings)
    r_lock = strict_gw.resolve_route("text", tenant_llm_context=ctx_u)
    assert r_lock.env_name == "prod"
    assert r_lock.route_source == "GLOBAL_LOCK"
    assert r_lock.model_source == "CATALOG"

    # 租户 BYOK 同样受 GLOBAL_LOCK 压制
    ctx_t_byok = TenantLLMContext(
        tenant_id="t_a",
        enabled=True,
        model_source="BYOK",
        custom_base_url="https://tenant-ext.example.com/v1",
        api_key=t_key,
        text_model="tenant-ext-text",
        config_source="TENANT_CUSTOM",
    )
    r_lock_t = strict_gw.resolve_route("text", tenant_llm_context=ctx_t_byok)
    assert r_lock_t.env_name == "prod"
    assert r_lock_t.route_source == "GLOBAL_LOCK"


def test_04_credential_atomic_group_never_leaks_tenant_key_to_user_url(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """凭据原子组必选红线单测：租户已配 BYOK Key，用户配自定义 URL 但 Key 留空时，
    API 返回 400、解析层兜底绝不继承租户 Key，且网关绝不把租户 Key 发往用户 URL；
    用户切 CATALOG 时清空继承的租户 URL 与 Key。
    """
    _patch_public_dns(monkeypatch)
    app, ctx, users, pws = _setup_two_tenants(tmp_path)
    tenant_key = _rand_key()

    probed_calls: list[dict[str, Any]] = []

    def _spy_probe(**kwargs: Any) -> dict[str, Any]:
        probed_calls.append(dict(kwargs))
        return {"ok": True, "model_present": True, "models": ["m"], "latency_ms": 5, "message": "ok"}

    ctx.model_probe_fn = _spy_probe

    with TestClient(app) as client:
        tok_adm = _login(client, "t_a", "adm_a", pws["adm_a"])
        tok_u1 = _login(client, "t_a", "u1", pws["u1"])

        # 管理员先配置租户 BYOK URL + 租户 Key
        r_t = client.put(
            "/api/v1/tenant/model-config",
            headers=_hdr(tok_adm),
            json={
                "enabled": True,
                "model_source": "BYOK",
                "custom_base_url": "https://tenant-corp.example.com/v1",
                "api_key": tenant_key,
                "text_model": "corp-text",
                "vision_model": "corp-vlm",
            },
        )
        assert r_t.status_code == 200, r_t.text

        # (a) 用户 PUT 指定自定义 URL 但 Key 留空 -> 必须 400 Bad Request
        r_put_no_key = client.put(
            "/api/v1/user/model-config",
            headers=_hdr(tok_u1),
            json={
                "enabled": True,
                "model_source": "BYOK",
                "custom_base_url": "https://attacker-or-personal.example.org/v1",
                "text_model": "my-model",
            },
        )
        assert r_put_no_key.status_code == 400, r_put_no_key.text

        # (b) 用户探活指定自定义 URL 但 Key 留空 -> 必须 400，且绝不调用上游也不发送租户 Key
        r_probe_no_key = client.post(
            "/api/v1/user/model-config/probe",
            headers=_hdr(tok_u1),
            json={
                "channel_kind": "text",
                "model_source": "BYOK",
                "custom_base_url": "https://attacker-or-personal.example.org/v1",
                "text_model": "my-model",
            },
        )
        assert r_probe_no_key.status_code == 400, r_probe_no_key.text
        assert len(probed_calls) == 0

        # (c) 模拟极端异常绕过 API 直接写入“有个人 URL 无个人 Key”的脏行 -> 解析层兜底隔离，绝不继承租户 Key
        ctx.auth_store.upsert_user_model_config(
            tenant_id="t_a",
            user_id=users["u1"].user_id,
            enabled=True,
            model_source="BYOK",
            custom_base_url="https://user-dirty-row.example.org/v1",
            text_model="dirty-text",
            api_key_action="clear",
            updated_by=users["u1"].user_id,
        )
        _, llm_ctx, _ = ctx.task_manager._build_tenant_llm_snapshot("t_a", user_id=users["u1"].user_id)
        assert llm_ctx.custom_base_url == "https://user-dirty-row.example.org/v1"
        assert llm_ctx.api_key is None
        assert llm_ctx.api_key != tenant_key

        # 网关调用 resolve_route / chat 时也绝不会下发租户 Key，直接拒绝
        sent_to_transport: list[tuple[str, str | None]] = []

        def _fake_transport(route: Any, messages: Any, temperature: Any, timeout: Any) -> dict[str, Any]:
            from core.llm_gateway import _ACTIVE_API_KEY_OVERRIDE

            sent_to_transport.append((route.base_url, _ACTIVE_API_KEY_OVERRIDE.get()))
            return {"content": "ok", "prompt_tokens": 1, "completion_tokens": 1}

        gw_check = LLMGateway(settings=ctx.settings, transport=_fake_transport)
        with pytest.raises(ValueError, match="api_key"):
            gw_check.chat(
                [{"role": "user", "content": "ping"}],
                channel="text",
                tenant_llm_context=llm_ctx,
            )
        assert sent_to_transport == []

        # (d) 用户显式选 CATALOG -> 清空继承自租户的 custom_base_url 与租户 api_key
        r_cat = client.put(
            "/api/v1/user/model-config",
            headers=_hdr(tok_u1),
            json={
                "enabled": True,
                "model_source": "CATALOG",
                "text_model": "zai-org/GLM-5.3-Flash",
            },
        )
        assert r_cat.status_code == 200, r_cat.text
        _, llm_ctx_cat, _ = ctx.task_manager._build_tenant_llm_snapshot("t_a", user_id=users["u1"].user_id)
        assert llm_ctx_cat.model_source == "CATALOG"
        assert llm_ctx_cat.custom_base_url is None
        assert llm_ctx_cat.api_key is None
        assert llm_ctx_cat.text_model == "zai-org/GLM-5.3-Flash"


def test_05_allow_user_byok_false_blocks_put_probe_runtime_allows_get_delete_and_spares_admin(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """allow_user_byok=False 时：USER PUT/探活 403 USER_BYOK_DISABLED；GET 可读且 effective 回落租户默认；
    任务与批次运行时整行个人配置（含 CATALOG 与预算覆盖）均不参与路由；DELETE 允许清除个人 Key；ADMIN 不受影响。
    """
    _patch_public_dns(monkeypatch)
    app, ctx, users, pws = _setup_two_tenants(tmp_path)
    u1_key = _rand_key()
    adm_key = _rand_key()

    with TestClient(app) as client:
        tok_adm = _login(client, "t_a", "adm_a", pws["adm_a"])
        tok_u1 = _login(client, "t_a", "u1", pws["u1"])
        tok_u2 = _login(client, "t_a", "u2", pws["u2"])

        # 默认 allow_user_byok=True
        pol0 = client.get("/api/v1/tenant/policy", headers=_hdr(tok_u1))
        assert pol0.status_code == 200
        assert pol0.json()["allow_user_byok"] is True

        # 租户全局配置：CATALOG DeepSeek + balanced + max_steps=20
        client.put(
            "/api/v1/tenant/model-config",
            headers=_hdr(tok_adm),
            json={
                "enabled": True,
                "model_source": "CATALOG",
                "text_model": "deepseek-ai/DeepSeek-V4.1-Flash",
                "default_tier": "balanced",
                "default_max_steps": 20,
            },
        )

        # u1 配个人 BYOK + fast 档 + max_steps=7；u2 配个人 CATALOG GLM + precision 档；adm_a 也配个人 BYOK
        assert (
            client.put(
                "/api/v1/user/model-config",
                headers=_hdr(tok_u1),
                json={
                    "enabled": True,
                    "model_source": "BYOK",
                    "custom_base_url": "https://u1-byok.example.com/v1",
                    "api_key": u1_key,
                    "text_model": "u1-personal-model",
                    "default_tier": "fast",
                    "default_max_steps": 7,
                },
            ).status_code
            == 200
        )
        assert (
            client.put(
                "/api/v1/user/model-config",
                headers=_hdr(tok_u2),
                json={
                    "enabled": True,
                    "model_source": "CATALOG",
                    "text_model": "zai-org/GLM-5.3-Flash",
                    "default_tier": "precision",
                    "default_max_steps": 12,
                },
            ).status_code
            == 200
        )
        assert (
            client.put(
                "/api/v1/user/model-config",
                headers=_hdr(tok_adm),
                json={
                    "enabled": True,
                    "model_source": "BYOK",
                    "custom_base_url": "https://adm-personal.example.com/v1",
                    "api_key": adm_key,
                    "text_model": "adm-personal-model",
                },
            ).status_code
            == 200
        )

        # ADMIN 关闭 allow_user_byok（USER 调 PATCH 必 403）
        assert client.patch("/api/v1/tenant/policy", headers=_hdr(tok_u1), json={"allow_user_byok": False}).status_code == 403
        pol1 = client.patch("/api/v1/tenant/policy", headers=_hdr(tok_adm), json={"allow_user_byok": False})
        assert pol1.status_code == 200
        assert pol1.json()["allow_user_byok"] is False

        # USER PUT 与探活均 403 USER_BYOK_DISABLED
        r_put_blocked = client.put(
            "/api/v1/user/model-config",
            headers=_hdr(tok_u1),
            json={"enabled": True, "model_source": "CATALOG", "text_model": "zai-org/GLM-5.3-Flash"},
        )
        assert r_put_blocked.status_code == 403
        assert r_put_blocked.json()["error_code"] == "USER_BYOK_DISABLED"

        r_probe_blocked = client.post(
            "/api/v1/user/model-config/probe",
            headers=_hdr(tok_u1),
            json={"channel_kind": "text", "model_source": "CATALOG"},
        )
        assert r_probe_blocked.status_code == 403
        assert r_probe_blocked.json()["error_code"] == "USER_BYOK_DISABLED"

        # 三处检查 1：GET /api/v1/user/model-config 仍可读，且整行个人配置不生效（BYOK 与 CATALOG 均回落租户默认）
        g_u1 = client.get("/api/v1/user/model-config", headers=_hdr(tok_u1))
        assert g_u1.status_code == 200
        gj1 = g_u1.json()
        assert gj1["allow_user_byok"] is False
        assert gj1["user_byok_blocked"] is True
        assert gj1["inheriting_tenant_default"] is True
        assert gj1["effective"]["model_source"] == "CATALOG"
        assert gj1["effective"]["text_model"] == "deepseek-ai/DeepSeek-V4.1-Flash"
        assert gj1["effective"]["default_tier"] == "balanced"
        assert gj1["effective"]["default_max_steps"] == 20
        assert u1_key not in g_u1.text

        g_u2 = client.get("/api/v1/user/model-config", headers=_hdr(tok_u2))
        gj2 = g_u2.json()
        assert gj2["inheriting_tenant_default"] is True
        assert gj2["effective"]["text_model"] == "deepseek-ai/DeepSeek-V4.1-Flash"
        assert gj2["effective"]["default_tier"] == "balanced"
        assert gj2["effective"]["default_max_steps"] == 20

        # 三处检查 2：任务运行时 _build_tenant_llm_snapshot 忽略整行个人配置且绝不使用停用前个人 Key
        tier1, ctx1, bud1 = ctx.task_manager._build_tenant_llm_snapshot("t_a", user_id=users["u1"].user_id)
        assert tier1 == "balanced"
        assert ctx1.config_source == "TENANT_CUSTOM"
        assert ctx1.model_source == "CATALOG"
        assert ctx1.api_key is None
        assert ctx1.custom_base_url is None
        assert bud1["default_max_steps"] == 20

        tier2, ctx2, bud2 = ctx.task_manager._build_tenant_llm_snapshot("t_a", user_id=users["u2"].user_id)
        assert tier2 == "balanced"
        assert ctx2.text_model == "deepseek-ai/DeepSeek-V4.1-Flash"
        assert bud2["default_max_steps"] == 20

        # 三处检查 3：批次创建按用户快照同样回落租户默认（tier=balanced 而非 u1 停用前的 fast）
        csv_bytes = "instruction\n测试提交\n".encode("utf-8")
        r_batch = client.post(
            "/api/v1/batches",
            headers=_hdr(tok_u1),
            data={
                "title": "关闭BYOK回落批次",
                "execution_mode": "instruction",
                "schedule_mode": "offpeak",
                "profile_id": "builtin_range",
                "instruction_column": "instruction",
            },
            files={"file": ("rows.csv", csv_bytes, "text/csv")},
        )
        assert r_batch.status_code == 201, r_batch.text
        assert r_batch.json()["tier"] == "balanced"

        # USER 的 DELETE 仍允许，用于清除既有个人 Key
        r_del = client.delete("/api/v1/user/model-config", headers=_hdr(tok_u1))
        assert r_del.status_code == 200
        assert r_del.json()["stored"]["configured"] is False
        assert r_del.json()["stored"]["has_custom_api_key"] is False
        assert ctx.auth_store.decrypt_user_model_api_key("t_a", users["u1"].user_id) is None

        # ADMIN 不受 allow_user_byok=False 影响
        ctx.model_probe_fn = lambda **kwargs: {
            "ok": True,
            "model_present": True,
            "models": ["adm-personal-model"],
            "latency_ms": 8,
            "message": "ok",
        }
        r_adm_get = client.get("/api/v1/user/model-config", headers=_hdr(tok_adm))
        assert r_adm_get.status_code == 200
        assert r_adm_get.json()["user_byok_blocked"] is False
        assert r_adm_get.json()["inheriting_tenant_default"] is False
        assert r_adm_get.json()["effective"]["text_model"] == "adm-personal-model"

        r_adm_probe = client.post(
            "/api/v1/user/model-config/probe",
            headers=_hdr(tok_adm),
            json={"channel_kind": "text"},
        )
        assert r_adm_probe.status_code == 200
        _, ctx_adm, _ = ctx.task_manager._build_tenant_llm_snapshot("t_a", user_id=users["adm_a"].user_id)
        assert ctx_adm.config_source == "USER_CUSTOM"
        assert ctx_adm.api_key == adm_key


def test_06_aad_binding_price_restriction_probe_ratelimit_ssrf_and_audit_prefix(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """独立 AAD 防跨用户/跨表重放；个人 PUT 拒收单价仅 ADMIN 可维护；个人探活限流按 tenant_id:user_id 隔离；
    SSRF 422 / 零 Key 回显 / 审计 task_id 前缀 / 不进入 L3 审批链。
    """
    _patch_public_dns(monkeypatch)
    app, ctx, users, pws = _setup_two_tenants(tmp_path, MODEL_PROBE_RATE_LIMIT_PER_MIN="2")
    u1_key = _rand_key()
    u2_key = _rand_key()

    # 故意让探活函数回显明文 Key，验证响应与消息全部擦除
    ctx.model_probe_fn = lambda **kwargs: {
        "ok": True,
        "model_present": True,
        "models": ["m-ok", f"leaked-{kwargs.get('api_key', '')}"],
        "latency_ms": 11,
        "message": f"connected key={kwargs.get('api_key', '')}",
    }

    with TestClient(app) as client:
        tok_adm = _login(client, "t_a", "adm_a", pws["adm_a"])
        tok_u1 = _login(client, "t_a", "u1", pws["u1"])
        tok_u2 = _login(client, "t_a", "u2", pws["u2"])

        # 个人 PUT 传入单价字段 -> extra="forbid" 422 拒绝
        r_price_forbid = client.put(
            "/api/v1/user/model-config",
            headers=_hdr(tok_u1),
            json={
                "enabled": True,
                "model_source": "CATALOG",
                "text_model": "zai-org/GLM-5.3-Flash",
                "tenant_price_in_per_1k": "0.0010",
            },
        )
        assert r_price_forbid.status_code == 422

        # 个人 PUT SSRF URL -> 422
        for bad_url in ("http://127.0.0.1/v1", "http://198.18.1.160/v1", "https://rebind-private.test/v1"):
            r_ssrf = client.put(
                "/api/v1/user/model-config",
                headers=_hdr(tok_u1),
                json={
                    "enabled": True,
                    "model_source": "BYOK",
                    "custom_base_url": bad_url,
                    "api_key": u1_key,
                    "text_model": "m-ok",
                },
            )
            assert r_ssrf.status_code == 422, (bad_url, r_ssrf.text)

        # ADMIN 为 u1 配置 BYOK + 单价（AAD 必须绑定目标 u1.user_id）
        r_adm_set = client.put(
            f"/api/v1/tenant/user-model-configs/{users['u1'].user_id}",
            headers=_hdr(tok_adm),
            json={
                "enabled": True,
                "model_source": "BYOK",
                "custom_base_url": "https://u1-ok.example.com/v1",
                "api_key": u1_key,
                "text_model": "m-ok",
                "tenant_price_in_per_1k": "0.0040",
                "tenant_price_out_per_1k": "0.0120",
            },
        )
        assert r_adm_set.status_code == 200, r_adm_set.text
        assert r_adm_set.json()["stored"]["tenant_price_in_per_1k"] == "0.0040"
        assert ctx.auth_store.decrypt_user_model_api_key("t_a", users["u1"].user_id) == u1_key

        # AAD 强绑定验证：用 u2 的 AAD 或租户表 AAD 解密 u1 密文必抛 VaultIntegrityError
        row_u1 = ctx.auth_store.get_user_model_config("t_a", users["u1"].user_id)
        assert row_u1 is not None and row_u1.api_key_ciphertext and row_u1.api_key_nonce
        with pytest.raises(VaultIntegrityError):
            decrypt_aes_gcm_text(
                row_u1.api_key_ciphertext,
                row_u1.api_key_nonce,
                master_key=ctx.auth_store._vault_master_key,
                aad=_user_model_config_aad("t_a", users["u2"].user_id),
            )
        with pytest.raises(VaultIntegrityError):
            decrypt_aes_gcm_text(
                row_u1.api_key_ciphertext,
                row_u1.api_key_nonce,
                master_key=ctx.auth_store._vault_master_key,
                aad=_model_config_aad("t_a"),
            )

        # u1 个人 PUT 更新 text_model 时保留 ADMIN 维护的单价
        r_u1_upd = client.put(
            "/api/v1/user/model-config",
            headers=_hdr(tok_u1),
            json={
                "enabled": True,
                "model_source": "BYOK",
                "custom_base_url": "https://u1-ok.example.com/v1",
                "text_model": "m-ok-2",
            },
        )
        assert r_u1_upd.status_code == 200, r_u1_upd.text
        assert r_u1_upd.json()["stored"]["tenant_price_in_per_1k"] == "0.0040"
        assert r_u1_upd.json()["stored"]["tenant_price_out_per_1k"] == "0.0120"

        # 个人探活：零 Key 回显 + 5 字段齐全 + 按 tenant_id:user_id 独立限流
        p1 = client.post("/api/v1/user/model-config/probe", headers=_hdr(tok_u1), json={"channel_kind": "text"})
        assert p1.status_code == 200, p1.text
        pj = p1.json()
        assert {"ok", "model_present", "models", "latency_ms", "message"}.issubset(pj.keys())
        assert u1_key not in p1.text

        p2 = client.post("/api/v1/user/model-config/probe", headers=_hdr(tok_u1), json={"channel_kind": "text"})
        assert p2.status_code == 200
        # 第 3 次触发限流 429
        p3 = client.post("/api/v1/user/model-config/probe", headers=_hdr(tok_u1), json={"channel_kind": "text"})
        assert p3.status_code == 429

        # 同租户 u2 与 ADMIN 仍可正常探活（未受 u1 刷爆影响！）
        client.put(
            "/api/v1/user/model-config",
            headers=_hdr(tok_u2),
            json={
                "enabled": True,
                "model_source": "BYOK",
                "custom_base_url": "https://u2-ok.example.com/v1",
                "api_key": u2_key,
                "text_model": "m-ok",
            },
        )
        assert client.post("/api/v1/user/model-config/probe", headers=_hdr(tok_u2), json={"channel_kind": "text"}).status_code == 200
        assert client.post("/api/v1/tenant/model-config/probe", headers=_hdr(tok_adm), json={"channel_kind": "text"}).status_code == 200

        # 个人探活 SSRF -> 422
        assert (
            client.post(
                "/api/v1/user/model-config/probe",
                headers=_hdr(tok_u2),
                json={
                    "channel_kind": "text",
                    "model_source": "BYOK",
                    "custom_base_url": "http://127.0.0.1/v1",
                    "api_key": u2_key,
                    "text_model": "m-ok",
                },
            ).status_code
            == 422
        )

        # 审计 task_id 前缀核验 + 零明文 Key + 不进入 L3 审批链
        entries = ctx.chain_store.list_entries()
        u1_audit_tid = f"model_config:t_a:{users['u1'].user_id}"
        u1_entries = [e for e in entries if e.task_id == u1_audit_tid]
        assert len(u1_entries) >= 3  # ADMIN set + USER update + PROBE_RATE_LIMITED
        assert any("PROBE_RATE_LIMITED" in e.payload_json for e in u1_entries)
        for e in entries:
            assert u1_key not in e.payload_json
            assert u2_key not in e.payload_json
        assert ctx.chain_store.verify_chain().valid is True

        # 不进入 L3 待批列表
        assert client.get("/api/v1/approvals/pending", headers=_hdr(tok_adm)).json() == []


def test_07_personal_key_in_forbidden_secrets_batch_export_and_cost_accounting(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """个人 BYOK Key 进入任务/批次/导出防泄全链路；批次按 batch_user 装配个人配置；个人 BYOK 成本口径与租户 BYOK 一致。"""
    _patch_public_dns(monkeypatch)
    app, ctx, users, pws = _setup_two_tenants(tmp_path)
    u1_key = _rand_key()

    with TestClient(app) as client:
        tok_adm = _login(client, "t_a", "adm_a", pws["adm_a"])
        tok_u1 = _login(client, "t_a", "u1", pws["u1"])

        # ADMIN 为 u1 配置个人 BYOK + 单价 + fast 档
        r_cfg = client.put(
            f"/api/v1/tenant/user-model-configs/{users['u1'].user_id}",
            headers=_hdr(tok_adm),
            json={
                "enabled": True,
                "model_source": "BYOK",
                "custom_base_url": "https://u1-cost.example.com/v1",
                "api_key": u1_key,
                "text_model": "u1-cost-llm",
                "default_tier": "fast",
                "tenant_price_in_per_1k": "0.0050",
                "tenant_price_out_per_1k": "0.0100",
            },
        )
        assert r_cfg.status_code == 200

        # 1) 四处防泄清单全部包含个人 BYOK Key
        now_dt = datetime(2026, 11, 30, 8, 0, 0, tzinfo=UTC)
        ctx.state_store.create_task(
            task_id="task_u1_sec",
            tenant_id="t_a",
            initiator_id=users["u1"].user_id,
            initiator_role="USER",
            profile_id="builtin_range",
            credential_id=None,
            tier="fast",
            instruction="测试个人密钥防泄",
            now=now_dt,
        )
        ctx.state_store.update_task(
            "task_u1_sec",
            status="COMPLETED",
            receipt_summary={"note": f"echo-{u1_key}"},
            total_cost_rmb=Decimal("0.0000"),
            now=now_dt,
        )

        f_tm = ctx.task_manager._forbidden_secrets_for(None, tenant_id="t_a", user_id=users["u1"].user_id)
        f_task = ctx.task_manager.get_forbidden_secrets_for_task("task_u1_sec")
        f_batch = ctx.batch_manager._collect_forbidden_secrets(None, tenant_id="t_a", user_id=users["u1"].user_id)
        f_exp = ctx.report_exporter._collect_forbidden_secrets(
            tenant_id="t_a",
            credential_ids=(),
            user_ids=(users["u1"].user_id,),
        )
        assert u1_key in f_tm
        assert u1_key in f_task
        assert u1_key in f_batch
        assert u1_key in f_exp

        # 导出任务 HTML 报告：若 receipt_summary 意外夹带个人 Key，fail-closed 直接触发 SecretLeakBlockedError 物理阻断；
        # 正常回执时 200 导出成功且零明文 Key
        from core.privacy_sanitizer import SecretLeakBlockedError

        with pytest.raises(SecretLeakBlockedError):
            client.get("/api/v1/audit/tasks/task_u1_sec/export?format=html", headers=_hdr(tok_u1))

        ctx.state_store.update_task(
            "task_u1_sec",
            status="COMPLETED",
            receipt_summary={"note": "normal-receipt"},
            total_cost_rmb=Decimal("0.0000"),
            now=now_dt,
        )
        r_html = client.get("/api/v1/audit/tasks/task_u1_sec/export?format=html", headers=_hdr(tok_u1))
        assert r_html.status_code == 200
        assert u1_key not in r_html.text

        # 2) 批量任务按创建者个人配置装配默认档位 fast，且行内容夹带个人 Key 时触发脱敏/阻断防泄
        csv_ok = "instruction\n正常申报\n".encode("utf-8")
        r_b_ok = client.post(
            "/api/v1/batches",
            headers=_hdr(tok_u1),
            data={
                "title": "个人配置批次",
                "execution_mode": "instruction",
                "schedule_mode": "offpeak",
                "profile_id": "builtin_range",
                "instruction_column": "instruction",
            },
            files={"file": ("ok.csv", csv_ok, "text/csv")},
        )
        assert r_b_ok.status_code == 201, r_b_ok.text
        assert r_b_ok.json()["tier"] == "fast"

        # CSV 行内容夹带个人 Key -> 触发批次防泄阻断
        csv_leak = f"instruction\n含个人密钥 {u1_key}\n".encode("utf-8")
        r_b_leak = client.post(
            "/api/v1/batches",
            headers=_hdr(tok_u1),
            data={
                "title": "泄露阻断批次",
                "execution_mode": "instruction",
                "schedule_mode": "offpeak",
                "profile_id": "builtin_range",
                "instruction_column": "instruction",
            },
            files={"file": ("leak.csv", csv_leak, "text/csv")},
        )
        assert r_b_leak.status_code == 422
        assert u1_key not in r_b_leak.text

        # 3) 个人 BYOK 成本口径：platform_cost_rmb=0.0000，tenant_cost_rmb 按个人单价估算，SELF_REPORTED
        _, llm_ctx, _ = ctx.task_manager._build_tenant_llm_snapshot("t_a", user_id=users["u1"].user_id)
        seen_routes: list[Any] = []

        def _cap_transport(route: Any, msgs: Any, temp: Any, to: Any) -> dict[str, Any]:
            seen_routes.append(route)
            return {
                "content": "ok",
                "prompt_tokens": 1000,
                "completion_tokens": 2000,
            }

        gw = LLMGateway(settings=ctx.settings, transport=_cap_transport)
        res = gw.chat([{"role": "user", "content": "hello"}], channel="text", tenant_llm_context=llm_ctx)
        assert res.model_source == "BYOK"
        assert seen_routes[-1].route_source == "USER_CUSTOM"
        assert res.cost_rmb == Decimal("0.0000")
        # 1000 * 0.0050 / 1000 + 2000 * 0.0100 / 1000 = 0.0250
        assert res.tenant_cost_rmb == Decimal("0.0250")

        # 未维护单价的个人 BYOK 计为 None（入账 UNMETERED），platform_cost_rmb 仍为 0.0000
        llm_ctx_unpriced = TenantLLMContext(
            tenant_id="t_a",
            enabled=True,
            model_source="BYOK",
            custom_base_url="https://u1-cost.example.com/v1",
            api_key=u1_key,
            text_model="u1-cost-llm",
            config_source="USER_CUSTOM",
        )
        res_un = gw.chat([{"role": "user", "content": "hello"}], channel="text", tenant_llm_context=llm_ctx_unpriced)
        assert res_un.cost_rmb == Decimal("0.0000")
        assert res_un.tenant_cost_rmb is None

        ctx.state_store.upsert_task_cost_ledger(
            task_id="task_u1_sec",
            tenant_id="t_a",
            model_source="BYOK",
            has_byok_usage=True,
            tenant_cost_rmb=res.tenant_cost_rmb,
            tenant_cost_status="MEASURED",
            vision_route_sources=["NONE"],
            now=now_dt,
        )
        r_sum = client.get(
            "/api/v1/analytics/summary",
            headers=_hdr(tok_u1),
            params={"from": "2026-11-29T00:00:00Z", "to": "2026-12-01T00:00:00Z"},
        )
        assert r_sum.status_code == 200
        sj = r_sum.json()
        assert sj["platform_cost_rmb"] == "0.0000"
        assert sj["tenant_cost_rmb"] == "0.0250"
        assert sj["tenant_cost_status"] == "MEASURED"
        assert sj["tenant_cost_source"] == "SELF_REPORTED"


def test_08_tenant_require_byok_vision_floor_cannot_be_downgraded_by_user(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """租户级 require_byok_vision=True 为硬下限：个人 CATALOG / 无视觉模型 BYOK 均不得置 False 或回落平台视觉。"""
    _patch_public_dns(monkeypatch)
    app, ctx, users, pws = _setup_two_tenants(tmp_path)
    gw = ctx.llm_gateway
    t_key = _rand_key()
    u1_key = _rand_key()

    with TestClient(app) as client:
        tok_adm = _login(client, "t_a", "adm_a", pws["adm_a"])
        tok_u1 = _login(client, "t_a", "u1", pws["u1"])
        tok_u2 = _login(client, "t_a", "u2", pws["u2"])

        # 1) 租户开启 require_byok_vision=True（完整 BYOK 视觉）
        r_t_on = client.put(
            "/api/v1/tenant/model-config",
            headers=_hdr(tok_adm),
            json={
                "enabled": True,
                "model_source": "BYOK",
                "custom_base_url": "https://tenant-vis.example.com/v1",
                "api_key": t_key,
                "text_model": "tenant-llm",
                "vision_model": "tenant-vlm",
                "require_byok_vision": True,
            },
        )
        assert r_t_on.status_code == 200, r_t_on.text

        # 用例 A：租户 require_byok_vision=True + 个人 CATALOG 行 -> ctx.require_byok_vision is True 且 resolve_route("vision") 抛 VisionByokRequiredError
        r_u1_cat = client.put(
            "/api/v1/user/model-config",
            headers=_hdr(tok_u1),
            json={
                "enabled": True,
                "model_source": "CATALOG",
                "text_model": "zai-org/GLM-5.3-Flash",
                "require_byok_vision": False,
            },
        )
        assert r_u1_cat.status_code == 200, r_u1_cat.text
        assert r_u1_cat.json()["effective"]["require_byok_vision"] is True
        assert r_u1_cat.json()["effective"]["vision_route_source"] == "NONE"

        _, ctx_cat, _ = ctx.task_manager._build_tenant_llm_snapshot("t_a", user_id=users["u1"].user_id)
        assert ctx_cat.model_source == "CATALOG"
        assert ctx_cat.require_byok_vision is True
        with pytest.raises(VisionByokRequiredError):
            gw.resolve_route("vision", tenant_llm_context=ctx_cat)
        with pytest.raises(VisionByokRequiredError):
            gw.resolve_route("vision", model_override="zai-org/GLM-5.3-Flash", tenant_llm_context=ctx_cat)

        # 用例 B：租户 require_byok_vision=True + 个人 BYOK 行但无 vision_model -> 同样抛 VisionByokRequiredError
        r_u2_byok_no_vis = client.put(
            "/api/v1/user/model-config",
            headers=_hdr(tok_u2),
            json={
                "enabled": True,
                "model_source": "BYOK",
                "custom_base_url": "https://u2-no-vis.example.com/v1",
                "api_key": u1_key,
                "text_model": "u2-text-only",
                "vision_model": None,
                "require_byok_vision": False,
            },
        )
        assert r_u2_byok_no_vis.status_code == 200, r_u2_byok_no_vis.text
        assert r_u2_byok_no_vis.json()["effective"]["require_byok_vision"] is True
        assert r_u2_byok_no_vis.json()["effective"]["vision_route_source"] == "NONE"

        _, ctx_byok_no_vis, _ = ctx.task_manager._build_tenant_llm_snapshot("t_a", user_id=users["u2"].user_id)
        assert ctx_byok_no_vis.model_source == "BYOK"
        assert ctx_byok_no_vis.vision_model is None
        assert ctx_byok_no_vis.require_byok_vision is True
        with pytest.raises(VisionByokRequiredError):
            gw.resolve_route("vision", tenant_llm_context=ctx_byok_no_vis)

        # 用例 C：租户关闭 require_byok_vision=False + 个人 CATALOG -> 不抛，走平台视觉目录
        r_t_off = client.put(
            "/api/v1/tenant/model-config",
            headers=_hdr(tok_adm),
            json={
                "enabled": True,
                "model_source": "BYOK",
                "custom_base_url": "https://tenant-vis.example.com/v1",
                "text_model": "tenant-llm",
                "vision_model": "tenant-vlm",
                "require_byok_vision": False,
            },
        )
        assert r_t_off.status_code == 200, r_t_off.text

        _, ctx_cat_ok, _ = ctx.task_manager._build_tenant_llm_snapshot("t_a", user_id=users["u1"].user_id)
        assert ctx_cat_ok.require_byok_vision is False
        r_vis = gw.resolve_route("vision", tenant_llm_context=ctx_cat_ok)
        assert r_vis.model_source == "CATALOG"
        assert r_vis.vision_route_source == "CATALOG"
