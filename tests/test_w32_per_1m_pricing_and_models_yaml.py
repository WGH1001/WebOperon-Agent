# -*- coding: utf-8 -*-
"""W32 · 百万 Token 计价口径升级、models.yaml 锚点精简、网关精算与 API 双向兼容回归测试。"""
from __future__ import annotations

from datetime import datetime, timedelta, timezone
from decimal import Decimal
import secrets
import socket
import sqlite3
from pathlib import Path
from typing import Any

from fastapi.testclient import TestClient
import pytest
import yaml

from backend.app import create_backend_app
from backend.auth_store import AuthStore
from backend.task_manager import resolve_effective_model_snapshot
from core.credential_vault import CredentialVault
from core.llm_gateway import LLMGateway, RouteSelection, TenantLLMContext
from core.settings import AppSettings

ROOT = Path(__file__).resolve().parents[1]
_SH_TZ = timezone(timedelta(hours=8))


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


def _setup_app(tmp_path: Path):
    settings = _make_settings(tmp_path)
    app = create_backend_app(
        settings=settings,
        jwt_secret=AuthStore.generate_jwt_secret(),
        approval_hmac_secret=AuthStore.generate_jwt_secret(),
        vault_master_key=CredentialVault.generate_master_key(),
        start_background_reaper=False,
    )
    ctx = app.state.backend_ctx
    ctx.auth_store.ensure_tenant("t_w32", name="W32租户")
    pws = {"adm": _rand_pw(), "usr": _rand_pw()}
    adm = ctx.auth_store.create_user(tenant_id="t_w32", username="adm_w32", password=pws["adm"], role="ADMIN")
    usr = ctx.auth_store.create_user(tenant_id="t_w32", username="usr_w32", password=pws["usr"], role="USER")
    return app, ctx, {"adm": adm, "usr": usr}, pws


# ---------------------------------------------------------------------------
# 1) models.yaml 结构、锚点精简与百万单价
# ---------------------------------------------------------------------------


def test_w32_01_models_yaml_anchor_slimming_and_per_1m_prices() -> None:
    models_path = ROOT / "config" / "models.yaml"
    raw = models_path.read_text(encoding="utf-8")
    lines = raw.splitlines()
    assert len(lines) <= 80, f"models.yaml 应通过锚点精简到约 65 行，实际 {len(lines)} 行"
    assert "x-models:" in raw and "&prod_deepseek_v41_flash" in raw and "*prod_deepseek_v41_flash" in raw

    parsed = yaml.safe_load(raw)
    assert parsed["pricing_unit"] == "per_1m_tokens"

    prod_channels = parsed["environments"]["prod"]["channels"]
    demo_channels = parsed["environments"]["demo"]["channels"]
    assert set(prod_channels.keys()) == {"text", "vision", "batch_offpeak"}
    assert set(demo_channels.keys()) == {"text", "vision", "batch_offpeak"}

    expected_models = {
        "prod": {
            "text": {"deepseek_v41_flash_inner": "DeepSeek-V4.1-Flash-1214", "glm53_flash_inner": "GLM-5.3-Flash"},
            "vision": {"deepseek_v41_flash_inner": "DeepSeek-V4.1-Flash-1214", "glm53_flash_inner": "GLM-5.3-Flash"},
            "batch_offpeak": {"deepseek_v41_flash_inner": "DeepSeek-V4.1-Flash-1214", "glm53_flash_inner": "GLM-5.3-Flash"},
        },
        "demo": {
            "text": {"sf_deepseek_v41_flash": "deepseek-ai/DeepSeek-V4.1-Flash", "sf_glm53_flash": "zai-org/GLM-5.3-Flash"},
            "vision": {"sf_deepseek_v41_flash": "deepseek-ai/DeepSeek-V4.1-Flash", "sf_glm53_flash": "zai-org/GLM-5.3-Flash"},
            "batch_offpeak": {"sf_deepseek_v41_flash_offpeak": "deepseek-ai/DeepSeek-V4.1-Flash"},
        },
    }
    for env_name, channels in (("prod", prod_channels), ("demo", demo_channels)):
        for ch_name, ch_cfg in channels.items():
            assert set(ch_cfg["models"].keys()) == set(expected_models[env_name][ch_name].keys())
            for mkey, m_cfg in ch_cfg["models"].items():
                assert m_cfg["model_name"] == expected_models[env_name][ch_name][mkey]
                assert m_cfg["base_url"] in {
                    "http://10.0.2.81:3000/v1",
                    "https://api.siliconflow.cn/v1",
                }
                assert "price_in_per_1m" in m_cfg and "price_out_per_1m" in m_cfg
                assert "price_in_per_1k" not in m_cfg and "price_out_per_1k" not in m_cfg

    assert prod_channels["text"]["models"]["deepseek_v41_flash_inner"]["price_in_per_1m"] == "2.0000"
    assert prod_channels["text"]["models"]["deepseek_v41_flash_inner"]["price_out_per_1m"] == "8.0000"
    assert prod_channels["text"]["models"]["glm53_flash_inner"]["price_in_per_1m"] == "0.8000"
    assert prod_channels["text"]["models"]["glm53_flash_inner"]["price_out_per_1m"] == "2.8000"
    assert demo_channels["text"]["models"]["sf_deepseek_v41_flash"]["price_in_per_1m"] == "2.0000"
    assert demo_channels["text"]["models"]["sf_deepseek_v41_flash"]["price_out_per_1m"] == "8.0000"
    assert demo_channels["batch_offpeak"]["models"]["sf_deepseek_v41_flash_offpeak"]["price_in_per_1m"] == "1.0000"
    assert demo_channels["batch_offpeak"]["models"]["sf_deepseek_v41_flash_offpeak"]["price_out_per_1m"] == "4.0000"
    # 通道差异字段通过 merge key 覆盖仍生效
    assert prod_channels["text"]["models"]["deepseek_v41_flash_inner"]["timeout_sec"] == 75
    assert prod_channels["vision"]["models"]["deepseek_v41_flash_inner"]["timeout_sec"] == 90
    assert prod_channels["vision"]["models"]["glm53_flash_inner"]["timeout_sec"] == 75
    assert demo_channels["batch_offpeak"]["models"]["sf_deepseek_v41_flash_offpeak"]["timeout_sec"] == 90


# ---------------------------------------------------------------------------
# 2) 网关：目录双口径、路由解析、精算（含低价 BYOK 与旧 per_1k 回落）
# ---------------------------------------------------------------------------


def test_w32_02_gateway_catalog_route_and_chat_per_1m_precision() -> None:
    demo_settings = AppSettings.from_env({"MODEL_ENV": "demo"})
    gw = LLMGateway(
        settings=demo_settings,
        transport=lambda r, m, t, to: {
            "content": "ok",
            "prompt_tokens": 100_000,
            "completion_tokens": 50_000,
        },
    )

    catalog = {m["model_key"] + "@" + m["channel_kind"]: m for m in gw.list_catalog_models("demo")}
    ds_text = catalog["sf_deepseek_v41_flash@text"]
    assert ds_text["price_in_per_1m"] == "2.0000"
    assert ds_text["price_out_per_1m"] == "8.0000"
    assert ds_text["price_in_per_1k"] == "0.0020"
    assert ds_text["price_out_per_1k"] == "0.0080"
    assert catalog["sf_glm53_flash@text"]["price_in_per_1m"] == "0.8000"
    assert catalog["sf_glm53_flash@text"]["price_out_per_1m"] == "2.8000"
    assert catalog["sf_glm53_flash@text"]["price_in_per_1k"] == "0.0008"
    assert catalog["sf_glm53_flash@text"]["price_out_per_1k"] == "0.0028"
    assert catalog["sf_deepseek_v41_flash_offpeak@batch_offpeak"]["price_in_per_1m"] == "1.0000"
    assert catalog["sf_deepseek_v41_flash_offpeak@batch_offpeak"]["price_out_per_1m"] == "4.0000"
    assert catalog["sf_deepseek_v41_flash_offpeak@batch_offpeak"]["price_in_per_1k"] == "0.0010"

    vision_candidates = {c["model_key"]: c for c in gw.list_vision_candidates()}
    assert vision_candidates["sf_deepseek_v41_flash"]["price_in_per_1m"] == "2.0000"
    assert vision_candidates["sf_deepseek_v41_flash"]["price_out_per_1m"] == "8.0000"
    assert vision_candidates["sf_deepseek_v41_flash"]["price_in_per_1k"] == "0.0020"
    assert vision_candidates["sf_glm53_flash"]["price_in_per_1m"] == "0.8000"
    assert vision_candidates["sf_glm53_flash"]["price_out_per_1m"] == "2.8000"

    route = gw.resolve_route("text")
    assert route.price_in_per_1m == Decimal("2.0000")
    assert route.price_out_per_1m == Decimal("8.0000")
    assert route.price_in_per_1k == Decimal("0.0020")
    assert route.price_out_per_1k == Decimal("0.0080")
    assert gw._transport is not None

    offpeak_dt = datetime(2026, 12, 18, 2, 15, tzinfo=_SH_TZ)
    offpeak_route = gw.resolve_route("text", is_batch=True, now_local=offpeak_dt)
    assert offpeak_route.channel == "batch_offpeak"
    assert offpeak_route.price_in_per_1m == Decimal("1.0000")
    assert offpeak_route.price_out_per_1m == Decimal("4.0000")
    assert offpeak_route.price_in_per_1k == Decimal("0.0010")
    assert offpeak_route.price_out_per_1k == Decimal("0.0040")

    # 常规档：100K 输入 × 2 元/百万 + 50K 输出 × 8 元/百万 = 0.2 + 0.4 = 0.6000
    resp_normal = gw.chat([{"role": "user", "content": "hi"}])
    assert resp_normal.cost_rmb == Decimal("0.6000")

    # 夜间半价档：100K × 1 + 50K × 4 = 0.1 + 0.2 = 0.3000
    resp_offpeak = gw.chat([{"role": "user", "content": "hi"}], is_batch=True, now_local=offpeak_dt)
    assert resp_offpeak.route.channel == "batch_offpeak"
    assert resp_offpeak.cost_rmb == Decimal("0.3000")

    # 旧单测兼容：RouteSelection 仅传 per_1k 时自动派生 per_1m（不传 per_1m 也可精算）
    legacy_route = RouteSelection(
        env_name="demo",
        channel="text",
        model_key="legacy",
        model_name="legacy-model",
        base_url="https://api.siliconflow.cn/v1",
        api_key_env="SILICONFLOW_API_KEY",
        timeout_sec=30.0,
        temperature=0.1,
        price_in_per_1k=Decimal("0.001"),
        price_out_per_1k=Decimal("0.002"),
        is_offpeak_active=False,
    )
    assert legacy_route.price_in_per_1m == Decimal("1.0000")
    assert legacy_route.price_out_per_1m == Decimal("2.0000")


def test_w32_03_low_price_byok_not_truncated_and_legacy_context_compat(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _patch_public_dns(monkeypatch)
    settings = AppSettings.from_env({"MODEL_ENV": "demo"})
    gw = LLMGateway(
        settings=settings,
        transport=lambda r, m, t, to: {
            "content": "ok",
            "prompt_tokens": 1_000_000,
            "completion_tokens": 500_000,
        },
    )
    low_ctx = TenantLLMContext(
        tenant_id="t_low",
        enabled=True,
        text_model="low-cost-llm",
        model_source="BYOK",
        custom_base_url="https://llm.example.com/v1",
        api_key=_rand_key(),
        tenant_price_in_per_1m=Decimal("0.0280"),
        tenant_price_out_per_1m=Decimal("0.1000"),
    )
    resp = gw.chat([{"role": "user", "content": "hi"}], tenant_llm_context=low_ctx)
    assert resp.model_source == "BYOK"
    assert resp.cost_rmb == Decimal("0.0000")
    # 1M 输入 × 0.0280/百万 + 0.5M 输出 × 0.1000/百万 = 0.0280 + 0.0500 = 0.0780
    # （旧 per_1k 4 位口径会把 0.0280 -> 0.0000 截断为 0）
    assert resp.tenant_cost_rmb == Decimal("0.0780")

    # 仅传旧 per_1k 字段的调用方（历史单测/老数据）自动 ×1000 按百万口径计算
    legacy_ctx = TenantLLMContext(
        tenant_id="t_legacy",
        enabled=True,
        text_model="legacy-llm",
        model_source="BYOK",
        custom_base_url="https://llm.example.com/v1",
        api_key=_rand_key(),
        tenant_price_in_per_1k=Decimal("0.0020"),
        tenant_price_out_per_1k=Decimal("0.0060"),
    )
    resp_legacy = gw.chat([{"role": "user", "content": "hi"}], tenant_llm_context=legacy_ctx)
    assert resp_legacy.tenant_cost_rmb == Decimal("5.0000")


def test_w32_04_legacy_extra_catalog_per_1k_yaml_fallback(tmp_path: Path) -> None:
    extra_yaml = tmp_path / "extra_models.yaml"
    extra_yaml.write_text(
        """
environments:
  demo:
    channels:
      text:
        models:
          sf_qwen_extra:
            model_name: "Qwen/Qwen3-32B-Tested"
            base_url: "https://api.siliconflow.cn/v1"
            api_key_env: "SILICONFLOW_API_KEY"
            timeout_sec: 45
            temperature: 0.1
            price_in_per_1k: "0.0012"
            price_out_per_1k: "0.0036"
""".strip(),
        encoding="utf-8",
    )
    gw = LLMGateway(
        settings=AppSettings.from_env({"MODEL_ENV": "demo"}),
        transport=lambda r, m, t, to: {
            "content": "ok",
            "prompt_tokens": 100_000,
            "completion_tokens": 50_000,
        },
        extra_catalog_path=extra_yaml,
    )
    items = {m["model_key"]: m for m in gw.list_catalog_models("demo") if m["channel_env"] == "demo"}
    extra = items["sf_qwen_extra"]
    assert extra["price_in_per_1m"] == "1.2000"
    assert extra["price_out_per_1m"] == "3.6000"
    assert extra["price_in_per_1k"] == "0.0012"
    assert extra["price_out_per_1k"] == "0.0036"

    route = gw.resolve_route("text", model_override="sf_qwen_extra")
    assert route.price_in_per_1m == Decimal("1.2000")
    assert route.price_out_per_1m == Decimal("3.6000")
    assert route.price_in_per_1k == Decimal("0.0012")
    assert route.price_out_per_1k == Decimal("0.0036")

    resp = gw.chat([{"role": "user", "content": "hi"}], model_override="sf_qwen_extra")
    # 100K × 1.2/百万 + 50K × 3.6/百万 = 0.12 + 0.18 = 0.3000
    assert resp.cost_rmb == Decimal("0.3000")


# ---------------------------------------------------------------------------
# 3) API 双向兼容、历史记录派生与权限边界
# ---------------------------------------------------------------------------


def test_w32_05_api_per_1m_roundtrip_legacy_compat_and_validation(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _patch_public_dns(monkeypatch)
    app, ctx, users, pws = _setup_app(tmp_path)
    adm_key = _rand_key()
    usr_key = _rand_key()

    with TestClient(app) as client:
        tok_adm = _login(client, "t_w32", "adm_w32", pws["adm"])
        tok_usr = _login(client, "t_w32", "usr_w32", pws["usr"])

        # 目录响应带 pricing_unit 与百万单价主字段
        cat = client.get("/api/v1/tenant/model-catalog", headers=_hdr(tok_usr))
        assert cat.status_code == 200, cat.text
        cat_body = cat.json()
        assert cat_body["pricing_unit"] == "per_1m_tokens"
        for item in cat_body["platform_models"]:
            assert "price_in_per_1m" in item and "price_out_per_1m" in item
            assert "price_in_per_1k" in item and "price_out_per_1k" in item
        demo_models = {
            m["model_key"]: m
            for m in cat_body["platform_models"]
            if m["channel_env"] == "demo" and m["channel_kind"] == "text"
        }
        assert demo_models["sf_deepseek_v41_flash"]["price_in_per_1m"] == "2.0000"
        assert demo_models["sf_deepseek_v41_flash"]["price_out_per_1m"] == "8.0000"
        assert demo_models["sf_deepseek_v41_flash"]["price_in_per_1k"] == "0.0020"
        assert demo_models["sf_deepseek_v41_flash"]["price_out_per_1k"] == "0.0080"

        # 管理员提交 *_per_1m：精存 per_1m（0.0280 不被截断）并同步派生 /1000 到 per_1k
        r_new = client.put(
            "/api/v1/tenant/model-config",
            headers=_hdr(tok_adm),
            json={
                "enabled": True,
                "model_source": "BYOK",
                "custom_base_url": "https://llm.example.com/v1",
                "api_key": adm_key,
                "text_model": "low-cost-llm",
                "tenant_price_in_per_1m": "0.0280",
                "tenant_price_out_per_1m": "0.1000",
            },
        )
        assert r_new.status_code == 200, r_new.text
        stored = r_new.json()["stored"]
        assert stored["tenant_price_in_per_1m"] == "0.0280"
        assert stored["tenant_price_out_per_1m"] == "0.1000"
        assert stored["tenant_price_in_per_1k"] == "0.0000"
        assert stored["tenant_price_out_per_1k"] == "0.0001"
        t_row = ctx.auth_store.get_tenant_model_config("t_w32")
        assert t_row is not None
        assert t_row.tenant_price_in_per_1m == "0.0280"
        assert t_row.tenant_price_out_per_1m == "0.1000"
        assert t_row.tenant_price_in_per_1k == "0.0000"
        assert t_row.tenant_price_out_per_1k == "0.0001"

        # 旧调用仅传 *_per_1k：自动 ×1000 同步写入 *_per_1m
        r_legacy = client.put(
            "/api/v1/tenant/model-config",
            headers=_hdr(tok_adm),
            json={
                "enabled": True,
                "model_source": "BYOK",
                "custom_base_url": "https://llm.example.com/v1",
                "text_model": "low-cost-llm",
                "tenant_price_in_per_1k": "0.0050",
                "tenant_price_out_per_1k": "0.0150",
            },
        )
        assert r_legacy.status_code == 200, r_legacy.text
        stored_l = r_legacy.json()["stored"]
        assert stored_l["tenant_price_in_per_1k"] == "0.0050"
        assert stored_l["tenant_price_out_per_1k"] == "0.0150"
        assert stored_l["tenant_price_in_per_1m"] == "5.0000"
        assert stored_l["tenant_price_out_per_1m"] == "15.0000"

        # float / bool / 负数 一律 422 拒绝
        for bad in (2.5, True, "-1", "nan"):
            r_bad = client.put(
                "/api/v1/tenant/model-config",
                headers=_hdr(tok_adm),
                json={
                    "enabled": True,
                    "model_source": "BYOK",
                    "custom_base_url": "https://llm.example.com/v1",
                    "text_model": "low-cost-llm",
                    "tenant_price_in_per_1m": bad,
                },
            )
            assert r_bad.status_code == 422, (bad, r_bad.text)

        # 普通用户提交 tenant_price_*_per_1m：extra=forbid 422 拦截，绝不越权改单价
        r_user_price = client.put(
            "/api/v1/user/model-config",
            headers=_hdr(tok_usr),
            json={
                "enabled": True,
                "model_source": "CATALOG",
                "text_model": "deepseek-ai/DeepSeek-V4.1-Flash",
                "tenant_price_in_per_1m": "0.0100",
            },
        )
        assert r_user_price.status_code == 422

        # 管理员维护用户单价（per_1m），普通用户后续保存个人配置时保留单价
        r_adm_user = client.put(
            f"/api/v1/tenant/user-model-configs/{users['usr'].user_id}",
            headers=_hdr(tok_adm),
            json={
                "enabled": True,
                "model_source": "BYOK",
                "custom_base_url": "https://usr-llm.example.com/v1",
                "api_key": usr_key,
                "text_model": "usr-low-cost-llm",
                "tenant_price_in_per_1m": "0.0280",
                "tenant_price_out_per_1m": "0.1000",
            },
        )
        assert r_adm_user.status_code == 200, r_adm_user.text
        u_stored = r_adm_user.json()["stored"]
        assert u_stored["tenant_price_in_per_1m"] == "0.0280"
        assert u_stored["tenant_price_out_per_1m"] == "0.1000"
        assert u_stored["tenant_price_in_per_1k"] == "0.0000"
        assert u_stored["tenant_price_out_per_1k"] == "0.0001"

        r_usr_upd = client.put(
            "/api/v1/user/model-config",
            headers=_hdr(tok_usr),
            json={
                "enabled": True,
                "model_source": "BYOK",
                "custom_base_url": "https://usr-llm.example.com/v1",
                "text_model": "usr-low-cost-llm-2",
            },
        )
        assert r_usr_upd.status_code == 200, r_usr_upd.text
        u_stored2 = r_usr_upd.json()["stored"]
        assert u_stored2["tenant_price_in_per_1m"] == "0.0280"
        assert u_stored2["tenant_price_out_per_1m"] == "0.1000"
        assert u_stored2["tenant_price_in_per_1k"] == "0.0000"
        assert u_stored2["tenant_price_out_per_1k"] == "0.0001"

        # 模拟历史仅存 *_per_1k 的记录：读取响应与计费上下文自动 ×1000 派生 *_per_1m
        with ctx.auth_store.engine.begin() as conn:
            from sqlalchemy import text

            conn.execute(
                text(
                    "UPDATE tenant_model_configs SET tenant_price_in_per_1m = NULL, "
                    "tenant_price_out_per_1m = NULL, tenant_price_in_per_1k = '0.0030', "
                    "tenant_price_out_per_1k = '0.0090' WHERE tenant_id = 't_w32'"
                )
            )
            conn.execute(
                text(
                    "UPDATE user_model_configs SET tenant_price_in_per_1m = NULL, "
                    "tenant_price_out_per_1m = NULL, tenant_price_in_per_1k = '0.0030', "
                    "tenant_price_out_per_1k = '0.0090' WHERE tenant_id = 't_w32' AND user_id = :uid"
                ),
                {"uid": users["usr"].user_id},
            )

        r_hist_t = client.get("/api/v1/tenant/model-config", headers=_hdr(tok_adm))
        assert r_hist_t.status_code == 200
        hist_t = r_hist_t.json()["stored"]
        assert hist_t["tenant_price_in_per_1m"] == "3.0000"
        assert hist_t["tenant_price_out_per_1m"] == "9.0000"
        assert hist_t["tenant_price_in_per_1k"] == "0.0030"
        assert hist_t["tenant_price_out_per_1k"] == "0.0090"

        r_hist_u = client.get("/api/v1/user/model-config", headers=_hdr(tok_usr))
        assert r_hist_u.status_code == 200
        hist_u = r_hist_u.json()["stored"]
        assert hist_u["tenant_price_in_per_1m"] == "3.0000"
        assert hist_u["tenant_price_out_per_1m"] == "9.0000"

        # 任务侧 TenantLLMContext 自动派生 per_1m 并以百万口径精算
        _, t_ctx, _, _ = resolve_effective_model_snapshot(
            ctx.auth_store,
            tenant_id="t_w32",
            default_tier="balanced",
        )
        assert t_ctx.tenant_price_in_per_1m == Decimal("3.0000")
        assert t_ctx.tenant_price_out_per_1m == Decimal("9.0000")
        _, u_ctx, _, _ = resolve_effective_model_snapshot(
            ctx.auth_store,
            tenant_id="t_w32",
            default_tier="balanced",
            user_id=users["usr"].user_id,
        )
        assert u_ctx.tenant_price_in_per_1m == Decimal("3.0000")
        assert u_ctx.tenant_price_out_per_1m == Decimal("9.0000")
        assert u_ctx.model_source == "BYOK"

        gw = LLMGateway(
            settings=app.state.backend_ctx.settings,
            transport=lambda r, m, t, to: {
                "content": "ok",
                "prompt_tokens": 1_000_000,
                "completion_tokens": 500_000,
            },
        )
        resp_cost = gw.chat([{"role": "user", "content": "hi"}], tenant_llm_context=u_ctx)
        # 1M × 3 + 0.5M × 9 = 3.0000 + 4.5000 = 7.5000
        assert resp_cost.tenant_cost_rmb == Decimal("7.5000")


def test_w32_06_sqlite_startup_backfill_and_user_preserve_prices(tmp_path: Path) -> None:
    db_path = tmp_path / "legacy_w32.db"
    jwt_secret = AuthStore.generate_jwt_secret()
    master_key = CredentialVault.generate_master_key()

    s1 = AuthStore(db_path=db_path, jwt_secret=jwt_secret, vault_master_key=master_key)
    try:
        s1.ensure_tenant("t_bf", name="回填租户")
        s1.upsert_tenant_model_config(
            tenant_id="t_bf",
            enabled=True,
            model_source="BYOK",
            custom_base_url="https://bf.example.com/v1",
            text_model="bf-llm",
            tenant_price_in_per_1k="0.0025",
            tenant_price_out_per_1k="0.0075",
            updated_by="adm",
        )
        s1.upsert_user_model_config(
            tenant_id="t_bf",
            user_id="u_bf",
            enabled=True,
            model_source="BYOK",
            custom_base_url="https://bf.example.com/v1",
            text_model="bf-llm",
            tenant_price_in_per_1k=Decimal("0.0040"),
            tenant_price_out_per_1k=Decimal("0.0120"),
            updated_by="adm",
        )
    finally:
        s1.close()

    # 模拟旧版仅含 *_per_1k 列值的数据库行（把新列置空后重启）
    with sqlite3.connect(str(db_path)) as conn:
        for tbl in ("tenant_model_configs", "user_model_configs"):
            conn.execute(
                f"UPDATE {tbl} SET tenant_price_in_per_1m = NULL, tenant_price_out_per_1m = NULL"
            )
        conn.commit()

    s2 = AuthStore(db_path=db_path, jwt_secret=jwt_secret, vault_master_key=master_key)
    try:
        t_row = s2.get_tenant_model_config("t_bf")
        assert t_row is not None
        assert t_row.tenant_price_in_per_1m == "2.5000"
        assert t_row.tenant_price_out_per_1m == "7.5000"
        assert t_row.tenant_price_in_per_1k == "0.0025"
        u_row = s2.get_user_model_config("t_bf", "u_bf")
        assert u_row is not None
        assert u_row.tenant_price_in_per_1m == "4.0000"
        assert u_row.tenant_price_out_per_1m == "12.0000"

        # 普通用户更新（preserve_prices=True）不得改动任何单价列
        s2.upsert_user_model_config(
            tenant_id="t_bf",
            user_id="u_bf",
            enabled=True,
            model_source="BYOK",
            custom_base_url="https://bf.example.com/v1",
            text_model="bf-llm-changed",
            preserve_prices=True,
            updated_by="u_bf",
        )
        u_row2 = s2.get_user_model_config("t_bf", "u_bf")
        assert u_row2 is not None
        assert u_row2.tenant_price_in_per_1m == "4.0000"
        assert u_row2.tenant_price_out_per_1m == "12.0000"
        assert u_row2.tenant_price_in_per_1k == "0.0040"
        assert u_row2.tenant_price_out_per_1k == "0.0120"
    finally:
        s2.close()
