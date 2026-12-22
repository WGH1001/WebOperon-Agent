# -*- coding: utf-8 -*-
"""W01 自动化离线验收测试：配置中心、脱敏防秘钥外泄、双通道路由、报错回灌自愈、Decimal 账本与红线文档。"""
from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timedelta, timezone
from decimal import Decimal
from pathlib import Path
import re

from pydantic import BaseModel, Field
import pytest
import yaml

from core.llm_gateway import (
    InnerModelHostForbiddenError,
    LLMGateway,
    StructuredRepairError,
)
from core.privacy_sanitizer import SecretLeakBlockedError, sanitize_messages
from core.settings import AppSettings

ROOT = Path(__file__).resolve().parents[1]
_SH_TZ = timezone(timedelta(hours=8))


def _make_valid_gb11643_id(prefix17: str = "11010519900101123") -> str:
    weights = (7, 9, 10, 5, 8, 4, 2, 1, 6, 3, 7, 9, 10, 5, 8, 4, 2)
    codes = "10X98765432"
    chk = codes[sum(int(c) * w for c, w in zip(prefix17, weights)) % 11]
    return prefix17 + chk


class _ActionPlanSchema(BaseModel):
    action: str = Field(min_length=1)
    target_id: int = Field(ge=1)
    amount_yuan: str


def test_default_text_channel_routes_to_deepseek_v41_flash() -> None:
    prod_settings = AppSettings.from_env({"MODEL_ENV": "prod"})
    gw_prod = LLMGateway(settings=prod_settings, transport=lambda r, m, t, to: {"content": "ok"})
    route_prod = gw_prod.resolve_route("text")
    assert route_prod.channel == "text"
    assert route_prod.model_name == "DeepSeek-V4.1-Flash-1214"
    assert route_prod.base_url == "http://10.0.2.81:3000/v1"
    prod_glm = gw_prod.resolve_route("text", model_override="glm53_flash_inner")
    assert prod_glm.model_name == "GLM-5.3-Flash"

    demo_settings = AppSettings.from_env({"MODEL_ENV": "demo"})
    gw_demo = LLMGateway(settings=demo_settings, transport=lambda r, m, t, to: {"content": "ok"})
    route_demo = gw_demo.resolve_route("text")
    assert route_demo.model_name == "deepseek-ai/DeepSeek-V4.1-Flash"
    assert route_demo.base_url == "https://api.siliconflow.cn/v1"
    demo_glm = gw_demo.resolve_route("text", model_override="sf_glm53_flash")
    assert demo_glm.model_name == "zai-org/GLM-5.3-Flash"


def test_vision_channel_supports_candidate_model_override() -> None:
    gw = LLMGateway(
        settings=AppSettings.from_env({"MODEL_ENV": "demo"}),
        transport=lambda r, m, t, to: {"content": "ok", "prompt_tokens": 100, "vision_tokens": 500, "completion_tokens": 20},
    )
    candidates = gw.list_vision_candidates()
    assert len(candidates) >= 2
    assert {c["model_name"] for c in candidates} >= {
        "deepseek-ai/DeepSeek-V4.1-Flash",
        "zai-org/GLM-5.3-Flash",
    }
    default_route = gw.resolve_route("vision")
    assert default_route.model_key == "sf_deepseek_v41_flash"
    assert default_route.model_name == "deepseek-ai/DeepSeek-V4.1-Flash"
    override_route = gw.resolve_route("vision", model_override="sf_glm53_flash")
    assert override_route.model_key == "sf_glm53_flash"
    assert override_route.model_name == "zai-org/GLM-5.3-Flash"
    assert override_route.model_key != default_route.model_key

    resp = gw.chat_vision(
        [{"role": "user", "content": "点击编号 14"}],
        image_bytes_list=[b"fake-png-bytes"],
        model_override="sf_glm53_flash",
    )
    assert resp.route.model_name == "zai-org/GLM-5.3-Flash"
    assert resp.vision_tokens == 500

    gw_prod = LLMGateway(
        settings=AppSettings.from_env({"MODEL_ENV": "prod"}),
        transport=lambda r, m, t, to: {"content": "ok"},
    )
    prod_candidates = gw_prod.list_vision_candidates()
    assert len(prod_candidates) >= 2
    assert {c["model_name"] for c in prod_candidates} >= {
        "DeepSeek-V4.1-Flash-1214",
        "GLM-5.3-Flash",
    }
    prod_default = gw_prod.resolve_route("vision")
    assert prod_default.model_key == "deepseek_v41_flash_inner"
    assert prod_default.model_name == "DeepSeek-V4.1-Flash-1214"
    prod_override = gw_prod.resolve_route("vision", model_override="glm53_flash_inner")
    assert prod_override.model_name == "GLM-5.3-Flash"


def test_offpeak_batch_routes_to_deepseek_and_daytime_falls_back() -> None:
    gw = LLMGateway(
        settings=AppSettings.from_env({"MODEL_ENV": "demo"}),
        transport=lambda r, m, t, to: {"content": "ok"},
    )
    offpeak_dt = datetime(2026, 11, 26, 2, 15, tzinfo=_SH_TZ)
    before_window_dt = datetime(2026, 11, 26, 1, 30, tzinfo=_SH_TZ)
    daytime_dt = datetime(2026, 11, 26, 14, 30, tzinfo=_SH_TZ)

    r_offpeak = gw.resolve_route("text", is_batch=True, now_local=offpeak_dt)
    assert r_offpeak.channel == "batch_offpeak"
    assert r_offpeak.is_offpeak_active is True
    assert r_offpeak.model_name == "deepseek-ai/DeepSeek-V4.1-Flash"
    assert r_offpeak.price_in_per_1k == Decimal("0.0010")
    assert r_offpeak.price_out_per_1k == Decimal("0.0040")

    for non_offpeak_dt in (before_window_dt, daytime_dt):
        r_fallback = gw.resolve_route("batch_offpeak", now_local=non_offpeak_dt)
        assert r_fallback.channel == "text"
        assert r_fallback.is_offpeak_active is False
        assert r_fallback.model_name == "deepseek-ai/DeepSeek-V4.1-Flash"
        assert r_fallback.price_in_per_1k == Decimal("0.0020")
        assert r_fallback.price_out_per_1k == Decimal("0.0080")


def test_privacy_sanitizer_masks_pii_and_preserves_multimodal_image() -> None:
    sample_id = _make_valid_gb11643_id()
    fake_url = "data:image/png;base64,iVBORw0KGgoAAAANSUhEUgAAAAE="
    messages = [
        {
            "role": "user",
            "content": [
                {"type": "text", "text": f"参保人身份证 {sample_id}，收款账号：6222021001123456789"},
                {"type": "image_url", "image_url": {"url": fake_url, "detail": "high"}},
            ],
        }
    ]
    cleaned, stats = sanitize_messages(messages)
    assert stats == {"id_masked": 1, "bank_masked": 1}
    text_out = cleaned[0]["content"][0]["text"]
    assert sample_id not in text_out
    assert "6222021001123456789" not in text_out
    assert "6222***********6789" in text_out
    assert cleaned[0]["content"][1]["image_url"]["url"] == fake_url
    # 原消息深拷贝隔离未被就地篡改
    assert sample_id in messages[0]["content"][0]["text"]


def test_secret_leak_guard_blocks_vault_password_in_prompt() -> None:
    secret_pw = "Vault_Real_P@ss_2026!"
    transport_calls = 0

    def _spy_transport(route, msgs, temp, to):
        nonlocal transport_calls
        transport_calls += 1
        return {"content": "should-never-run"}

    gw = LLMGateway(settings=AppSettings.from_env({"MODEL_ENV": "demo"}), transport=_spy_transport)
    with pytest.raises(SecretLeakBlockedError) as exc_info:
        gw.chat(
            [{"role": "user", "content": f"帮我把密码 {secret_pw} 填入登录框"}],
            forbidden_secrets=(secret_pw,),
        )
    assert secret_pw not in str(exc_info.value)
    assert transport_calls == 0


def test_structured_repair_loop_feeds_validation_error_back_to_llm() -> None:
    seen_histories: list[list[dict]] = []

    def _mock_transport(route, msgs, temp, to):
        seen_histories.append(msgs)
        if len(seen_histories) == 1:
            return {"content": '{"action": "click", "target_id": 0}', "prompt_tokens": 100, "completion_tokens": 20}
        return {
            "content": '```json\n{"action": "click", "target_id": 14, "amount_yuan": "284560.00"}\n```',
            "prompt_tokens": 180,
            "completion_tokens": 30,
        }

    def _check_amount(plan: _ActionPlanSchema) -> None:
        if Decimal(plan.amount_yuan) <= Decimal("0"):
            raise ValueError("amount_yuan must be positive")

    gw = LLMGateway(settings=AppSettings.from_env({"MODEL_ENV": "demo"}), transport=_mock_transport)
    parsed, responses = gw.chat_structured_with_repair(
        [{"role": "user", "content": "点击申报按钮并核对金额"}],
        _ActionPlanSchema,
        max_repair_rounds=2,
        validator_fn=_check_amount,
    )
    assert isinstance(parsed, _ActionPlanSchema)
    assert parsed.target_id == 14
    assert len(responses) == 2
    # 验证第二轮确实将第一轮的校验错误信息回灌给了大模型
    feedback_msg = seen_histories[1][-1]["content"]
    assert "未通过确定性结构/规则校验" in feedback_msg
    assert "amount_yuan" in feedback_msg or "target_id" in feedback_msg

    # 始终失败时显式抛 StructuredRepairError，不编造
    gw_fail = LLMGateway(
        settings=AppSettings.from_env({"MODEL_ENV": "demo"}),
        transport=lambda r, m, t, to: {"content": "not-json"},
    )
    with pytest.raises(StructuredRepairError):
        gw_fail.chat_structured_with_repair(
            [{"role": "user", "content": "输出结构"}],
            _ActionPlanSchema,
            max_repair_rounds=1,
        )


def test_usage_ledger_uses_decimal_quantization() -> None:
    gw = LLMGateway(
        settings=AppSettings.from_env({"MODEL_ENV": "demo"}),
        transport=lambda r, m, t, to: {
            "content": "ok",
            "prompt_tokens": 500,
            "vision_tokens": 0,
            "completion_tokens": 250,
        },
    )

    def _worker(_: int) -> None:
        gw.chat([{"role": "user", "content": "ping"}], channel="text")

    with ThreadPoolExecutor(max_workers=4) as pool:
        list(pool.map(_worker, range(8)))

    summary = gw.usage_summary()
    assert summary["calls"] == 8
    assert summary["prompt_tokens"] == 4000
    assert summary["completion_tokens"] == 2000
    # 单次: (500/1000)*0.0020 + (250/1000)*0.0080 = 0.0010 + 0.0020 = 0.0030；8次 = 0.0240
    assert Decimal(summary["cost_rmb"]) == Decimal("0.0240")
    assert summary["by_channel"]["text"]["calls"] == 8


def test_settings_concurrency_and_audit_storage_configurable() -> None:
    defaults = AppSettings.from_env({})
    assert defaults.browser_pool_max_sessions == 2
    assert defaults.offpeak_start_hhmm == "02:00"
    assert defaults.offpeak_end_hhmm == "08:00"
    assert defaults.audit_frame_retention_days == 30
    assert defaults.audit_max_disk_gb == Decimal("10.00")
    assert defaults.audit_image_format == "webp"

    custom = AppSettings.from_env({
        "BROWSER_POOL_MAX_SESSIONS": "6",
        "AUDIT_FRAME_RETENTION_DAYS": "90",
        "AUDIT_MAX_DISK_GB": "50.50",
        "AUDIT_IMAGE_FORMAT": "jpeg",
        "AUDIT_IMAGE_QUALITY": "85",
        "DEFAULT_TIER": "precision",
    })
    assert custom.browser_pool_max_sessions == 6
    assert custom.audit_frame_retention_days == 90
    assert custom.audit_max_disk_gb == Decimal("50.50")
    assert custom.audit_image_format == "jpeg"
    assert custom.audit_image_quality == 85
    assert custom.default_tier == "precision"


def test_strict_inner_model_only_blocks_public_host() -> None:
    strict_demo = AppSettings.from_env({
        "MODEL_ENV": "demo",
        "STRICT_INNER_MODEL_ONLY": "1",
    })
    gw = LLMGateway(settings=strict_demo, transport=lambda r, m, t, to: {"content": "ok"})
    with pytest.raises(InnerModelHostForbiddenError):
        gw.resolve_route("text")

    strict_prod = AppSettings.from_env({
        "MODEL_ENV": "prod",
        "STRICT_INNER_MODEL_ONLY": "1",
    })
    gw_prod = LLMGateway(settings=strict_prod, transport=lambda r, m, t, to: {"content": "ok"})
    assert gw_prod.resolve_route("text").base_url == "http://10.0.2.81:3000/v1"


def test_agents_md_redlines_and_utf8_lf_hygiene() -> None:
    agents_txt = (ROOT / "AGENTS.md").read_text(encoding="utf-8")
    for required_term in [
        "LLM-First",
        "报错回灌",
        "安全闸门唯一例外条款",
        "PENDING_HUMAN_APPROVAL",
        "Domain Allowlist",
        "Credential Vault",
        "WAITING_HUMAN_TAKEOVER",
        "合同风险审查智能体",
        "财务分析智能体",
        "采购辅助智能体",
        "标书合规智能体",
        "企业政策资质预审助手",
        "AI 录音设备 Agent",
        "严禁使用未在网关/平台实测清单中出现的模型名",
        "list_vision_candidates",
    ]:
        assert required_term in agents_txt, f"Missing required clause {required_term!r} in AGENTS.md"

    w01_files = [
        "AGENTS.md",
        "HANDOVER.md",
        "INTERFACE.md",
        "README.md",
        ".gitignore",
        ".env.example",
        "requirements.txt",
        "pytest.ini",
        "config/models.yaml",
        "core/__init__.py",
        "core/settings.py",
        "core/privacy_sanitizer.py",
        "core/llm_gateway.py",
        "backend/__init__.py",
        "range/__init__.py",
        "tests/__init__.py",
        "tests/test_w01_settings_and_gateway.py",
        "docs/cards/00-全量串行任务卡总览与里程碑依赖.md",
        "docs/cards/W01-项目骨架_AGENTS纪律与双通道LLM网关路由卡.md",
    ]
    for rel in w01_files:
        raw = (ROOT / rel).read_bytes()
        assert not raw.startswith(b"\xef\xbb\xbf"), f"UTF-8 BOM found in {rel}"
        assert b"\r" not in raw, f"CRLF found in {rel}"
        if rel.endswith(".md"):
            txt = raw.decode("utf-8")
            bad_schedule = re.findall(r"[0-9]+(?:\.[0-9]+)?\s*(?:周|个月|工作日)", txt)
            assert not bad_schedule, f"Schedule estimate leaked in {rel}: {bad_schedule}"


def test_models_yaml_only_uses_verified_platform_models_and_offpeak_prices() -> None:
    models_path = ROOT / "config" / "models.yaml"
    raw_yaml = models_path.read_text(encoding="utf-8")
    for forbidden in [
        "open.bigmodel.cn",
        "dashscope",
        "api.openai.com",
        "api.deepseek.com",
        "glm-4.6v-flash",
        "qwen2.5-vl-72b",
        "gpt-4o-mini",
        "deepseek-chat",
        "DeepSeek-V3-Offpeak",
    ]:
        assert forbidden not in raw_yaml, f"Forbidden unverified model/endpoint {forbidden!r} found in models.yaml"

    parsed = yaml.safe_load(raw_yaml)
    demo_channels = parsed["environments"]["demo"]["channels"]
    allowed_demo_models = {"zai-org/GLM-5.3-Flash", "deepseek-ai/DeepSeek-V4.1-Flash"}
    for ch_cfg in demo_channels.values():
        for m_cfg in ch_cfg["models"].values():
            assert m_cfg["model_name"] in allowed_demo_models
            assert m_cfg["base_url"] == "https://api.siliconflow.cn/v1"
            assert m_cfg["api_key_env"] == "SILICONFLOW_API_KEY"

    prod_channels = parsed["environments"]["prod"]["channels"]
    allowed_prod_models = {
        "GLM-5.3-Flash",
        "DeepSeek-V4.1-Flash-1214",
        "DeepSeek-V4.1-Flash-1017",
        "DeepSeek-V4.1-Flash",
    }
    for ch_cfg in prod_channels.values():
        for m_cfg in ch_cfg["models"].values():
            assert m_cfg["model_name"] in allowed_prod_models
            assert m_cfg["base_url"] == "http://10.0.2.81:3000/v1"
            assert m_cfg["api_key_env"] == "PRIVATE_API_KEY"

