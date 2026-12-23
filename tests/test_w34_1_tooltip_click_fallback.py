# -*- coding: utf-8 -*-
"""W34.1 · 帆软 BI Tooltip 遮挡点击降级、switch_tab 自愈提示与长任务连续自愈阈值单元测试。"""
from __future__ import annotations

import asyncio
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest

from backend.task_manager import BackendTaskManager
from core.action_executor import ActionExecutor
from core.llm_gateway import LLMGateway
from core.perception_models import AXNode, AXSnapshot, BoundingBox
from core.planner_models import AgentRunState, HealFeedback
from core.settings import AppSettings
from core.task_planner import AgentOrchestrator
from core.tier_controller import (
    TierCircuitBreaker,
    TierPolicyStore,
    UNLIMITED_BUDGET_MAX_CONSECUTIVE_HEALS,
)


class _FakeMouse:
    def __init__(self) -> None:
        self.moves: list[tuple[float, float]] = []

    async def move(self, x: float, y: float) -> None:
        self.moves.append((x, y))


class _FakePage:
    def __init__(self) -> None:
        self.mouse = _FakeMouse()


class _FakeElement:
    def __init__(self, click_errors: list[Exception | None]) -> None:
        self._click_errors = list(click_errors)
        self.click_timeouts: list[int] = []
        self.evaluate_scripts: list[str] = []

    async def click(self, *, timeout: int) -> None:
        self.click_timeouts.append(timeout)
        if self._click_errors:
            err = self._click_errors.pop(0)
            if err is not None:
                raise err

    async def evaluate(self, script: str) -> Any:
        self.evaluate_scripts.append(script)
        return None


def _make_settings(tmp_path: Path) -> AppSettings:
    return AppSettings(
        model_env="demo",
        siliconflow_api_key="sk-test-demo-key",
        vault_master_key="AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=",
        jwt_secret_key="test-jwt-secret-key-at-least-32-chars",
        approval_hmac_secret="test-hmac-secret-key-at-least-32-chars",
        upload_dir=str(tmp_path / "data" / "uploads"),
    )


def test_w34_1_01_bi_tooltip_moves_mouse_retries_then_dom_clicks() -> None:
    """bi-tooltip 拦截时先移开鼠标重试（<=2500ms）；仍被拦截则降级 DOM 原生点击。"""

    async def _run() -> None:
        # 场景 A：移开鼠标后第二次常规 click 成功，不触发 DOM evaluate
        page_a = _FakePage()
        el_a = _FakeElement(
            [
                RuntimeError(
                    "Timeout 15000ms exceeded: <div class='bi-tooltip'>导出 Excel</div> intercepts pointer events"
                ),
                None,
            ]
        )
        await ActionExecutor._click_with_overlay_fallback(page_a, el_a, timeout_ms=15000)
        assert page_a.mouse.moves == [(1, 1)]
        assert el_a.click_timeouts == [15000, 2500]
        assert el_a.evaluate_scripts == []

        # 场景 B：重试仍被 bi-tooltip 拦截，降级 DOM 原生 scrollIntoView + click
        page_b = _FakePage()
        el_b = _FakeElement(
            [
                RuntimeError(
                    "Timeout 15000ms exceeded: <div class='bi-tooltip'>提示</div> intercepts pointer events"
                ),
                RuntimeError(
                    "Timeout 2500ms exceeded: <div class='bi-tooltip'>提示</div> intercepts pointer events"
                ),
            ]
        )
        await ActionExecutor._click_with_overlay_fallback(page_b, el_b, timeout_ms=15000)
        assert page_b.mouse.moves == [(1, 1)]
        assert el_b.click_timeouts == [15000, 2500]
        assert el_b.evaluate_scripts == [
            "e => { e.scrollIntoView({block:'center', inline:'center'}); e.click(); }"
        ]

    asyncio.run(_run())


def test_w34_1_02_modal_overlay_does_not_bypass_click() -> None:
    """非 tooltip/tip/popover 业务模态遮罩拦截时严禁 DOM 穿透点击，必须原样上抛异常。"""

    async def _run() -> None:
        # 场景 A：常规业务模态弹窗遮挡
        page_a = _FakePage()
        modal_err = RuntimeError(
            "Timeout 8000ms exceeded: <div class='el-dialog__wrapper modal-backdrop'></div> intercepts pointer events"
        )
        el_a = _FakeElement([modal_err, modal_err])
        with pytest.raises(RuntimeError, match="el-dialog__wrapper"):
            await ActionExecutor._click_with_overlay_fallback(page_a, el_a, timeout_ms=8000)
        assert page_a.mouse.moves == [(1, 1)]
        assert el_a.click_timeouts == [8000, 2500]
        assert el_a.evaluate_scripts == []

        # 场景 B：首轮为 tooltip，但重试时变成模态弹窗，仍严禁穿透
        page_b = _FakePage()
        el_b = _FakeElement(
            [
                RuntimeError("<div class='bi-tooltip'>tip</div> intercepts pointer events"),
                RuntimeError("<div class='ant-modal-wrap'>confirm</div> intercepts pointer events"),
            ]
        )
        with pytest.raises(RuntimeError, match="ant-modal-wrap"):
            await ActionExecutor._click_with_overlay_fallback(page_b, el_b, timeout_ms=8000)
        assert page_b.mouse.moves == [(1, 1)]
        assert el_b.evaluate_scripts == []

    asyncio.run(_run())


def test_w34_1_03_switch_tab_heal_prompt_hint(tmp_path: Path) -> None:
    """错误自愈提示需说明 Invalid tab_index 代表页面内标签切换而非浏览器新窗口。"""
    settings = _make_settings(tmp_path)
    gw = LLMGateway(settings=settings, transport=lambda *a, **k: {"content": "{}"})
    orch = AgentOrchestrator(
        llm_gateway=gw,
        action_executor=SimpleNamespace(vault=None, som_renderer=None),  # type: ignore[arg-type]
    )
    snap = AXSnapshot(
        url="http://127.0.0.1:9000/bi",
        title="BI",
        viewport_width=1280,
        viewport_height=800,
        dom_hash="h_bi",
        nodes=(
            AXNode(
                element_id=1,
                role="tab",
                name="周报标签",
                tag_name="div",
                bbox=BoundingBox(0, 0, 80, 32),
            ),
        ),
        compact_text='[1] tab "周报标签"',
        semantic_vacuum_ids=(),
        has_canvas=False,
        has_captcha_challenge=False,
        captcha_element_ids=(),
        frame_count=1,
        cdp_node_count=1,
    )
    st = AgentRunState(
        task_id="t_tab_hint",
        status="RUNNING",
        tier="balanced",
        instruction="切换到周报标签并导出",
        credential_id=None,
        attachment_paths=(),
        attachments=(),
        plan=None,
        expected_fields=(),
    )
    hf = HealFeedback(
        round_no=1,
        error_source="ACTION_FAILED",
        message="Invalid tab_index=1",
        page_url=snap.url,
        dom_hash=snap.dom_hash,
    )
    msgs = orch._build_step_messages(st, snap, "BUSINESS", hf, None)
    user_content = msgs[1]["content"]
    assert "switch_tab" in user_content
    assert "Invalid tab_index" in user_content
    assert "页面内标签" in user_content


def test_w34_1_04_unlimited_budget_relaxes_max_consecutive_heals_to_8(tmp_path: Path) -> None:
    """unlimited_budget=True 时 max_consecutive_heals 放宽至 8；默认任务仍保留 tier_budgets.yaml 原值。"""
    settings = _make_settings(tmp_path)
    store = TierPolicyStore()
    gw = LLMGateway(settings=settings, transport=lambda *a, **k: {"content": "{}"})
    orch = AgentOrchestrator(
        llm_gateway=gw,
        action_executor=SimpleNamespace(vault=None, som_renderer=None),  # type: ignore[arg-type]
        tier_policy_store=store,
    )
    base_state = AgentRunState(
        task_id="t_budget",
        status="RUNNING",
        tier="balanced",
        instruction="长耗时 BI 导出",
        credential_id=None,
        attachment_paths=(),
        attachments=(),
        plan=None,
        expected_fields=(),
    )

    # 默认任务保持 yaml 原值（balanced = 3）
    default_spec = orch._resolve_effective_tier_spec(base_state)
    assert default_spec.max_consecutive_heals == store.get_spec("balanced").max_consecutive_heals == 3

    # 模拟 BackendTaskManager._apply_unlimited_budget_overrides（ADMIN 与受租户上限约束的 USER）
    fake_auth = SimpleNamespace(
        get_tenant_model_config=lambda _tid: SimpleNamespace(
            enabled=True,
            default_max_steps=20,
            default_max_vision_calls=4,
        )
    )
    fake_mgr = SimpleNamespace(auth_store=fake_auth)

    admin_ov = BackendTaskManager._apply_unlimited_budget_overrides(
        fake_mgr,  # type: ignore[arg-type]
        tenant_id="tenant_a",
        user_role="ADMIN",
        base_budget_ov={},
    )
    assert admin_ov["default_max_steps"] == 0
    assert admin_ov["default_max_vision_calls"] == 0
    assert admin_ov["default_max_consecutive_heals"] == UNLIMITED_BUDGET_MAX_CONSECUTIVE_HEALS == 8
    admin_spec = orch._resolve_effective_tier_spec(base_state, budget_overrides=admin_ov)
    assert admin_spec.max_consecutive_heals == 8

    # 连续重试熔断器校验：7 次不熔断，8 次触发 HEAL_LIMIT
    cb = TierCircuitBreaker(admin_spec)
    cb.consecutive_heals = 7
    assert cb.check_before_step().broken is False
    cb.consecutive_heals = 8
    dec = cb.check_before_step()
    assert dec.broken is True
    assert dec.reason == "HEAL_LIMIT"

    # USER 仍受租户正数硬上限约束，但 max_consecutive_heals 同步放宽为 8
    user_ov = BackendTaskManager._apply_unlimited_budget_overrides(
        fake_mgr,  # type: ignore[arg-type]
        tenant_id="tenant_a",
        user_role="USER",
        base_budget_ov={},
    )
    assert user_ov["default_max_steps"] == 20
    assert user_ov["default_max_vision_calls"] == 4
    assert user_ov["default_max_consecutive_heals"] == 8
    user_spec = orch._resolve_effective_tier_spec(base_state, budget_overrides=user_ov)
    assert user_spec.max_steps == 20
    assert user_spec.max_vision_calls == 4
    assert user_spec.max_consecutive_heals == 8
