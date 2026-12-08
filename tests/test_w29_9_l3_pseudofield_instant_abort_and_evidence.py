# -*- coding: utf-8 -*-
"""W29.9 · L3 伪字段放行修复、秒级接管中断、分层思考预算与完成证据回归测试。"""
from __future__ import annotations

import asyncio
from datetime import datetime, timezone
from decimal import Decimal
import io
import json
import socket
import sys
import threading
import time
from types import SimpleNamespace
from typing import Any

import httpx
from PIL import Image
from pydantic import ValidationError
import pytest

from core.action_executor import ActionExecutor
from core.credential_vault import AuthorizationSpec
from core.domain_allowlist import AllowlistProfile, DomainAllowlistGuard, HostRule
from core.executor_models import (
    ExecutionResult,
    FieldExpectation,
)
from core.llm_gateway import (
    _ACTIVE_THINKING_BUDGET_OVERRIDE,
    LLMCallAbortController,
    LLMCallAbortedError,
    LLMGateway,
)
from core.perception_models import AXNode, AXSnapshot, BoundingBox
from core.planner_models import AgentRunState
from core.safety_gate import ApprovalAuthority
from core.settings import AppSettings
from core.task_planner import AgentOrchestrator, TaskPlanner


def _make_snapshot(
    *,
    url: str = "https://portal.example.com/survey/fill",
    title: str = "在线问卷填报页",
    dom_hash: str = "dom_w29_9_a",
    page_text_excerpt: str = "请按需填写以下问卷选项",
    nodes: tuple[AXNode, ...] = (),
) -> AXSnapshot:
    return AXSnapshot(
        url=url,
        title=title,
        viewport_width=1280,
        viewport_height=800,
        nodes=nodes,
        compact_text="\n".join(n.format_compact_line() for n in nodes),
        dom_hash=dom_hash,
        semantic_vacuum_ids=(),
        has_canvas=False,
        has_captcha_challenge=False,
        captcha_element_ids=(),
        frame_count=1,
        cdp_node_count=len(nodes),
        page_text_excerpt=page_text_excerpt,
    )


class _FakeAllowlistSession:
    def __init__(
        self,
        *,
        url: str = "https://portal.example.com/survey/fill",
        profile_id: str = "p_w29_9",
        task_id: str = "task_w29_9",
        session_id: str = "sess_w29_9",
        page: Any = None,
    ) -> None:
        self.session_id = session_id
        self.task_id = task_id
        self.profile_id = profile_id
        self.current_url = url
        self.alive = True
        self.touches = 0
        self.page = page
        self.allowlist_guard = DomainAllowlistGuard(
            profiles=[
                AllowlistProfile(
                    profile_id=profile_id,
                    name="W29.9 测试站点",
                    track="automated_range",
                    enabled=True,
                    authorization_id="auth_w29_9",
                    valid_until=datetime(2099, 1, 1, tzinfo=timezone.utc),
                    allowed_hosts=(HostRule(pattern="portal.example.com", schemes=("https",)),),
                )
            ]
        )

    def is_alive(self) -> bool:
        return self.alive

    def touch(self) -> None:
        self.touches += 1


class _SurveyStubPage:
    """支持 W29.9 表单反读、L3 放行点击与回执页切换的轻量离线页面桩。"""

    def __init__(
        self,
        *,
        url: str = "https://portal.example.com/survey/fill",
        receipt_url: str = "https://portal.example.com/survey/done",
        fields: dict[str, str] | None = None,
        click_ok_alert: str = "",
    ) -> None:
        self.url = url
        self.receipt_url = receipt_url
        self.fields = dict(fields or {})
        self.click_ok_alert = click_ok_alert
        self.submitted = False
        self.frames = [self]
        self.main_frame = self
        self.mouse = SimpleNamespace(
            click=self._mouse_click,
            move=self._noop,
            down=self._noop,
            up=self._noop,
        )
        self.keyboard = SimpleNamespace(press=self._noop, type=self._noop)

    async def _noop(self, *_args: Any, **_kwargs: Any) -> None:
        return None

    async def _mouse_click(self, _x: float, _y: float, **_kwargs: Any) -> None:
        self.submitted = True
        self.url = self.receipt_url

    async def screenshot(self, **_kwargs: Any) -> bytes:
        im = Image.new("RGB", (1280, 800), (245, 247, 250))
        buf = io.BytesIO()
        im.save(buf, format="PNG")
        return buf.getvalue()

    async def title(self) -> str:
        return "问卷回执页"

    async def content(self) -> str:
        return "<html><body>问卷已提交</body></html>"

    async def evaluate_handle(self, _script: str, _arg: Any = None) -> Any:
        page = self

        class _El:
            async def click(self, **_kwargs: Any) -> None:
                page.submitted = True
                page.url = page.receipt_url

            async def scroll_into_view_if_needed(self, **_kwargs: Any) -> None:
                return None

            async def bounding_box(self) -> dict[str, float]:
                return {"x": 400.0, "y": 500.0, "width": 120.0, "height": 40.0}

        class _JSHandle:
            def as_element(self) -> Any:
                return _El()

            async def dispose(self) -> None:
                return None

        return _JSHandle()

    async def wait_for_load_state(self, _state: str, timeout: int = 5000) -> None:
        return None

    async def evaluate(self, script: str, arg: Any = None) -> Any:
        if "extractElementValue" in script:
            label = str((arg or {}).get("label") or "")
            field_key = str((arg or {}).get("field_key") or "")
            if field_key and field_key in self.fields:
                return {"found": True, "blocked_secret": False, "value": self.fields[field_key]}
            if label and label in self.fields:
                return {"found": True, "blocked_secret": False, "value": self.fields[label]}
            return {"found": False, "blocked_secret": False, "value": ""}
        if "alerts" in script and "notices" in script:
            return {
                "alerts": [],
                "notices": ["问卷提交成功"] if self.submitted else [],
                "error_count": 0,
                "success_count": 1 if self.submitted else 0,
                "hard_alerts": [],
            }
        return None

    def locator(self, _selector: str) -> Any:
        page = self

        class _Loc:
            first = None

            def __init__(self) -> None:
                self.first = self

            async def count(self) -> int:
                return 1

            async def click(self, **_kwargs: Any) -> None:
                page.submitted = True
                page.url = page.receipt_url

            async def fill(self, _val: str, **_kwargs: Any) -> None:
                return None

            async def scroll_into_view_if_needed(self, **_kwargs: Any) -> None:
                return None

            async def bounding_box(self) -> dict[str, float]:
                return {"x": 400.0, "y": 500.0, "width": 120.0, "height": 40.0}

        return _Loc()


class _SwitchExtractor:
    """根据当前页面 URL 在提交前后返回不同 AXSnapshot。"""

    def __init__(self, before_snap: AXSnapshot, after_snap: AXSnapshot) -> None:
        self.before_snap = before_snap
        self.after_snap = after_snap

    async def extract(self, page: Any, **_kwargs: Any) -> AXSnapshot:
        if getattr(page, "submitted", False):
            return self.after_snap
        return self.before_snap


def test_w29_9_01_l3_pseudofield_strip_preserves_decimal_and_dom_matched_and_prompt_guard() -> None:
    authority = ApprovalAuthority(ApprovalAuthority.generate_hmac_secret())
    gw_prompt = LLMGateway(settings=AppSettings.from_env({"MODEL_ENV": "demo"}))
    planner = TaskPlanner(gw_prompt)

    plan_msgs, _, _ = planner._build_planning_messages("帮我填写并提交问卷")
    plan_sys = str(plan_msgs[0]["content"])
    assert "随机选择" in plan_sys or "描述性" in plan_sys
    assert "结果页" in plan_sys

    orch_prompt = AgentOrchestrator(
        llm_gateway=gw_prompt,
        action_executor=ActionExecutor(approval_authority=authority),
    )
    step_msgs = orch_prompt._build_step_messages(
        state=AgentRunState(
            task_id="t_rule8",
            status="RUNNING",
            tier="balanced",
            instruction="无需等待正在分析的历史项，直接读取已完成结果",
            credential_id=None,
            attachment_paths=(),
            attachments=(),
            plan=None,
            expected_fields=(),
        ),
        snapshot=_make_snapshot(),
        phase="BUSINESS",
        pending_heal=None,
        vision_frame=None,
    )
    step_sys = str(step_msgs[0]["content"])
    assert "进度未达 100%" in step_sys
    assert "其他独立已完成" in step_sys
    assert "指令明确无需等待" in step_sys

    btn_submit = AXNode(
        element_id=9,
        role="button",
        name="提交问卷",
        tag_name="button",
        bbox=BoundingBox(x=400, y=500, width=120, height=40),
        css_selector="#submit-survey",
    )
    inp_unit = AXNode(
        element_id=2,
        role="textbox",
        name="填报单位",
        tag_name="input",
        bbox=BoundingBox(x=200, y=220, width=220, height=32),
        css_selector="#unit-name",
    )
    snap_before = _make_snapshot(
        url="https://portal.example.com/survey/fill",
        title="员工满意度调查",
        nodes=(inp_unit, btn_submit),
    )
    snap_after = _make_snapshot(
        url="https://portal.example.com/survey/done",
        title="提交成功回执",
        dom_hash="dom_w29_9_done",
        page_text_excerpt="感谢参与，问卷已提交成功",
        nodes=(),
    )

    async def _run_cases() -> None:
        now = datetime.now(timezone.utc)
        auth = AuthorizationSpec(
            authorization_id="auth_w29_9",
            grantor_name="admin1",
            grantee_role="USER",
            allowlist_profile_id="p_w29_9",
            allowed_actions=("declare", "read_only"),
            max_single_amount_yuan=Decimal("5000.00"),
            valid_from=datetime(2020, 1, 1, tzinfo=timezone.utc),
            valid_until=datetime(2099, 1, 1, tzinfo=timezone.utc),
            revoked=False,
            created_at=now,
        )

        # Case A (正例): 规划误输出描述性 + 结果页非 decimal 伪字段（DOM 均未命中），should_heal_decimal=False
        # -> 签发 L3 前自动剥离并重签干净挑战，同意放行后零 DecimalReconciliationError 顺利完成
        page_a = _SurveyStubPage()
        ext_a = _SwitchExtractor(snap_before, snap_after)
        exec_a = ActionExecutor(approval_authority=authority, axtree_extractor=ext_a)  # type: ignore[arg-type]
        sess_a = _FakeAllowlistSession(page=page_a)
        exec_a._get_state(sess_a).phase = "BUSINESS"  # type: ignore[arg-type]

        def _pseudo_transport(_r: Any, msgs: list[dict[str, Any]], _t: Any, _to: Any) -> dict[str, Any]:
            sys_c = str(msgs[0]["content"])
            if "任务规划器" in sys_c:
                return {
                    "content": json.dumps(
                        {
                            "status": "READY",
                            "objective_summary": "随机填写问卷并提交",
                            "planned_steps": [
                                {"step_no": 1, "goal": "提交问卷", "expected_phase": "BUSINESS", "target_field_keys": []}
                            ],
                            "expected_fields": [
                                {
                                    "field_key": "random_scale_choice",
                                    "label": "问卷选项",
                                    "expected_value": "随机选择，从不/偶尔/有时/经常/总是之一",
                                    "kind": "text",
                                },
                                {
                                    "field_key": "submit_result_toast",
                                    "label": "成功提示页",
                                    "expected_value": "提交成功提示或感谢页面",
                                    "kind": "text",
                                },
                            ],
                        },
                        ensure_ascii=False,
                    ),
                    "prompt_tokens": 20,
                    "completion_tokens": 15,
                }
            user_txt = str(msgs[-1]["content"])
            if "感谢参与，问卷已提交成功" in user_txt:
                return {
                    "content": json.dumps(
                        {"decision": "COMPLETE", "thought": "已完成提交", "reason": "问卷已提交成功"},
                        ensure_ascii=False,
                    ),
                    "prompt_tokens": 15,
                    "completion_tokens": 10,
                }
            return {
                "content": json.dumps(
                    {"decision": "ACT", "thought": "点击提交问卷", "action": "click", "target_id": 9},
                    ensure_ascii=False,
                ),
                "prompt_tokens": 18,
                "completion_tokens": 10,
            }

        gw_a = LLMGateway(settings=AppSettings.from_env({"MODEL_ENV": "demo"}), transport=_pseudo_transport)
        orch_a = AgentOrchestrator(llm_gateway=gw_a, action_executor=exec_a)
        st_l3 = await orch_a.run_task(
            sess_a,  # type: ignore[arg-type]
            instruction="随机填写并提交问卷",
            authorization=auth,
            now=now,
        )
        assert st_l3.status == "PENDING_HUMAN_APPROVAL"
        assert st_l3.pending_l3_packet is not None
        assert st_l3.pending_l3_packet.pending_action.expected_fields == ()
        assert st_l3.pending_l3_packet.reconciliation.all_matched is True
        assert st_l3.pending_l3_packet.reconciliation.comparisons == ()

        sig_a = authority.sign_approval(
            st_l3.pending_l3_packet.challenge,
            approver_id="apr-w299",
            approver_role="APPROVER",
            decision="APPROVE",
            now=now,
        )
        st_done = await orch_a.resume_after_l3_decision(
            sess_a,  # type: ignore[arg-type]
            st_l3,
            signature=sig_a,
            actor_role="USER",
            actor_id="op1",
            authorization=auth,
            now=now,
        )
        assert st_done.status == "COMPLETED"
        assert st_done.receipt_summary["verified_url"] == "https://portal.example.com/survey/done"
        assert st_done.receipt_summary["verified_title"] == "提交成功回执"

        # Case B (反例/安全边界 1): kind == "decimal" 字段哪怕 DOM 未命中，绝不剥离，必须阻断放行并进入 DECIMAL_MISMATCH 自愈
        page_b = _SurveyStubPage()
        exec_b = ActionExecutor(approval_authority=authority, axtree_extractor=_SwitchExtractor(snap_before, snap_after))  # type: ignore[arg-type]
        sess_b = _FakeAllowlistSession(page=page_b, task_id="task_w29_9_dec")
        exec_b._get_state(sess_b).phase = "BUSINESS"  # type: ignore[arg-type]

        def _decimal_miss_transport(_r: Any, msgs: list[dict[str, Any]], _t: Any, _to: Any) -> dict[str, Any]:
            if "任务规划器" in str(msgs[0]["content"]):
                return {
                    "content": json.dumps(
                        {
                            "status": "READY",
                            "objective_summary": "填报金额",
                            "planned_steps": [
                                {"step_no": 1, "goal": "提交", "expected_phase": "BUSINESS", "target_field_keys": []}
                            ],
                            "expected_fields": [
                                {
                                    "field_key": "missing_amount_yuan",
                                    "label": "不存在的金额框",
                                    "expected_value": "888.00",
                                    "kind": "decimal",
                                }
                            ],
                        },
                        ensure_ascii=False,
                    ),
                    "prompt_tokens": 12,
                    "completion_tokens": 12,
                }
            return {
                "content": json.dumps(
                    {"decision": "ACT", "thought": "点击提交", "action": "click", "target_id": 9},
                    ensure_ascii=False,
                ),
                "prompt_tokens": 12,
                "completion_tokens": 8,
            }

        gw_b = LLMGateway(settings=AppSettings.from_env({"MODEL_ENV": "demo"}), transport=_decimal_miss_transport)
        orch_b = AgentOrchestrator(llm_gateway=gw_b, action_executor=exec_b)
        st_b = await orch_b.run_task(
            sess_b,  # type: ignore[arg-type]
            instruction="填报并提交金额 888.00",
            authorization=auth,
            now=now,
        )
        assert st_b.status != "PENDING_HUMAN_APPROVAL"
        assert any(tr.execution_status == "DECIMAL_MISMATCH" for tr in st_b.trace)

        # Case C (反例/安全边界 2): 已命中 DOM 且值不一致的非 decimal 字段绝不剥离，触发自愈而非放行 L3
        page_c = _SurveyStubPage(fields={"填报单位": "错填单位"})
        exec_c = ActionExecutor(approval_authority=authority, axtree_extractor=_SwitchExtractor(snap_before, snap_after))  # type: ignore[arg-type]
        sess_c = _FakeAllowlistSession(page=page_c, task_id="task_w29_9_dom_hit")
        exec_c._get_state(sess_c).phase = "BUSINESS"  # type: ignore[arg-type]

        def _dom_hit_transport(_r: Any, msgs: list[dict[str, Any]], _t: Any, _to: Any) -> dict[str, Any]:
            if "任务规划器" in str(msgs[0]["content"]):
                return {
                    "content": json.dumps(
                        {
                            "status": "READY",
                            "objective_summary": "填报单位并提交",
                            "planned_steps": [
                                {"step_no": 1, "goal": "提交", "expected_phase": "BUSINESS", "target_field_keys": ["applicant_unit"]}
                            ],
                            "expected_fields": [
                                {
                                    "field_key": "applicant_unit",
                                    "label": "填报单位",
                                    "expected_value": "正确申报公司",
                                    "kind": "text",
                                }
                            ],
                        },
                        ensure_ascii=False,
                    ),
                    "prompt_tokens": 12,
                    "completion_tokens": 12,
                }
            return {
                "content": json.dumps(
                    {"decision": "ACT", "thought": "点击提交", "action": "click", "target_id": 9},
                    ensure_ascii=False,
                ),
                "prompt_tokens": 12,
                "completion_tokens": 8,
            }

        gw_c = LLMGateway(settings=AppSettings.from_env({"MODEL_ENV": "demo"}), transport=_dom_hit_transport)
        orch_c = AgentOrchestrator(llm_gateway=gw_c, action_executor=exec_c)
        st_c = await orch_c.run_task(
            sess_c,  # type: ignore[arg-type]
            instruction="填写正确申报公司后提交",
            authorization=auth,
            now=now,
        )
        assert st_c.status != "PENDING_HUMAN_APPROVAL"
        assert any(tr.execution_status == "DECIMAL_MISMATCH" for tr in st_c.trace)

    asyncio.run(_run_cases())


def test_w29_9_02_instant_abort_race_pool_socket_shutdown_and_httpx_timeout(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    # 1) _safe_close_client 会主动强关 httpx/httpcore 连接池活跃 socket，且兼容单测异常处理
    ctrl = LLMCallAbortController()
    sock_ops: list[str] = []

    class _FakeSock:
        def shutdown(self, how: int) -> None:
            sock_ops.append(f"shutdown:{how}")

        def close(self) -> None:
            sock_ops.append("sock_close")

    class _FakeOpenAIClientWithPool:
        def __init__(self) -> None:
            self._client = SimpleNamespace(
                _transport=SimpleNamespace(
                    _pool=SimpleNamespace(
                        _connections=[SimpleNamespace(_network_stream=SimpleNamespace(_sock=_FakeSock()))]
                    )
                )
            )

        def close(self) -> None:
            sock_ops.append("client_close")

    pool_client = _FakeOpenAIClientWithPool()
    ctrl.attach_client(pool_client)
    ctrl.abort()
    assert sock_ops == [f"shutdown:{socket.SHUT_RDWR}", "sock_close", "client_close"]

    # 2) _default_openai_transport 对真实 openai SDK 模块装配 httpx.Timeout(connect<=15, read=timeout)
    captured_timeouts: list[Any] = []

    class _MockRealSDKOpenAI:
        __module__ = "openai._client"

        def __init__(self, **kwargs: Any) -> None:
            captured_timeouts.append(kwargs.get("timeout"))
            self.chat = SimpleNamespace(
                completions=SimpleNamespace(
                    create=lambda **_kw: SimpleNamespace(
                        choices=[SimpleNamespace(message=SimpleNamespace(content='{"ok": true}'))],
                        usage=SimpleNamespace(prompt_tokens=1, vision_tokens=0, completion_tokens=1),
                    )
                )
            )

    import openai as real_openai_pkg

    monkeypatch.setitem(
        sys.modules,
        "openai",
        SimpleNamespace(
            OpenAI=_MockRealSDKOpenAI,
            APIConnectionError=real_openai_pkg.APIConnectionError,
            APITimeoutError=real_openai_pkg.APITimeoutError,
            APIStatusError=real_openai_pkg.APIStatusError,
        ),
    )
    gw_real = LLMGateway(settings=AppSettings.from_env({"MODEL_ENV": "demo"}))
    gw_real.chat([{"role": "user", "content": "hi"}])
    assert len(captured_timeouts) == 1
    assert isinstance(captured_timeouts[0], httpx.Timeout)
    assert captured_timeouts[0].connect == 15.0
    assert captured_timeouts[0].read > 15.0

    # 3) _run_abortable_llm_call 遇接管/取消请求在 <0.5s 毫秒级竞态退出并静默吞掉残余线程异常
    authority = ApprovalAuthority(ApprovalAuthority.generate_hmac_secret())
    orch = AgentOrchestrator(
        llm_gateway=gw_real,
        action_executor=ActionExecutor(approval_authority=authority),
    )
    worker_started = threading.Event()
    release_worker = threading.Event()
    residual_finished = threading.Event()

    def _blocked_http_io() -> str:
        worker_started.set()
        release_worker.wait(timeout=5.0)
        residual_finished.set()
        raise httpx.ReadError("delayed residual error after socket close")

    async def _run_abort_race() -> None:
        unretrieved_errors: list[dict[str, Any]] = []
        loop = asyncio.get_running_loop()
        orig_handler = loop.get_exception_handler()
        loop.set_exception_handler(lambda _lp, ctx: unretrieved_errors.append(ctx))
        try:
            call_task = asyncio.create_task(
                orch._run_abortable_llm_call("task_race_abort", _blocked_http_io)
            )
            await asyncio.to_thread(worker_started.wait, 2.0)
            t0 = time.perf_counter()
            orch.request_manual_takeover("task_race_abort")
            with pytest.raises(LLMCallAbortedError):
                await call_task
            elapsed = time.perf_counter() - t0
            assert elapsed < 0.5, f"Abort wait took too long: {elapsed:.3f}s"

            release_worker.set()
            await asyncio.to_thread(residual_finished.wait, 2.0)
            await asyncio.sleep(0.05)
            assert unretrieved_errors == []
        finally:
            loop.set_exception_handler(orig_handler)

    asyncio.run(_run_abort_race())


def test_w29_9_03_hierarchical_thinking_budget_and_complete_verified_evidence() -> None:
    # 1) AppSettings 分层思考预算默认值与区间边界校核
    s_default = AppSettings.from_env({})
    assert s_default.llm_plan_thinking_budget == 0
    assert s_default.llm_heal_thinking_budget == 0

    s_custom = AppSettings.from_env(
        {
            "LLM_THINKING_BUDGET": "64",
            "LLM_PLAN_THINKING_BUDGET": "1024",
            "LLM_HEAL_THINKING_BUDGET": "2048",
        }
    )
    assert s_custom.llm_plan_thinking_budget == 1024
    assert s_custom.llm_heal_thinking_budget == 2048

    with pytest.raises(ValidationError):
        AppSettings.from_env({"LLM_PLAN_THINKING_BUDGET": "-1"})
    with pytest.raises(ValidationError):
        AppSettings.from_env({"LLM_HEAL_THINKING_BUDGET": "40000"})

    # 2) 分层预算上下文覆盖（planning -> 1024, 常规 step -> 继承 64, heal step -> 2048）与 COMPLETE 确定性脱敏证据注入
    observed_budgets: list[int | None] = []
    authority = ApprovalAuthority(ApprovalAuthority.generate_hmac_secret())
    # 使用合法 GB11643 校验码 18 位身份证与带前缀银行卡号测试 COMPLETE 证据脱敏
    weights = (7, 9, 10, 5, 8, 4, 2, 1, 6, 3, 7, 9, 10, 5, 8, 4, 2)
    check_codes = "10X98765432"
    id_base = "11010519900101123"
    valid_id = id_base + check_codes[sum(int(c) * w for c, w in zip(id_base, weights)) % 11]
    snap_ok = _make_snapshot(
        url=f"https://portal.example.com/receipt?id={valid_id}",
        title=f"申报回执 {valid_id} 卡号:6222021234567890123",
        nodes=(
            AXNode(
                element_id=5,
                role="button",
                name="下一步",
                tag_name="button",
                bbox=BoundingBox(x=100, y=100, width=80, height=32),
                css_selector="#next-btn",
            ),
        ),
    )

    class _DummyExec(ActionExecutor):
        async def execute_action(self, session: Any, action: Any, **_kwargs: Any) -> ExecutionResult:
            return ExecutionResult(
                status="FAILED",
                action=action.action,
                action_level="L1",
                phase_before="BUSINESS",
                phase_after="BUSINESS",
                dom_changed=False,
                url_before=snap_ok.url,
                url_after=snap_ok.url,
                dom_hash_before=snap_ok.dom_hash,
                dom_hash_after=snap_ok.dom_hash,
                error_message="要素暂时不可点",
                snapshot_after=snap_ok,
            )

    class _ConstExtractor:
        async def extract(self, _page: Any, **_kwargs: Any) -> AXSnapshot:
            return snap_ok

    step_round = 0

    def _hierarchy_transport(_route: Any, msgs: list[dict[str, Any]], _t: Any, _to: Any) -> dict[str, Any]:
        nonlocal step_round
        observed_budgets.append(_ACTIVE_THINKING_BUDGET_OVERRIDE.get())
        sys_txt = str(msgs[0]["content"])
        if "任务规划器" in sys_txt:
            return {
                "content": json.dumps(
                    {
                        "status": "READY",
                        "objective_summary": "完成回执核验",
                        "planned_steps": [
                            {"step_no": 1, "goal": "核验回执", "expected_phase": "BUSINESS", "target_field_keys": []}
                        ],
                        "expected_fields": [],
                    },
                    ensure_ascii=False,
                ),
                "prompt_tokens": 10,
                "completion_tokens": 10,
            }
        step_round += 1
        if step_round == 1:
            return {
                "content": json.dumps(
                    {"decision": "ACT", "thought": "尝试点击", "action": "click", "target_id": 5},
                    ensure_ascii=False,
                ),
                "prompt_tokens": 10,
                "completion_tokens": 8,
            }
        return {
            "content": json.dumps(
                {"decision": "COMPLETE", "thought": "已完成核验", "reason": "已生成回执"},
                ensure_ascii=False,
            ),
            "prompt_tokens": 10,
            "completion_tokens": 8,
        }

    gw_hier = LLMGateway(settings=s_custom, transport=_hierarchy_transport)
    executor = _DummyExec(approval_authority=authority, axtree_extractor=_ConstExtractor())  # type: ignore[arg-type]
    orch = AgentOrchestrator(llm_gateway=gw_hier, action_executor=executor)

    async def _run_hier() -> None:
        now = datetime.now(timezone.utc)
        auth = AuthorizationSpec(
            authorization_id="auth_w29_9_h",
            grantor_name="admin1",
            grantee_role="USER",
            allowlist_profile_id="p_w29_9",
            allowed_actions=("declare", "read_only"),
            max_single_amount_yuan=Decimal("5000.00"),
            valid_from=datetime(2020, 1, 1, tzinfo=timezone.utc),
            valid_until=datetime(2099, 1, 1, tzinfo=timezone.utc),
            revoked=False,
            created_at=now,
        )
        page = _SurveyStubPage(url=snap_ok.url)
        sess = _FakeAllowlistSession(url=snap_ok.url, page=page)
        executor._get_state(sess).phase = "BUSINESS"  # type: ignore[arg-type]

        init_state = AgentRunState(
            task_id="task_w29_9_evidence",
            status="RUNNING",
            tier="balanced",
            instruction="进入并核验当前页面回执",
            credential_id=None,
            attachment_paths=(),
            attachments=(),
            plan=None,
            expected_fields=(),
            receipt_summary={"receipt_no": "REC-8888", "summary": "既有权威回执"},
        )
        plan, _ = orch.task_planner.create_plan(init_state.instruction)
        final_state = await orch._run_execution_loop(
            sess,  # type: ignore[arg-type]
            AgentRunState(**{**init_state.__dict__, "plan": plan}),
            actor_role="USER",
            actor_id="op1",
            authorization=auth,
            now=now,
            extra_forbidden_secrets=("sk-secret-abc12345",),
        )
        assert observed_budgets == [1024, None, 2048]
        assert _ACTIVE_THINKING_BUDGET_OVERRIDE.get() is None
        assert final_state.status == "COMPLETED"
        assert final_state.receipt_summary["receipt_no"] == "REC-8888"
        assert final_state.receipt_summary["summary"] == "既有权威回执"
        assert "verified_url" in final_state.receipt_summary
        assert "verified_title" in final_state.receipt_summary
        assert valid_id not in final_state.receipt_summary["verified_url"]
        assert "1101**********" in final_state.receipt_summary["verified_url"]
        assert "6222021234567890123" not in final_state.receipt_summary["verified_title"]
        assert valid_id not in final_state.receipt_summary["verified_title"]
        assert "6222" in final_state.receipt_summary["verified_title"]

    asyncio.run(_run_hier())
