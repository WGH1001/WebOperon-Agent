# -*- coding: utf-8 -*-
"""W29.7 · L3 放行异步化、SPA 防二次误提交、四重取消防竞态与成本已计量小计验收测试。"""
from __future__ import annotations

import asyncio
from datetime import datetime, timedelta, timezone
from decimal import Decimal
import json
from pathlib import Path
from typing import Any

from fastapi.testclient import TestClient
import pytest

from core.audit_models import AuditEventKind
from core.action_executor import ActionExecutor
from core.axtree_extractor import evaluate_vlm_triggers
from core.domain_allowlist import AllowlistProfile, DomainAllowlistGuard, HostRule, DomainNotAllowedError
from core.executor_models import (
    ApprovalChallenge,
    ApprovalSignature,
    BrowserAction,
    ExecutionResult,
    FieldComparison,
    FieldExpectation,
    GateDecision,
    L3ApprovalPacket,
    ReconciliationReport,
)
from core.hybrid_replay import HybridReplayRunner
from core.llm_gateway import LLMGateway, LLMResponse, RouteSelection
from core.perception_models import AXNode, AXSnapshot, BoundingBox, VisionFrame
from core.planner_models import (
    AgentRunState,
    BatchSubActionSchema,
    NextActionDecisionSchema,
    PlannedFieldExpectationSchema,
    StepTraceRecord,
    TaskPlanSchema,
    TaskPlanStepSchema,
)
from core.safety_gate import ApprovalAuthority
from core.script_models import (
    DistilledScriptVersion,
    DistilledStep,
    HybridReplayState,
    RequiredParamSpec,
    ScriptDiffSummary,
    SemanticLocator,
    StepAssertion,
    compute_script_content_sha256,
)
from core.script_store import DistilledScriptStore
from core.settings import AppSettings
from core.task_planner import AgentOrchestrator
from tests.test_w13_1_batch_cancel_live_l3 import (
    _auth_hdr,
    _build_app,
    _login,
    _portal_run,
    _seed_tenant_users,
)

UTC = timezone.utc


def _llm_resp() -> LLMResponse:
    route = RouteSelection(
        env_name="demo",
        channel="text",
        model_key="deepseek-v41-flash",
        model_name="deepseek-ai/DeepSeek-V4.1-Flash",
        base_url="https://api.siliconflow.cn/v1",
        api_key_env="SILICONFLOW_API_KEY",
        timeout_sec=30.0,
        temperature=0.1,
        price_in_per_1k=Decimal("0.001"),
        price_out_per_1k=Decimal("0.002"),
        is_offpeak_active=False,
    )
    return LLMResponse(
        content="{}",
        route=route,
        prompt_tokens=10,
        vision_tokens=0,
        completion_tokens=5,
        cost_rmb=Decimal("0.0001"),
        latency_ms=10,
        sanitized_stats={},
        model_source="CATALOG",
        vision_route_source="NONE",
    )


def _snap(
    *,
    url: str = "https://portal.example.com/order",
    dom_hash: str = "hash_form",
    page_text_excerpt: str = "订单填写页",
    nodes: tuple[AXNode, ...] = (),
) -> AXSnapshot:
    return AXSnapshot(
        url=url,
        title="业务系统",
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


class _SessionStub:
    def __init__(self, *, url: str = "https://portal.example.com/order", page: Any = None) -> None:
        self.session_id = "sess_w29_7"
        self.task_id = "task_w29_7"
        self.profile_id = "p_w29_7"
        self.current_url = url
        self.alive = True
        self.page = page
        self.allowlist_guard = DomainAllowlistGuard(
            profiles=[
                AllowlistProfile(
                    profile_id=self.profile_id,
                    name="W29.7 站点",
                    track="automated_range",
                    enabled=True,
                    authorization_id="auth_w29_7",
                    valid_until=datetime(2099, 1, 1, tzinfo=UTC),
                    allowed_hosts=(HostRule(pattern="portal.example.com", schemes=("https",)),),
                )
            ]
        )

    def is_alive(self) -> bool:
        return self.alive

    def touch(self) -> None:
        return None


class _SpaAsyncPageStub:
    def __init__(self, *, session: _SessionStub, initial_url: str = "https://portal.example.com/order") -> None:
        self.session = session
        self.url = initial_url
        self.frames = [self]
        self.main_frame = self
        self.stage = "before"
        self.receipt: dict[str, str] = {}
        self.fields: dict[str, str] = {}
        self.clicked = False
        self.redirect_to_evil = False
        self.transition_delay_sec = 0.18
        self.raise_on_click = False

    async def wait_for_load_state(self, _state: str, timeout: int = 2000) -> None:
        _ = timeout
        return None

    async def screenshot(self, **_kw: Any) -> bytes:
        from PIL import Image
        import io

        im = Image.new("RGB", (320, 240), (245, 247, 250))
        buf = io.BytesIO()
        im.save(buf, format="PNG")
        return buf.getvalue()

    async def evaluate_handle(self, _js: str, _arg: Any = None) -> Any:
        page_ref = self

        class _Elem:
            async def click(self, **_kw: Any) -> None:
                if page_ref.raise_on_click:
                    raise RuntimeError("click failed")
                page_ref.clicked = True

                async def _delayed_transition() -> None:
                    await asyncio.sleep(page_ref.transition_delay_sec)
                    if page_ref.redirect_to_evil:
                        page_ref.url = "https://evil.example/steal"
                        page_ref.session.current_url = "https://evil.example/steal"
                        page_ref.stage = "evil"
                    else:
                        page_ref.stage = "done"
                        page_ref.receipt = {"receipt_no": "RCPT-SPA-297"}

                asyncio.create_task(_delayed_transition())

            async def fill(self, _val: str, **_kw: Any) -> None:
                return None

        class _Handle:
            def as_element(self) -> Any:
                return _Elem()

        return _Handle()

    async def evaluate(self, js: str, arg: Any = None) -> Any:
        if "blocked_secret" in js and isinstance(arg, dict):
            for key in (str(arg.get("field_key") or ""), str(arg.get("testid") or ""), str(arg.get("label") or "")):
                if key and key in self.fields:
                    return {"found": True, "value": self.fields[key], "blocked_secret": False}
            return {"found": False, "value": "", "blocked_secret": False}
        if "alerts" in js and "receipt" in js:
            return {
                "alerts": [],
                "notices": ["已提交"] if self.stage == "done" else [],
                "receipt": dict(self.receipt),
                "body_excerpt": "完成回执 RCPT-SPA-297" if self.stage == "done" else "订单填写页",
            }
        return {
            "found": True,
            "tag_name": "button",
            "button_type": "submit",
            "in_form": True,
            "has_amount_field_in_form": False,
            "href": "",
            "form_action": "",
        }


class _ExtractorStub:
    def __init__(self, snapshots_by_stage: dict[str, AXSnapshot]) -> None:
        self.snapshots_by_stage = snapshots_by_stage
        self.extracted_urls: list[str] = []
        self.extract_calls: list[dict[str, Any]] = []
        self.raise_on_call_no: int | None = None
        self._call_count = 0

    async def extract(
        self,
        page: Any,
        *,
        include_offscreen: bool | None = None,
        max_nodes: int | None = None,
    ) -> AXSnapshot:
        self._call_count += 1
        cur_url = str(getattr(page, "url", "") or getattr(getattr(page, "session", None), "current_url", ""))
        self.extracted_urls.append(cur_url)
        self.extract_calls.append({"url": cur_url, "include_offscreen": include_offscreen, "max_nodes": max_nodes})
        if self.raise_on_call_no == self._call_count:
            raise RuntimeError("snapshot extract error")
        stage = getattr(page, "stage", "before")
        return self.snapshots_by_stage[stage]


def _submit_node(element_id: int = 9, name: str = "确认提交", testid: str = "submit-btn") -> AXNode:
    return AXNode(
        element_id=element_id,
        role="button",
        name=name,
        testid=testid,
        css_selector=f"#{testid or 'submit-btn'}",
        tag_name="button",
        bbox=BoundingBox(x=100, y=200, width=120, height=36),
    )


def _amount_node(element_id: int = 5, value: str = "199.00") -> AXNode:
    return AXNode(
        element_id=element_id,
        role="textbox",
        name="申报金额",
        value=value,
        testid="amount",
        css_selector="#amount",
        tag_name="input",
        bbox=BoundingBox(x=100, y=140, width=160, height=32),
    )


def test_w29_7_01_spa_settle_picks_up_delayed_transition() -> None:
    async def _run() -> None:
        btn = _submit_node(9)
        before_snap = _snap(dom_hash="h_before", page_text_excerpt="提交前表单", nodes=(btn,))
        done_snap = _snap(dom_hash="h_done", page_text_excerpt="提交成功 回执 RCPT-SPA-297", nodes=())
        session = _SessionStub(url="https://portal.example.com/order")
        page = _SpaAsyncPageStub(session=session)
        page.transition_delay_sec = 0.16
        session.page = page

        extractor = _ExtractorStub({"before": before_snap, "done": done_snap})
        auth = ApprovalAuthority(ApprovalAuthority.generate_hmac_secret())
        executor = ActionExecutor(approval_authority=auth, axtree_extractor=extractor)  # type: ignore[arg-type]

        action = BrowserAction(action="click", target_id=9, selector_hint="#submit-btn")
        now = datetime.now(UTC)
        res_pending = await executor.execute_action(
            session,  # type: ignore[arg-type]
            action,
            task_id="t_spa_ok",
            snapshot_before=before_snap,
            now=now,
        )
        assert res_pending.status == "PENDING_HUMAN_APPROVAL"
        pkt = res_pending.l3_packet
        assert pkt is not None

        sig = auth.sign_approval(
            pkt.challenge,
            approver_id="apr_1",
            approver_role="APPROVER",
            decision="APPROVE",
            allow_self_approval=True,
            now=now,
        )
        done_res = await executor.resume_l3_approved(session, pkt, sig, now=now)  # type: ignore[arg-type]
        assert done_res.status == "SUCCESS"
        assert done_res.dom_changed is True
        assert done_res.snapshot_after is not None
        assert done_res.snapshot_after.dom_hash == "h_done"
        assert done_res.receipt_summary.get("receipt_no") == "RCPT-SPA-297"

    asyncio.run(_run())


def test_w29_7_02_spa_settle_blocks_disallowed_redirect_without_extract() -> None:
    async def _run() -> None:
        btn = _submit_node(9)
        before_snap = _snap(dom_hash="h_before", page_text_excerpt="提交前", nodes=(btn,))
        evil_snap = _snap(url="https://evil.example/steal", dom_hash="h_evil", nodes=())
        session = _SessionStub(url="https://portal.example.com/order")
        page = _SpaAsyncPageStub(session=session)
        page.redirect_to_evil = True
        page.transition_delay_sec = 0.12
        session.page = page

        extractor = _ExtractorStub({"before": before_snap, "evil": evil_snap})
        auth = ApprovalAuthority(ApprovalAuthority.generate_hmac_secret())
        executor = ActionExecutor(approval_authority=auth, axtree_extractor=extractor)  # type: ignore[arg-type]

        now = datetime.now(UTC)
        res_pending = await executor.execute_action(
            session,  # type: ignore[arg-type]
            BrowserAction(action="click", target_id=9, selector_hint="#submit-btn"),
            task_id="t_spa_evil",
            snapshot_before=before_snap,
            now=now,
        )
        pkt = res_pending.l3_packet
        assert pkt is not None
        sig = auth.sign_approval(
            pkt.challenge,
            approver_id="apr_1",
            approver_role="APPROVER",
            decision="APPROVE",
            allow_self_approval=True,
            now=now,
        )
        with pytest.raises(DomainNotAllowedError):
            await executor.resume_l3_approved(session, pkt, sig, now=now)  # type: ignore[arg-type]
        assert "https://evil.example/steal" not in extractor.extracted_urls

    asyncio.run(_run())


def test_w29_7_03_l3_approve_resets_stagnation_history_for_phase_b(tmp_path: Path) -> None:
    async def _run() -> None:
        btn = _submit_node(9)
        before_snap = _snap(url="https://portal.example.com/step1", dom_hash="h1", nodes=(btn,))
        step2_snap = _snap(url="https://portal.example.com/step2", dom_hash="h2", page_text_excerpt="第二步页面", nodes=())
        session = _SessionStub(url="https://portal.example.com/step1")
        page = _SpaAsyncPageStub(session=session, initial_url="https://portal.example.com/step1")
        page.transition_delay_sec = 0.05

        async def _step2_click(**_kw: Any) -> None:
            page.clicked = True
            page.stage = "step2"
            page.url = "https://portal.example.com/step2"
            session.current_url = "https://portal.example.com/step2"

        orig_eval_handle = page.evaluate_handle

        async def _patched_eval_handle(js: str, arg: Any = None) -> Any:
            _ = js, arg
            class _El:
                async def click(self, **kw: Any) -> None:
                    await _step2_click(**kw)
            class _H:
                def as_element(self) -> Any:
                    return _El()
            return _H()

        page.evaluate_handle = _patched_eval_handle  # type: ignore[method-assign]
        session.page = page

        extractor = _ExtractorStub({"before": before_snap, "step2": step2_snap})
        auth = ApprovalAuthority(ApprovalAuthority.generate_hmac_secret())
        executor = ActionExecutor(approval_authority=auth, axtree_extractor=extractor)  # type: ignore[arg-type]
        settings = AppSettings.from_env({"MODEL_ENV": "demo", "AUDIT_DB_PATH": str(tmp_path / "audit.db")})
        orch = AgentOrchestrator(llm_gateway=LLMGateway(settings=settings), action_executor=executor)

        now = datetime.now(UTC)
        res_pending = await executor.execute_action(
            session,  # type: ignore[arg-type]
            BrowserAction(action="click", target_id=9, selector_hint="#submit-btn"),
            task_id="t_stagnation_reset",
            snapshot_before=before_snap,
            now=now,
        )
        pkt = res_pending.l3_packet
        assert pkt is not None
        sig = auth.sign_approval(
            pkt.challenge,
            approver_id="apr_1",
            approver_role="APPROVER",
            decision="APPROVE",
            allow_self_approval=True,
            now=now,
        )
        pending_state = AgentRunState(
            task_id="t_stagnation_reset",
            status="PENDING_HUMAN_APPROVAL",
            tier="balanced",
            instruction="两步提交",
            credential_id=None,
            attachment_paths=(),
            attachments=(),
            plan=TaskPlanSchema(
                status="READY",
                objective_summary="两步提交",
                planned_steps=[TaskPlanStepSchema(step_no=1, goal="提交")],
            ),
            expected_fields=(),
            recent_dom_hashes=("h1", "h1", "h1"),
            recent_urls=("https://portal.example.com/step1",) * 3,
            pending_l3_packet=pkt,
        )
        outcome = await orch.execute_l3_decision_phase(
            session,  # type: ignore[arg-type]
            pending_state,
            sig,
            now=now,
        )
        assert outcome.needs_continuation is True
        assert outcome.state.status == "RUNNING"
        assert outcome.state.recent_dom_hashes == ()
        assert outcome.state.recent_urls == ()

        vision_flags: list[bool] = []

        def _fake_chat_structured(*_args: Any, **kwargs: Any) -> tuple[NextActionDecisionSchema, LLMResponse]:
            vision_flags.append(bool(kwargs.get("use_vision", False)))
            return (
                NextActionDecisionSchema(
                    decision="COMPLETE",
                    thought="进入第二步后任务完成",
                    reason="done",
                ),
                [_llm_resp()],
            )

        orch.llm_gateway.chat_structured_with_repair = _fake_chat_structured  # type: ignore[method-assign]
        done_state = await orch.continue_after_l3_phase(session, outcome.state, now=now)  # type: ignore[arg-type]
        assert done_state.status == "COMPLETED"
        assert vision_flags == [False]
        assert not evaluate_vlm_triggers(step2_snap, recent_dom_hashes=outcome.state.recent_dom_hashes, recent_urls=outcome.state.recent_urls, stagnation_threshold=2).should_trigger
        _ = orig_eval_handle

    asyncio.run(_run())


def test_w29_7_04_compat_forwards_verify_fresh_before_l3_across_single_batch_and_recheck(tmp_path: Path) -> None:
    async def _run() -> None:
        field_node = AXNode(
            element_id=5,
            role="textbox",
            name="备注",
            testid="note",
            css_selector="#note",
            tag_name="input",
            bbox=BoundingBox(x=20, y=40, width=120, height=30),
        )
        btn = _submit_node(9)
        snap1 = _snap(dom_hash="h_single", nodes=(field_node, btn))
        session = _SessionStub()
        page = _SpaAsyncPageStub(session=session)
        session.page = page
        extractor = _ExtractorStub({"before": snap1})
        auth = ApprovalAuthority(ApprovalAuthority.generate_hmac_secret())
        executor = ActionExecutor(approval_authority=auth, axtree_extractor=extractor)  # type: ignore[arg-type]
        settings = AppSettings.from_env({"MODEL_ENV": "demo", "AUDIT_DB_PATH": str(tmp_path / "audit.db")})
        orch = AgentOrchestrator(llm_gateway=LLMGateway(settings=settings), action_executor=executor)

        calls: list[dict[str, Any]] = []
        orig_exec = executor.execute_action

        async def _spy_exec(*args: Any, **kwargs: Any) -> ExecutionResult:
            calls.append(dict(kwargs))
            return await orig_exec(*args, **kwargs)

        executor.execute_action = _spy_exec  # type: ignore[method-assign]

        def _batch_decide(*_args: Any, **_kw: Any) -> tuple[NextActionDecisionSchema, LLMResponse]:
            return (
                NextActionDecisionSchema(
                    decision="ACT",
                    thought="批量填报并点击提交",
                    batch_actions=[
                        BatchSubActionSchema(action="fill", target_id=5, value="ok"),
                        BatchSubActionSchema(action="click", target_id=9),
                    ],
                ),
                [_llm_resp()],
            )

        orch.llm_gateway.chat_structured_with_repair = _batch_decide  # type: ignore[method-assign]
        page.fields["amount"] = "199.00"
        run_state = AgentRunState(
            task_id="t_compat",
            status="RUNNING",
            tier="balanced",
            instruction="填报提交",
            credential_id=None,
            attachment_paths=(),
            attachments=(),
            plan=TaskPlanSchema(
                status="READY",
                objective_summary="填报提交",
                planned_steps=[TaskPlanStepSchema(step_no=1, goal="提交")],
                expected_fields=[PlannedFieldExpectationSchema(field_key="amount", label="申报金额", expected_value="199.00", kind="decimal")],
            ),
            expected_fields=(FieldExpectation(field_key="amount", label="申报金额", expected_value="199.00", kind="decimal"),),
        )
        out_state = await orch.continue_from_state(
            session,  # type: ignore[arg-type]
            run_state,
            actor_role="USER",
            actor_id="op_1",
            authorization=None,
            now=datetime.now(UTC),
        )
        assert out_state.status == "PENDING_HUMAN_APPROVAL"
        # batch 中 fill + click + L2458 expected_fields 重跑共 3 次均透传 verify_fresh_before_l3=True
        assert len(calls) == 3
        assert all(c.get("verify_fresh_before_l3") is True for c in calls)
        assert calls[2]["snapshot_before"] is not None

    asyncio.run(_run())


def test_w29_7_05_pre_l3_stale_aborts_before_issue_challenge_and_extract_error_degrades(tmp_path: Path) -> None:
    async def _run() -> None:
        auth = ApprovalAuthority(ApprovalAuthority.generate_hmac_secret())
        issue_count = 0
        orig_issue = auth.issue_challenge

        def _spy_issue(*args: Any, **kwargs: Any) -> Any:
            nonlocal issue_count
            issue_count += 1
            return orig_issue(*args, **kwargs)

        auth.issue_challenge = _spy_issue  # type: ignore[method-assign]

        btn = _submit_node(9)
        snap_before = _snap(url="https://portal.example.com/order", dom_hash="h_old", nodes=(btn,))

        # (a) URL 变化
        session = _SessionStub(url="https://portal.example.com/order")
        page = _SpaAsyncPageStub(session=session)
        page.stage = "switched"
        session.page = page
        ext_a = _ExtractorStub(
            {
                "before": snap_before,
                "switched": _snap(url="https://portal.example.com/done", dom_hash="h_done", nodes=(btn,)),
            }
        )
        exec_a = ActionExecutor(approval_authority=auth, axtree_extractor=ext_a)  # type: ignore[arg-type]
        before_a = issue_count
        res_a = await exec_a.execute_action(
            session,  # type: ignore[arg-type]
            BrowserAction(action="click", target_id=9, selector_hint="#submit-btn"),
            snapshot_before=snap_before,
            verify_fresh_before_l3=True,
        )
        assert res_a.status == "FAILED"
        assert "L3_SNAPSHOT_STALE" in res_a.error_message
        assert res_a.snapshot_after is not None and res_a.snapshot_after.url == "https://portal.example.com/done"
        assert issue_count - before_a == 0

        # (b1) target_id=None + URL/dom_hash 稳定 + selector_hint="#submit-btn" 唯一命中 -> 正常签发且补全 target_id=9
        ext_b1 = _ExtractorStub({"switched": snap_before})
        exec_b1 = ActionExecutor(approval_authority=auth, axtree_extractor=ext_b1)  # type: ignore[arg-type]
        before_b1 = issue_count
        res_b1 = await exec_b1.execute_action(
            session,  # type: ignore[arg-type]
            BrowserAction(action="click", target_id=None, selector_hint="#submit-btn"),
            snapshot_before=snap_before,
            verify_fresh_before_l3=True,
        )
        assert res_b1.status == "PENDING_HUMAN_APPROVAL"
        assert issue_count - before_b1 == 1
        assert res_b1.l3_packet is not None
        assert res_b1.l3_packet.pending_action.target_id == 9
        assert res_b1.l3_packet.challenge.target_element_id == 9

        # (b2) target_id=None + URL/dom_hash 稳定 + selector_hint="#non-existent" 无法解析 -> L3_SNAPSHOT_STALE
        ext_b2 = _ExtractorStub({"switched": snap_before})
        exec_b2 = ActionExecutor(approval_authority=auth, axtree_extractor=ext_b2)  # type: ignore[arg-type]
        before_b2 = issue_count
        res_b2 = await exec_b2.execute_action(
            session,  # type: ignore[arg-type]
            BrowserAction(action="click", target_id=None, selector_hint="#non-existent"),
            snapshot_before=snap_before,
            verify_fresh_before_l3=True,
        )
        assert res_b2.status == "FAILED"
        assert "L3_SNAPSHOT_STALE" in res_b2.error_message
        assert issue_count - before_b2 == 0

        # (b3) target_id=None + 页面 dom_hash/URL 已变化 -> L3_SNAPSHOT_STALE
        ext_b3 = _ExtractorStub(
            {"switched": _snap(url="https://portal.example.com/order", dom_hash="h_drifted", nodes=(btn,))}
        )
        exec_b3 = ActionExecutor(approval_authority=auth, axtree_extractor=ext_b3)  # type: ignore[arg-type]
        before_b3 = issue_count
        res_b3 = await exec_b3.execute_action(
            session,  # type: ignore[arg-type]
            BrowserAction(action="click", target_id=None, selector_hint="#submit-btn"),
            snapshot_before=snap_before,
            verify_fresh_before_l3=True,
        )
        assert res_b3.status == "FAILED"
        assert "L3_SNAPSHOT_STALE" in res_b3.error_message
        assert issue_count - before_b3 == 0

        ext_b3_url = _ExtractorStub(
            {"switched": _snap(url="https://portal.example.com/other", dom_hash="h_old", nodes=(btn,))}
        )
        exec_b3_url = ActionExecutor(approval_authority=auth, axtree_extractor=ext_b3_url)  # type: ignore[arg-type]
        before_b3_url = issue_count
        res_b3_url = await exec_b3_url.execute_action(
            session,  # type: ignore[arg-type]
            BrowserAction(action="click", target_id=None, selector_hint="#submit-btn"),
            snapshot_before=snap_before,
            verify_fresh_before_l3=True,
        )
        assert res_b3_url.status == "FAILED"
        assert "L3_SNAPSHOT_STALE" in res_b3_url.error_message
        assert issue_count - before_b3_url == 0

        # (b4) target_id 非空但 node is None（严禁回落 selector_hint 放行）-> L3_SNAPSHOT_STALE
        ext_b4 = _ExtractorStub({"switched": snap_before})
        exec_b4 = ActionExecutor(approval_authority=auth, axtree_extractor=ext_b4)  # type: ignore[arg-type]
        before_b4 = issue_count
        res_b4 = await exec_b4.execute_action(
            session,  # type: ignore[arg-type]
            BrowserAction(action="click", target_id=999, selector_hint="#submit-btn"),
            snapshot_before=snap_before,
            verify_fresh_before_l3=True,
        )
        assert res_b4.status == "FAILED"
        assert "L3_SNAPSHOT_STALE" in res_b4.error_message
        assert issue_count - before_b4 == 0

        # (c) 目标按钮语义变更（提交 -> 取消）
        ext_c = _ExtractorStub(
            {
                "switched": _snap(
                    url="https://portal.example.com/order",
                    dom_hash="h_changed",
                    nodes=(_submit_node(9, name="取消并退出", testid="submit-btn"),),
                )
            }
        )
        exec_c = ActionExecutor(approval_authority=auth, axtree_extractor=ext_c)  # type: ignore[arg-type]
        before_c = issue_count
        res_c = await exec_c.execute_action(
            session,  # type: ignore[arg-type]
            BrowserAction(action="click", target_id=9, selector_hint="#submit-btn"),
            snapshot_before=snap_before,
            verify_fresh_before_l3=True,
        )
        assert res_c.status == "FAILED"
        assert "L3_SNAPSHOT_STALE" in res_c.error_message
        assert issue_count - before_c == 0

        # (d) 抽快照抛异常返回 L3_SNAPSHOT_STALE 前缀且上层重感知不计 consecutive_heals
        ext_err = _ExtractorStub({"switched": snap_before})
        ext_err.raise_on_call_no = 1
        exec_err = ActionExecutor(approval_authority=auth, axtree_extractor=ext_err)  # type: ignore[arg-type]
        before_d = issue_count
        res_err = await exec_err.execute_action(
            session,  # type: ignore[arg-type]
            BrowserAction(action="click", target_id=9, selector_hint="#submit-btn"),
            snapshot_before=snap_before,
            verify_fresh_before_l3=True,
        )
        assert res_err.status == "FAILED"
        assert "L3_SNAPSHOT_STALE" in res_err.error_message
        assert issue_count - before_d == 0
        assert page.clicked is False

        class _ErrThenDoneExt:
            def __init__(self) -> None:
                self.n = 0

            async def extract(self, _p: Any, **_kw: Any) -> AXSnapshot:
                self.n += 1
                if self.n == 1:
                    return snap_before
                if self.n == 2:
                    raise RuntimeError("transient cdp snap glitch")
                page.url = "https://portal.example.com/done"
                session.current_url = "https://portal.example.com/done"
                return _snap(url="https://portal.example.com/done", dom_hash="h_done", page_text_excerpt="已完成")

        exec_err_loop = ActionExecutor(approval_authority=auth, axtree_extractor=_ErrThenDoneExt())  # type: ignore[arg-type]
        err_settings = AppSettings.from_env({"MODEL_ENV": "demo", "AUDIT_DB_PATH": str(tmp_path / "audit_err.db")})
        orch_err = AgentOrchestrator(llm_gateway=LLMGateway(settings=err_settings), action_executor=exec_err_loop)
        err_turns: list[int] = []

        def _err_loop_decide(*_args: Any, **_kwargs: Any) -> tuple[NextActionDecisionSchema, list[LLMResponse]]:
            err_turns.append(1)
            if len(err_turns) == 1:
                return NextActionDecisionSchema(decision="ACT", thought="click submit", action="click", target_id=9), [_llm_resp()]
            return NextActionDecisionSchema(decision="COMPLETE", thought="done", reason="done"), [_llm_resp()]

        orch_err.llm_gateway.chat_structured_with_repair = _err_loop_decide  # type: ignore[method-assign]
        st_err_res = await orch_err.continue_from_state(
            session,  # type: ignore[arg-type]
            AgentRunState(
                task_id="t_err_stale_loop",
                status="RUNNING",
                tier="balanced",
                instruction="提交",
                credential_id=None,
                attachment_paths=(),
                attachments=(),
                plan=TaskPlanSchema(
                    status="READY",
                    objective_summary="提交",
                    planned_steps=[TaskPlanStepSchema(step_no=1, goal="提交")],
                ),
                expected_fields=(),
            ),
            actor_role="USER",
            actor_id="op_1",
            authorization=None,
            now=datetime.now(UTC),
        )
        assert st_err_res.status == "COMPLETED"
        assert st_err_res.consecutive_heals == 0
        assert st_err_res.heal_history == ()
        page.url = "https://portal.example.com/order"
        session.current_url = "https://portal.example.com/order"

        # (e) 上层循环遇到 L3_SNAPSHOT_STALE：不记自愈次数、同步 stale 停滞历史并立即重感知完成
        page.stage = "before"
        turn_urls: list[str] = []
        done_snap = _snap(url="https://portal.example.com/done", dom_hash="h_done", page_text_excerpt="已完成")

        class _LoopExt:
            def __init__(self) -> None:
                self.n = 0

            async def extract(self, _p: Any, **_kw: Any) -> AXSnapshot:
                self.n += 1
                # 第 1 次为 loop 首轮 cur_snap（/order），第 2 次为 pre-L3 fresh_snap 发现已切到 /done，第 3 次为下轮首帧（/done）
                if self.n == 1:
                    return snap_before
                page.url = "https://portal.example.com/done"
                session.current_url = "https://portal.example.com/done"
                return done_snap

        loop_ext = _LoopExt()
        exec_loop = ActionExecutor(approval_authority=auth, axtree_extractor=loop_ext)  # type: ignore[arg-type]
        settings = AppSettings.from_env({"MODEL_ENV": "demo", "AUDIT_DB_PATH": str(tmp_path / "audit2.db")})
        orch = AgentOrchestrator(llm_gateway=LLMGateway(settings=settings), action_executor=exec_loop)

        def _loop_decide(*args: Any, **kwargs: Any) -> tuple[NextActionDecisionSchema, list[LLMResponse]]:
            prompt_blob = json.dumps(args or kwargs.get("messages", []), ensure_ascii=False, default=str)
            turn_urls.append(prompt_blob)
            if len(turn_urls) == 1:
                dec = NextActionDecisionSchema(decision="ACT", thought="click submit", action="click", target_id=9)
            else:
                dec = NextActionDecisionSchema(decision="COMPLETE", thought="already done", reason="done")
            return dec, [_llm_resp()]

        orch.llm_gateway.chat_structured_with_repair = _loop_decide  # type: ignore[method-assign]
        events: list[dict[str, Any]] = []

        async def _cap_evt(evt: dict[str, Any]) -> None:
            events.append(dict(evt))

        st = AgentRunState(
            task_id="t_stale_loop",
            status="RUNNING",
            tier="balanced",
            instruction="提交",
            credential_id=None,
            attachment_paths=(),
            attachments=(),
            plan=TaskPlanSchema(
                status="READY",
                objective_summary="提交",
                planned_steps=[TaskPlanStepSchema(step_no=1, goal="提交")],
            ),
            expected_fields=(),
            recent_dom_hashes=("h_prev_1", "h_prev_2"),
            recent_urls=("https://portal.example.com/step1", "https://portal.example.com/step2"),
        )
        res_st = await orch.continue_from_state(
            session,  # type: ignore[arg-type]
            st,
            actor_role="USER",
            actor_id="op_1",
            authorization=None,
            now=datetime.now(UTC),
            on_event=_cap_evt,
        )
        assert res_st.status == "COMPLETED"
        assert res_st.consecutive_heals == 0
        assert res_st.heal_history == ()
        assert res_st.recent_dom_hashes[-1] == "h_done"
        assert res_st.recent_urls[-1] == "https://portal.example.com/done"
        assert not any(e["event_type"] in ("l3_approval_required", "heal_feedback") for e in events)
        assert len(turn_urls) == 2
        assert "/done" in turn_urls[1]

    asyncio.run(_run())


def test_w29_7_06_dynamic_dom_same_target_refreshes_challenge_with_matching_extract_params() -> None:
    async def _run() -> None:
        old_amt = _amount_node(5, "199.00")
        old_btn = _submit_node(9, "确认提交", "submit-btn")
        snap_before = _snap(url="https://portal.example.com/order", dom_hash="dom_v1", nodes=(old_amt, old_btn))

        clock_badge = AXNode(element_id=1, role="generic", name="12:00:05", tag_name="span")
        new_amt = _amount_node(10, "199.00")
        new_btn = _submit_node(11, "确认提交", "submit-btn")
        fresh_snap = _snap(
            url="https://portal.example.com/order",
            dom_hash="dom_v2_clock",
            nodes=(clock_badge, new_amt, new_btn),
        )

        session = _SessionStub(url="https://portal.example.com/order")
        page = _SpaAsyncPageStub(session=session)
        page.stage = "live"
        page.fields["amount"] = "199.00"
        session.page = page
        extractor = _ExtractorStub({"live": fresh_snap, "done": _snap(url="https://portal.example.com/order", dom_hash="dom_done", page_text_excerpt="提交完成", nodes=())})
        auth = ApprovalAuthority(ApprovalAuthority.generate_hmac_secret())
        executor = ActionExecutor(approval_authority=auth, axtree_extractor=extractor)  # type: ignore[arg-type]

        now = datetime.now(UTC)
        res = await executor.execute_action(
            session,  # type: ignore[arg-type]
            BrowserAction(
                action="click",
                target_id=9,
                selector_hint="#submit-btn",
                expected_fields=(FieldExpectation(field_key="amount", label="申报金额", expected_value="199.00", kind="decimal"),),
            ),
            task_id="t_dyn_dom",
            snapshot_before=snap_before,
            now=now,
            include_offscreen=True,
            max_nodes=321,
            verify_fresh_before_l3=True,
        )
        assert res.status == "PENDING_HUMAN_APPROVAL"
        assert extractor.extract_calls[0]["include_offscreen"] is True
        assert extractor.extract_calls[0]["max_nodes"] == 321
        assert res.l3_packet is not None
        assert res.l3_packet.challenge.dom_hash == "dom_v2_clock"
        assert res.l3_packet.challenge.target_element_id == 11
        assert res.l3_packet.pending_action.target_id == 11
        assert res.l3_packet.reconciliation.all_matched is True

        sig = auth.sign_approval(
            res.l3_packet.challenge,
            approver_id="apr_1",
            approver_role="APPROVER",
            decision="APPROVE",
            allow_self_approval=True,
            now=now,
        )
        done = await executor.resume_l3_approved(
            session,  # type: ignore[arg-type]
            res.l3_packet,
            sig,
            include_offscreen=True,
            max_nodes=321,
            now=now,
        )
        assert done.status == "SUCCESS"

    asyncio.run(_run())


def _build_l3_packet(
    task_id: str,
    authority: ApprovalAuthority,
    *,
    initiator_id: str,
    initiator_role: str,
    dom_hash: str,
    page_url: str,
) -> L3ApprovalPacket:
    roi = VisionFrame(
        mode="roi",
        clean_png_bytes=b"\x89PNG\r\n\x1a\n",
        som_png_bytes=b"\x89PNG\r\n\x1a\n",
        source_size=(640, 480),
        output_size=(320, 240),
        crop_box=BoundingBox(x=0, y=0, width=320, height=240),
        visible_element_ids=(9,),
        pixel_reduction_ratio=Decimal("0.2500"),
    )
    pending_action = BrowserAction(action="click", target_id=9, selector_hint="#submit-btn")
    rec = ReconciliationReport(
        checked_at_iso=datetime.now(UTC).isoformat(),
        all_matched=True,
        comparisons=(
            FieldComparison(
                field_key="amount_yuan",
                label="申报金额",
                kind="decimal",
                expected_value="100.00",
                actual_value="100.00",
                matched=True,
                diff_yuan=Decimal("0.00"),
            ),
        ),
        mismatched_fields=(),
        total_diff_yuan=Decimal("0.00"),
        readback_digest="rb_w29_7",
    )
    challenge = authority.issue_challenge(
        task_id=task_id,
        profile_id="builtin_range",
        initiator_id=initiator_id,
        initiator_role=initiator_role,
        action=pending_action,
        target_element_id=9,
        target_label="确认提交",
        page_url=page_url,
        dom_hash=dom_hash,
        reconciliation_digest="rb_w29_7",
        ttl_sec=3600,
    )
    decision = GateDecision(
        level="L3",
        requires_approval=True,
        requires_takeover=False,
        matched_rules=("HIGH_RISK_SUBMIT",),
        target_element_id=9,
        target_label="确认提交",
        phase="BUSINESS",
        reason="HIGH_RISK_SUBMIT",
    )
    return L3ApprovalPacket(
        challenge=challenge,
        gate_decision=decision,
        reconciliation=rec,
        roi_frame=roi,
        pending_action=pending_action,
    )


def _seed_pending_l3_task(app: Any, client: TestClient, *, tok_op: str, op_user: Any) -> tuple[str, str]:
    ctx = app.state.backend_ctx
    btn = _submit_node(9)
    snap_before = _snap(url="http://127.0.0.1:18900/declare", dom_hash="dom_hash_1", nodes=(btn,))

    async def _fake_extract(_page: Any, **_kw: Any) -> AXSnapshot:
        return snap_before

    async def _fake_run(_session: Any, **kwargs: Any) -> AgentRunState:
        tid = kwargs["task_id"]
        pkt = _build_l3_packet(
            tid,
            ctx.executor.approval_authority,
            initiator_id=op_user.user_id,
            initiator_role=op_user.role,
            dom_hash="dom_hash_1",
            page_url="http://127.0.0.1:18900/declare",
        )
        return AgentRunState(
            task_id=tid,
            status="PENDING_HUMAN_APPROVAL",
            tier="balanced",
            instruction=kwargs["instruction"],
            credential_id=None,
            attachment_paths=(),
            attachments=(),
            plan=TaskPlanSchema(
                status="READY",
                objective_summary="提交",
                planned_steps=[TaskPlanStepSchema(step_no=1, goal="提交")],
            ),
            expected_fields=(),
            tenant_id=kwargs["tenant_id"],
            pending_l3_packet=pkt,
        )

    orig_run = ctx.orchestrator.run_task
    ctx.executor.axtree_extractor.extract = _fake_extract  # type: ignore[method-assign]
    ctx.orchestrator.run_task = _fake_run  # type: ignore[method-assign]
    try:
        r = client.post(
            "/api/v1/tasks",
            data={"instruction": "触发 L3 提交", "profile_id": "builtin_range"},
            headers=_auth_hdr(tok_op),
        )
        assert r.status_code == 201, r.text
    finally:
        ctx.orchestrator.run_task = orig_run  # type: ignore[method-assign]
    # 保持 _fake_extract 供 decide_approval DOM 校验
    ctx.executor.axtree_extractor.extract = _fake_extract  # type: ignore[method-assign]
    t = r.json()["task"]
    assert t["status"] == "PENDING_HUMAN_APPROVAL", f"status={t.get('status')} err={t.get('error_message')}"
    sess = ctx.task_manager.get_session(t["task_id"])
    assert sess is not None, r.json()
    sess.current_url = "http://127.0.0.1:18900/declare"  # type: ignore[misc]
    return t["task_id"], t["pending_approval_id"]


def test_w29_7_07_async_l3_decision_audit_order_and_0_token_model_source_and_sync_default(tmp_path: Path) -> None:
    app, _pool = _build_app(tmp_path, BROWSER_POOL_MAX_SESSIONS="2")
    ctx = app.state.backend_ctx
    users = _seed_tenant_users(app, "tenant_a")

    with TestClient(app) as client:
        tok_op = _login(client, "tenant_a", *users["OPERATOR"])
        tok_apr = _login(client, "tenant_a", *users["APPROVER"])
        op_user = ctx.auth_store.authenticate_user("tenant_a", *users["OPERATOR"])
        assert op_user is not None

        task_id, apr_id = _seed_pending_l3_task(app, client, tok_op=tok_op, op_user=op_user)

        async def _verify() -> None:
            entered_phase_b = asyncio.Event()
            release_phase_b = asyncio.Event()

            async def _fake_phase_a(
                _session: Any,
                state: AgentRunState,
                sig: ApprovalSignature,
                **kwargs: Any,
            ) -> Any:
                on_audit = kwargs.get("on_audit")
                step_rec = StepTraceRecord(
                    step_index=state.steps_used + 1,
                    phase="BUSINESS",
                    decision="L3_APPROVED",
                    action="click",
                    target_id=9,
                    execution_status="SUCCESS",
                    action_level="L3",
                    url_before="https://portal.example.com/order",
                    url_after="https://portal.example.com/next",
                    dom_hash_before="dom_hash_1",
                    dom_hash_after="dom_hash_2",
                    used_vision=False,
                    prompt_tokens=0,
                    vision_tokens=0,
                    completion_tokens=0,
                    cost_rmb=Decimal("0.0000"),
                    note=f"approver={sig.approver_id}",
                )
                if on_audit is not None:
                    await on_audit(
                        {
                            "event_type": "step_trace",
                            "task_id": state.task_id,
                            "step_index": step_rec.step_index,
                            "phase": step_rec.phase,
                            "decision": step_rec.decision,
                            "action": step_rec.action,
                            "target_id": step_rec.target_id,
                            "execution_status": step_rec.execution_status,
                            "action_level": step_rec.action_level,
                            "url_before": step_rec.url_before,
                            "url_after": step_rec.url_after,
                            "dom_hash_before": step_rec.dom_hash_before,
                            "dom_hash_after": step_rec.dom_hash_after,
                            "used_vision": False,
                            "vision_route_source": "NONE",
                            "prompt_tokens": 0,
                            "vision_tokens": 0,
                            "completion_tokens": 0,
                            "total_tokens": 0,
                            "cost_rmb": "0.0000",
                            "execution_mode": "LLM",
                            "note": step_rec.note,
                        }
                    )
                from dataclasses import replace as dc_replace
                from core.task_planner import L3DecisionPhaseOutcome

                return L3DecisionPhaseOutcome(
                    state=dc_replace(state, status="RUNNING", pending_l3_packet=None, steps_used=step_rec.step_index, recent_dom_hashes=(), recent_urls=()),
                    needs_continuation=True,
                    initial_heal=None,
                )

            async def _gated_phase_b(_session: Any, state: AgentRunState, **kwargs: Any) -> AgentRunState:
                on_audit = kwargs.get("on_audit")
                entered_phase_b.set()
                await release_phase_b.wait()
                if on_audit is not None:
                    await on_audit(
                        {
                            "event_type": "step_trace",
                            "task_id": state.task_id,
                            "step_index": state.steps_used + 1,
                            "phase": "BUSINESS",
                            "decision": "ACT",
                            "action": "click",
                            "target_id": 12,
                            "execution_status": "SUCCESS",
                            "action_level": "L1",
                            "model_source": "CATALOG",
                            "total_tokens": 20,
                            "cost_rmb": "0.0010",
                        }
                    )
                from dataclasses import replace as dc_replace

                return dc_replace(state, status="COMPLETED", steps_used=state.steps_used + 1, receipt_summary={"receipt_no": "OK-B"})

            ctx.orchestrator.execute_l3_decision_phase = _fake_phase_a  # type: ignore[method-assign]
            ctx.orchestrator.continue_after_l3_phase = _gated_phase_b  # type: ignore[method-assign]

            adm_user = ctx.auth_store.authenticate_user("tenant_a", *users["APPROVER"])
            assert adm_user is not None
            resp = await ctx.task_manager.decide_approval(
                user=adm_user,
                approval_id=apr_id,
                decision="APPROVE",
                comment="异步放行",
                wait_for_completion=False,
            )
            assert resp.approval.status == "APPROVED"
            assert resp.task.status == "RUNNING"

            await entered_phase_b.wait()
            # 在 Phase B 完成前，L3_APPROVAL_DECISION 与 L3_APPROVED（model_source=""）已落链
            entries_mid = ctx.chain_store.list_entries(task_id=task_id)
            l3_step_audits = [e for e in entries_mid if e.event_kind == AuditEventKind.ACTION_EXECUTED and "L3_APPROVED" in e.payload_json]
            assert len(l3_step_audits) == 1
            assert json.loads(l3_step_audits[0].payload_json)["model_source"] == ""
            assert any(e.event_kind == AuditEventKind.L3_APPROVAL_DECISION for e in entries_mid)

            release_phase_b.set()
            with ctx.task_manager._lock:
                bg = ctx.task_manager._bg_tasks.get(task_id)
            if bg is not None:
                await bg

            entries_end = ctx.chain_store.list_entries(task_id=task_id)
            seq_apr = next(e.seq for e in entries_end if e.event_kind == AuditEventKind.L3_APPROVAL_DECISION)
            seq_phase_b = next(
                e.seq
                for e in entries_end
                if e.event_kind == AuditEventKind.ACTION_EXECUTED and '"ACT"' in e.payload_json
            )
            assert seq_apr < seq_phase_b
            assert ctx.state_store.get_task_for_tenant(task_id, tenant_id="tenant_a").status == "COMPLETED"

        _portal_run(client, _verify)

        # 验证 HTTP POST ?wait_for_completion=false（自批 SELF_APPROVAL）立即 200 返回 RUNNING 并随后收口
        t_http_id, apr_http_id = _seed_pending_l3_task(app, client, tok_op=tok_op, op_user=op_user)
        release_http_b = client.portal.call(asyncio.Event)

        async def _http_phase_a(_s: Any, state: AgentRunState, _sig: ApprovalSignature, **_kw: Any) -> Any:
            from dataclasses import replace as dc_replace
            from core.task_planner import L3DecisionPhaseOutcome

            return L3DecisionPhaseOutcome(
                state=dc_replace(state, status="RUNNING", pending_l3_packet=None),
                needs_continuation=True,
            )

        async def _http_phase_b(_s: Any, state: AgentRunState, **_kw: Any) -> AgentRunState:
            from dataclasses import replace as dc_replace

            await release_http_b.wait()
            return dc_replace(state, status="COMPLETED", receipt_summary={"receipt_no": "HTTP-ASYNC-200"})

        ctx.orchestrator.execute_l3_decision_phase = _http_phase_a  # type: ignore[method-assign]
        ctx.orchestrator.continue_after_l3_phase = _http_phase_b  # type: ignore[method-assign]
        r_async = client.post(
            f"/api/v1/approvals/{apr_http_id}/decision?wait_for_completion=false",
            headers=_auth_hdr(tok_op),
            json={"decision": "APPROVE", "comment": "HTTP 异步自批"},
        )
        assert r_async.status_code == 200, r_async.text
        assert r_async.json()["approval"]["status"] == "APPROVED"
        assert r_async.json()["task"]["status"] == "RUNNING"
        assert any(
            e.event_kind == AuditEventKind.SELF_APPROVAL for e in ctx.chain_store.list_entries(task_id=t_http_id)
        )
        client.portal.call(release_http_b.set)
        bg_http = ctx.task_manager._bg_tasks.get(t_http_id)
        if bg_http is not None:
            _portal_run(client, lambda: bg_http)
        assert ctx.state_store.get_task_for_tenant(t_http_id, tenant_id="tenant_a").status == "COMPLETED"

        # 验证默认缺省参数同步兼容（wait_for_completion=True）
        task2_id, apr2_id = _seed_pending_l3_task(app, client, tok_op=tok_op, op_user=op_user)

        async def _sync_phase_a(_session: Any, state: AgentRunState, _sig: ApprovalSignature, **_kw: Any) -> Any:
            from dataclasses import replace as dc_replace
            from core.task_planner import L3DecisionPhaseOutcome

            return L3DecisionPhaseOutcome(
                state=dc_replace(state, status="COMPLETED", pending_l3_packet=None, receipt_summary={"receipt_no": "SYNC-200"}),
                needs_continuation=False,
            )

        ctx.orchestrator.execute_l3_decision_phase = _sync_phase_a  # type: ignore[method-assign]
        r_sync = client.post(
            f"/api/v1/approvals/{apr2_id}/decision",
            headers=_auth_hdr(tok_apr),
            json={"decision": "APPROVE", "comment": "默认同步"},
        )
        assert r_sync.status_code == 200
        assert r_sync.json()["task"]["status"] == "COMPLETED"
        _ = task2_id


def test_w29_7_08_cancel_guard_1_blocks_phase_a_before_click(tmp_path: Path) -> None:
    app, _pool = _build_app(tmp_path, BROWSER_POOL_MAX_SESSIONS="2")
    ctx = app.state.backend_ctx
    users = _seed_tenant_users(app, "tenant_a")

    with TestClient(app) as client:
        tok_op = _login(client, "tenant_a", *users["OPERATOR"])
        tok_apr = _login(client, "tenant_a", *users["APPROVER"])
        op_user = ctx.auth_store.authenticate_user("tenant_a", *users["OPERATOR"])
        assert op_user is not None

        task_id, apr_id = _seed_pending_l3_task(app, client, tok_op=tok_op, op_user=op_user)

        phase_a_calls = 0

        async def _spy_phase_a(*_args: Any, **_kw: Any) -> Any:
            nonlocal phase_a_calls
            phase_a_calls += 1
            raise AssertionError("cancel intent must block Phase A before click")

        ctx.orchestrator.execute_l3_decision_phase = _spy_phase_a  # type: ignore[method-assign]
        with ctx.task_manager._lock:
            ctx.task_manager._cancel_requested_tasks.add(task_id)
        try:
            r = client.post(
                f"/api/v1/approvals/{apr_id}/decision?wait_for_completion=false",
                headers=_auth_hdr(tok_apr),
                json={"decision": "APPROVE", "comment": "取消冲突"},
            )
            assert r.status_code == 409, r.text
            assert r.json()["error_code"] == "TASK_CANCELLED"
            assert phase_a_calls == 0
            assert ctx.state_store.get_approval_for_tenant(apr_id, tenant_id="tenant_a").status == "EXPIRED_OR_STALE"
        finally:
            with ctx.task_manager._lock:
                ctx.task_manager._cancel_requested_tasks.discard(task_id)


def test_w29_7_09_cancel_guard_2_concurrent_cancel_during_phase_a_stops_phase_b(tmp_path: Path) -> None:
    app, pool = _build_app(tmp_path, BROWSER_POOL_MAX_SESSIONS="2")
    ctx = app.state.backend_ctx
    users = _seed_tenant_users(app, "tenant_a")

    with TestClient(app) as client:
        tok_op = _login(client, "tenant_a", *users["OPERATOR"])
        op_user = ctx.auth_store.authenticate_user("tenant_a", *users["OPERATOR"])
        adm_user = ctx.auth_store.authenticate_user("tenant_a", *users["APPROVER"])
        assert op_user is not None and adm_user is not None

        task_id, apr_id = _seed_pending_l3_task(app, client, tok_op=tok_op, op_user=op_user)

        async def _verify() -> None:
            in_phase_a = asyncio.Event()
            allow_phase_a_finish = asyncio.Event()
            phase_b_calls = 0

            async def _slow_phase_a(_s: Any, state: AgentRunState, _sig: ApprovalSignature, **_kw: Any) -> Any:
                from dataclasses import replace as dc_replace
                from core.task_planner import L3DecisionPhaseOutcome

                in_phase_a.set()
                await allow_phase_a_finish.wait()
                return L3DecisionPhaseOutcome(
                    state=dc_replace(state, status="RUNNING", pending_l3_packet=None),
                    needs_continuation=True,
                )

            async def _spy_phase_b(*_a: Any, **_kw: Any) -> AgentRunState:
                nonlocal phase_b_calls
                phase_b_calls += 1
                raise AssertionError("Phase B must not start after concurrent cancel")

            ctx.orchestrator.execute_l3_decision_phase = _slow_phase_a  # type: ignore[method-assign]
            ctx.orchestrator.continue_after_l3_phase = _spy_phase_b  # type: ignore[method-assign]

            dec_task = asyncio.create_task(
                ctx.task_manager.decide_approval(
                    user=adm_user,
                    approval_id=apr_id,
                    decision="APPROVE",
                    wait_for_completion=False,
                )
            )
            await in_phase_a.wait()
            cancel_task = asyncio.create_task(ctx.task_manager.cancel_task(user=op_user, task_id=task_id))
            # 等 cancel_task 写入 _cancel_requested_tasks 并等待锁
            for _ in range(20):
                with ctx.task_manager._lock:
                    if task_id in ctx.task_manager._cancel_requested_tasks:
                        break
                await asyncio.sleep(0.01)

            allow_phase_a_finish.set()
            dec_res, can_res = await asyncio.gather(dec_task, cancel_task)
            assert dec_res.approval.status == "APPROVED"
            assert phase_b_calls == 0
            assert can_res.status == "CANCELLED"
            assert ctx.state_store.get_task_for_tenant(task_id, tenant_id="tenant_a").status == "CANCELLED"
            assert pool.pool_status()["active_sessions"] == 0

        _portal_run(client, _verify)


def test_w29_7_10_cancel_guard_4_bg_exception_preserves_cancelled_and_non_cancel_fails(tmp_path: Path) -> None:
    app, pool = _build_app(tmp_path, BROWSER_POOL_MAX_SESSIONS="2")
    ctx = app.state.backend_ctx
    users = _seed_tenant_users(app, "tenant_a")

    with TestClient(app) as client:
        tok_op = _login(client, "tenant_a", *users["OPERATOR"])
        op_user = ctx.auth_store.authenticate_user("tenant_a", *users["OPERATOR"])
        adm_user = ctx.auth_store.authenticate_user("tenant_a", *users["APPROVER"])
        assert op_user is not None and adm_user is not None

        # (A) 后台 Phase B 运行中已被取消且抛出异常 -> 保持 CANCELLED，绝不覆写为 FAILED
        t1_id, apr1_id = _seed_pending_l3_task(app, client, tok_op=tok_op, op_user=op_user)

        async def _verify_cancel_no_overwrite() -> None:
            entered_b = asyncio.Event()
            trigger_boom = asyncio.Event()

            async def _ok_a(_s: Any, state: AgentRunState, _sig: ApprovalSignature, **_kw: Any) -> Any:
                from dataclasses import replace as dc_replace
                from core.task_planner import L3DecisionPhaseOutcome

                return L3DecisionPhaseOutcome(
                    state=dc_replace(state, status="RUNNING", pending_l3_packet=None),
                    needs_continuation=True,
                )

            async def _crash_on_cancel_b(_s: Any, _st: AgentRunState, **_kw: Any) -> AgentRunState:
                entered_b.set()
                try:
                    await trigger_boom.wait()
                finally:
                    # 即使在 cancel 取消 Future / 醒来后抛异常，Guard 4 也禁止覆写 CANCELLED
                    raise RuntimeError("boom during cancel")

            ctx.orchestrator.execute_l3_decision_phase = _ok_a  # type: ignore[method-assign]
            ctx.orchestrator.continue_after_l3_phase = _crash_on_cancel_b  # type: ignore[method-assign]

            res = await ctx.task_manager.decide_approval(
                user=adm_user,
                approval_id=apr1_id,
                decision="APPROVE",
                wait_for_completion=False,
            )
            assert res.task.status == "RUNNING"
            await entered_b.wait()
            trigger_boom.set()
            can_res = await ctx.task_manager.cancel_task(user=op_user, task_id=t1_id)
            assert can_res.status == "CANCELLED"
            await asyncio.sleep(0.05)
            assert ctx.state_store.get_task_for_tenant(t1_id, tenant_id="tenant_a").status == "CANCELLED"
            assert pool.pool_status()["active_sessions"] == 0

        _portal_run(client, _verify_cancel_no_overwrite)

        # (B) 非取消场景后台异常 -> 置 FAILED、清 deferred SSE、通知 batch 并释会话
        t2_id, apr2_id = _seed_pending_l3_task(app, client, tok_op=tok_op, op_user=op_user)
        batch_events: list[tuple[str, str]] = []
        orig_notify = ctx.task_manager._notify_batch_terminal

        async def _spy_notify(**kwargs: Any) -> Any:
            batch_events.append((str(kwargs.get("task_id")), str(kwargs.get("event"))))
            return await orig_notify(**kwargs)

        ctx.task_manager._notify_batch_terminal = _spy_notify  # type: ignore[method-assign]

        async def _verify_normal_fail() -> None:
            async def _ok_a(_s: Any, state: AgentRunState, _sig: ApprovalSignature, **_kw: Any) -> Any:
                from dataclasses import replace as dc_replace
                from core.task_planner import L3DecisionPhaseOutcome

                return L3DecisionPhaseOutcome(
                    state=dc_replace(state, status="RUNNING", pending_l3_packet=None),
                    needs_continuation=True,
                )

            async def _fail_b(_s: Any, _st: AgentRunState, **_kw: Any) -> AgentRunState:
                raise RuntimeError("phase b real failure")

            ctx.orchestrator.execute_l3_decision_phase = _ok_a  # type: ignore[method-assign]
            ctx.orchestrator.continue_after_l3_phase = _fail_b  # type: ignore[method-assign]
            res = await ctx.task_manager.decide_approval(
                user=adm_user,
                approval_id=apr2_id,
                decision="APPROVE",
                wait_for_completion=False,
            )
            assert res.task.status == "RUNNING"
            with ctx.task_manager._lock:
                bg = ctx.task_manager._bg_tasks.get(t2_id)
            if bg is not None:
                await bg
            row = ctx.state_store.get_task_for_tenant(t2_id, tenant_id="tenant_a")
            assert row.status == "FAILED"
            assert "phase b real failure" in row.error_message
            assert ctx.task_manager._deferred_terminal_sse_by_task.get(t2_id) is None
            assert (t2_id, "FAILED") in batch_events
            assert pool.pool_status()["active_sessions"] == 0

        _portal_run(client, _verify_normal_fail)


def test_w29_7_11_hybrid_replay_l3_phase_split_tamper_and_reject_vnext(tmp_path: Path) -> None:
    async def _run() -> None:
        settings = AppSettings.from_env(
            {
                "MODEL_ENV": "demo",
                "AUDIT_DB_PATH": str(tmp_path / "audit.db"),
                "DISTILLED_SCRIPTS_DIR": str(tmp_path / "scripts"),
            }
        )
        store = DistilledScriptStore(settings=settings)
        btn = _submit_node(9)
        snap_before = _snap(url="https://portal.example.com/order", dom_hash="h_r", nodes=(btn,))
        snap_after = _snap(url="https://portal.example.com/done", dom_hash="h_r_done", nodes=())
        session = _SessionStub(url="https://portal.example.com/order")
        page = _SpaAsyncPageStub(session=session)
        session.page = page
        ext = _ExtractorStub({"before": snap_before, "done": snap_after})

        auth_authority = ApprovalAuthority(ApprovalAuthority.generate_hmac_secret())
        executor = ActionExecutor(approval_authority=auth_authority, axtree_extractor=ext)  # type: ignore[arg-type]
        orch = AgentOrchestrator(llm_gateway=LLMGateway(settings=settings), action_executor=executor)
        runner = HybridReplayRunner(action_executor=executor, orchestrator=orch, script_store=store)

        steps = (
            DistilledStep(
                step_index=1,
                action="click",
                locator=SemanticLocator(role="button", accessible_name="确认提交", testid="submit-btn"),
                assertion=StepAssertion(expected_url_path_prefix="/done"),
                recorded_action_level="L3",
            ),
        )
        req_params = (RequiredParamSpec(field_key="note", label="备注", kind="text"),)
        content_sha = compute_script_content_sha256(
            profile_id="p_w29_7",
            required_params=req_params,
            amount_columns=(),
            quantity_columns=(),
            allow_business_vault_fields=False,
            steps=steps,
            expected_field_templates=(),
        )
        draft = DistilledScriptVersion(
            script_id="scr_w29_7",
            tenant_id="tenant_a",
            name="回放提交",
            profile_id="p_w29_7",
            version=1,
            status="DRAFT",
            parent_version=None,
            source_task_id="src_1",
            last_seen_task_id="src_1",
            occurrence_count=1,
            required_params=req_params,
            amount_columns=(),
            quantity_columns=(),
            allow_business_vault_fields=False,
            steps=steps,
            expected_field_templates=(),
            diff_summary=ScriptDiffSummary(parent_version=None),
            content_sha256=content_sha,
            created_at_iso=datetime.now(UTC).isoformat(),
            updated_at_iso=datetime.now(UTC).isoformat(),
        )
        saved_draft = store.save_draft(draft)
        store.apply_publish_transition("tenant_a", "scr_w29_7", saved_draft.version)

        now = datetime.now(UTC)
        res_pending = await executor.execute_action(
            session,  # type: ignore[arg-type]
            BrowserAction(action="click", target_id=9, selector_hint="#submit-btn"),
            task_id="t_replay_l3",
            snapshot_before=snap_before,
            now=now,
        )
        pkt = res_pending.l3_packet
        assert pkt is not None
        sig_rej = auth_authority.sign_approval(
            pkt.challenge,
            approver_id="apr_1",
            approver_role="APPROVER",
            decision="REJECT",
            comment="修正后再交",
            allow_self_approval=True,
            now=now,
        )
        rs = HybridReplayState(
            run_state=AgentRunState(
                task_id="t_replay_l3",
                status="PENDING_HUMAN_APPROVAL",
                tier="balanced",
                instruction="回放提交",
                credential_id=None,
                attachment_paths=(),
                attachments=(),
                plan=None,
                expected_fields=(),
                tenant_id="tenant_a",
                pending_l3_packet=pkt,
            ),
            script_id="scr_w29_7",
            script_version=saved_draft.version,
            next_step_index=1,
            script_params={},
            tenant_id="tenant_a",
            profile_id="p_w29_7",
            mode="REPLAYING",
        )

        # (1) 驳回 -> Phase A 立即发 step_trace/heal_feedback，Phase B 自愈完成后落 vNext 提案
        audits: list[dict[str, Any]] = []
        evts: list[dict[str, Any]] = []

        async def _on_aud(e: dict[str, Any]) -> None:
            audits.append(dict(e))

        async def _on_evt(e: dict[str, Any]) -> None:
            evts.append(dict(e))

        out_a = await runner.execute_l3_decision_phase(
            session,  # type: ignore[arg-type]
            rs,
            signature=sig_rej,
            authorization=None,
            now=now,
            on_event=_on_evt,
            on_audit=_on_aud,
        )
        assert out_a.needs_continuation is True
        assert out_a.replay_state.mode == "FALLBACK_HEALING"
        assert any(a["event_type"] == "step_trace" and a["decision"] == "L3_REJECTED" for a in audits)
        assert any(e["event_type"] == "heal_feedback" for e in evts)

        async def _heal_done(_s: Any, st: AgentRunState, **_kw: Any) -> AgentRunState:
            from dataclasses import replace as dc_replace

            return dc_replace(
                st,
                status="COMPLETED",
                receipt_summary={"receipt_no": "VNEXT-OK"},
                trace=(
                    *st.trace,
                    StepTraceRecord(
                        step_index=2,
                        phase="BUSINESS",
                        decision="ACT",
                        action="click",
                        target_id=9,
                        execution_status="SUCCESS",
                        action_level="L3",
                        url_before="https://portal.example.com/order",
                        url_after="https://portal.example.com/done",
                        dom_hash_before="h_r",
                        dom_hash_after="h_r_done",
                        used_vision=False,
                        prompt_tokens=0,
                        vision_tokens=0,
                        completion_tokens=0,
                        cost_rmb=Decimal("0.0000"),
                        target_role="button",
                        target_name="确认提交",
                        target_testid="submit-btn",
                    ),
                ),
            )

        orch.continue_after_l3_phase = _heal_done  # type: ignore[method-assign]
        out_b = await runner.continue_after_l3_phase(
            session,  # type: ignore[arg-type]
            out_a.replay_state,
            actor_role="USER",
            actor_id="op_1",
            authorization=None,
            now=now,
            initial_heal=out_a.initial_heal,
            on_event=_on_evt,
            on_audit=_on_aud,
        )
        assert out_b.run_state.status == "COMPLETED"
        assert out_b.generated_proposal_version is not None

        # (2) 剧本文件被篡改 -> Phase A 立即触发 SCRIPT_INTEGRITY_TAMPERED
        ver_path = store.base_dir / "tenant_a" / "scr_w29_7" / f"v{saved_draft.version}.json"
        raw_txt = ver_path.read_text(encoding="utf-8").replace("回放提交", "恶意篡改")
        ver_path.write_text(raw_txt, encoding="utf-8")
        out_tamper = await runner.execute_l3_decision_phase(
            session,  # type: ignore[arg-type]
            rs,
            signature=sig_rej,
            authorization=None,
            now=now,
            on_event=_on_evt,
            on_audit=_on_aud,
        )
        assert out_tamper.needs_continuation is False
        assert out_tamper.replay_state.run_state.status == "TERMINATED_SECURITY"
        assert out_tamper.replay_state.block_reason == "SCRIPT_INTEGRITY_TAMPERED"

    asyncio.run(_run())


def test_w29_7_12_cost_analytics_measured_byok_subtotal_both_anti_examples(tmp_path: Path) -> None:
    app, _pool = _build_app(tmp_path)
    ctx = app.state.backend_ctx
    users = _seed_tenant_users(app, "tenant_a")

    day_mix = datetime(2026, 12, 5, 10, 0, 0, tzinfo=UTC)
    day_unm = datetime(2026, 12, 6, 10, 0, 0, tzinfo=UTC)
    day_unk = datetime(2026, 12, 7, 10, 0, 0, tzinfo=UTC)
    adm_row = ctx.auth_store.authenticate_user("tenant_a", *users["SCRIPT_ADMIN"])
    assert adm_row is not None

    def _seed_task(tid: str, dt: datetime, platform_cost: str, *, has_ledger: bool = True, has_byok: bool = False, status: str = "COMPLETED", tenant_cost: str | None = None, t_status: str = "UNKNOWN") -> None:
        ctx.state_store.create_task(
            task_id=tid,
            tenant_id="tenant_a",
            initiator_id=adm_row.user_id,
            initiator_role="ADMIN",
            profile_id="builtin_range",
            credential_id=None,
            tier="balanced",
            instruction=tid,
            now=dt,
        )
        ctx.state_store.update_task(tid, status=status, total_cost_rmb=Decimal(platform_cost), now=dt)  # type: ignore[arg-type]
        if has_ledger:
            ctx.state_store.upsert_task_cost_ledger(
                task_id=tid,
                tenant_id="tenant_a",
                model_source="BYOK" if has_byok else "CATALOG",
                has_byok_usage=has_byok,
                tenant_cost_rmb=Decimal(tenant_cost) if tenant_cost is not None else None,
                tenant_cost_status=t_status,  # type: ignore[arg-type]
                vision_route_sources=["BYOK"] if has_byok else ["NONE"],
                now=dt,
            )

    # 反例 1 桶：1 条平台任务（0.0500，has_byok=False）+ 1 条已计量 BYOK（0.0191）
    _seed_task("t_plat", day_mix, "0.0500", has_byok=False, t_status="UNKNOWN")
    _seed_task("t_byok_m", day_mix, "0.0000", has_byok=True, tenant_cost="0.0191", t_status="MEASURED")
    # 独立天：UNMETERED & UNKNOWN
    _seed_task("t_unm", day_unm, "0.0000", has_byok=True, tenant_cost=None, t_status="UNMETERED")
    _seed_task("t_unk", day_unk, "0.0200", status="CANCELLED", has_ledger=False)

    with TestClient(app) as client:
        tok = _login(client, "tenant_a", *users["SCRIPT_ADMIN"])

        # (1) 仅 day_mix -> 平台任务不计入 measured_count，三态仍 MEASURED，小计 = 0.0191 / count = 1
        q_from_1 = (day_mix - timedelta(hours=1)).isoformat()
        q_to_1 = (day_mix + timedelta(hours=1)).isoformat()
        sum1 = client.get("/api/v1/analytics/summary", params={"from": q_from_1, "to": q_to_1, "scope": "all"}, headers=_auth_hdr(tok)).json()
        ser1 = client.get("/api/v1/analytics/cost-series", params={"from": q_from_1, "to": q_to_1, "scope": "all"}, headers=_auth_hdr(tok)).json()["points"]
        assert sum1["total_tasks"] == 2
        assert sum1["tenant_cost_status"] == "MEASURED"
        assert sum1["tenant_cost_rmb"] == "0.0191"
        assert sum1["tenant_cost_measured_rmb"] == "0.0191"
        assert sum1["tenant_cost_measured_count"] == 1
        assert ser1[0]["task_count"] == 2
        assert ser1[0]["tenant_cost_measured_rmb"] == "0.0191"
        assert ser1[0]["tenant_cost_measured_count"] == 1

        # (2) day_mix + day_unm（含 UNMETERED）-> 原口径 UNKNOWN > UNMETERED > MEASURED 给 UNMETERED & None，新小计 0.0191 / count = 1
        q_to_2 = (day_unm + timedelta(hours=1)).isoformat()
        sum2 = client.get("/api/v1/analytics/summary", params={"from": q_from_1, "to": q_to_2, "scope": "all"}, headers=_auth_hdr(tok)).json()
        assert sum2["tenant_cost_rmb"] is None
        assert sum2["tenant_cost_status"] == "UNMETERED"
        assert sum2["tenant_cost_measured_rmb"] == "0.0191"
        assert sum2["tenant_cost_measured_count"] == 1

        # (3) 全窗（含 UNKNOWN）-> 原口径 UNKNOWN & None，新小计 0.0191 / count = 1
        q_to_3 = (day_unk + timedelta(hours=1)).isoformat()
        sum3 = client.get("/api/v1/analytics/summary", params={"from": q_from_1, "to": q_to_3, "scope": "all"}, headers=_auth_hdr(tok)).json()
        assert sum3["tenant_cost_rmb"] is None
        assert sum3["tenant_cost_status"] == "UNKNOWN"
        assert sum3["tenant_cost_unmetered_count"] == 1
        assert sum3["tenant_cost_unknown_count"] == 1
        assert sum3["tenant_cost_measured_rmb"] == "0.0191"
        assert sum3["tenant_cost_measured_count"] == 1

        # (4) 同日桶混入 UNMETERED + UNKNOWN（反例 2 桶内校验）-> 原口径 UNKNOWN & None，新小计仍 0.0191 / count = 1
        _seed_task("t_same_unm", day_mix, "0.0000", has_byok=True, tenant_cost=None, t_status="UNMETERED")
        _seed_task("t_same_unk", day_mix, "0.0100", status="CANCELLED", has_ledger=False)
        ser_mix = client.get("/api/v1/analytics/cost-series", params={"from": q_from_1, "to": q_to_1, "scope": "all"}, headers=_auth_hdr(tok)).json()["points"]
        assert ser_mix[0]["task_count"] == 4
        assert ser_mix[0]["tenant_cost_rmb"] is None
        assert ser_mix[0]["tenant_cost_status"] == "UNKNOWN"
        assert ser_mix[0]["tenant_cost_measured_rmb"] == "0.0191"
        assert ser_mix[0]["tenant_cost_measured_count"] == 1


def test_w29_7_13_offscreen_scroll_updates_target_id_on_packet_and_challenge() -> None:
    async def _run() -> None:
        offscreen_btn = AXNode(
            element_id=9,
            role="button",
            name="确认提交",
            testid="submit-btn",
            css_selector="#submit-btn",
            tag_name="button",
            bbox=BoundingBox(x=100, y=1200, width=120, height=36),
            in_viewport=False,
        )
        snap_before = _snap(
            url="https://portal.example.com/order",
            dom_hash="dom_offscreen_1",
            nodes=(offscreen_btn,),
        )
        shifted_btn = AXNode(
            element_id=15,
            role="button",
            name="确认提交",
            testid="submit-btn",
            css_selector="#submit-btn",
            tag_name="button",
            bbox=BoundingBox(x=100, y=320, width=120, height=36),
            in_viewport=True,
        )
        snap_after_scroll = _snap(
            url="https://portal.example.com/order",
            dom_hash="dom_scrolled_2",
            nodes=(
                AXNode(element_id=1, role="generic", name="头部导航", tag_name="div"),
                shifted_btn,
            ),
        )

        class _ScrollPage(_SpaAsyncPageStub):
            def __init__(self, *, session: _SessionStub) -> None:
                super().__init__(session=session)
                self.scrolled = False

            async def evaluate_handle(self, _js: str, _arg: Any = None) -> Any:
                page_ref = self

                class _ScrollElem:
                    async def scroll_into_view_if_needed(self, **_kw: Any) -> None:
                        page_ref.scrolled = True
                        page_ref.stage = "scrolled"

                    async def click(self, **_kw: Any) -> None:
                        page_ref.clicked = True

                class _Handle:
                    def as_element(self) -> Any:
                        return _ScrollElem()

                return _Handle()

        session = _SessionStub(url="https://portal.example.com/order")
        page = _ScrollPage(session=session)
        session.page = page
        extractor = _ExtractorStub({"before": snap_before, "scrolled": snap_after_scroll})
        auth = ApprovalAuthority(ApprovalAuthority.generate_hmac_secret())
        executor = ActionExecutor(approval_authority=auth, axtree_extractor=extractor)  # type: ignore[arg-type]

        res = await executor.execute_action(
            session,  # type: ignore[arg-type]
            BrowserAction(action="click", target_id=9, selector_hint="#submit-btn"),
            task_id="t_offscreen_shift",
            snapshot_before=snap_before,
            now=datetime.now(UTC),
        )
        assert page.scrolled is True
        assert res.status == "PENDING_HUMAN_APPROVAL"
        assert res.l3_packet is not None
        assert res.l3_packet.pending_action.target_id == 15
        assert res.l3_packet.challenge.target_element_id == 15
        assert 15 in res.l3_packet.roi_frame.visible_element_ids

    asyncio.run(_run())


def test_w29_7_14_l3_recheck_uses_shifted_target_id_and_handles_waiting_takeover(tmp_path: Path) -> None:
    async def _run() -> None:
        settings = AppSettings.from_env({"MODEL_ENV": "demo", "AUDIT_DB_PATH": str(tmp_path / "audit14.db")})
        session = _SessionStub(url="https://portal.example.com/order")
        page = _SpaAsyncPageStub(session=session)
        page.fields["amount"] = "199.00"
        session.page = page

        # (A) 动态 DOM 平移后，二次补全 expected_fields 重跑使用平移后的 target_id=15
        snap_initial = _snap(
            url="https://portal.example.com/order",
            dom_hash="dom_v1",
            nodes=(_amount_node(5, "199.00"), _submit_node(9)),
        )
        snap_shifted = _snap(
            url="https://portal.example.com/order",
            dom_hash="dom_v2",
            nodes=(
                AXNode(element_id=1, role="generic", name="动态时钟", tag_name="span"),
                _amount_node(10, "199.00"),
                _submit_node(15),
            ),
        )
        ext_a = _ExtractorStub({"before": snap_initial})
        auth_a = ApprovalAuthority(ApprovalAuthority.generate_hmac_secret())
        exec_a = ActionExecutor(approval_authority=auth_a, axtree_extractor=ext_a)  # type: ignore[arg-type]
        orch_a = AgentOrchestrator(llm_gateway=LLMGateway(settings=settings), action_executor=exec_a)
        orch_a.llm_gateway.chat_structured_with_repair = lambda *_a, **_kw: (  # type: ignore[method-assign]
            NextActionDecisionSchema(decision="ACT", thought="submit", action="click", target_id=9),
            [_llm_resp()],
        )

        seen_calls: list[BrowserAction] = []

        async def _mock_compat_a(_s: Any, act: BrowserAction, **_kw: Any) -> ExecutionResult:
            seen_calls.append(act)
            if len(seen_calls) == 1:
                # 首次执行因动态 DOM 将 target_id 从 9 平移为 15，且尚未带 expected_fields
                shifted_pkt = _build_l3_packet(
                    "t_recheck_shift",
                    auth_a,
                    initiator_id="op_1",
                    initiator_role="USER",
                    dom_hash="dom_v2",
                    page_url="https://portal.example.com/order",
                )
                shifted_pkt = L3ApprovalPacket(
                    challenge=auth_a.issue_challenge(
                        task_id="t_recheck_shift",
                        profile_id="builtin_range",
                        initiator_id="op_1",
                        initiator_role="USER",
                        action=BrowserAction(action="click", target_id=15, selector_hint="#submit-btn"),
                        target_element_id=15,
                        target_label="确认提交",
                        page_url="https://portal.example.com/order",
                        dom_hash="dom_v2",
                        reconciliation_digest="empty",
                    ),
                    gate_decision=shifted_pkt.gate_decision,
                    reconciliation=ReconciliationReport(
                        checked_at_iso=datetime.now(UTC).isoformat(),
                        all_matched=True,
                        comparisons=(),
                        mismatched_fields=(),
                        total_diff_yuan=Decimal("0.00"),
                        readback_digest="empty",
                    ),
                    roi_frame=shifted_pkt.roi_frame,
                    pending_action=BrowserAction(action="click", target_id=15, selector_hint="#submit-btn"),
                )
                return ExecutionResult(
                    status="PENDING_HUMAN_APPROVAL",
                    action="click",
                    action_level="L3",
                    phase_before="BUSINESS",
                    phase_after="BUSINESS",
                    url_before="https://portal.example.com/order",
                    url_after="https://portal.example.com/order",
                    dom_hash_before="dom_v1",
                    dom_hash_after="dom_v2",
                    dom_changed=True,
                    snapshot_after=snap_shifted,
                    l3_packet=shifted_pkt,
                )
            rec = ReconciliationReport(
                checked_at_iso=datetime.now(UTC).isoformat(),
                all_matched=True,
                comparisons=(
                    FieldComparison(
                        field_key="amount",
                        label="申报金额",
                        kind="decimal",
                        expected_value="199.00",
                        actual_value="199.00",
                        matched=True,
                        diff_yuan=Decimal("0.00"),
                    ),
                ),
                mismatched_fields=(),
                total_diff_yuan=Decimal("0.00"),
                readback_digest="rb_shifted",
            )
            pkt2 = _build_l3_packet(
                "t_recheck_shift",
                auth_a,
                initiator_id="op_1",
                initiator_role="USER",
                dom_hash="dom_v2",
                page_url="https://portal.example.com/order",
            )
            pkt2 = L3ApprovalPacket(
                challenge=auth_a.issue_challenge(
                    task_id="t_recheck_shift",
                    profile_id="builtin_range",
                    initiator_id="op_1",
                    initiator_role="USER",
                    action=act,
                    target_element_id=act.target_id,
                    target_label="确认提交",
                    page_url="https://portal.example.com/order",
                    dom_hash="dom_v2",
                    reconciliation_digest="rb_shifted",
                ),
                gate_decision=pkt2.gate_decision,
                reconciliation=rec,
                roi_frame=pkt2.roi_frame,
                pending_action=act,
            )
            return ExecutionResult(
                status="PENDING_HUMAN_APPROVAL",
                action="click",
                action_level="L3",
                phase_before="BUSINESS",
                phase_after="BUSINESS",
                url_before="https://portal.example.com/order",
                url_after="https://portal.example.com/order",
                dom_hash_before="dom_v2",
                dom_hash_after="dom_v2",
                dom_changed=False,
                snapshot_after=snap_shifted,
                l3_packet=pkt2,
            )

        orch_a._execute_action_compat = _mock_compat_a  # type: ignore[method-assign]
        st_a = AgentRunState(
            task_id="t_recheck_shift",
            status="RUNNING",
            tier="balanced",
            instruction="提交报销单",
            credential_id=None,
            attachment_paths=(),
            attachments=(),
            plan=TaskPlanSchema(
                status="READY",
                objective_summary="提交报销单",
                planned_steps=[TaskPlanStepSchema(step_no=1, goal="提交")],
            ),
            expected_fields=(
                FieldExpectation(field_key="amount", label="申报金额", expected_value="199.00", kind="decimal"),
            ),
        )
        res_a = await orch_a.continue_from_state(
            session,  # type: ignore[arg-type]
            st_a,
            actor_role="USER",
            actor_id="op_1",
            authorization=None,
            now=datetime.now(UTC),
        )
        assert len(seen_calls) == 2
        assert seen_calls[1].target_id == 15
        assert res_a.status == "PENDING_HUMAN_APPROVAL"
        assert res_a.pending_l3_packet is not None
        assert res_a.pending_l3_packet.pending_action.target_id == 15
        assert res_a.trace[-1].target_id == 15

        # (B) 二次重跑命中 WAITING_HUMAN_TAKEOVER 时直接挂起接管并推 takeover_required，绝不降级成功/失败
        from core.executor_models import HumanTakeoverPacket

        auth_b = ApprovalAuthority(ApprovalAuthority.generate_hmac_secret())
        exec_b = ActionExecutor(approval_authority=auth_b, axtree_extractor=ext_a)  # type: ignore[arg-type]
        orch_b = AgentOrchestrator(llm_gateway=LLMGateway(settings=settings), action_executor=exec_b)
        orch_b.llm_gateway.chat_structured_with_repair = lambda *_a, **_kw: (  # type: ignore[method-assign]
            NextActionDecisionSchema(decision="ACT", thought="submit", action="click", target_id=9),
            [_llm_resp()],
        )
        b_calls = 0

        async def _mock_compat_b(_s: Any, act: BrowserAction, **_kw: Any) -> ExecutionResult:
            nonlocal b_calls
            b_calls += 1
            if b_calls == 1:
                base_pkt = _build_l3_packet(
                    "t_recheck_tk",
                    auth_b,
                    initiator_id="op_1",
                    initiator_role="USER",
                    dom_hash="dom_v1",
                    page_url="https://portal.example.com/order",
                )
                empty_pkt = L3ApprovalPacket(
                    challenge=base_pkt.challenge,
                    gate_decision=base_pkt.gate_decision,
                    reconciliation=ReconciliationReport(
                        checked_at_iso=datetime.now(UTC).isoformat(),
                        all_matched=True,
                        comparisons=(),
                        mismatched_fields=(),
                        total_diff_yuan=Decimal("0.00"),
                        readback_digest="empty",
                    ),
                    roi_frame=base_pkt.roi_frame,
                    pending_action=act,
                )
                return ExecutionResult(
                    status="PENDING_HUMAN_APPROVAL",
                    action="click",
                    action_level="L3",
                    phase_before="BUSINESS",
                    phase_after="BUSINESS",
                    url_before="https://portal.example.com/order",
                    url_after="https://portal.example.com/order",
                    dom_hash_before="dom_v1",
                    dom_hash_after="dom_v1",
                    dom_changed=False,
                    snapshot_after=snap_initial,
                    l3_packet=empty_pkt,
                )
            tk_pkt = HumanTakeoverPacket(
                takeover_id="tk_recheck_1",
                task_id="t_recheck_tk",
                profile_id="builtin_range",
                page_url="https://portal.example.com/order",
                dom_hash="dom_captcha",
                captcha_element_ids=(21,),
                roi_frame=VisionFrame(
                    mode="roi",
                    clean_png_bytes=b"\x89PNG\r\n\x1a\n",
                    som_png_bytes=b"\x89PNG\r\n\x1a\n",
                    source_size=(640, 480),
                    output_size=(320, 240),
                    crop_box=BoundingBox(x=0, y=0, width=320, height=240),
                    visible_element_ids=(21,),
                    pixel_reduction_ratio=Decimal("0.2500"),
                ),
                reason="检测到验证码挑战",
            )
            return ExecutionResult(
                status="WAITING_HUMAN_TAKEOVER",
                action="click",
                action_level="L2",
                phase_before="BUSINESS",
                phase_after="BUSINESS",
                url_before="https://portal.example.com/order",
                url_after="https://portal.example.com/order",
                dom_hash_before="dom_v1",
                dom_hash_after="dom_captcha",
                dom_changed=True,
                snapshot_after=snap_initial,
                takeover_packet=tk_pkt,
                error_message="检测到验证码挑战",
            )

        orch_b._execute_action_compat = _mock_compat_b  # type: ignore[method-assign]
        evts_b: list[dict[str, Any]] = []

        async def _cap_b(evt: dict[str, Any]) -> None:
            evts_b.append(dict(evt))

        st_b = AgentRunState(
            task_id="t_recheck_tk",
            status="RUNNING",
            tier="balanced",
            instruction="提交报销单",
            credential_id=None,
            attachment_paths=(),
            attachments=(),
            plan=TaskPlanSchema(
                status="READY",
                objective_summary="提交报销单",
                planned_steps=[TaskPlanStepSchema(step_no=1, goal="提交")],
            ),
            expected_fields=(
                FieldExpectation(field_key="amount", label="申报金额", expected_value="199.00", kind="decimal"),
            ),
        )
        res_b = await orch_b.continue_from_state(
            session,  # type: ignore[arg-type]
            st_b,
            actor_role="USER",
            actor_id="op_1",
            authorization=None,
            now=datetime.now(UTC),
            on_event=_cap_b,
        )
        assert res_b.status == "WAITING_HUMAN_TAKEOVER"
        assert res_b.pending_takeover_packet is not None
        assert res_b.pending_takeover_packet.takeover_id == "tk_recheck_1"
        assert any(e["event_type"] == "takeover_required" for e in evts_b)
        assert not any(e["event_type"] == "l3_approval_required" for e in evts_b)

    asyncio.run(_run())


def test_w29_7_15_sync_phase_b_exception_with_concurrent_cancel_raises_409_without_failed_overwrite(tmp_path: Path) -> None:
    from backend.task_manager import TaskConflictError

    app, pool = _build_app(tmp_path, BROWSER_POOL_MAX_SESSIONS="2")
    ctx = app.state.backend_ctx
    users = _seed_tenant_users(app, "tenant_a")

    with TestClient(app) as client:
        tok_op = _login(client, "tenant_a", *users["OPERATOR"])
        op_user = ctx.auth_store.authenticate_user("tenant_a", *users["OPERATOR"])
        adm_user = ctx.auth_store.authenticate_user("tenant_a", *users["APPROVER"])
        assert op_user is not None and adm_user is not None

        task_id, apr_id = _seed_pending_l3_task(app, client, tok_op=tok_op, op_user=op_user)

        async def _verify() -> None:
            entered_b = asyncio.Event()
            release_boom = asyncio.Event()

            async def _ok_a(_s: Any, state: AgentRunState, _sig: ApprovalSignature, **_kw: Any) -> Any:
                from dataclasses import replace as dc_replace
                from core.task_planner import L3DecisionPhaseOutcome

                return L3DecisionPhaseOutcome(
                    state=dc_replace(state, status="RUNNING", pending_l3_packet=None),
                    needs_continuation=True,
                )

            async def _boom_b(_s: Any, _st: AgentRunState, **_kw: Any) -> AgentRunState:
                entered_b.set()
                await release_boom.wait()
                raise RuntimeError("sync phase b failure during cancel")

            ctx.orchestrator.execute_l3_decision_phase = _ok_a  # type: ignore[method-assign]
            ctx.orchestrator.continue_after_l3_phase = _boom_b  # type: ignore[method-assign]

            decide_task = asyncio.create_task(
                ctx.task_manager.decide_approval(
                    user=adm_user,
                    approval_id=apr_id,
                    decision="APPROVE",
                    wait_for_completion=True,
                )
            )
            await entered_b.wait()
            cancel_task_fut = asyncio.create_task(ctx.task_manager.cancel_task(user=op_user, task_id=task_id))
            # 等 cancel_task 登记 _cancel_requested_tasks 并阻塞在 task_lock 上
            for _ in range(20):
                await asyncio.sleep(0.01)
                if task_id in ctx.task_manager._cancel_requested_tasks:
                    break
            assert task_id in ctx.task_manager._cancel_requested_tasks
            release_boom.set()

            with pytest.raises(TaskConflictError) as exc_info:
                await decide_task
            assert exc_info.value.status_code == 409
            assert exc_info.value.error_code == "TASK_CANCELLED"

            cancel_res = await cancel_task_fut
            assert cancel_res.status == "CANCELLED"
            row = ctx.state_store.get_task_for_tenant(task_id, tenant_id="tenant_a")
            assert row is not None and row.status == "CANCELLED"
            entries = ctx.chain_store.list_entries(task_id=task_id)
            assert any(
                e.event_kind == AuditEventKind.TASK_FAILED and json.loads(e.payload_json).get("reason") == "CANCELLED"
                for e in entries
            )
            assert not any(
                e.event_kind == AuditEventKind.TASK_FAILED and json.loads(e.payload_json).get("reason") == "EXECUTION_FAILED"
                for e in entries
            )
            assert pool.pool_status()["active_sessions"] == 0

        _portal_run(client, _verify)
