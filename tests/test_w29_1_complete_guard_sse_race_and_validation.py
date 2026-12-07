# -*- coding: utf-8 -*-
"""W29.1 · 实机闭环缺陷修复：防误 COMPLETE 漏提交、终态 SSE 时序一致性与互斥校验测试。"""
from __future__ import annotations

import asyncio
import json
from pathlib import Path
from types import SimpleNamespace
from typing import Any

from pydantic import ValidationError
import pytest

from backend.app import create_backend_app
from backend.auth_store import AuthStore
from backend.models import AuthenticatedUser
from core.credential_vault import CredentialVault
from core.executor_models import BrowserAction, ExecutionResult
from core.llm_gateway import LLMGateway
from core.perception_models import AXNode, AXSnapshot, BoundingBox
from core.planner_models import (
    AgentRunState,
    BatchSubActionSchema,
    NextActionDecisionSchema,
)
from core.safety_gate import ApprovalAuthority
from core.settings import AppSettings
from core.task_planner import AgentOrchestrator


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


def test_w29_1_01_complete_forbids_action_or_target_and_self_repairs_to_click_submit() -> None:
    # 1) Schema 层禁止 decision='COMPLETE' 携带 action 或 target_id，防模型把点击提交按钮当成 COMPLETE 跳过
    with pytest.raises(ValidationError) as exc_complete_both:
        NextActionDecisionSchema(
            decision="COMPLETE",
            thought="已选完，点提交完成",
            action="click",
            target_id=52,
            reason="现单独点击[52]提交按钮完成问卷",
        )
    assert "COMPLETE" in str(exc_complete_both.value)
    assert "ACT" in str(exc_complete_both.value)

    with pytest.raises(ValidationError):
        NextActionDecisionSchema(
            decision="COMPLETE",
            thought="直接提交",
            target_id=52,
            reason="即将提交",
        )

    with pytest.raises(ValidationError):
        NextActionDecisionSchema(
            decision="COMPLETE",
            thought="直接点击",
            action="click",
            reason="点击提交",
        )

    # action 与 batch_actions 同时非空时报错给出明确二选一指引
    with pytest.raises(ValidationError) as exc_mutex:
        NextActionDecisionSchema(
            decision="ACT",
            thought="混用测试",
            action="click",
            target_id=52,
            batch_actions=[BatchSubActionSchema(action="click", target_id=5)],
        )
    assert "action=null" in str(exc_mutex.value)
    assert "batch_actions=[]" in str(exc_mutex.value)

    ok_complete = NextActionDecisionSchema(
        decision="COMPLETE",
        thought="全部完成",
        reason="已点击提交并确认回执页显示成功",
    )
    assert ok_complete.action is None
    assert ok_complete.target_id is None

    # 2) Orchestrator 端到端自愈：若第 2 轮模型误输出 COMPLETE+action=click+target_id=52，
    # 应被 Schema 拦截经 chat_structured_with_repair 回灌修正为 ACT(click, 52) 真正点击提交，再进入 COMPLETE
    snap_before = AXSnapshot(
        url="https://www.wenjuan.com/s/UZBZJvG6U72/",
        title="问卷调查",
        viewport_width=1280,
        viewport_height=800,
        nodes=(
            AXNode(
                element_id=5,
                role="radio",
                name="经常",
                tag_name="input",
                bbox=BoundingBox(x=200, y=300, width=80, height=24),
                css_selector='input[name="q1"][value="4"]',
            ),
            AXNode(
                element_id=52,
                role="button",
                name="提交",
                tag_name="button",
                in_viewport=False,
                bbox=BoundingBox(x=540, y=2400, width=120, height=40),
                css_selector="#submit_btn",
            ),
        ),
        compact_text="[5] radio 经常\n[52] button 提交",
        page_text_excerpt="10题问卷 请点击提交",
        dom_hash="h_before",
        semantic_vacuum_ids=(),
        has_canvas=False,
        has_captcha_challenge=False,
        captcha_element_ids=(),
        frame_count=1,
        cdp_node_count=10,
    )
    snap_after = AXSnapshot(
        url="https://www.wenjuan.com/s/done",
        title="提交成功",
        viewport_width=1280,
        viewport_height=800,
        nodes=(),
        compact_text="提交成功",
        page_text_excerpt="感谢您的参与，问卷已提交成功",
        dom_hash="h_done",
        semantic_vacuum_ids=(),
        has_canvas=False,
        has_captcha_challenge=False,
        captcha_element_ids=(),
        frame_count=1,
        cdp_node_count=2,
    )
    submitted = {"clicked": False}
    executed_actions: list[tuple[str, int | None]] = []

    class _Ext:
        async def extract(self, _page: Any, **_kwargs: Any) -> AXSnapshot:
            return snap_after if submitted["clicked"] else snap_before

    class _Exec:
        def __init__(self) -> None:
            self.axtree_extractor = _Ext()
            self.som_renderer = None
            self.vault = None

        def get_session_phase(self, _sid: str) -> str:
            return "BUSINESS"

        async def execute_action(self, _sess: Any, act: BrowserAction, **_kwargs: Any) -> ExecutionResult:
            executed_actions.append((act.action, act.target_id))
            if act.target_id == 52:
                submitted["clicked"] = True
            return ExecutionResult(
                status="SUCCEEDED",
                action=act.action,
                action_level="L1",
                phase_before="BUSINESS",
                phase_after="BUSINESS",
                url_before=snap_before.url,
                url_after=snap_after.url if submitted["clicked"] else snap_before.url,
                dom_hash_before="h_before",
                dom_hash_after="h_done" if submitted["clicked"] else "h_mid",
                dom_changed=True,
                snapshot_after=snap_after if submitted["clicked"] else snap_before,
            )

    class _Sess:
        session_id = "sess_w29_1_01"
        task_id = "task_w29_1_01"
        profile_id = "p_w29_1"
        current_url = snap_before.url
        page = SimpleNamespace(url=snap_before.url)

    llm_replies = [
        # 轮次 1：批量完成第 1 题勾选
        json.dumps(
            {
                "decision": "ACT",
                "thought": "勾选第1题经常",
                "action": None,
                "target_id": None,
                "batch_actions": [{"action": "click", "target_id": 5}],
                "reason": "填写题目",
                "clarification_questions": [],
            },
            ensure_ascii=False,
        ),
        # 轮次 2（错误返回）：企图在 COMPLETE 里顺手写要点击 [52]
        json.dumps(
            {
                "decision": "COMPLETE",
                "thought": "全选完准备提交",
                "action": "click",
                "target_id": 52,
                "reason": "现单独点击[52]提交按钮完成问卷",
                "clarification_questions": [],
            },
            ensure_ascii=False,
        ),
        # 轮次 2（自愈回灌后修复）：老实发出 ACT click 52
        json.dumps(
            {
                "decision": "ACT",
                "thought": "点击提交按钮",
                "action": "click",
                "target_id": 52,
                "batch_actions": [],
                "reason": "提交问卷",
                "clarification_questions": [],
            },
            ensure_ascii=False,
        ),
        # 轮次 3：确认已跳结果页后正常 COMPLETE
        json.dumps(
            {
                "decision": "COMPLETE",
                "thought": "提交成功",
                "action": None,
                "target_id": None,
                "batch_actions": [],
                "reason": "问卷已成功提交",
                "clarification_questions": [],
            },
            ensure_ascii=False,
        ),
    ]
    repair_prompts: list[list[dict[str, Any]]] = []

    def _transport(_route: Any, msgs: list[dict[str, Any]], _temp: Any, _to: Any) -> dict[str, Any]:
        repair_prompts.append(msgs)
        return {
            "content": llm_replies.pop(0),
            "prompt_tokens": 60,
            "vision_tokens": 0,
            "completion_tokens": 25,
        }

    gw = LLMGateway(
        settings=AppSettings.from_env({"MODEL_ENV": "demo", "LLM_SKIP_PLAN_DIRECT": "1"}),
        transport=_transport,
    )
    orch = AgentOrchestrator(llm_gateway=gw, action_executor=_Exec())  # type: ignore[arg-type]
    out_state = asyncio.run(
        orch.run_task(
            _Sess(),  # type: ignore[arg-type]
            instruction="完成问卷并在最后点击提交按钮",
            tier="balanced",
        )
    )
    assert out_state.status == "COMPLETED"
    assert ("click", 5) in executed_actions
    assert ("click", 52) in executed_actions
    assert len(repair_prompts) == 4
    assert any("COMPLETE" in str(m.get("content", "")) for m in repair_prompts[2])


def test_w29_1_02_step_prompt_clarifies_mutual_exclusion_and_complete_rule() -> None:
    snap = AXSnapshot(
        url="https://example.com/form",
        title="表单页",
        viewport_width=1280,
        viewport_height=800,
        nodes=(
            AXNode(
                element_id=1,
                role="button",
                name="提交",
                tag_name="button",
                bbox=BoundingBox(x=10, y=20, width=80, height=32),
            ),
        ),
        compact_text="[1] button 提交",
        page_text_excerpt="",
        dom_hash="h_prompt",
        semantic_vacuum_ids=(),
        has_canvas=False,
        has_captcha_challenge=False,
        captcha_element_ids=(),
        frame_count=1,
        cdp_node_count=1,
    )
    seen_prompts: list[list[dict[str, Any]]] = []

    def _transport(_route: Any, msgs: list[dict[str, Any]], _temp: Any, _to: Any) -> dict[str, Any]:
        seen_prompts.append(msgs)
        return {
            "content": json.dumps(
                {
                    "decision": "COMPLETE",
                    "thought": "测试完成",
                    "action": None,
                    "target_id": None,
                    "batch_actions": [],
                    "reason": "done",
                    "clarification_questions": [],
                },
                ensure_ascii=False,
            ),
            "prompt_tokens": 30,
            "vision_tokens": 0,
            "completion_tokens": 15,
        }

    class _Ext:
        async def extract(self, _page: Any, **_kwargs: Any) -> AXSnapshot:
            return snap

    class _Exec:
        axtree_extractor = _Ext()
        som_renderer = None
        vault = None

        def get_session_phase(self, _sid: str) -> str:
            return "BUSINESS"

    class _Sess:
        session_id = "s_prompt_w29_1"
        task_id = "t_prompt_w29_1"
        profile_id = "p_w29_1"
        current_url = snap.url
        page = SimpleNamespace(url=snap.url)

    gw = LLMGateway(
        settings=AppSettings.from_env({"MODEL_ENV": "demo", "LLM_SKIP_PLAN_DIRECT": "1"}),
        transport=_transport,
    )
    orch = AgentOrchestrator(llm_gateway=gw, action_executor=_Exec())  # type: ignore[arg-type]
    out_state = asyncio.run(
        orch.run_task(
            _Sess(),  # type: ignore[arg-type]
            instruction="填写并提交",
            tier="balanced",
        )
    )
    assert out_state.status == "COMPLETED"
    assert len(seen_prompts) == 1
    sys_txt = str(seen_prompts[0][0]["content"])
    assert '"clarification_questions": []' in sys_txt
    assert "600～720" in sys_txt
    assert "严格二选一" in sys_txt
    assert "action=null、target_id=null" in sys_txt
    assert "batch_actions=[]" in sys_txt
    assert "严禁尚未点击提交却提前 COMPLETE" in sys_txt


def test_w29_1_03_terminal_sse_deferred_until_db_commit_and_cleared_on_cancel_or_audit_fail(
    tmp_path: Path,
) -> None:
    app = _create_app(tmp_path)
    ctx = app.state.backend_ctx
    mgr = ctx.task_manager

    ctx.auth_store.ensure_tenant("tenant_w29_1", name="W29.1 测试租户")
    u1 = ctx.auth_store.create_user(
        username="op_w29_1",
        password="OpW291!StrongPass123",
        tenant_id="tenant_w29_1",
        role="USER",
        display_name="操作员",
    )
    auth_u1 = AuthenticatedUser(
        user_id=u1.user_id,
        username=u1.username,
        tenant_id=u1.tenant_id,
        role=u1.role,
        display_name=u1.display_name,
        jti="j_w29_1",
    )

    async def _run() -> None:
        # 场景 A：正常运行至 COMPLETED —— step_trace 立即推；task_completed / task_status 必须等 DB 先成 COMPLETED 后才发布
        t_ok = "task_w29_1_sse_ok"
        ctx.state_store.create_task(
            task_id=t_ok,
            tenant_id=u1.tenant_id,
            initiator_id=u1.user_id,
            initiator_role=u1.role,
            profile_id="builtin_range",
            credential_id=None,
            tier="balanced",
            instruction="测试终态 SSE 同步",
        )
        ctx.state_store.update_task(t_ok, status="RUNNING")

        observed_db_status_on_publish: list[tuple[str, str]] = []
        orig_publish = ctx.sse_bus.publish

        def _spy_publish(tid: str, *, tenant_id: str, event_type: str, data: Any = None, **kwargs: Any):
            if tid == t_ok:
                row = ctx.state_store.get_task(tid)
                observed_db_status_on_publish.append((event_type, row.status if row else "MISSING"))
            return orig_publish(tid, tenant_id=tenant_id, event_type=event_type, data=data, **kwargs)

        ctx.sse_bus.publish = _spy_publish  # type: ignore[method-assign]
        try:
            cb_ok = mgr._build_event_callback(
                tenant_id=u1.tenant_id,
                task_id=t_ok,
                credential_id=None,
                user_id=u1.user_id,
            )
            await cb_ok({"event_type": "step_trace", "step_index": 1, "action": "click", "execution_status": "SUCCEEDED"})
            await cb_ok({"event_type": "task_completed", "task_id": t_ok, "receipt_summary": {"summary": "提交完成"}})
            await cb_ok({"event_type": "task_status", "task_id": t_ok, "status": "COMPLETED"})

            # 此时仅 step_trace 入总线，终态事件仍在缓冲区、DB 尚为 RUNNING
            mid_types = [e.event_type for e in ctx.sse_bus.history_since(t_ok, tenant_id=u1.tenant_id)]
            assert mid_types == ["step_trace"]
            assert t_ok in mgr._deferred_terminal_sse_by_task

            done_state = AgentRunState(
                task_id=t_ok,
                status="COMPLETED",
                tier="balanced",
                instruction="测试终态 SSE 同步",
                credential_id=None,
                attachment_paths=(),
                attachments=(),
                plan=None,
                expected_fields=(),
                steps_used=2,
                receipt_summary={"summary": "提交完成"},
            )
            await mgr._finalize_orchestrator_state(
                tenant_id=u1.tenant_id,
                user_id=u1.user_id,
                user_role=u1.role,
                state=done_state,
                session=None,
            )

            assert t_ok not in mgr._deferred_terminal_sse_by_task
            assert observed_db_status_on_publish == [
                ("step_trace", "RUNNING"),
                ("task_completed", "COMPLETED"),
                ("task_status", "COMPLETED"),
                ("task_status", "COMPLETED"),
            ]
        finally:
            ctx.sse_bus.publish = orig_publish  # type: ignore[method-assign]

        # 场景 B：已缓冲 task_completed 但审计写失败降级 -> 绝不推送过期 task_completed
        t_aud = "task_w29_1_sse_aud"
        ctx.state_store.create_task(
            task_id=t_aud,
            tenant_id=u1.tenant_id,
            initiator_id=u1.user_id,
            initiator_role=u1.role,
            profile_id="builtin_range",
            credential_id=None,
            tier="balanced",
            instruction="测试审计降级清理缓冲",
        )
        ctx.state_store.update_task(t_aud, status="RUNNING")
        cb_aud = mgr._build_event_callback(
            tenant_id=u1.tenant_id,
            task_id=t_aud,
            credential_id=None,
            user_id=u1.user_id,
        )
        await cb_aud({"event_type": "task_completed", "task_id": t_aud, "receipt_summary": {"summary": "不应发"}})
        assert t_aud in mgr._deferred_terminal_sse_by_task
        await mgr._escalate_on_audit_failure(
            task_id=t_aud,
            tenant_id=u1.tenant_id,
            reason="disk full",
        )
        assert t_aud not in mgr._deferred_terminal_sse_by_task
        aud_sse_types = [e.event_type for e in ctx.sse_bus.history_since(t_aud, tenant_id=u1.tenant_id)]
        assert "task_completed" not in aud_sse_types
        assert "task_failed" in aud_sse_types
        assert ctx.state_store.get_task(t_aud).status == "ESCALATED_TO_HUMAN"

        # 场景 C：已缓冲 task_completed 但用户先取消任务 -> 绝不推送过期 task_completed
        t_can = "task_w29_1_sse_can"
        ctx.state_store.create_task(
            task_id=t_can,
            tenant_id=u1.tenant_id,
            initiator_id=u1.user_id,
            initiator_role=u1.role,
            profile_id="builtin_range",
            credential_id=None,
            tier="balanced",
            instruction="测试取消任务清理缓冲",
        )
        ctx.state_store.update_task(t_can, status="RUNNING")
        cb_can = mgr._build_event_callback(
            tenant_id=u1.tenant_id,
            task_id=t_can,
            credential_id=None,
            user_id=u1.user_id,
        )
        await cb_can({"event_type": "task_completed", "task_id": t_can, "receipt_summary": {"summary": "不应发"}})
        can_res = await mgr.cancel_task(user=auth_u1, task_id=t_can, reason="人工终止")
        assert can_res.status == "CANCELLED"
        assert t_can not in mgr._deferred_terminal_sse_by_task
        can_sse_types = [e.event_type for e in ctx.sse_bus.history_since(t_can, tenant_id=u1.tenant_id)]
        assert "task_completed" not in can_sse_types
        assert "task_failed" in can_sse_types

    asyncio.run(_run())
